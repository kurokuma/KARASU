package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/cti"
)

// Samples come from attackers and every parser may have a hole. The analyzer is
// this same program in a container without any network, keys or database: it
// gets bytes over a Unix socket and answers with JSON. Ghidra shares its empty
// network, so the analyzer also passes a second socket on to it.
const (
	envCTIAnalyzer    = "ARTEX_CTI_ANALYZER" // path of the socket; empty inspects in this process
	CTIAnalyzerArg    = "cti-analyzer"
	ctiAnalyzerSocket = "analyzer.sock"
	ctiGhidraSocket   = "ghidra.sock"
	ctiAnalyzerInput  = 128 << 20
	ctiAnalyzerOutput = cti.MaxSample + 1<<20
)

var errCTIAnalyzer = errors.New("the isolated analyzer does not answer")

// ctiFrame is one line of JSON followed by a file.
func ctiFrame(head any, file []byte) []byte {
	b, _ := json.Marshal(head)
	return append(append(b, '\n'), file...)
}

func ctiUnframe(b []byte, head any) ([]byte, error) {
	line, file, ok := bytes.Cut(b, []byte("\n"))
	if !ok {
		return nil, cti.ErrInvalid
	}
	return file, json.Unmarshal(line, head)
}

func ctiAnalyzerHandler() http.Handler {
	// Not an API of the server: only its own process reaches this socket.
	routes := map[string]http.HandlerFunc{}
	var heavy sync.Mutex // one at a time: a scan may need gigabytes
	on := func(path string, f func(ctx context.Context, in []byte) (any, error)) {
		routes["POST "+path] = func(w http.ResponseWriter, req *http.Request) {
			in, err := io.ReadAll(http.MaxBytesReader(w, req.Body, ctiAnalyzerInput))
			if err != nil {
				http.Error(w, "input", http.StatusBadRequest)
				return
			}
			v, err := f(req.Context(), in)
			switch raw, isRaw := v.([]byte); {
			case errors.Is(err, errCTINoYARA):
				http.Error(w, "yara", http.StatusNotImplemented)
			case err != nil:
				http.Error(w, ctiCut(err.Error(), 300), http.StatusUnprocessableEntity)
			case isRaw:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(raw)
			default:
				writeJSON(w, 200, v)
			}
		}
	}
	routes["GET /health"] = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, ctiAnalyzerState{YARA: yaraPython() != "", Capa: capaReady()})
	}
	on("/inspect", func(_ context.Context, in []byte) (any, error) {
		var head struct{ Name string }
		b, err := ctiUnframe(in, &head)
		if err != nil {
			return nil, err
		}
		return cti.InspectSample(head.Name, b), nil
	})
	on("/unpack", func(_ context.Context, in []byte) (any, error) {
		var head struct{ SHA256 string }
		b, err := ctiUnframe(in, &head)
		if err != nil {
			return nil, err
		}
		return cti.UnpackSample(b, head.SHA256)
	})
	on("/draft", func(_ context.Context, in []byte) (any, error) {
		var head struct{ Case, Imphash string }
		b, err := ctiUnframe(in, &head)
		if err != nil {
			return nil, err
		}
		return cti.DraftYARA(head.Case, b, head.Imphash), nil
	})
	on("/yara", func(ctx context.Context, in []byte) (any, error) {
		heavy.Lock()
		defer heavy.Unlock()
		return runYARA(ctx, in, ExecPrivilege{})
	})
	on("/clean", func(ctx context.Context, in []byte) (any, error) {
		heavy.Lock()
		defer heavy.Unlock()
		return runClean(ctx, in, ExecPrivilege{})
	})
	on("/capa", func(ctx context.Context, in []byte) (any, error) {
		b, err := ctiUnframe(in, &struct{}{})
		if err != nil {
			return nil, err
		}
		heavy.Lock()
		defer heavy.Unlock()
		return runCapa(ctx, b)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if f := routes[req.Method+" "+req.URL.Path]; f != nil {
			f(w, req)
			return
		}
		http.NotFound(w, req)
	})
}

func ctiListen(dir, name string) (net.Listener, error) {
	path := filepath.Join(dir, name)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o600)
}

// RunCTIAnalyzer serves until it is told to stop. dir is the directory of the
// sockets, which only this user and the server's root can enter.
func RunCTIAnalyzer(dir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	main, err := ctiListen(dir, ctiAnalyzerSocket)
	if err != nil {
		return err
	}
	pass, err := ctiListen(dir, ctiGhidraSocket)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := pass.Accept()
			if err != nil {
				return
			}
			go passToGhidra(c)
		}
	}()
	srv := &http.Server{Handler: ctiAnalyzerHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		pass.Close()
		srv.Close()
	}()
	log.Printf("[cti] analyzer ready in %s", dir)
	if err := srv.Serve(main); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func passToGhidra(c net.Conn) {
	defer c.Close()
	g, err := net.DialTimeout("tcp", "127.0.0.1:9090", 5*time.Second)
	if err != nil {
		return
	}
	defer g.Close()
	done := make(chan struct{}, 2)
	for _, p := range [][2]net.Conn{{g, c}, {c, g}} {
		go func() {
			_, _ = io.Copy(p[0], p[1])
			if w, ok := p[0].(interface{ CloseWrite() error }); ok {
				_ = w.CloseWrite()
			}
			done <- struct{}{}
		}()
	}
	<-done
	<-done
}

func ctiAnalyzerPath() string { return strings.TrimSpace(os.Getenv(envCTIAnalyzer)) }

// isolated reports whether samples are handled outside this process. There is
// no way back: if the analyzer is down, a sample waits.
func (r *ctiRunner) isolated() bool { return r.analyzer != "" }

func (r *ctiRunner) ask(ctx context.Context, method, path string, in []byte) ([]byte, error) {
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", r.analyzer)
	}}
	defer t.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, "http://analyzer"+path, bytes.NewReader(in))
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: t}).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", errCTIAnalyzer, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, ctiAnalyzerOutput+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %v", errCTIAnalyzer, err)
	case len(b) > ctiAnalyzerOutput:
		return nil, errors.New("analyzer: too much output")
	case resp.StatusCode == http.StatusNotImplemented:
		return nil, errCTINoYARA
	case resp.StatusCode != 200:
		return nil, errors.New("analyzer: " + ctiCut(strings.TrimSpace(string(b)), 300))
	}
	return b, nil
}

// askJSON keeps numbers as they were written, so that a report is stored the
// same whether it was made here or in the analyzer.
func (r *ctiRunner) askJSON(ctx context.Context, path string, head any, file []byte, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	b, err := r.ask(ctx, "POST", path, ctiFrame(head, file))
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(out)
}

func (r *ctiRunner) inspect(ctx context.Context, name string, raw []byte) (rep cti.SampleReport, err error) {
	if !r.isolated() {
		return cti.InspectSample(name, raw), nil
	}
	if err = r.askJSON(ctx, "/inspect", map[string]string{"Name": name}, raw, &rep); err == nil && rep.SHA256 != cti.Hash(raw) {
		err = errors.New("analyzer: answer for another file")
	}
	return rep, err
}

func (r *ctiRunner) draft(ctx context.Context, id string, raw []byte, imphash string) (v cti.DraftRule, err error) {
	if !r.isolated() {
		return cti.DraftYARA(id, raw, imphash), nil
	}
	err = r.askJSON(ctx, "/draft", map[string]string{"Case": id, "Imphash": imphash}, raw, &v)
	return v, err
}

// yaraReady reports whether samples can be matched now.
func (r *ctiRunner) yaraReady(ctx context.Context) bool {
	if !r.isolated() {
		return yaraPython() != ""
	}
	return r.analyzerState(ctx).YARA
}

type ctiAnalyzerState struct {
	Up   bool `json:"-"`
	YARA bool `json:"yara"`
	Capa bool `json:"capa"`
}

func (r *ctiRunner) analyzerState(ctx context.Context) (v ctiAnalyzerState) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	b, err := r.ask(ctx, "GET", "/health", nil)
	if err != nil || json.Unmarshal(b, &v) != nil {
		return ctiAnalyzerState{}
	}
	v.Up = true
	return v
}

// fetchSample gets the file behind the case's hash. The archive is opened only
// in the analyzer, and the file goes from there into the database.
func (r *ctiRunner) fetchSample(ctx context.Context, c cti.Case, have []cti.Sample) (bool, error) {
	if !c.FetchSample || c.Target.Kind != cti.KindSHA256 {
		return true, nil
	}
	for _, x := range have {
		if x.Hash == c.Target.Value {
			return true, nil
		}
	}
	size, reason, err := r.download(ctx, c)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return false, err
	}
	run, b := cti.DownloadRun(c.Target.Value, size, reason)
	run.Round = c.Round
	_, err = r.add(ctx, c.ID, run, b)
	return reason == "", err
}

func (r *ctiRunner) download(ctx context.Context, c cti.Case) (size int, reason string, err error) {
	if !r.isolated() {
		return 0, "isolation_required", nil
	}
	if !r.analyzerState(ctx).Up {
		return 0, "analyzer_unavailable", nil
	}
	key, _, err := r.s.m.pg.GetSetting(cti.SettingThreatFox)
	if err != nil {
		return 0, "", err
	}
	if key == "" {
		return 0, "auth", nil
	}
	if err := r.reserve(ctx, c.ID, 1); errors.Is(err, errCTIBudget) {
		return 0, "call_budget", nil
	} else if err != nil {
		return 0, "", err
	}
	archive, reason := r.client(ctx, c.ID, "malwarebazaar").Download(ctx, c.Target.Value, key)
	if reason != "" {
		return 0, reason, nil
	}
	ask, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	raw, err := r.ask(ask, "POST", "/unpack", ctiFrame(map[string]string{"SHA256": c.Target.Value}, archive))
	if err != nil || cti.Hash(raw) != c.Target.Value {
		log.Printf("[cti] case %s unpack: %v", c.ID, err)
		return 0, "archive", nil
	}
	_, _, err = r.store.AddSample(ctx, c.ID, c.Target.Value[:16]+".bin", raw)
	return len(raw), "", err
}
