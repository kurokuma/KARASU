package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cti"
)

// The image already carries yara-python in the environment of bbot. Another
// interpreter that can import yara may be named here.
const (
	envYARAPython     = "ARTEX_YARA_PYTHON"
	defaultYARAPython = "/opt/bbot/bin/python"
	ctiYARATimeout    = 5 * time.Minute
	ctiYARAOutput     = 16 << 20
)

var errCTINoYARA = errors.New("no Python with the yara module on this server")

func yaraPython() string {
	if p := strings.TrimSpace(os.Getenv(envYARAPython)); p != "" {
		return p
	}
	if st, err := os.Stat(defaultYARAPython); err == nil && !st.IsDir() {
		return defaultYARAPython
	}
	return ""
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errors.New("too much output")
	}
	return b.Buffer.Write(p)
}

// matchYARA runs the matching in a child process with the executor's identity
// and none of the server's environment: the rules and the file come from
// outside, and the parser is native code.
// With an isolated analyzer the process runs there instead.
func (r *ctiRunner) matchYARA(ctx context.Context, rules []cti.RuleFile, sample []byte) (rep cti.YARAReport, err error) {
	r.yara.Lock() // one at a time: a scan may need gigabytes
	defer r.yara.Unlock()
	in, out := cti.YARAInput(rules, sample), []byte(nil)
	if r.isolated() {
		ctx, cancel := context.WithTimeout(ctx, ctiYARATimeout+10*time.Second)
		defer cancel()
		out, err = r.ask(ctx, "POST", "/yara", in)
	} else {
		out, err = runYARA(ctx, in, r.s.execPriv)
	}
	if err != nil {
		return rep, err
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return rep, fmt.Errorf("yara: unreadable answer: %w", err)
	}
	rep.SHA256, rep.Ruleset = cti.Hash(sample), cti.Ruleset(rules)
	return rep, nil
}

func runYARA(ctx context.Context, in []byte, priv ExecPrivilege) ([]byte, error) {
	python := yaraPython()
	if python == "" {
		return nil, errCTINoYARA
	}
	ctx, cancel := context.WithTimeout(ctx, ctiYARATimeout)
	defer cancel()
	c := exec.CommandContext(ctx, python, "-I", "-c", cti.YARAScript)
	c.Dir = os.TempDir()
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
	for _, k := range []string{"SYSTEMROOT", "TEMP", "TMP"} { // Python on Windows does not start without them
		if v := os.Getenv(k); v != "" {
			c.Env = append(c.Env, k+"="+v)
		}
	}
	applyExecCredential(c, priv)
	c.Stdin = bytes.NewReader(in)
	out, fail := &limitedBuffer{max: ctiYARAOutput}, &limitedBuffer{max: 64 << 10}
	c.Stdout, c.Stderr = out, fail
	c.WaitDelay = 5 * time.Second
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if strings.Contains(fail.String(), "No module named 'yara'") {
			return nil, errCTINoYARA
		}
		lines := strings.Split(strings.TrimSpace(fail.String()), "\n")
		return nil, fmt.Errorf("yara: %w: %s", err, ctiCut(lines[len(lines)-1], 300))
	}
	return out.Bytes(), nil
}

// yaraSample matches a sample unless that was done with the same rules before.
// It returns why the result is missing or incomplete, or "".
func (r *ctiRunner) yaraSample(ctx context.Context, c cti.Case, x cti.Sample, rules []cti.RuleFile, runs []cti.Run) (string, error) {
	if run, ok := cti.YARADone(runs, x.Hash, cti.Ruleset(rules)); ok {
		return run.Reason, nil
	}
	if !r.yaraReady(ctx) {
		return "yara_not_available", nil
	}
	raw, err := r.store.SampleBytes(ctx, x.Hash)
	if err != nil {
		return "", err
	}
	rep, err := r.matchYARA(ctx, rules, raw)
	if parent := ctx.Err(); parent != nil {
		return "", parent
	}
	if errors.Is(err, errCTINoYARA) {
		return "yara_not_available", nil
	}
	if err != nil {
		log.Printf("[cti] case %s: %v", c.ID, err)
		return "yara_failed", nil
	}
	run, b := cti.YARARun(rep, x.Name)
	run.Round = c.Round
	if _, err := r.add(ctx, c.ID, run, b); err != nil {
		return "", err
	}
	return run.Reason, nil
}

func (r *ctiRunner) listRules(w http.ResponseWriter, req *http.Request) error {
	list, err := r.store.RuleFiles(req.Context())
	if err == nil {
		r.mu.Lock()
		checking, failed := "", r.cleanError
		for id := range r.cleaning {
			checking = id
		}
		r.mu.Unlock()
		writeJSON(w, 200, map[string]any{"available": r.yaraReady(req.Context()), "files": list, "checking": checking, "check_failed": failed})
	}
	return err
}

// putRules stores a rule file only after YARA has compiled it.
func (r *ctiRunner) putRules(w http.ResponseWriter, req *http.Request) error {
	h, raw, err := ctiFile(w, req, cti.MaxRuleFile)
	if err != nil {
		return err
	}
	v, err := cti.NewRuleFile(h.Filename, raw)
	if err != nil {
		return err
	}
	rep, err := r.matchYARA(req.Context(), []cti.RuleFile{v}, nil)
	if errors.Is(err, errCTINoYARA) || errors.Is(err, errCTIAnalyzer) {
		writeErr(w, 503, "YARA is not available on this server")
		return nil
	}
	if err != nil {
		return err
	}
	if len(rep.Files) != 1 {
		return errors.New("yara: no answer for the file")
	}
	if e := rep.Files[0].Error; e != "" {
		writeErr(w, 422, "YARA: "+e)
		return nil
	}
	if v.Rules = rep.Files[0].Rules; v.Rules == 0 {
		return cti.ErrInvalid
	}
	if v, err = r.store.SaveRuleFile(req.Context(), v); err == nil {
		writeJSON(w, 201, v)
	}
	return err
}

func (r *ctiRunner) patchRules(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if err := r.store.EnableRuleFile(req.Context(), req.PathValue("id"), in.Enabled); err != nil {
		return err
	}
	return r.listRules(w, req)
}

func (r *ctiRunner) deleteRules(w http.ResponseWriter, req *http.Request) error {
	if err := r.store.DeleteRuleFile(req.Context(), req.PathValue("id")); err != nil {
		return err
	}
	return r.listRules(w, req)
}

func (r *ctiRunner) getRules(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.RuleBody(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	_, err = io.WriteString(ctiPlain(w), v.Body)
	if err != nil {
		log.Printf("[cti] rules: %v", err)
	}
	return nil
}

func ctiPlain(w http.ResponseWriter) io.Writer {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	return w
}

func (r *ctiRunner) searchAttack(w http.ResponseWriter, req *http.Request) error {
	list, err := cti.SearchTechniques(req.URL.Query().Get("q"), 10)
	if err == nil {
		writeJSON(w, 200, map[string]any{"techniques": list})
	}
	return err
}

// ctiReasons joins the reasons of one sample; the page shows each by its name.
func ctiReasons(list ...string) string {
	list = slices.DeleteFunc(list, func(s string) bool { return s == "" })
	return strings.Join(slices.Compact(list), ",")
}
