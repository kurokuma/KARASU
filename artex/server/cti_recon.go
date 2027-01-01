package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/cti"
)

// Passive reconnaissance runs bbot, ARTEX's own tool, in a container of its
// own: it can reach the internet but no other service, key or case. bbot wants
// to resolve every name it learns, and for a name of an attacker that question
// would arrive at the attacker's name server. So its DNS server is this program,
// which knows nothing and gives every name the same documentation address.
const (
	envCTIRecon    = "ARTEX_CTI_RECON" // path of the socket; empty means no bbot source
	CTIReconArg    = "cti-recon"
	ctiReconSocket = "recon.sock"
	ctiReconTime   = 100 * time.Second
	ctiReconLimit  = 32 << 20
)

func ctiReconPath() string { return strings.TrimSpace(os.Getenv(envCTIRecon)) }

var ctiReconDomain = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,252}$`)

// ctiBBOTArgs is the whole command line. Nothing in it comes from a case but
// the domain, which was checked before.
func ctiBBOTArgs(domain, dir string) []string {
	return slices.Concat([]string{"-t", domain, "-m"}, cti.ReconModules, []string{"-rf", "passive", "-om", "json", "-o", dir, "-n", "scan", "--no-deps", "-y", "-d",
		"-c", "home=" + dir, "dns.minimal=true", "dns.nameservers=[127.0.0.1]", "dns.wildcard_disable=true", "dns.search_distance=0",
		"speculate=false", "excavate=false", "cloudcheck=false", "aggregate=false"})
}

func runBBOT(ctx context.Context, domain string) (cti.ReconAnswer, error) {
	a := cti.ReconAnswer{Domain: domain}
	dir, err := os.MkdirTemp("", "recon")
	if err != nil {
		return a, err
	}
	defer os.RemoveAll(dir)
	limited, cancel := context.WithTimeout(ctx, ctiReconTime)
	defer cancel()
	c := exec.CommandContext(limited, "bbot", ctiBBOTArgs(domain, dir)...)
	c.Dir = dir
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + dir, "PYTHONDONTWRITEBYTECODE=1"}
	fail := &tailBuffer{}
	c.Stderr = fail
	c.Cancel = func() error { return c.Process.Signal(os.Interrupt) } // it ends its helpers itself
	c.WaitDelay = 5 * time.Second
	runErr := c.Run()
	if ctx.Err() != nil {
		return a, ctx.Err()
	}
	found, err := readBBOT(filepath.Join(dir, "scan", "output.json"))
	if err != nil {
		return a, fmt.Errorf("bbot: %w: %s", errors.Join(runErr, err), strings.Join(strings.Fields(string(fail.b)), " "))
	}
	a.Names, a.Cut = cti.ReconNames(domain, found)
	a.Cut = a.Cut || limited.Err() != nil
	log, _ := os.ReadFile(filepath.Join(dir, "scan", "debug.log"))
	a.Failed = bbotFailures(log, found)
	return a, nil
}

func readBBOT(path string) ([]cti.ReconName, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := []cti.ReconName{}
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for size := 0; s.Scan() && size < ctiReconLimit; size += len(s.Bytes()) {
		var e struct {
			Type, Module string
			Data         any
		}
		if json.Unmarshal(s.Bytes(), &e) != nil || !strings.HasPrefix(e.Type, "DNS_NAME") || !slices.Contains(cti.ReconModules, e.Module) {
			continue
		}
		if name, ok := e.Data.(string); ok {
			out = append(out, cti.ReconName{Name: name, Module: e.Module})
		}
	}
	return out, nil
}

// bbotFailures names the modules that got no usable answer. bbot itself only
// notes this in its log, and "no names" alone would read like "no such names".
func bbotFailures(log []byte, found []cti.ReconName) []string {
	out := []string{}
	for _, m := range cti.ReconModules {
		if slices.ContainsFunc(found, func(x cti.ReconName) bool { return x.Module == m }) {
			continue
		}
		for line := range bytes.Lines(log) {
			if bytes.Contains(line, []byte("bbot.modules."+m+" ")) && slices.ContainsFunc([]string{"failed (no response)", "failed with status code", "Error parsing results", "Error retrieving results", "API count exceeded", "Setting error state"},
				func(s string) bool { return bytes.Contains(line, []byte(s)) }) {
				out = append(out, m)
				break
			}
		}
	}
	return out
}

func ctiReconHandler(run func(context.Context, string) (cti.ReconAnswer, error)) http.Handler {
	busy := make(chan struct{}, 1) // the publishers are free services: one question at a time
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "GET /health":
			writeJSON(w, 200, map[string]any{"modules": cti.ReconModules})
		case "GET /names":
			domain := req.URL.Query().Get("domain")
			if t, err := cti.Normalize(domain); err != nil || t.Kind != cti.KindDomain || t.Value != domain || cti.ReconBase(domain) != domain || !ctiReconDomain.MatchString(domain) {
				http.Error(w, "domain", http.StatusBadRequest)
				return
			}
			select {
			case busy <- struct{}{}:
				defer func() { <-busy }()
			case <-req.Context().Done():
				return
			}
			a, err := run(req.Context(), domain)
			if err != nil {
				log.Printf("[cti] recon: %v", err)
				http.Error(w, "bbot", http.StatusBadGateway)
				return
			}
			writeJSON(w, 200, a)
		default:
			http.NotFound(w, req)
		}
	})
}

// blindDNS answers without asking anyone.
func blindDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionAvailable = true
	for _, x := range q.Question {
		if x.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: x.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)})
		}
	}
	_ = w.WriteMsg(m)
}

// RunCTIRecon serves until it is told to stop.
func RunCTIRecon(dir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 2)
	for _, network := range []string{"udp", "tcp"} {
		go func() {
			failed <- (&dns.Server{Addr: "127.0.0.1:53", Net: network, Handler: dns.HandlerFunc(blindDNS)}).ListenAndServe()
		}()
	}
	l, err := ctiListen(dir, ctiReconSocket)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: ctiReconHandler(runBBOT), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { failed <- srv.Serve(l) }()
	log.Printf("[cti] recon ready in %s", dir)
	select {
	case err := <-failed: // without the blind DNS nothing may run
		return err
	case <-ctx.Done():
		return srv.Close()
	}
}
