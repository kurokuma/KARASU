package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/cti"
)

func TestCTIReconService(t *testing.T) {
	asked := []string{}
	h := ctiReconHandler(func(_ context.Context, d string) (cti.ReconAnswer, error) {
		asked = append(asked, d)
		if d == "down.example" {
			return cti.ReconAnswer{}, errors.New("x")
		}
		return cti.ReconAnswer{Domain: d}, nil
	})
	for q, want := range map[string]int{"evil.example": 200, "down.example": 502, "www.evil.example": 400, "Evil.example": 400, "8.8.8.8": 400, "": 400, "co.jp": 400, "-t": 400, "http://evil.example/": 400} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/names", nil)
		r.URL.RawQuery = "domain=" + strings.ReplaceAll(q, "/", "%2F")
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%q: %d, want %d", q, w.Code, want)
		}
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"down.example", "evil.example"}) {
		t.Errorf("bbot was started for %q", asked)
	}

	args := strings.Join(ctiBBOTArgs("evil.example", "/tmp/x"), " ")
	for _, need := range []string{"-rf passive", "dns.nameservers=[127.0.0.1]", "dns.minimal=true", "speculate=false", "--no-deps"} {
		if !strings.Contains(args, need) {
			t.Errorf("bbot runs without %s", need)
		}
	}
	for _, m := range []string{"wayback", "http", "dnsbrute", "portscan"} { // would touch the target
		if slices.Contains(cti.ReconModules, m) {
			t.Errorf("%s is not passive", m)
		}
	}

	path := filepath.Join(t.TempDir(), "output.json")
	if err := os.WriteFile(path, []byte(`{"type":"SCAN","module":"x","data":{"id":"1"}}
{"type":"DNS_NAME","module":"SEED","data":"evil.example"}
{"type":"DNS_NAME","module":"rapiddns","data":"a.evil.example"}
{"type":"DNS_NAME_UNRESOLVED","module":"anubisdb","data":"b.evil.example"}
broken
`), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := readBBOT(path)
	if err != nil || len(found) != 2 || found[0].Name != "a.evil.example" {
		t.Fatalf("%v %+v", err, found)
	}
	failed := bbotFailures([]byte(`2026 [TRACE] bbot.modules.certspotter logger.py:161 API response to https://x failed with status code 429: {}
2026 [TRACE] bbot.modules.rapiddns logger.py:161 API response to https://x failed with status code 500: rapiddns
2026 [DEBUG] bbot.modules.subdomaincenter base.py:1 No results for "x"
2026 [DEBUG] bbot.modules.hackertarget base.py:1 Error validating API result: error check your search parameter
`), found)
	if !slices.Equal(failed, []string{"certspotter"}) { // rapiddns answered on its second try
		t.Errorf("failed: %q", failed)
	}
}

func TestCTIBlindDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(blindDNS)}
	go srv.ActivateAndServe() //nolint:errcheck // ends with the test
	defer srv.Shutdown()      //nolint:errcheck // same
	for kind, want := range map[uint16]int{dns.TypeA: 1, dns.TypeAAAA: 0, dns.TypeCNAME: 0, dns.TypeTXT: 0} {
		q := new(dns.Msg)
		q.SetQuestion("c2.evil.example.", kind)
		a, err := dns.Exchange(q, pc.LocalAddr().String())
		if err != nil || a.Rcode != dns.RcodeSuccess || len(a.Answer) != want {
			t.Fatalf("%d: %v %v", kind, err, a)
		}
	}
}

// The source reaches its container over the socket and nothing else.
func TestCTIReconLookup(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, "{}" })
	dir, err := os.MkdirTemp("", "cti")
	if err != nil {
		t.Fatal(err)
	}
	e.cti.recon = filepath.Join(dir, "r.sock")
	l, err := net.Listen("unix", e.cti.recon)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ctiReconHandler(func(_ context.Context, d string) (cti.ReconAnswer, error) {
		return cti.ReconAnswer{Domain: d, Names: []cti.ReconName{{Name: "c2." + d, Module: "rapiddns"}}, Failed: []string{}}, nil
	})}
	go srv.Serve(l) //nolint:errcheck // ends with the test
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	e.cti.transport = func() *cti.Client { return &cti.Client{} }
	in := map[string]any{"question": "名前", "target": "www.recon-test.example", "sources": []string{cti.SourceBBOT}, "budget": cti.Budget{Minutes: 5, Calls: 10, Depth: 1, Turns: 5}}
	d := e.wait(e.create(in).ID)
	if d.Status != cti.StatusComplete || d.Calls != len(cti.ReconModules) || !slices.Contains(ctiFacts(d, "known_name"), "c2.recon-test.example") {
		t.Fatalf("%s %s calls=%d %+v", d.Status, d.Reason, d.Calls, d.Runs)
	}

	// Without the container the source is neither offered nor asked.
	e.cti.recon = ""
	if strings.Contains(string(e.call("GET", "/api/cti/settings", nil, 200)), `"key":"bbot"`) {
		t.Error("bbot is offered without its container")
	}
	if d = e.wait(e.create(in).ID); d.Calls != 0 || len(d.Runs) != 0 {
		t.Fatalf("calls=%d runs=%d", d.Calls, len(d.Runs))
	}
}
