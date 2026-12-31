package server

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cti"
)

// isolate serves the analyzer on a socket, as its container does.
func isolate(t *testing.T, e *ctiEnv) *http.Server {
	t.Helper()
	dir, err := os.MkdirTemp("", "cti")
	if err != nil {
		t.Fatal(err)
	}
	e.cti.analyzer = filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", e.cti.analyzer)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ctiAnalyzerHandler()}
	go srv.Serve(l) //nolint:errcheck // ends with the test
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	return srv
}

func TestCTIAnalyzer(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, "{}" })
	srv := isolate(t, e)
	raw := []byte(elfText(cti.NewID(), 20) + "http://isolated.example/x\n")
	rep, err := e.cti.inspect(t.Context(), "a.bin", raw)
	if err != nil {
		t.Fatal(err)
	}
	_, there := cti.SampleRun(rep)
	_, here := cti.SampleRun(cti.InspectSample("a.bin", raw))
	if string(there) != string(here) {
		t.Errorf("the report changed on its way:\n%s\n%s", there, here)
	}
	rule, err := e.cti.draft(t.Context(), "x", raw, "")
	if want := cti.DraftYARA("x", raw, ""); err != nil || !reflect.DeepEqual(rule, want) {
		t.Errorf("draft %v %+v", err, rule)
	}
	d := e.sampleCase("a.bin", string(raw))
	if len(d.Samples) != 1 || !strings.Contains(strings.Join(ctiFacts(d, "sample_string"), " "), "isolated.example") {
		t.Fatalf("%+v", d.Samples)
	}

	srv.Close() // a sample must wait, not be parsed here
	d = e.sampleCase("b.bin", elfText(cti.NewID(), 20))
	if x := d.Samples[0]; x.Status != "partial" || x.Reason != "analyzer_unavailable" || len(ctiFacts(d, "sample_format")) != 0 {
		t.Errorf("without analyzer: %+v", x)
	}
	var s struct{ Analyzer string }
	if _ = json.Unmarshal(e.call("GET", "/api/cti/settings", nil, 200), &s); s.Analyzer != "down" {
		t.Errorf("state %q", s.Analyzer)
	}
}

func TestCTIFetchSample(t *testing.T) {
	archive, sha := ctiTestArchive(t)
	answer := string(archive)
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		if r.URL.Host != "mb-api.abuse.ch" {
			return 404, "{}"
		}
		_ = r.ParseForm()
		if r.Form.Get("query") != "get_file" {
			return 200, `{"query_status":"hash_not_found"}`
		}
		if r.Form.Get("sha256_hash") != sha || r.Header.Get("Auth-Key") != "stub-abuse" {
			return 401, "{}"
		}
		return 200, answer
	})
	if err := e.m.pg.SetSetting(cti.SettingThreatFox, "stub-abuse"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.m.pg.SetSetting(cti.SettingThreatFox, "") })
	in := map[string]any{"question": "q", "target": sha, "sources": []string{"malwarebazaar"}, "fetch_sample": true}
	e.call("POST", "/api/cti/cases", in, 400) // never without isolation
	isolate(t, e)
	start := func() cti.Detail {
		var c cti.Case
		if err := json.Unmarshal(e.call("POST", "/api/cti/cases", in, 201), &c); err != nil {
			t.Fatal(err)
		}
		return e.wait(c.ID)
	}
	d := start()
	if len(d.Samples) != 1 || d.Samples[0].Hash != sha || len(ctiFacts(d, "sample_download")) != 1 || !slices.ContainsFunc(d.Runs, func(r cti.Run) bool { return r.Source == cti.SourceStatic }) {
		t.Fatalf("%+v %+v", d.Samples, d.Runs)
	}
	for body, reason := range map[string]string{`{"query_status":"file_not_found"}`: "sample_not_found", "PK\x03\x04broken": "archive"} {
		answer = body
		d := start()
		found := false
		for _, r := range d.Runs {
			found = found || r.Source == cti.SourceDownload && r.Status == "failed" && r.Reason == reason
		}
		if !found || len(d.Samples) != 0 || d.Status != cti.StatusPartial {
			t.Errorf("%s: %s %+v", reason, d.Status, d.Runs)
		}
	}
	in["target"] = "8.8.8.8"
	e.call("POST", "/api/cti/cases", in, 400)
}

func ctiTestArchive(t *testing.T) ([]byte, string) {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(ctiArchive)
	if err != nil {
		t.Fatal(err)
	}
	return b, cti.Hash([]byte(strings.Repeat("harmless text for a test\n", 40)))
}

// The same archive as in cti/zipaes_test.go.
const ctiArchive = "UEsDBDMAAQBjABZBn10AAAAARwAAAOgDAAAFAAsAdC50eHQBmQcAAgBBRQMIAEGwM5+d5lqNFJcQGrBe4YCjji2BMsAzGCicfR3O/jHRGk1V44ojJfmNMm9LoULd5FwIQhA7KO+zL6RWoxqf+es2+R5GpJNVUEsBAj8DMwABAGMAFkGfXQAAAABHAAAA6AMAAAUALwAAAAAAAAAggKSBAAAAAHQudHh0CgAgAAAAAAABABgAugx3Jv6Y3QEAAAAAAAAAAAAAAAAAAAAAAZkHAAIAQUUDCABQSwUGAAAAAAEAAQBiAAAAdQAAAAAA"
