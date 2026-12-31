package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cti"
)

func (e *ctiEnv) sampleCase(name, data string) cti.Detail {
	e.t.Helper()
	in, _ := json.Marshal(map[string]any{"question": name, "sources": []string{"shodan"}, "analyze": false})
	var c cti.Case
	if err := json.Unmarshal(e.call("POST", "/api/cti/cases", ctiForm(name, data, map[string]string{"case": string(in)}), 201), &c); err != nil {
		e.t.Fatal(err)
	}
	return e.wait(c.ID)
}

func ctiFacts(d cti.Detail, relation string) (out []string) {
	for _, r := range d.Runs {
		for _, f := range r.Facts {
			if f.Relation == relation {
				out = append(out, f.Value)
			}
		}
	}
	return out
}

func clearRules(t *testing.T, e *ctiEnv) {
	t.Helper()
	clean := func() { _, _ = e.cti.store.DB.Exec(`DELETE FROM cti.yara_rules`) }
	clean()
	t.Cleanup(clean)
}

// elfText is a small valid ELF header followed by text that differs per salt.
func elfText(salt string, lines int) string {
	var b strings.Builder
	b.WriteString("\x7fELF\x01\x01\x01" + strings.Repeat("\x00", 9) + "\x02\x00\x03\x00\x01\x00\x00\x00" + strings.Repeat("\x00", 16) + "\x34\x00\x20\x00\x00\x00\x28\x00\x00\x00\x00\x00")
	for i := range lines {
		fmt.Fprintf(&b, "%s %s\n", salt, cti.Hash([]byte(salt+fmt.Sprint(i))))
	}
	return b.String()
}

func TestCTISimilarSamplesAndTechniques(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	t.Setenv(envYARAPython, "/nonexistent/python")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	clearRules(t, e)
	salt := cti.NewID()
	a := e.sampleCase("a.bin", elfText(salt, 300))
	b := e.sampleCase("b.bin", elfText(salt, 300)+"a small change")
	far := e.sampleCase("c.bin", strings.Repeat("something else entirely \x01\x02\x03", 100)+cti.NewID())
	d := e.wait(b.ID)
	if a.Status != cti.StatusPartial || !strings.Contains(a.Samples[0].Reason, "yara_") {
		t.Fatalf("a broken interpreter went unnoticed: %s %+v", a.Status, a.Samples)
	}
	i := slices.IndexFunc(d.Related, func(l cti.Link) bool { return l.ID == a.ID })
	if i < 0 || !slices.ContainsFunc(d.Related[i].Shared, func(f cti.Feature) bool {
		return f.Kind == cti.KindTLSH && f.Distance > 0 && f.Distance <= cti.NearTLSH
	}) {
		t.Fatalf("the similar file was not proposed: %+v", d.Related)
	}
	if slices.ContainsFunc(d.Related, func(l cti.Link) bool { return l.ID == far.ID }) {
		t.Fatal("a different file was proposed")
	}

	path := "/api/cti/cases/" + a.ID + "/findings"
	ref := []cti.Ref{{Run: a.Runs[0].ID, Line: a.Runs[0].Facts[0].Line}}
	f := map[string]any{"statement": "注入", "state": "pending", "reviewer": "確認者", "techniques": []string{"t1055"}}
	e.call("POST", path, f, 400) // no evidence
	f["support"] = ref
	e.call("POST", path, f, 201)
	f["techniques"] = []string{"T9999"}
	e.call("POST", path, f, 400)
	if a = e.wait(a.ID); a.Techniques["T1055"].Name != "Process Injection" {
		t.Fatalf("techniques: %+v", a.Techniques)
	}
	if md := e.call("GET", "/api/cti/cases/"+a.ID+"/report?format=md", nil, 200); !bytes.Contains(md, []byte("[T1055](https://attack.mitre.org/techniques/T1055/) Process Injection")) {
		t.Fatalf("report: %s", md)
	}
	if got := e.call("GET", "/api/cti/attack?q=process+injection", nil, 200); !bytes.Contains(got, []byte(`"T1055"`)) {
		t.Fatalf("search: %s", got)
	}
}

func TestCTIYARA(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	if yaraPython() == "" {
		t.Skip("no Python with yara; run in the ARTEX image")
	}
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	clearRules(t, e)
	rule := func(name, body string, want int) []byte {
		t.Helper()
		return e.call("POST", "/api/cti/yara", ctiForm(name, body, nil), want)
	}
	rule("bad.yar", "rule x { condition: nonsense }", 422)
	rule("include.yar", `include "/etc/passwd" rule x { condition: true }`, 422)
	rule("empty.yar", "// nothing", 400)
	rule("a.yar", `rule Marker : T1027 { meta: description = "目印" mitre_attack = "T1055, T9999" strings: $a = "MARK-ONE" condition: $a }`, 201)

	d := e.sampleCase("s.bin", elfText(cti.NewID(), 50)+"MARK-ONE")
	if d.Status != cti.StatusComplete || !slices.Equal(ctiFacts(d, "yara_match"), []string{"Marker"}) || !slices.Equal(ctiFacts(d, "yara_attack"), []string{"T1027", "T1055"}) {
		t.Fatalf("match: %s %s %+v %v %v", d.Status, d.Reason, d.Samples, ctiFacts(d, "yara_match"), ctiFacts(d, "yara_attack"))
	}
	again := func() cti.Detail {
		t.Helper()
		e.call("POST", "/api/cti/cases/"+d.ID+"/action", map[string]any{"action": "rerun"}, 200)
		return e.wait(d.ID)
	}
	n := len(d.Runs)
	if d = again(); len(d.Runs) != n {
		t.Fatalf("unchanged rules were applied again: %d then %d", n, len(d.Runs))
	}
	rule("b.yar", `rule Second { condition: filesize > 10 }`, 201)
	if d = again(); !slices.Contains(ctiFacts(d, "yara_match"), "Second") {
		t.Fatalf("new rules were not applied: %v", ctiFacts(d, "yara_match"))
	}
	var list struct {
		Available bool
		Files     []cti.RuleFile
	}
	_ = json.Unmarshal(e.call("GET", "/api/cti/yara", nil, 200), &list)
	if !list.Available || len(list.Files) != 2 || list.Files[0].Rules != 1 {
		t.Fatalf("rules: %+v", list)
	}
	e.call("PATCH", "/api/cti/yara/"+list.Files[0].ID, map[string]any{"enabled": false}, 200)
	e.call("DELETE", "/api/cti/yara/"+list.Files[1].ID, nil, 200)
	e.call("DELETE", "/api/cti/yara/"+list.Files[1].ID, nil, 404)
	if on, err := e.cti.store.EnabledRules(t.Context()); err != nil || len(on) != 0 {
		t.Fatalf("enabled: %v %v", on, err)
	}
	if len(e.sent) != 0 {
		t.Fatalf("something of a private sample was sent out: %v", e.sent)
	}

	// It also works with the executor's identity, as in the image.
	if r := e.cti; serverIsRoot() {
		r.s.execPriv = ExecPrivilege{Enabled: true, UID: 10001, GID: 10001}
		defer func() { r.s.execPriv = ExecPrivilege{} }()
	}
	v, err := cti.NewRuleFile("x.yar", []byte("rule x { condition: true }"))
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := e.cti.matchYARA(t.Context(), []cti.RuleFile{v}, []byte("data")); err != nil || len(rep.Matches) != 1 {
		t.Fatalf("as executor: %+v %v", rep, err)
	}
}

// A second file sent while the first one is read must not be left out of a
// case that then calls itself complete.
func TestCTISampleAddedWhileReading(t *testing.T) {
	t.Setenv(envYARAPython, "/nonexistent/python")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	second := elfText(cti.NewID(), 30)
	added := false
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && !added {
			added = true
			var id string
			if err := e.cti.store.DB.QueryRow(`SELECT case_id FROM cti.samples ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
				t.Error(err)
			}
			if _, _, err := e.cti.store.AddSample(r.Context(), id, "second.bin", []byte(second)); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(500)
	}))
	defer sidecar.Close()
	t.Setenv("ARTEX_GHIDRA_URL", sidecar.URL)
	d := e.sampleCase("first.bin", elfText(cti.NewID(), 30))
	if len(d.Samples) != 2 || slices.ContainsFunc(d.Samples, func(x cti.Sample) bool { return x.Status == "queued" }) {
		t.Fatalf("%s %+v", d.Reason, d.Samples)
	}
}
