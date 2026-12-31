package server

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cti"
)

func TestCTIExport(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	clearRules(t, e)
	salt := strings.ReplaceAll(cti.NewID(), "-", "")
	d := e.sampleCase("a.bin", elfText(salt, 60)+"\x00http://"+salt+".top/gate\x00\x00"+salt+"a.xyz\x00\x00"+salt+"b.ru\x00")
	path := "/api/cti/cases/" + d.ID + "/report?lang=ja&format="
	e.call("GET", path+"stix", nil, 400) // no marking chosen
	if s := string(e.call("GET", path+"stix&tlp=amber", nil, 200)); strings.Contains(s, salt) {
		t.Fatal("a sample result left without being asked for")
	}
	e.call("GET", path+"stix&tlp=amber&shared=1", nil, 400)
	e.call("GET", path+"sigma&private=1", nil, 422) // texts in a file are no claims
	e.call("GET", path+"yara", nil, 422)
	rule := string(e.call("GET", path+"yara&private=1", nil, 200))
	want := "一致することは確認済み"
	if yaraPython() == "" {
		want = "動作は未確認"
	}
	if !strings.Contains(rule, want) || !strings.Contains(rule, "2 of ($s*)") {
		t.Fatalf("draft:\n%s", rule)
	}
	if yaraPython() == "" {
		return
	}
	for _, file := range []string{"/bin/ls", "/usr/bin/python3", "/lib/x86_64-linux-gnu/libc.so.6"} { // real programs with code sections
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		r := cti.DraftYARA(d.ID, b, "")
		rules := []cti.RuleFile{{Name: "x", Body: string(cti.YARAFile([]cti.DraftRule{r}, "x"))}}
		if rep, err := e.cti.matchYARA(t.Context(), rules, append(b, "changed"...)); err != nil || r.Exact || len(rep.Matches) != 1 {
			t.Errorf("%s with a changed end: %v %+v\n%s", file, err, rep, r.Body)
		}
	}
}
