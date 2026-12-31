package cti

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// exportCase has one listed address, one plain neighbour, a Tor exit, a hidden
// sample result and a finding on each side.
func exportCase() Detail {
	at := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	hash := strings.Repeat("ab", 32)
	open := Run{ID: NewID(), Source: "threatfox", Query: "45.77.10.20", Hash: hash, Status: "success", Valid: true, Collected: at.Add(time.Hour), Created: at.Add(time.Hour), Facts: []Fact{
		{Line: 1, Kind: KindIP, Value: "45.77.10.20", Relation: "threatfox_ioc", Observed: &at, Detail: "45.77.10.20:443"},
		{Line: 1, Kind: "malware", Value: "Cobalt Strike", Relation: "threatfox"},
		{Line: 2, Kind: KindURL, Value: "http://bad-host.top/a'b?x=*1", Relation: "threatfox_ioc"},
		{Line: 2, Kind: "malware", Value: "Unknown malware", Relation: "threatfox"},
		{Line: 3, Kind: KindDomain, Value: "neighbour.net", Relation: "resolution", Observed: &at, Detail: "45.77.10.20"},
		{Line: 4, Kind: KindIP, Value: "2001:19f0::20", Relation: "dns_aaaa", Detail: "neighbour.net"},
		{Line: 5, Kind: KindIP, Value: "185.220.101.1", Relation: "feed_match", Detail: "Tor exit nodes"},
		{Line: 6, Kind: KindCertSHA1, Value: strings.Repeat("cd", 20), Relation: "feed_match", Detail: "SSLBL / PureRAT C&C"},
		{Line: 7, Kind: KindIP, Value: "10.0.0.5", Relation: "feed_match", Detail: "Feodo Tracker / QakBot"}}}
	hidden := Run{ID: NewID(), Source: SourceStatic, Query: strings.Repeat("12", 32), Hash: hash, Private: true, Valid: true, Status: "success", Collected: at, Created: at.Add(2 * time.Hour), Facts: []Fact{
		{Line: 2, Kind: "malware", Value: "AsyncRAT", Relation: "config_extractor"},
		{Line: 3, Kind: KindDomain, Value: "secret-c2.xyz", Relation: "config_c2", Detail: "AsyncRAT"},
		{Line: 4, Kind: KindDomain, Value: "only-a-string.com", Relation: "sample_string"}}}
	return Detail{Case: Case{ID: NewID(), Question: "調査 password=hunter2", Target: Target{Kind: KindIP, Raw: "45.77.10.20", Value: "45.77.10.20"}, Created: at, Updated: at.Add(time.Hour), Conclusion: "結論 secret-c2.xyz", ConcludeRefs: []Ref{{hidden.ID, 3}}},
		Runs: []Run{open, hidden}, Findings: []Finding{
			{ID: "f1", Statement: "公開の仮説", State: "supported", Confidence: "medium", Author: "agent", Support: []Ref{{open.ID, 1}}, Techniques: []string{"T1071.001"}, Created: at},
			{ID: "f2", Statement: "非公開の仮説", State: "pending", Author: "山田", Support: []Ref{{open.ID, 1}, {hidden.ID, 3}}, Techniques: []string{"T1055"}, Created: at}}}
}

func stixOf(t *testing.T, d Detail, o ExportOptions) (map[string][]map[string]any, string) {
	t.Helper()
	b, err := STIX(d, o)
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Objects []map[string]any }
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out, ids := map[string][]map[string]any{}, map[string]bool{}
	for _, x := range v.Objects {
		if ids[x["id"].(string)] {
			t.Errorf("two objects with the ID %s", x["id"])
		}
		ids[x["id"].(string)] = true
		out[x["type"].(string)] = append(out[x["type"].(string)], x)
	}
	for _, x := range v.Objects { // nothing may point outside of the bundle
		for k, ref := range x {
			list, _ := ref.([]any)
			if s, ok := ref.(string); ok && strings.HasSuffix(k, "_ref") {
				list = []any{s}
			}
			for _, r := range list {
				if s, ok := r.(string); ok && (strings.HasSuffix(k, "_ref") || strings.HasSuffix(k, "_refs")) && !ids[s] {
					t.Errorf("%s %s points to %s, which is not in the bundle", x["type"], k, s)
				}
			}
		}
	}
	return out, string(b)
}

func names(list []map[string]any) (out []string) {
	for _, x := range list {
		out = append(out, x["name"].(string))
	}
	slices.Sort(out)
	return out
}

func TestSTIX(t *testing.T) {
	d := exportCase()
	got, text := stixOf(t, d, ExportOptions{Lang: "ja", TLP: "amber"})
	if n := names(got["indicator"]); !slices.Equal(n, []string{"45.77.10.20", strings.Repeat("cd", 20), "http://bad-host.top/a'b?x=*1"}) {
		t.Errorf("indicators: %v", n)
	}
	if n := names(got["malware"]); !slices.Equal(n, []string{"Cobalt Strike"}) {
		t.Errorf("malware: %v", n)
	}
	if len(got["note"]) != 1 || len(got["attack-pattern"]) != 1 || len(got["ipv6-addr"]) != 1 || len(got["relationship"]) != 3 {
		t.Errorf("notes %d, techniques %d, IPv6 %d, relationships %d", len(got["note"]), len(got["attack-pattern"]), len(got["ipv6-addr"]), len(got["relationship"]))
	}
	for _, s := range []string{"secret-c2.xyz", "only-a-string.com", "非公開の仮説", "hunter2", "山田"} {
		if strings.Contains(text, s) {
			t.Errorf("%q left the server", s)
		}
	}
	if !strings.Contains(text, `a\\'b?x=*1`) {
		t.Error("the quote in the pattern is not escaped")
	}
	all, text := stixOf(t, d, ExportOptions{Lang: "ja", TLP: "red", Private: true})
	if n := names(all["indicator"]); len(n) != 5 || slices.Contains(n, "only-a-string.com") || !slices.Contains(n, "secret-c2.xyz") {
		t.Errorf("indicators with private evidence: %v", n)
	}
	if !strings.Contains(text, "結論 secret") || strings.Contains(text, "山田") {
		t.Error("the conclusion is missing or a person is named")
	}
	if got["indicator"][0]["id"] != all["indicator"][0]["id"] {
		t.Error("the ID of an indicator changes between exports")
	}
	if _, err := STIX(d, ExportOptions{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no marking: %v", err)
	}
	d.Runs[0].Valid = false
	if got, _ := stixOf(t, d, ExportOptions{TLP: "clear"}); len(got["indicator"])+len(got["note"]) != 0 {
		t.Error("damaged evidence was exported")
	}
	if dir := os.Getenv("CTI_EXPORT_DIR"); dir != "" { // for the official validators
		d := exportCase()
		s, _ := STIX(d, ExportOptions{Lang: "ja", TLP: "amber", Private: true})
		g, _ := Sigma(d, ExportOptions{Lang: "ja", Private: true})
		_ = os.WriteFile(dir+"/case.json", s, 0o644)
		_ = os.WriteFile(dir+"/case.yml", g, 0o644)
	}
}

func TestSharedHostIsNotAClaim(t *testing.T) {
	d := exportCase()
	target := "https://code-host.example/me/bad.exe"
	d.Target = Target{Kind: KindURL, Raw: target, Value: target}
	d.Runs[0].Facts = []Fact{
		{Line: 1, Kind: KindURL, Value: target, Relation: "urlhaus_url"},
		{Line: 2, Kind: KindURL, Value: "https://code-host.example/other/file.exe", Relation: "threatfox_ioc"},
		{Line: 2, Kind: "malware", Value: "Other", Relation: "threatfox"},
		{Line: 4, Kind: KindURL, Value: "https://api.code-host.example/x", Relation: "threatfox_ioc"},
		{Line: 3, Kind: KindURL, Value: "https://elsewhere.example/c2", Relation: "config_c2_url", Detail: "Mine"}}
	got, _ := stixOf(t, d, ExportOptions{TLP: "green"})
	if n := names(got["indicator"]); !slices.Equal(n, []string{target, "https://elsewhere.example/c2"}) {
		t.Errorf("indicators: %v", n)
	}
	if n := names(got["malware"]); !slices.Equal(n, []string{"Mine"}) {
		t.Errorf("malware: %v", n)
	}
}

func TestSigma(t *testing.T) {
	d := exportCase()
	b, err := Sigma(d, ExportOptions{Lang: "ja"})
	s := string(b)
	if err != nil || strings.Count(s, "\ntitle: ") != 2 || !strings.Contains(s, "45.77.10.20") || !strings.Contains(s, `\?x=\*1`) || !strings.Contains(s, "cs-host: bad-host.top") {
		t.Errorf("%v\n%s", err, s)
	}
	for _, x := range []string{"secret-c2.xyz", "neighbour.net", "185.220.101.1", "10.0.0.5"} {
		if strings.Contains(s, x) {
			t.Errorf("rule for %s", x)
		}
	}
	d.Runs = d.Runs[1:]
	if _, err := Sigma(d, ExportOptions{}); !errors.Is(err, ErrNothing) {
		t.Errorf("only private evidence: %v", err)
	}
}

func TestDraftYARA(t *testing.T) {
	r := DraftYARA("x", []byte("MZ nothing to see"), "")
	if !r.Exact || strings.Contains(r.Body, "strings:") {
		t.Errorf("a file without features:\n%s", r.Body)
	}
	text := "\x00http://evil-one.top/gate.php\x00\x00evil-two.xyz\x00\x00evil-three.ru\x00\x00http://www.w3.org/2000/svg\x00\x00evil-one.top\x00"
	r = DraftYARA("x", []byte(text), "")
	if r.Exact || strings.Contains(r.Body, "w3.org") || strings.Count(r.Body, "ascii wide") != 3 || !strings.Contains(r.Body, "2 of ($s*)") {
		t.Errorf("draft:\n%s", r.Body)
	}
}
