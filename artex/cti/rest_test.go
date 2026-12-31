package cti

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func change(d SampleDiff, group, name string) string {
	for _, c := range d.Changes {
		if c.Group == group && c.Name == name {
			return c.State
		}
	}
	return ""
}

// T11: a file that could not be read completely never makes something
// "removed" or "added".
func TestCompareSamples(t *testing.T) {
	a := SampleReport{SHA256: "a", Status: "ok", Format: "PE", Size: 1, Imports: []string{"x.dll:Open", "x.dll:Read"},
		Sections: []SampleSection{{Name: ".text", Size: 1, SHA256: "1"}, {Name: "UPX", Size: 1}, {Name: "UPX", Size: 2}}}
	b := a
	b.Size, b.Imports = 2, []string{"x.dll:Open", "x.dll:Write"}
	b.Sections = []SampleSection{{Name: ".text", Size: 9, SHA256: "2"}, {Name: "UPX", Size: 1}, {Name: "UPX", Size: 2}}
	b.Strings.Domains = []string{"new.example.com"}
	d := compareSamples(sampleFile{report: a}, sampleFile{report: b})
	for _, x := range [][3]string{{"import", "x.dll:Read", "removed"}, {"import", "x.dll:Write", "added"}, {"section", ".text", "changed"}, {"string", "new.example.com", "added"}, {"property", "size", "changed"}} {
		if got := change(d, x[0], x[1]); got != x[2] {
			t.Errorf("%s %s: %q", x[0], x[1], got)
		}
	}
	if d.Status != "ok" || d.Same["section"] != 2 || d.Same["import"] != 1 {
		t.Errorf("%+v", d)
	}
	b.Status, b.Reason = "unknown", "invalid_header"
	d = compareSamples(sampleFile{report: a}, sampleFile{report: b})
	if d.Status != "unknown" || !slices.Contains(d.Reasons, "invalid_header") {
		t.Fatalf("%+v", d)
	}
	for _, c := range d.Changes {
		if c.Group != "property" {
			t.Errorf("claimed about an unreadable file: %+v", c)
		}
	}
	// Rules changed between the two scans: no comparison.
	yara := func(set string) map[string]Run {
		return map[string]Run{SourceYARA: {Facts: []Fact{{Relation: relationRuleset, Value: set}, {Relation: "yara_match", Value: "r" + set}}}}
	}
	b.Status = "ok"
	if d = compareSamples(sampleFile{a, yara("1")}, sampleFile{b, yara("2")}); !slices.Contains(d.Skipped, "yara") || change(d, "yara", "r1") != "" {
		t.Errorf("%+v", d)
	}
	b.Imports = make([]string, maxImports)
	if d = compareSamples(sampleFile{report: a}, sampleFile{report: b}); !slices.Contains(d.Cut, "import") {
		t.Errorf("a shortened list is not marked: %v", d.Cut)
	}
}

const capaAnswer = `{"meta":{"version":"10.0.0","sample":{"sha256":"%s"},"analysis":{"format":"pe","arch":"i386","os":"windows","feature_counts":{"functions":[1,2]}}},
"rules":{"create process":{"meta":{"name":"create process","namespace":"host/process/create","attack":[{"id":"T1106"}],"mbc":[{"objective":"Process","behavior":"Create Process","id":"C0017"}]},"matches":[[{"type":"absolute","value":4198400},{}],[{"type":"no address"},{}]]},
"note":{"meta":{"name":"note","namespace":"internal/limitation/dynamic"},"matches":[]},"helper":{"meta":{"name":"helper","lib":true},"matches":[]},"part":{"meta":{"name":"part","is_subscope_rule":true},"matches":[]}}}`

func TestCapa(t *testing.T) {
	sha := Hash([]byte("x"))
	rep, err := ParseCapa(fmt.Appendf(nil, capaAnswer, sha), sha)
	if err != nil || len(rep.Rules) != 1 || rep.Rules[0].Count != 2 || !slices.Equal(rep.Rules[0].Addresses, []string{"0x401000"}) || rep.Functions != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	r, raw := CapaRun(rep, "x")
	if !hasFact(r, "attribute", "create process", "capa_capability") || !hasFact(r, "attribute", "T1106", "capa_attack") || r.Hash != Hash(raw) || !CapaDone([]Run{r}, sha) || CapaDone([]Run{r}, "y") {
		t.Fatalf("%+v", r.Facts)
	}
	if _, err := ParseCapa(fmt.Appendf(nil, capaAnswer, sha), Hash(nil)); err == nil {
		t.Error("an answer for another file was accepted")
	}
	if _, err := ParseCapa([]byte("{}"), ""); err == nil {
		t.Error("an empty answer was accepted")
	}
}

func TestSandboxReport(t *testing.T) {
	sha := Hash([]byte("x"))
	in := `{"info":{"version":"2.4-CAPE","started":"2026-12-01 10:00:00","machine":{"name":"win10"}},"target":{"file":{"sha256":"` + sha + `","name":"a.exe"}},
"network":{"domains":[{"domain":"c2.example.com","ip":"8.8.8.8"}],"hosts":[{"ip":"8.8.8.8"},{"ip":"192.168.1.5"},"9.9.9.9"],"http":[{"uri":"http://c2.example.com/gate?password=hunter2","method":"POST"}]},
"signatures":[{"name":"injection","severity":3,"description":"d"}],"ttps":[{"signature":"injection","ttps":["T1055"]},{"signature":"b","ttp":"T1055"}],
"behavior":{"processtree":[{"name":"a.exe","pid":1,"children":[{"name":"cmd.exe","pid":2,"children":[]}]}],"summary":{"mutexes":["m1"]}},"CAPE":{"configs":[{"Remcos":{}}]}}`
	r := Run{ID: NewID(), Source: SourceSandbox, Status: "success"}
	if err := r.ParseImport([]byte(in)); err != nil || r.Query != sha {
		t.Fatalf("%v %s", err, r.Query)
	}
	for _, x := range [][3]string{{KindDomain, "c2.example.com", "sandbox_dns"}, {KindIP, "8.8.8.8", "sandbox_host"}, {KindIP, "9.9.9.9", "sandbox_host"}, {"attribute", "injection", "sandbox_signature"},
		{"attribute", "T1055", "sandbox_attack"}, {"attribute", "cmd.exe", "sandbox_process"}, {"attribute", "m1", "sandbox_mutexes"}, {"attribute", "Remcos", "sandbox_family"}} {
		if !hasFact(r, x[0], x[1], x[2]) {
			t.Errorf("missing %v", x)
		}
	}
	if s := toJSON(r.Facts); strings.Contains(s, "hunter2") || strings.Contains(s, "192.168.1.5") || strings.Count(s, `"T1055"`) != 1 {
		t.Errorf("%s", s)
	}
	if !AboutSample(r, Target{Kind: KindSHA256, Value: sha}, nil) || !AboutSample(r, Target{Kind: KindIP, Value: "8.8.8.8"}, []Sample{{Hash: sha}}) || AboutSample(r, Target{Kind: KindIP, Value: "8.8.8.8"}, nil) {
		t.Error("the file of the report is not checked")
	}
	for _, bad := range []string{`{}`, `[]`, `{"info":{},"target":{"file":{"sha256":"zz"}}}`} {
		if (&Run{Source: SourceSandbox}).ParseImport([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPageTraits(t *testing.T) {
	script := "var a=1;" + strings.Repeat("send('x');", 40)
	page := func(title, host, indent string) []byte {
		return []byte("<!DOCTYPE html>\n<html><head><title>" + title + "</title>" + indent + "<script src=\"https://" + host + "/k.js\"></script><script>" + strings.ReplaceAll(script, ";", ";"+indent) + "ga('UA-1234567-1')</script></head><body>" +
			strings.Repeat("<div>"+indent+"<p>"+title+"</p></div>", 12) + `<form method="post" action="/login.php"><input type="password"></form><!-- 123456789:` + strings.Repeat("A", 35) + ` --></body></html>`)
	}
	a, b := InspectSample("a.html", page("Bank A", "one.example", "")), InspectSample("b", page("Bank B", "two.example", "\n  "))
	if a.Format != "HTML" || a.Status != "ok" || toJSON(a.Features) != toJSON(b.Features) || len(a.Features) != 4 {
		t.Fatalf("%+v\n%+v", a.Features, b.Features)
	}
	r, _ := SampleRun(a)
	if !hasFact(r, KindPage, "analytics:UA-1234567-1", "page_analytics") || !hasFact(r, KindPage, "telegram_bot:123456789", "page_telegram_bot") {
		t.Fatalf("%+v", r.Facts)
	}
	if strings.Contains(toJSON(r)+toJSON(a.Metadata), "AAAAAAAA") {
		t.Error("the token of the bot was kept")
	}
	if a.Metadata["password_field"] != true || !slices.Equal(a.Metadata["script_hosts"].([]string), []string{"one.example"}) {
		t.Errorf("%+v", a.Metadata)
	}
	if j := InspectSample("k.js", []byte(script)); j.Format != "JS" || len(j.Features) != 1 {
		t.Errorf("%+v", j)
	}
	if x := InspectSample("k.txt", []byte("plain")); x.Status != "unknown" {
		t.Errorf("%+v", x)
	}
	if x := InspectSample("k.js", []byte("\x00\x01binary")); x.Format == "JS" {
		t.Error("binary data taken for a script")
	}
}

// T09: nothing outside the approval, in any respect, passes.
func TestApproval(t *testing.T) {
	now := time.Now()
	in := Approval{Name: "n", Approver: "p", Assets: []string{"8.8.8.0/24", "2001:4860::/32", "example.com", "*.example.org"}, Ports: "80, 443,8000-8100/tcp", From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	a, err := NewApproval(in, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		asset, ports string
		at           time.Time
		want         error
	}{
		{"8.8.8.8", "80/tcp", now, nil},
		{"2001:4860::1", "443/tcp", now, nil},
		{"example.com", "8000-8050,443/tcp", now, nil},
		{"a.b.example.org", "80/tcp", now, nil},
		{"8.8.9.1", "80/tcp", now, ErrNotApproved},
		{"www.example.com", "80/tcp", now, ErrNotApproved},
		{"example.org", "80/tcp", now, ErrNotApproved},
		{"evilexample.org", "80/tcp", now, ErrNotApproved},
		{"8.8.8.8", "22/tcp", now, ErrPorts},
		{"8.8.8.8", "80/udp", now, ErrPorts},
		{"8.8.8.8", "8000-8101/tcp", now, ErrPorts},
		{"8.8.8.8", "80/tcp", now.Add(2 * time.Hour), ErrPeriod},
		{"8.8.8.8", "80/tcp", now.Add(-2 * time.Hour), ErrPeriod},
	} {
		asset, err := Normalize(x.asset)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.Allows(asset, x.ports, x.at); !errors.Is(got, x.want) {
			t.Errorf("%s %s: %v, want %v", x.asset, x.ports, got, x.want)
		}
	}
	a.RevokedAt = &now
	if asset, _ := Normalize("8.8.8.8"); !errors.Is(a.Allows(asset, "80/tcp", now), ErrRevoked) {
		t.Error("a revoked approval still works")
	}
	for name, f := range map[string]func(*Approval){
		"no approver": func(a *Approval) { a.Approver = " " },
		"no assets":   func(a *Approval) { a.Assets = nil },
		"everything":  func(a *Approval) { a.Assets = []string{"0.0.0.0/0"} },
		"suffix":      func(a *Approval) { a.Assets = []string{"*.co.jp"} },
		"tld":         func(a *Approval) { a.Assets = []string{"*.com"} },
		"ports":       func(a *Approval) { a.Ports = "0-70000/tcp" },
		"proto":       func(a *Approval) { a.Ports = "80" },
		"over":        func(a *Approval) { a.Until = now.Add(-time.Minute) },
		"too long":    func(a *Approval) { a.Until = now.AddDate(3, 0, 0) },
	} {
		x := in
		f(&x)
		if _, err := NewApproval(x, now); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestExpired(t *testing.T) {
	now := time.Now()
	c := Case{Status: StatusComplete, Updated: now.AddDate(0, 0, -31)}
	if !c.Expired(30, now) || c.Expired(0, now) || c.Expired(90, now) {
		t.Error("period")
	}
	for _, f := range []func(*Case){func(c *Case) { c.Keep = true }, func(c *Case) { c.DueAt = &now }, func(c *Case) { c.Status = StatusRunning }, func(c *Case) { c.Status = StatusQueued }} {
		x := c
		f(&x)
		if x.Expired(30, now) {
			t.Errorf("%+v would be deleted", x)
		}
	}
}
