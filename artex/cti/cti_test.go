package cti

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const ip = "8.8.8.8" // a public address; every request in the tests is answered by a stub

func imported(t *testing.T, source, body string) Run {
	t.Helper()
	r := Run{ID: NewID(), Source: source, Query: ip, Status: "success", Imported: true, Valid: true, Collected: time.Now()}
	if err := r.ParseImport([]byte(body)); err != nil {
		t.Fatalf("import %s: %v", source, err)
	}
	return r
}

func state(diffs []Diff, port int) string {
	for _, d := range diffs {
		if d.Port == port {
			return d.State
		}
	}
	return "absent"
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string][2]string{
		"8.8.8.8":                   {KindIP, ip},
		"::ffff:8.8.8.8":            {KindIP, ip},
		"ＥＸＡＭＰＬＥ．com":               {KindDomain, "example.com"},
		"日本語.jp":                    {KindDomain, "xn--wgv71a119e.jp"},
		"https://日本語.jp:8443/あ?q=1": {KindURL, "https://xn--wgv71a119e.jp:8443/%E3%81%82?q=1"},
		"http://[2001:4860::1]/a":   {KindURL, "http://[2001:4860::1]/a"},
		strings.Repeat("AB", 32):    {KindSHA256, strings.Repeat("ab", 32)},
	} {
		got, err := Normalize(in)
		if err != nil || got.Kind != want[0] || got.Value != want[1] || got.Raw != in {
			t.Errorf("%q = %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "8.8.8", "localhost", "a..com", "ftp://example.com", "http://u:p@example.com/", "http://example.com:99999/", "a\x00.com"} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
	for _, in := range []string{"10.0.0.1", "127.0.0.1", "169.254.169.254", "192.0.2.1", "::1", "fd00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"} {
		if PublicIP(in) {
			t.Errorf("%s is not public", in)
		}
	}
}

func TestNormalizeRefangs(t *testing.T) {
	for raw, want := range map[string]string{
		"hxxps://example[.]com/a": "https://example.com/a", "HXXP[://]8[.]8[.]8[.]8/": "http://8.8.8.8/",
		"example(.)com": "example.com", "8[.]8[.]8[.]8": "8.8.8.8", "http://[2001:4860:4860::8888]/": "http://[2001:4860:4860::8888]/",
	} {
		if got, err := Normalize(raw); err != nil || got.Value != want || got.Raw != raw {
			t.Errorf("%s = %+v, %v; want %s", raw, got, err, want)
		}
	}
}

func TestCompare(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Format(time.RFC3339)
	m := imported(t, Measurement, "ip,transport,port,observed_at,result,service\n8.8.8.8,tcp,80,"+at+",responded,http\n8.8.8.8,tcp,443,"+at+",responded,nginx\n8.8.8.8,tcp,22,"+at+",no_response,\n8.8.8.8,tcp,9000,"+at+",responded,\n")
	shodan := imported(t, "shodan", `{"ip_str":"8.8.8.8","data":[{"transport":"tcp","port":80,"timestamp":"`+at+`"},{"transport":"tcp","port":443,"product":"Apache","timestamp":"`+at+`"},{"transport":"tcp","port":22,"timestamp":"`+at+`"},{"transport":"tcp","port":8080,"timestamp":"`+at+`"}]}`)
	both := []string{"shodan", "censys"}
	d := Compare([]Run{m, shodan}, both, 24)
	for port, want := range map[int]string{80: "match", 443: "changed", 22: "no_response", 8080: "unmeasured", 9000: "incomplete"} {
		if got := state(d, port); got != want {
			t.Errorf("port %d = %s, want %s", port, got, want)
		}
	}
	// A source the operator left out is no gap.
	if got := state(Compare([]Run{m, shodan}, []string{"shodan"}, 24), 9000); got != "measurement_only" {
		t.Errorf("only shodan chosen: %s", got)
	}
	// Without a chosen port source, a saved answer is the outside record.
	if got := state(Compare([]Run{m, shodan}, []string{"rdap"}, 24), 9000); got != "measurement_only" {
		t.Errorf("only an import: %s", got)
	}
	if got := state(Compare([]Run{m}, []string{"rdap"}, 24), 9000); got != "incomplete" {
		t.Errorf("no outside record: %s", got)
	}
	failed := shodan
	failed.ID, failed.Status, failed.Rows, failed.Collected = NewID(), "failed", nil, now.Add(time.Hour)
	if got := state(Compare([]Run{m, shodan, failed}, []string{"shodan"}, 24), 9000); got != "incomplete" {
		t.Errorf("failed source reads as absence: %s", got)
	}
	tampered := shodan
	tampered.Valid = false
	if got := state(Compare([]Run{m, tampered}, []string{"shodan"}, 24), 80); got != "incomplete" {
		t.Errorf("tampered evidence used: %s", got)
	}
}

func TestCompareTimes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	at, old := now.Format(time.RFC3339), now.Add(-30*time.Hour).Format(time.RFC3339)
	m := imported(t, Measurement, "ip,transport,port,observed_at,result\n8.8.8.8,tcp,80,"+at+",responded\n8.8.8.8,tcp,81,,responded\n8.8.8.8,udp,80,"+at+",responded\n")
	s := imported(t, "shodan", `{"ip_str":"8.8.8.8","data":[{"transport":"tcp","port":80,"timestamp":"`+old+`"},{"transport":"tcp","port":81,"timestamp":"`+at+`"}]}`)
	got := map[string]string{}
	for _, d := range Compare([]Run{m, s}, []string{"shodan"}, 24) {
		got[d.Transport+strconv.Itoa(d.Port)] = d.State
	}
	want := map[string]string{"tcp80": "outside", "tcp81": "time_unknown", "udp80": "measurement_only"}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCompareUnionOfTwoSources(t *testing.T) { // T01
	at := time.Now().UTC().Format(time.RFC3339)
	rows := func(ports ...int) string {
		s := "ip,transport,port,observed_at,result\n"
		for _, p := range ports {
			s += "8.8.8.8,tcp," + strconv.Itoa(p) + "," + at + ",responded\n"
		}
		return s
	}
	runs := []Run{imported(t, Measurement, rows(1, 2, 3, 4, 5, 6)), imported(t, "shodan", rows(1, 2)), imported(t, "censys", rows(1, 2, 3))}
	only := 0
	for _, d := range Compare(runs, []string{"shodan", "censys"}, 24) {
		if d.State == "measurement_only" {
			only++
		}
	}
	if only != 3 {
		t.Fatalf("measurement only = %d, want 3", only)
	}
}

func TestUnfinishedIgnoresParts(t *testing.T) {
	c := Case{Target: Target{Kind: KindIP, Value: ip}, Sources: []string{"virustotal"}}
	now := time.Now()
	main := Run{ID: NewID(), Source: "virustotal", Query: ip, Status: "failed", Reason: "rate_limit", Valid: true, Collected: now}
	part := Run{ID: NewID(), Source: "virustotal", Query: ip, Name: "resolutions", Status: "success", Valid: true, Collected: now.Add(time.Second)}
	if got := Unfinished(c, []Run{main, part}); len(got) != 1 {
		t.Fatalf("a part hid the failed main answer: %v", got)
	}
	main.Status = "success"
	if got := Unfinished(c, []Run{main, part}); len(got) != 0 {
		t.Fatalf("finished source listed: %v", got)
	}
}

func TestImportShapes(t *testing.T) {
	r := imported(t, "censys", `{"code":200,"status":"OK","result":{"ip":"8.8.8.8","dns":{"names":["dns.example.com"]},"services":[{"port":443,"transport_protocol":"TCP","observed_at":"2026-12-30T00:00:00Z","banner":"a\u0000b","tls":{"certificates":{"leaf_fp_sha_256":"`+strings.Repeat("cd", 32)+`"}}}]}}`)
	if len(r.Rows) != 1 || r.Rows[0].Certificate != strings.Repeat("cd", 32) || strings.ContainsRune(r.Rows[0].Original, 0) {
		t.Fatalf("rows: %+v", r.Rows)
	}
	if !slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Kind == KindDomain && f.Value == "dns.example.com" }) {
		t.Fatalf("facts: %+v", r.Facts)
	}
	r = imported(t, "shodan", "{\"ip_str\":\"8.8.8.8\",\"port\":80,\"transport\":\"tcp\"}\nbroken\n{\"ip_str\":\"9.9.9.9\",\"port\":80,\"transport\":\"tcp\"}\n")
	if len(r.Rows) != 2 || len(r.Errors) != 1 || r.Errors[0].Line != 2 {
		t.Fatalf("jsonl: %+v %+v", r.Rows, r.Errors)
	}
	r.KeepRelated(Target{Kind: KindIP, Value: ip}, nil)
	if len(r.Rows) != 1 || r.Rows[0].IP != ip || !slices.Contains(r.Errors, Issue{3, "unrelated"}) {
		t.Fatalf("unrelated host kept: %+v %+v", r.Rows, r.Errors)
	}
}

type stub func(*http.Request) (int, string)

func (f stub) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestLookup(t *testing.T) {
	const key = "stub-key-value"
	nosleep := func(context.Context, time.Duration) error { return nil }
	calls := 0
	c := &Client{Sleep: nosleep, Transport: stub(func(r *http.Request) (int, string) { calls++; return 401, "bad key " + key })}
	runs, raws, err := c.Lookup(t.Context(), "shodan", KindIP, ip, key, "")
	if err != nil || len(runs) != 1 || runs[0].Reason != "auth" || calls != 1 || bytes.Contains(raws[0], []byte(key)) || Hash(raws[0]) != runs[0].Hash {
		t.Fatalf("auth: %+v %s %v calls=%d", runs, raws, err, calls)
	}
	calls = 0
	allowed := 1
	c = &Client{Sleep: nosleep, Retry: func() bool { allowed--; return allowed >= 0 }, Transport: stub(func(*http.Request) (int, string) { calls++; return 503, "" })}
	if runs, _, _ = c.Lookup(t.Context(), "shodan", KindIP, ip, key, ""); calls != 2 || runs[0].Reason != "unavailable" {
		t.Fatalf("retry budget: calls=%d %+v", calls, runs)
	}
	c = &Client{Transport: stub(func(*http.Request) (int, string) { return 404, `{"error":"No information available"}` })}
	if runs, _, _ = c.Lookup(t.Context(), "shodan", KindIP, ip, key, ""); runs[0].Status != "success" || runs[0].Reason != "no_record" {
		t.Fatalf("404: %+v", runs)
	}
	c = &Client{Transport: stub(func(*http.Request) (int, string) { t.Error("sent"); return 200, "" })}
	for _, x := range [][3]string{{"shodan", KindIP, "10.0.0.1"}, {"censys", KindDomain, "example.com"}, {"nowhere", KindIP, ip}} {
		if _, _, err := c.Lookup(t.Context(), x[0], x[1], x[2], key, ""); err == nil {
			t.Errorf("%v accepted", x)
		}
	}
	for _, body := range []string{`[]`, `"x"`, `{"data":7}`, `{"data":[null,1]}`, `not json`} {
		c = &Client{Transport: stub(func(*http.Request) (int, string) { return 200, body })}
		for _, p := range Providers() {
			value := map[string]string{KindIP: ip, KindDomain: "example.com", KindSHA256: strings.Repeat("ab", 32)}[p.Kinds[0]]
			if _, _, err := c.Lookup(t.Context(), p.Key, p.Kinds[0], value, key, ""); err != nil {
				t.Errorf("%s with %s: %v", p.Key, body, err)
			}
		}
	}
	if err := dialPublic("tcp", "127.0.0.1:443", nil); err == nil {
		t.Error("a name that resolves to loopback was dialled")
	}
}

func TestSample(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, body := range map[string]string{"AndroidManifest.xml": "x", "classes.dex": "dex\n035\x00 http://bad.example.com/a", "../../escape": "x"} {
		w, _ := z.Create(name)
		_, _ = w.Write([]byte(body))
	}
	_ = z.Close()
	rep := InspectSample("a.apk", b.Bytes())
	if rep.Format != "APK" {
		t.Fatalf("format %+v", rep)
	}
	for _, body := range [][]byte{[]byte("MZ"), []byte("\x7fELF\x02\x01\x01"), []byte("PK\x03\x04broken"), {0xd4, 0xc3, 0xb2, 0xa1}, bytes.Repeat([]byte("MZ\xff"), 100), []byte("text")} {
		rep := InspectSample("broken", body)
		run, raw := SampleRun(rep)
		if rep.SHA256 != Hash(body) || run.Hash != Hash(raw) || !run.Private {
			t.Errorf("%q: %+v", body[:2], rep)
		}
	}
}

func TestReport(t *testing.T) {
	r := Run{ID: NewID(), Source: "shodan", Query: ip, Status: "success", Valid: true, Hash: strings.Repeat("a", 64), Facts: []Fact{{Line: 1, Kind: KindDomain, Value: "bad.example.com", Relation: "hostname"}, {Line: 2, Kind: KindURL, Value: "=cmd|x", Relation: "x"}}}
	d := Detail{Case: Case{Question: "調査 <script> password=hunter2", Target: Target{Kind: KindIP, Raw: ip, Value: ip}, Conclusion: "結論本文", ConcludeRefs: []Ref{{r.ID, 1}}},
		Runs: []Run{r}, Findings: []Finding{{ID: "1", Statement: "仮説", State: "supported", Support: []Ref{{r.ID, 1}}}, {ID: "2", Statement: "欠損", State: "supported", Support: []Ref{{r.ID, 99}}}}}
	md := Markdown(d, ReportOptions{Lang: "ja"})
	last := -1
	for _, h := range []string{"## 結論", "## 観測事実", "## 仮説と反証", "## 日本への影響", "## 未確認事項", "## 証拠一覧", "## 終了理由"} {
		i := strings.Index(md, h)
		if i <= last {
			t.Errorf("section %s missing or out of order", h)
		}
		last = i
	}
	if strings.Contains(md, "hunter2") || strings.Contains(md, "<script>") || !strings.Contains(md, "結論本文") || !strings.Contains(md, "欠損 — ⚠") {
		t.Errorf("report:\n%s", md)
	}
	d.Runs[0].Valid = false
	if md = Markdown(d, ReportOptions{Lang: "ja"}); strings.Contains(md, "結論本文") || strings.Contains(md, "bad.example.com") {
		t.Errorf("claims without intact evidence:\n%s", md)
	}
	d.Runs[0].Valid = true
	if md = Markdown(d, ReportOptions{Lang: "en", Shared: true}); strings.Contains(md, ip) || strings.Contains(md, "bad.example.com") || strings.Contains(md, "仮説") {
		t.Errorf("shared report leaks:\n%s", md)
	}
	if out := string(CSV(d)); !strings.Contains(out, "'=cmd|x") {
		t.Errorf("formula in CSV:\n%s", out)
	}
}

func TestLookupTellsWhatIsMissing(t *testing.T) {
	path := ""
	c := &Client{Sleep: func(context.Context, time.Duration) error { return nil }, Transport: stub(func(r *http.Request) (int, string) {
		path = r.URL.Path
		if r.URL.Host == "rdap.org" {
			return 200, `{"objectClassName":"domain","ldhName":"BAD.SUPPORT"}`
		}
		return 200, `{"data":[{"id":"8.8.8.8"}],"meta":{"cursor":"x"},"links":{"next":"https://www.virustotal.com/x"}}`
	})}
	runs, _, err := c.Lookup(t.Context(), "virustotal", KindSHA256, strings.Repeat("ab", 32), "k", "")
	if err != nil || len(runs) != 3 || len(runs[1].Facts) != 2 || runs[1].Facts[0].Relation != "incomplete_list" {
		t.Errorf("a cut list is not marked: %v %+v", err, runs)
	}
	runs, _, err = c.Lookup(t.Context(), "rdap", KindDomain, "a.b.bad.support", "", "")
	if err != nil || path != "/domain/bad.support" || runs[0].Query != "a.b.bad.support" || runs[0].Facts[0].Value != "bad.support" {
		t.Errorf("rdap: %v %s %+v", err, path, runs)
	}
	for in, want := range map[string]string{"x.y.co.jp": "y.co.jp", "shop.blogspot.com": "blogspot.com", "bad.support": "bad.support"} {
		if got := registered(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
