package cti

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func asked(t *testing.T, source, kind, value, body string) (Run, *http.Request, string) {
	t.Helper()
	var sent *http.Request
	var form string
	c := &Client{Transport: stub(func(r *http.Request) (int, string) {
		b, _ := io.ReadAll(r.Body)
		sent, form = r, string(b)
		return 200, body
	})}
	runs, _, err := c.Lookup(t.Context(), source, kind, value, "stub-key", "")
	if err != nil || len(runs) == 0 {
		t.Fatalf("%s: %v", source, err)
	}
	return runs[0], sent, form
}

func has(r Run, kind, value, relation string) bool {
	return slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Kind == kind && f.Value == value && f.Relation == relation })
}

func TestInternetDB(t *testing.T) {
	r, req, _ := asked(t, "internetdb", KindIP, ip, `{"cpes":["cpe:/a:x:nginx"],"hostnames":["dns.example.com"],"ip":"8.8.8.8","ports":[53,443,8080],"tags":["vpn"],"vulns":["CVE-2017-15906"]}`)
	if req.URL.String() != "https://internetdb.shodan.io/8.8.8.8" || r.Status != "success" || len(r.Rows) != 3 ||
		!has(r, KindDomain, "dns.example.com", "hostname") || !has(r, "attribute", "CVE-2017-15906", "internetdb_possible_cve") {
		t.Fatalf("%v %+v", req.URL, r)
	}
	at := time.Now().UTC().Format(time.RFC3339)
	m := imported(t, Measurement, "ip,transport,port,observed_at,result\n8.8.8.8,tcp,443,"+at+",responded\n8.8.8.8,udp,443,"+at+",responded\n8.8.8.8,tcp,9000,"+at+",responded\n")
	d := Compare([]Run{m, r}, []string{"internetdb"}, 24)
	got := []string{}
	for _, x := range d {
		got = append(got, x.Transport+":"+x.State)
	}
	// 53, 443/tcp, 443/udp, 8080, 9000
	if want := []string{":unmeasured", ":unmeasured", "tcp:time_unknown", "tcp:measurement_only", "udp:time_unknown"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Beside a dated source the missing time does not weaken the match.
	s := imported(t, "shodan", `{"ip_str":"8.8.8.8","data":[{"transport":"tcp","port":443,"timestamp":"`+at+`"}]}`)
	if got := Compare([]Run{m, r, s}, []string{"internetdb", "shodan"}, 24); !slices.ContainsFunc(got, func(x Diff) bool {
		return x.Port == 443 && x.Transport == "tcp" && x.State == "match" && len(x.Hits) == 3
	}) {
		t.Fatalf("with shodan: %+v", got)
	}
}

func TestURLScanOnlySearches(t *testing.T) {
	r, req, _ := asked(t, "urlscan", KindDomain, "example.com", `{"results":[
{"task":{"time":"2026-12-31T01:47:22.635Z","url":"http://lure.example.net/"},"page":{"ip":"172.66.147.243","domain":"www.example.com","url":"https://www.example.com/","title":"T","server":"cloudflare"}},
{"task":{"time":"2026-12-30T01:47:22.635Z","url":"https://www.example.com/"},"page":{"ip":"172.66.147.243","domain":"www.example.com","url":"https://www.example.com/"}}],"total":2}`)
	if req.Method != "GET" || req.URL.Path != "/api/v1/search/" || req.URL.Query().Get("q") != `page.domain:"example.com"` {
		t.Fatalf("request %s %s", req.Method, req.URL)
	}
	if len(r.Facts) != 4 || !has(r, KindIP, "172.66.147.243", "urlscan_ip") || !has(r, KindURL, "http://lure.example.net/", "urlscan_submitted") || r.Facts[0].Observed == nil || r.Facts[0].Observed.Day() != 31 {
		t.Fatalf("%+v", r.Facts)
	}
}

func TestAbuseSources(t *testing.T) {
	hash, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	r, req, form := asked(t, "urlhaus", KindIP, ip, `{"query_status":"ok","firstseen":"2026-01-15 07:09:01 UTC","urls":[{"url":"http://8.8.8.8/a.exe","url_status":"online","date_added":"2026-02-11 07:45:05 UTC","threat":"malware_download","tags":["elf"]}]}`)
	if req.URL.Path != "/v1/host/" || form != "host=8.8.8.8" || req.Header.Get("Auth-Key") != "stub-key" || !has(r, KindURL, "http://8.8.8.8/a.exe", "urlhaus_url") {
		t.Fatalf("host: %s %s %+v", req.URL, form, r)
	}
	r, _, form = asked(t, "urlhaus", KindSHA256, hash, `{"query_status":"ok","signature":"Mirai","firstseen":"2026-01-19 13:59:06","imphash":null,"urls":[{"url":"http://bad.example.com/a","firstseen":"2026-01-19"}]}`)
	if form != "sha256_hash="+hash || !has(r, "malware", "Mirai", "urlhaus") || !has(r, KindURL, "http://bad.example.com/a", "urlhaus_url") {
		t.Fatalf("payload: %s %+v", form, r)
	}
	info := `{"sha256_hash":"` + hash + `","first_seen":"2026-02-28 05:57:01","signature":"AgentTesla","imphash":"f34d","tags":["exe","spy"],"yara_rules":[{"rule_name":"RuleA","description":"d"}]}`
	for _, data := range []string{info, "[" + info + "]"} {
		r, _, form = asked(t, "malwarebazaar", KindSHA256, hash, `{"query_status":"ok","data":`+data+`}`)
		if form != "hash="+hash+"&query=get_info" || !has(r, "malware", "AgentTesla", "malwarebazaar") || !has(r, "attribute", "exe, spy", "malwarebazaar_tags") || !has(r, "attribute", "RuleA", "yara_rule") {
			t.Fatalf("bazaar: %s %+v", form, r)
		}
	}
	r, _, _ = asked(t, "yaraify", KindSHA256, hash, `{"query_status":"ok","data":{"metadata":{"tlsh":"T1AB"},"tasks":[{"time_stamp":"2026-01-23 14:52:44 UTC","clamav_results":["Win.X"],"static_results":[{"rule_name":"xxx"},{"rule_name":"RuleB"}],"unpack_results":[{"unpacked_sha256":"`+other+`","unpacked_yara_matches":[{"rule_name":"RuleC"}]}]}]}}`)
	if !has(r, KindSHA256, other, "unpacked_file") || !has(r, "attribute", "RuleC", "yara_rule") || !has(r, "attribute", "Win.X", "clamav") || has(r, "attribute", "xxx", "yara_rule") {
		t.Fatalf("yaraify: %+v", r.Facts)
	}
	for body, want := range map[string][2]string{`{"query_status":"no_results"}`: {"success", "no_record"}, `{"query_status":"hash_not_found"}`: {"success", "no_record"},
		`{"query_status":"unknown_auth_key"}`: {"failed", "auth"}, `{"query_status":"http_post_expected"}`: {"failed", "format"}} {
		for _, s := range []string{"threatfox", "urlhaus", "malwarebazaar", "yaraify"} {
			if r, _, _ = asked(t, s, KindSHA256, hash, body); r.Status != want[0] || r.Reason != want[1] {
				t.Errorf("%s %s = %s %s", s, body, r.Status, r.Reason)
			}
		}
	}
	r, _, _ = asked(t, "threatfox", KindIP, ip, `{"query_status":"ok","data":[{"ioc":"8.8.8.80:443","ioc_type":"ip:port","malware_printable":"Wrong"},{"ioc":"8.8.8.8:443","ioc_type":"ip:port","malware_printable":"Right"},{"ioc":"http://8.8.8.8/gate","ioc_type":"url","malware_printable":"Right"}]}`)
	if has(r, "malware", "Wrong", "threatfox") || !has(r, "malware", "Right", "threatfox") || !has(r, KindURL, "http://8.8.8.8/gate", "threatfox_ioc") {
		t.Fatalf("threatfox: %+v", r.Facts)
	}
}

func TestLimits(t *testing.T) {
	var p Pacer
	now := time.Now()
	vt, _ := Source("virustotal").Limits(PlanFree)
	got := []time.Duration{}
	for range 9 {
		got = append(got, p.Delay("virustotal", vt, now))
	}
	m := time.Minute
	if want := []time.Duration{0, 0, 0, 0, m, m, m, m, 2 * m}; !slices.Equal(got, want) {
		t.Fatalf("delays %v", got)
	}
	if d := p.Delay("urlscan", vt, now); d != 0 {
		t.Errorf("one source held another: %v", d)
	}
	if r, q := Source("virustotal").Limits(PlanPaid); r.N != 0 || q != nil {
		t.Error("a contract keeps the free limits")
	}
	if _, q := Source("urlscan").Limits(PlanPaid); len(q) != 2 {
		t.Error("limits lifted without a plan to buy")
	}
	if Source("censys").Pivots(PlanFree) || !Source("censys").Pivots(PlanPaid) || !Source("internetdb").Pivots(PlanFree) {
		t.Error("pivot rules")
	}
	sent := 0
	c := &Client{Before: func(context.Context) error {
		if sent == 1 {
			return ErrQuota
		}
		return nil
	}, Transport: stub(func(*http.Request) (int, string) { sent++; return 200, `{"data":{}}` })}
	runs, _, err := c.Lookup(t.Context(), "virustotal", KindIP, ip, "k", "")
	if err != nil || sent != 1 || len(runs) != 2 || runs[1].Reason != "quota" || errors.Is(err, ErrQuota) {
		t.Fatalf("sent=%d %+v %v", sent, runs, err)
	}
}
