package cti

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func reconAnswer(t *testing.T, source, kind, value, body string) (Run, string) {
	t.Helper()
	asked := ""
	c := Client{Transport: stub(func(r *http.Request) (int, string) { asked = r.URL.String(); return 200, body })}
	runs, _, err := c.Lookup(t.Context(), source, kind, value, "", "")
	if err != nil || len(runs) != 1 {
		t.Fatalf("%v %d", err, len(runs))
	}
	return runs[0], asked
}

func TestReconNamesOnlyOfTheDomain(t *testing.T) {
	for host, want := range map[string]string{"www.evil.co.jp": "evil.co.jp", "a.b.evil.duckdns.org": "evil.duckdns.org", "evil.com": "evil.com", "co.jp": "", "duckdns.org": ""} {
		if got := ReconBase(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	names, cut := ReconNames("evil.com", []ReconName{{"*.b.evil.com", "x"}, {"B.evil.com", "y"}, {"a.evil.com", "z"}, {"notevil.com", "x"}, {"evil.com", "x"}, {"bad name.evil.com", "x"}})
	if cut || !slices.Equal(names, []ReconName{{"a.evil.com", "z"}, {"b.evil.com", "x"}}) {
		t.Errorf("%v %v", names, cut)
	}
	if n := CallCost(SourceBBOT, KindDomain); n != len(ReconModules) || CallCost(SourceBBOT, KindIP) != 0 {
		t.Errorf("cost %d", n)
	}
	r, asked := reconAnswer(t, SourceBBOT, KindDomain, "www.evil.com", `{"domain":"evil.com","names":[{"name":"www.evil.com","module":"rapiddns"},{"name":"c2.evil.com","module":"rapiddns"},{"name":"other.com","module":"rapiddns"}],"failed":["anubisdb"],"cut":true}`)
	if asked != "http://cti-recon/names?domain=evil.com" || r.Status != "success" {
		t.Errorf("%s %+v", asked, r)
	}
	got := []string{}
	for _, f := range r.Facts {
		got = append(got, f.Relation+"="+f.Value)
	}
	if !slices.Equal(got, []string{"known_name=c2.evil.com", "incomplete_list=先頭の一部だけを取得", "recon_no_answer=anubisdb"}) {
		t.Errorf("%q", got)
	}
	r, _ = reconAnswer(t, SourceBBOT, KindDomain, "evil.com", `{"domain":"evil.com","names":[],"failed":["anubisdb","certspotter","hackertarget","rapiddns","subdomaincenter"],"cut":false}`)
	if r.Status != "failed" || r.Reason != "unavailable" {
		t.Errorf("no publisher answered, but: %+v", r)
	}
}

func TestRIPEstat(t *testing.T) {
	r, asked := reconAnswer(t, "ripestat", KindIP, "8.8.8.8", `{"status":"ok","data":{"announced":true,"resource":"8.8.8.0/24","asns":[{"asn":15169,"holder":"GOOGLE - Google LLC"}],"query_time":"2026-12-31T16:00:00"}}`)
	if !strings.HasPrefix(asked, "https://stat.ripe.net/data/prefix-overview/") || len(r.Facts) != 2 || r.Facts[1].Value != "AS15169 GOOGLE - Google LLC" || r.Facts[1].Kind != "attribute" {
		t.Errorf("%s %+v", asked, r.Facts)
	}
	if r, _ = reconAnswer(t, "ripestat", KindIP, "8.8.8.8", `{"status":"ok","data":{"announced":false,"asns":[]}}`); len(r.Facts) != 1 || r.Facts[0].Relation != "route_announced" {
		t.Errorf("%+v", r.Facts)
	}
	if r, _ = reconAnswer(t, "ripestat", KindIP, "8.8.8.8", `{"status":"maintenance"}`); r.Status != "failed" {
		t.Errorf("%+v", r)
	}
}
