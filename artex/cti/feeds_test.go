package cti

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func fetched(t *testing.T, feed string, answer func(*http.Request) (int, string)) ([]FeedItem, string, string) {
	t.Helper()
	f, ok := FindFeed(feed)
	if !ok {
		t.Fatal(feed)
	}
	c := &Client{Transport: stub(answer), Sleep: func(context.Context, time.Duration) error { return nil }}
	return c.Fetch(context.Background(), f, "k", time.Time{}, time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC))
}

func always(body string) func(*http.Request) (int, string) {
	return func(*http.Request) (int, string) { return 200, body }
}

func TestFeedFormats(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for feed, c := range map[string]struct {
		body string
		want []string // kind value name
	}{
		"threatfox": {`{"query_status":"ok","data":[
			{"ioc":"8.8.8.8:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"X","confidence_level":75,"first_seen":"2026-12-30 01:02:03 UTC","tags":null},
			{"ioc":"evil.example","ioc_type":"domain","malware_printable":"X"},{"ioc":"` + sha + `","ioc_type":"sha256_hash","malware_printable":"Y"},{"ioc":"0","ioc_type":"md5_hash"}]}`,
			[]string{"ip 8.8.8.8 X", "domain evil.example X", "sha256 " + sha + " Y"}},
		"urlhaus": {`{"query_status":"ok","urls":[{"url":"http://8.8.4.4/a.bin","url_status":"online","date_added":"2026-12-30 01:02:03 UTC","threat":"malware_download","tags":["elf","mirai"]}]}`,
			[]string{"url http://8.8.4.4/a.bin elf, mirai"}},
		"malwarebazaar": {`{"query_status":"ok","data":[{"sha256_hash":"` + sha + `","signature":"Z","first_seen":"2026-12-30 01:02:03","file_name":"a.exe","tags":["exe"]}]}`, []string{"sha256 " + sha + " Z"}},
		"feodo":         {`[{"ip_address":"8.8.8.8","port":443,"status":"online","first_seen":"2025-12-30 13:56:31","last_online":"2026-03-12","malware":"QakBot"}]`, []string{"ip 8.8.8.8 QakBot"}},
		"sslbl":         {"# abuse.ch SSLBL SSL Certificate Blacklist\r\n# Listingdate,SHA1,Listingreason\r\n2026-12-02 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C\r\n", []string{"certificate_sha1 50651a66977ae38a8f2c99440d2d80d11f691eb4 PureRAT C&C"}},
		"kev":           {`{"vulnerabilities":[{"cveID":"CVE-2026-107105","vendorProject":"Trellix","product":"HX","dateAdded":"2026-12-30"}]}`, []string{"cve CVE-2026-107105 Trellix HX"}},
		"tor_exit":      {"8.8.8.8\n8.8.4.4\n", []string{"ip 8.8.8.8 Tor exit", "ip 8.8.4.4 Tor exit"}},
	} {
		items, _, reason := fetched(t, feed, always(c.body))
		got := []string{}
		for _, x := range items {
			got = append(got, x.Kind+" "+x.Value+" "+x.Name)
			if feed != "tor_exit" && feed != "threatfox" && x.Seen == nil {
				t.Errorf("%s: no time", feed)
			}
		}
		if reason != "" || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q %v", feed, reason, got)
		}
		// An error page must never read as an empty list.
		if items, _, reason := fetched(t, feed, always("<html>busy</html>")); reason != "format" || items != nil {
			t.Errorf("%s: page accepted: %q", feed, reason)
		}
	}
}

func TestFeedParts(t *testing.T) {
	drop := func(r *http.Request) (int, string) {
		if strings.Contains(r.URL.Path, "v6") {
			return 200, `{"cidr":"2001:678:254::/48","sblid":"SBL2","rir":"ripencc"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}`
		}
		return 200, `{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}` + "\n"
	}
	items, note, reason := fetched(t, "spamhaus_drop", drop)
	if len(items) != 2 || items[0].Net != "1.10.16.0/20" || note != "(c) S 2026-12-27T13:26:44Z" || reason != "" {
		t.Errorf("drop: %v %q %q", items, note, reason)
	}
	// One part missing or cut off: nothing may be stored.
	if items, _, reason := fetched(t, "spamhaus_drop", func(r *http.Request) (int, string) {
		if strings.Contains(r.URL.Path, "v6") {
			return 404, ""
		}
		return drop(r)
	}); items != nil || reason != "http_404" {
		t.Errorf("half: %v %q", items, reason)
	}
	if items, _, reason := fetched(t, "spamhaus_drop", always(`{"cidr":"1.10.16.0/20","sblid":"SBL1"}`)); items != nil || reason != "format" {
		t.Errorf("cut: %v %q", items, reason)
	}
	asked := []string{}
	items, _, reason = fetched(t, "jpcert_phishing", func(r *http.Request) (int, string) {
		asked = append(asked, r.URL.Path)
		if !strings.HasSuffix(r.URL.Path, "/2026/202609.csv") {
			return 404, ""
		}
		return 200, "date,URL,description\n2026/09/30 17:32:00,https://bad.example/,ヤマト運輸\n"
	})
	if len(items) != 1 || items[0].Host != "bad.example" || items[0].Name != "ヤマト運輸" || reason != "" || len(asked) != 12 || !strings.HasSuffix(asked[11], "/2026/202601.csv") {
		t.Errorf("jpcert: %v %q %v", items, reason, asked)
	}
	for body, want := range map[string]string{`{"query_status":"unknown_auth_key"}`: "auth", `{"query_status":"illegal"}`: "format"} {
		if _, _, reason := fetched(t, "threatfox", always(body)); reason != want {
			t.Errorf("%s: %q", body, reason)
		}
	}
	if _, _, reason := fetched(t, "urlhaus", func(*http.Request) (int, string) { return 403, `{"query_status": "unknown_auth_key"}` }); reason != "auth" {
		t.Errorf("a key that abuse.ch does not know: %q", reason)
	}
	if _, _, reason := fetched(t, "kev", func(*http.Request) (int, string) { return 403, "" }); reason != "forbidden" {
		t.Error(reason)
	}
}
