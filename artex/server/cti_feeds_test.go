package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/intercept"
)

type feedInfo struct {
	Key                     string
	Enabled, Ready, Current bool
	NeedsKey                bool `json:"needs_key"`
	Items, Present          int
	Status, Note            string
}

func (e *ctiEnv) feeds() map[string]feedInfo {
	e.t.Helper()
	var v struct{ Feeds []feedInfo }
	if err := json.Unmarshal(e.call("GET", "/api/cti/feeds", nil, 200), &v); err != nil {
		e.t.Fatal(err)
	}
	out := map[string]feedInfo{}
	for _, f := range v.Feeds {
		out[f.Key] = f
	}
	return out
}

func (e *ctiEnv) search(q string) (v cti.SearchResult) {
	e.t.Helper()
	if err := json.Unmarshal(e.call("GET", "/api/cti/search?q="+url.QueryEscape(q), nil, 200), &v); err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *ctiEnv) due(keys ...string) {
	e.t.Helper()
	for _, k := range keys {
		if err := e.cti.store.HurryFeed(e.ctx, k, time.Now().Add(-time.Second)); err != nil {
			e.t.Fatal(err)
		}
	}
	e.cti.updateFeeds(e.ctx)
}

func resetFeeds(t *testing.T, e *ctiEnv) {
	clean := func() {
		_, _ = e.m.pg.Exec(`DELETE FROM cti.feed_items; DELETE FROM cti.feeds; DELETE FROM settings WHERE key LIKE 'cti_feed_%'`)
		_ = e.m.pg.SetSetting(cti.SettingThreatFox, "")
	}
	clean()
	t.Cleanup(clean)
}

func TestCTIFeedsAndSearch(t *testing.T) {
	tor := "8.8.8.8\n8.8.4.4\n"
	down := false
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		switch {
		case r.URL.Host == "check.torproject.org" && !down:
			return 200, tor
		case strings.HasSuffix(r.URL.Path, "drop_v4.json"):
			return 200, `{"cidr":"8.8.8.0/24","sblid":"SBL1","rir":"arin"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}`
		case strings.HasSuffix(r.URL.Path, "drop_v6.json"):
			return 200, `{"cidr":"2001:678:254::/48","sblid":"SBL2","rir":"ripencc"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}`
		case strings.HasSuffix(r.URL.Path, "known_exploited_vulnerabilities.json"):
			return 200, `{"vulnerabilities":[{"cveID":"CVE-2024-6387","vendorProject":"OpenBSD","product":"OpenSSH","dateAdded":"2026-12-30"}]}`
		case r.URL.Host == "urlhaus-api.abuse.ch":
			return 200, `{"query_status":"ok","urls":[{"url":"http://mail.feed-test.example/a.bin","date_added":"2026-12-30 01:02:03 UTC","threat":"malware_download","tags":["mirai"]}]}`
		case r.URL.Host == "internetdb.shodan.io":
			return 200, `{"ip":"8.8.8.8","ports":[22],"hostnames":["mail.feed-test.example"],"cpes":[],"tags":[],"vulns":["CVE-2024-6387","CVE-2020-0001"]}`
		}
		return 503, ""
	})
	resetFeeds(t, e)
	in := map[string]any{"question": "feed-test 横断", "target": ctiTestIP, "sources": []string{"internetdb"}, "budget": map[string]int{"minutes": 5, "calls": 10, "depth": 1, "turns": 5}}

	// Before any download there is nothing to compare with, and no evidence says so.
	first := e.wait(e.create(in).ID)
	for _, r := range first.Runs {
		if r.Source == cti.SourceFeeds {
			t.Fatal("compared without a feed")
		}
	}

	e.call("PATCH", "/api/cti/feeds/tor_exit", map[string]any{"enabled": false}, 200)
	e.sent = nil
	e.cti.updateFeeds(e.ctx)
	f := e.feeds()
	if f["tor_exit"].Enabled || f["tor_exit"].Items != 0 || f["jpcert_phishing"].Enabled || f["urlhaus"].Enabled || !f["urlhaus"].NeedsKey {
		t.Fatalf("defaults: %+v", f)
	}
	if f["spamhaus_drop"].Items != 2 || f["spamhaus_drop"].Note == "" || f["feodo"].Status != "unavailable" || f["kev"].Status != "ok" {
		t.Fatalf("download: %+v", f)
	}
	for _, s := range e.sent {
		if strings.Contains(s, "torproject") || strings.Contains(s, "phishurl") || strings.Contains(s, "urlhaus") {
			t.Error("asked a feed that is off:", s)
		}
	}
	n := len(e.sent)
	if e.cti.updateFeeds(e.ctx); len(e.sent) != n {
		t.Error("downloaded again before it was due")
	}
	e.call("POST", "/api/cti/feeds/spamhaus_drop/refresh", nil, 409) // once a day at most
	e.call("PATCH", "/api/cti/feeds/none", map[string]any{"enabled": true}, 404)

	_ = e.m.pg.SetSetting(cti.SettingThreatFox, "stub")
	e.call("PATCH", "/api/cti/feeds/tor_exit", map[string]any{"enabled": true}, 200)
	e.due("tor_exit", "urlhaus")

	// The case knew these values before the feeds listed them.
	var news struct{ News []cti.News }
	_ = json.Unmarshal(e.call("GET", "/api/cti/feeds/news", nil, 200), &news)
	got := map[string]bool{}
	for _, x := range news.News {
		if x.Case == first.ID {
			got[x.Feed+" "+x.Value] = true
		}
	}
	if !got["tor_exit 8.8.8.8"] || !got["urlhaus mail.feed-test.example"] {
		t.Errorf("news: %v", news.News)
	}

	d := e.wait(e.create(in).ID)
	relations := map[string]string{}
	for _, r := range d.Runs {
		if r.Source == cti.SourceFeeds {
			if r.Private || !r.Valid {
				t.Error("run", r.Private, r.Valid)
			}
			for _, x := range r.Facts {
				relations[x.Relation+" "+x.Value] = x.Kind + " " + x.Detail
			}
		}
	}
	for want, detail := range map[string]string{"feed_match 8.8.8.8": "Tor exit", "feed_network 8.8.8.8": "8.8.8.0/24", "feed_match CVE-2024-6387": "OpenSSH", "feed_same_host mail.feed-test.example": "a.bin"} {
		if !strings.Contains(relations[want], detail) {
			t.Errorf("%s: %q in %v", want, relations[want], relations)
		}
	}
	if len(relations) != 4 || !strings.HasPrefix(relations["feed_match CVE-2024-6387"], "attribute") {
		t.Errorf("relations: %v", relations)
	}

	// An entry that was taken off stays, and is shown as such. A failure changes nothing.
	tor = "8.8.4.4\n"
	e.due("tor_exit")
	if x := e.feeds()["tor_exit"]; x.Items != 2 || x.Present != 1 {
		t.Errorf("taken off: %+v", x)
	}
	down = true
	e.due("tor_exit")
	if x := e.feeds()["tor_exit"]; x.Items != 2 || x.Present != 1 || x.Status != "unavailable" {
		t.Errorf("failure: %+v", x)
	}
	r := e.search("8[.]8.8.8")
	present := map[string]bool{}
	for _, m := range r.Feeds {
		present[m.Feed] = m.Present
	}
	if r.Kind != "ip" || len(r.Feeds) != 2 || present["tor_exit"] || !present["spamhaus_drop"] {
		t.Errorf("ip search: %+v", r.Feeds)
	}
	holds := func(r cti.SearchResult, where string) bool {
		for _, c := range r.Cases {
			for _, p := range c.Places {
				if c.ID == d.ID && p.Where == where {
					return true
				}
			}
		}
		return false
	}
	if !holds(r, "case") || !holds(r, "fact") {
		t.Errorf("ip in cases: %+v", r.Cases)
	}
	for q, want := range map[string]string{"8.8.8.0/25": "case", "feed-test.example": "fact", "FEED-TEST 横断": "case", "cve-2024-6387": "fact"} {
		if r := e.search(q); !holds(r, want) {
			t.Errorf("%s: %+v", q, r)
		}
	}
	for _, q := range []string{"8.8.8.80", "8.8.8.128/25", "100%", "feed_test"} { // no partial address, no wildcards
		if r := e.search(q); holds(r, "case") || holds(r, "fact") {
			t.Errorf("%s: %+v", q, r.Cases)
		}
	}
	if r := e.search("mirai"); len(r.Feeds) != 1 || r.Feeds[0].Feed != "urlhaus" {
		t.Errorf("feed text: %+v", r.Feeds)
	}
	e.call("GET", "/api/cti/search?q=a", nil, 400)
	e.call("PATCH", "/api/cti/feeds/urlhaus", map[string]any{"enabled": false}, 200)
	if r := e.search("mirai"); len(r.Feeds) != 0 {
		t.Error("a feed that is off still answers")
	}
}

// What people wrote and private evidence of other cases must not reach the model.
func TestCTILocalSearchForAgent(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 503, "" })
	resetFeeds(t, e)
	d := e.sampleCase("private-name.bin", elfText(cti.NewID(), 40))
	own := e.create(map[string]any{"question": "other", "target": ctiTestIP, "sources": []string{"internetdb"}, "budget": map[string]int{"minutes": 5, "calls": 1, "depth": 0, "turns": 5}})
	e.wait(own.ID)
	hidden := d.Target.Value
	if r := e.search(hidden); len(r.Cases) == 0 {
		t.Fatal("a person does not find it")
	}
	ask := func() string {
		conv, err := e.m.pg.CreateConversation("cti", "feed test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.cti.store.BindConversation(e.ctx, conv.ID, own.ID, "analyze"); err != nil {
			t.Fatal(err)
		}
		for _, tool := range e.ctiTools() {
			if tool.Name() == "cti_search_local" {
				in, _ := json.Marshal(map[string]string{"query": hidden})
				out, err := tool.Call(intercept.WithConvID(context.Background(), conv.ID), in, nil)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := json.Marshal(out)
				return string(b)
			}
		}
		t.Fatal("no tool")
		return ""
	}
	if got := ask(); strings.Contains(got, d.ID) || strings.Contains(got, "private-name") {
		t.Error("private evidence reached the model:", got)
	}
	e.call("PATCH", "/api/cti/cases/"+d.ID, map[string]any{"share_private": true}, 200)
	if got := ask(); !strings.Contains(got, d.ID) || strings.Contains(got, `\"question\"`) {
		t.Error("shared evidence:", got)
	}
}

func TestCTIPromptUpgrade(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 503, "" })
	current := func() (text string) {
		if err := e.m.pg.QueryRow(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key='cti'`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	set := func(text, by string) {
		if _, err := e.m.pg.Exec(`UPDATE agent_prompts p SET template_text=$1,updated_by=$2 FROM agents a WHERE a.key='cti' AND p.id=a.current_prompt_id`, text, by); err != nil {
			t.Fatal(err)
		}
		if err := e.seedCTIAgent(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = e.m.pg.Exec(`UPDATE agent_prompts p SET updated_by='system' FROM agents a WHERE a.key='cti' AND p.agent_id=a.id`)
	})
	if set("older default", "system"); current() != agent.CTIDefaultPrompt {
		t.Error("the built-in prompt was not updated")
	}
	if set("my own words", "ARTEX"); current() != "my own words" {
		t.Error("an edited prompt was replaced")
	}
}

func TestCTINewKeyOpensFeeds(t *testing.T) {
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		if r.Header.Get("Auth-Key") == "good" && r.URL.Host == "urlhaus-api.abuse.ch" {
			return 200, `{"query_status":"ok","urls":[{"id":1,"url":"http://8.8.8.8/x","url_status":"online","threat":"malware_download"}]}`
		}
		return 403, `{"query_status":"unknown_auth_key"}`
	})
	resetFeeds(t, e)
	key := func(v string) {
		e.call("PUT", "/api/cti/settings", map[string]any{"keys": map[string]string{"threatfox": v}}, 200)
		e.cti.updateFeeds(e.ctx)
	}
	key("typo")
	if f := e.feeds()["urlhaus"]; f.Status != "auth" {
		t.Fatalf("a wrong key: %+v", f)
	}
	key("good")
	if f := e.feeds()["urlhaus"]; f.Status != "ok" || f.Items != 1 {
		t.Fatalf("a corrected key: %+v", f)
	}
}
