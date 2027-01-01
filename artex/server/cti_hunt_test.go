package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cti"
)

func resetHunt(t *testing.T, e *ctiEnv) {
	resetFeeds(t, e)
	clean := func() {
		_, _ = e.m.pg.Exec(`ALTER TABLE cti.hunts DISABLE TRIGGER cti_lock; ALTER TABLE cti.hunt_decisions DISABLE TRIGGER cti_lock;
DELETE FROM cti.hunt_decisions; DELETE FROM cti.hunts;
ALTER TABLE cti.hunts ENABLE TRIGGER cti_lock; ALTER TABLE cti.hunt_decisions ENABLE TRIGGER cti_lock; DELETE FROM settings WHERE key LIKE 'cti_hunt%'`)
	}
	clean()
	t.Cleanup(clean)
}

func TestCTIHunt(t *testing.T) {
	now := time.Now().UTC()
	// Hosts of its own, because cases of earlier tests stay in the database.
	ip := func(n int) string { return fmt.Sprintf("5.%d.%d.%d", now.Second()+1, now.Nanosecond()/1000%250+1, n) }
	urls := []map[string]any{}
	add := func(host string, files ...string) {
		for _, f := range files {
			urls = append(urls, map[string]any{"url": "http://" + host + "/" + f, "date_added": now.Add(-time.Hour).Format("2006-01-02 15:04:05") + " UTC", "threat": "malware_download"})
		}
	}
	add(ip(1), "a.exe", "b.sh", "c.apk")
	add(ip(2), "d.exe", "e.sh")
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		if r.URL.Host == "urlhaus-api.abuse.ch" {
			b, _ := json.Marshal(map[string]any{"query_status": "ok", "urls": urls})
			return 200, string(b)
		}
		return 200, `{"ip":"` + ip(1) + `","ports":[80],"hostnames":[],"cpes":[],"tags":[],"vulns":[]}`
	})
	resetHunt(t, e)
	_ = e.m.pg.SetSetting(cti.SettingThreatFox, "stub")
	e.due("urlhaus")
	e.mu.Lock()
	e.sent = nil
	e.mu.Unlock()

	var h cti.HuntRun
	run := func() []string {
		t.Helper()
		h = cti.HuntRun{}
		if err := json.Unmarshal(e.call("POST", "/api/cti/hunt/run", nil, 201), &h); err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, p := range h.Picks {
			out = append(out, p.Host)
		}
		return out
	}
	if got := run(); !slices.Equal(got, []string{ip(1), ip(2)}) {
		t.Fatalf("picks: %v", got)
	}
	if got := run(); len(got) != 2 { // the same day: still open
		t.Errorf("a second run of the day lost the picks: %v", got)
	}
	e.mu.Lock()
	if len(e.sent) != 0 {
		t.Error("choosing asked outside:", e.sent)
	}
	e.mu.Unlock()

	at := "/api/cti/hunt/" + h.ID + "/decisions"
	e.call("POST", at, map[string]any{"host": ip(2), "decision": "skip", "reviewer": "担当"}, 400) // a reason is needed
	e.call("POST", at, map[string]any{"host": "8.8.4.4", "decision": "skip", "reviewer": "担当", "reason": "x"}, 404)
	e.call("POST", at, map[string]any{"host": ip(2), "decision": "adopt", "reviewer": "担当", "reason": "x"}, 400)
	e.call("POST", at, map[string]any{"host": ip(2), "decision": "skip", "reviewer": "担当", "reason": "既報"}, 201)
	c := e.create(map[string]any{"question": h.Picks[0].Question, "target": ip(1), "sources": []string{"internetdb"}, "hunt": h.ID, "hunt_host": ip(1)})
	e.wait(c.ID)
	if got := run(); len(got) != 0 || h.Left["known_case"] != 1 || h.Left["picked_before"] != 1 {
		t.Errorf("came back: %v %v", got, h.Left)
	}

	var page struct {
		Daily bool
		Auto  int
		Runs  []cti.HuntRun
	}
	_ = json.Unmarshal(e.call("GET", "/api/cti/hunt", nil, 200), &page)
	if !page.Daily || page.Auto != 0 || len(page.Runs) != 3 || len(page.Runs[1].Decisions) != 2 || page.Runs[1].Decisions[1].Case != c.ID {
		t.Errorf("page: %+v", page)
	}

	// The imported list is for choosing only: it is no public feed for a case.
	var in struct{ Items, Error_count int }
	_ = json.Unmarshal(e.call("POST", "/api/cti/hunt/imports", ctiForm("list.txt", "http://"+ip(3)+"/x.exe\nhttp://"+ip(3)+"/x.apk\nbroken line\n", nil), 200), &in)
	if in.Items != 2 || in.Error_count != 1 {
		t.Errorf("import: %+v", in)
	}
	if got := run(); !slices.Equal(got, []string{ip(3)}) {
		t.Errorf("imported: %v", got)
	}
	if slices.Contains(e.cti.activeFeeds(), cti.FeedOpenDir) || len(e.search(ip(3)).Feeds) == 0 {
		t.Error("the imported list is in the wrong place")
	}

	// Daily: once a day, and a case starts by itself only when told to.
	e.call("PUT", "/api/cti/hunt", map[string]any{"auto": 6}, 400)
	e.call("PUT", "/api/cti/hunt", map[string]any{"auto": 1}, 200)
	e.cti.dailyHunt(e.ctx, time.Now())
	e.cti.huntTried = time.Time{} // as after a restart
	e.cti.dailyHunt(e.ctx, time.Now())
	list, err := e.cti.store.Hunts(e.ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	daily := slices.DeleteFunc(list, func(x cti.HuntRun) bool { return x.Trigger != "daily" })
	if len(daily) != 1 {
		t.Fatalf("%d daily runs", len(daily))
	}
	first := daily[0]
	if len(first.Decisions) != 1 || first.Decisions[0].Reviewer != "auto" || first.Decisions[0].Case == "" {
		t.Errorf("automatic start: %+v", first.Decisions)
	} else {
		e.wait(first.Decisions[0].Case)
	}

	// Played again, the days before the download know nothing of it.
	var past cti.HuntReplay
	_ = json.Unmarshal(e.call("GET", "/api/cti/hunt/replay?days=3", nil, 200), &past)
	for _, d := range past.Days {
		if d.At.Before(now.Add(-time.Minute)) && d.Entries > 0 {
			t.Errorf("knew the future: %+v", d)
		}
	}
	e.call("GET", "/api/cti/hunt/replay?days=99", nil, 400)
}

func TestCTIPlaybook(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) {
		return 200, `{"ip":"8.8.8.8","ports":[53],"hostnames":["dns.example.com"],"cpes":[],"tags":[],"vulns":[]}`
	})
	in := map[string]any{"question": "手順", "target": ctiTestIP, "sources": []string{"internetdb"}}
	c := e.create(in)
	d := e.wait(c.ID)
	e.call("POST", "/api/cti/cases/"+c.ID+"/playbook", nil, 409) // no conclusion yet
	i := slices.IndexFunc(d.Runs, func(r cti.Run) bool { return len(r.Facts) > 0 })
	if err := e.cti.store.Conclude(e.ctx, c.ID, "結論", []cti.Ref{{Run: d.Runs[i].ID, Line: d.Runs[i].Facts[0].Line}}); err != nil {
		t.Fatal(err)
	}
	var p, v cti.Playbook
	_ = json.Unmarshal(e.call("POST", "/api/cti/cases/"+c.ID+"/playbook", nil, 201), &p)
	if p.Status != cti.PlaybookDraft || strings.Contains(p.Body, ctiTestIP) {
		t.Fatalf("draft: %+v", p)
	}
	with := func(id string) map[string]any {
		return map[string]any{"question": "再利用", "target": ctiTestIP, "sources": []string{"internetdb"}, "playbook": id}
	}
	e.call("POST", "/api/cti/cases", with(p.ID), 409) // nobody has reviewed it
	e.call("POST", "/api/cti/playbooks/"+p.ID, map[string]any{"status": "reviewed", "title": p.Title, "body": p.Body}, 400)
	_ = json.Unmarshal(e.call("POST", "/api/cti/playbooks/"+p.ID, map[string]any{"status": "reviewed", "title": p.Title, "body": p.Body + "\n確認済み", "reviewer": "担当"}, 201), &v)
	e.call("POST", "/api/cti/playbooks/"+p.ID, map[string]any{"status": "retired", "title": p.Title, "body": p.Body, "reviewer": "別人"}, 409)
	k := e.create(with(v.ID))
	e.wait(k.ID)
	o, err := ctiSession{r: e.cti, id: k.ID, phase: "analyze"}.overview(e.ctx, nil)
	if b, _ := json.Marshal(o); err != nil || !strings.Contains(string(b), "確認済み") {
		t.Errorf("the agent does not see it: %v", err)
	}
	e.call("POST", "/api/cti/playbooks/"+v.ID, map[string]any{"status": "retired", "title": p.Title, "body": p.Body, "reviewer": "担当"}, 201)
	e.call("POST", "/api/cti/cases", with(v.ID), 409)
}
