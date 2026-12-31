package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func (e *ctiEnv) count(query string, args ...any) (n int) {
	e.t.Helper()
	if err := e.m.pg.QueryRow(query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestCTIDeleteCase(t *testing.T) {
	deleted := []string{}
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer sidecar.Close()
	t.Setenv("ARTEX_GHIDRA_URL", "")
	t.Setenv(envYARAPython, "/nonexistent/python")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })

	shared, only := elfText(cti.NewID(), 20), elfText(cti.NewID(), 20)
	other := e.sampleCase("shared.bin", shared)
	d := e.sampleCase("shared.bin", shared)
	ctx := t.Context()
	if err := e.cti.store.SetSample(ctx, d.Samples[0].ID, "done", "", "job-shared"); err != nil {
		t.Fatal(err)
	}
	if err := e.cti.store.SetSample(ctx, other.Samples[0].ID, "done", "", "job-shared"); err != nil {
		t.Fatal(err)
	}
	alone := e.sampleCase("only.bin", only)
	if err := e.cti.store.SetSample(ctx, alone.Samples[0].ID, "done", "", "job-alone"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_GHIDRA_URL", sidecar.URL)

	// A running case is not deleted.
	if _, err := e.m.pg.Exec(`UPDATE cti.cases SET status='running',body=jsonb_set(body,'{status}','"running"') WHERE id=$1`, d.ID); err != nil {
		t.Fatal(err)
	}
	e.call("DELETE", "/api/cti/cases/"+d.ID, nil, 409)
	if _, err := e.m.pg.Exec(`UPDATE cti.cases SET status='complete',body=jsonb_set(body,'{status}','"complete"') WHERE id=$1`, d.ID); err != nil {
		t.Fatal(err)
	}
	e.call("DELETE", "/api/cti/cases/"+d.ID, nil, 200)
	e.call("GET", "/api/cti/cases/"+d.ID, nil, 404)
	e.call("DELETE", "/api/cti/cases/"+d.ID, nil, 404)
	// The other case with the same file keeps its original and its project.
	if again, err := e.cti.store.Detail(ctx, other.ID); err != nil || len(again.Runs) == 0 || !again.Runs[0].Valid || len(deleted) != 0 {
		t.Fatalf("%v %v", err, deleted)
	}
	if _, err := e.cti.store.SampleBytes(ctx, cti.Hash([]byte(shared))); err != nil {
		t.Fatal(err)
	}
	e.call("DELETE", "/api/cti/cases/"+alone.ID, nil, 200)
	if n := e.count(`SELECT count(*) FROM cti.evidence WHERE sha=$1`, cti.Hash([]byte(only))); n != 0 || !slices.Equal(deleted, []string{"/v1/jobs/job-alone"}) {
		t.Fatalf("the original stayed (%d) or the project did: %v", n, deleted)
	}
	for _, table := range []string{"runs", "samples", "findings", "audit"} {
		if n := e.count(`SELECT count(*) FROM cti.`+table+` WHERE case_id=$1`, alone.ID); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
	// That it happened stays, without a value from the case.
	var body string
	if err := e.m.pg.QueryRow(`SELECT body::text FROM cti.deletions WHERE case_id=$1`, alone.ID).Scan(&body); err != nil || strings.Contains(body, cti.Hash([]byte(only))) {
		t.Fatalf("%v %s", err, body)
	}
	// Outside of a deletion the history is still fixed.
	for _, q := range []string{`DELETE FROM cti.runs`, `DELETE FROM cti.evidence`, `UPDATE cti.runs SET source='x'`, `DELETE FROM cti.deletions`} {
		if _, err := e.m.pg.Exec(q); err == nil {
			t.Errorf("%s was accepted", q)
		}
	}
}

func TestCTIRetention(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })
	t.Cleanup(func() { _ = e.m.pg.SetSetting(cti.SettingRetention, "") })
	old := func(keep bool) string {
		c := e.create(map[string]any{"question": "古い案件", "target": ctiTestIP, "sources": []string{"shodan"}})
		e.wait(c.ID)
		e.call("PATCH", "/api/cti/cases/"+c.ID, map[string]any{"keep": keep}, 200)
		if _, err := e.m.pg.Exec(`UPDATE cti.cases SET updated_at=now()-interval '40 days',body=jsonb_set(body,'{updated}',to_jsonb(now()-interval '40 days')) WHERE id=$1`, c.ID); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	gone, kept := old(false), old(true)
	fresh := e.create(map[string]any{"question": "新しい案件", "target": ctiTestIP, "sources": []string{"shodan"}}).ID
	e.wait(fresh)

	e.cti.expire(t.Context(), time.Now()) // the default deletes nothing
	e.call("GET", "/api/cti/cases/"+gone, nil, 200)
	list := string(e.call("GET", "/api/cti/retention?days=30", nil, 200))
	if !strings.Contains(list, gone) || strings.Contains(list, kept) || strings.Contains(list, fresh) || !strings.Contains(list, `"days":0`) {
		t.Fatal(list)
	}
	e.call("PUT", "/api/cti/retention", map[string]any{"days": 1}, 400)
	e.call("PUT", "/api/cti/retention", map[string]any{"days": 30}, 200)
	e.cti.expire(t.Context(), time.Now())
	e.call("GET", "/api/cti/cases/"+gone, nil, 404)
	e.call("GET", "/api/cti/cases/"+kept, nil, 200)
	e.call("GET", "/api/cti/cases/"+fresh, nil, 200)
}

// T09: what is outside the approval is not sent, and the refusal is recorded.
func TestCTIObserve(t *testing.T) {
	var got []string
	status := 200
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Header.Get("Authorization")+" "+string(b))
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	}))
	defer platform.Close()
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })
	c := e.create(map[string]any{"question": "観測", "target": ctiTestIP, "sources": []string{"shodan"}})
	e.wait(c.ID)
	now := time.Now()
	var a cti.Approval
	in := map[string]any{"name": "許可", "approver": "責任者", "assets": []string{"8.8.8.0/24"}, "ports": "443/tcp", "from": now.Add(-time.Hour), "until": now.Add(time.Hour)}
	_ = json.Unmarshal(e.call("POST", "/api/cti/approvals", in, 201), &a)
	path := "/api/cti/cases/" + c.ID + "/observe"
	req := func(asset, ports string) map[string]any {
		return map[string]any{"approval": a.ID, "asset": asset, "ports": ports, "requester": "担当"}
	}
	t.Setenv(envCTIObserver, "")
	e.call("POST", path, req(ctiTestIP, "443/tcp"), 503)
	t.Setenv(envCTIObserver, platform.URL)
	t.Setenv(envCTIObserverToken, "stub-token")
	e.call("POST", path, req(ctiTestIP, "22/tcp"), 403)
	e.call("POST", path, req("8.8.8.9", "443/tcp"), 403)          // approved, but not part of the case
	e.call("POST", path, req("seen.example.com", "443/tcp"), 403) // part of the case, but not approved
	if len(got) != 0 {
		t.Fatalf("sent: %v", got)
	}
	if n := e.count(`SELECT count(*) FROM cti.audit WHERE case_id=$1 AND action='observe_refused'`, c.ID); n != 3 {
		t.Errorf("%d refusals recorded", n)
	}
	var v cti.ObserveRequest
	_ = json.Unmarshal(e.call("POST", path, req(ctiTestIP, "443/tcp"), 200), &v)
	if v.Status != "sent" || len(got) != 1 || !strings.HasPrefix(got[0], "Bearer stub-token ") || !strings.Contains(got[0], `"value":"8.8.8.8"`) {
		t.Fatalf("%+v %v", v, got)
	}
	status = 302 // the approved address only
	_ = json.Unmarshal(e.call("POST", path, req(ctiTestIP, "443/tcp"), 200), &v)
	if v.Status != "failed" || len(got) != 2 {
		t.Fatalf("%+v %d", v, len(got))
	}
	e.call("POST", "/api/cti/approvals/"+a.ID+"/revoke", map[string]any{"by": ""}, 400)
	e.call("POST", "/api/cti/approvals/"+a.ID+"/revoke", map[string]any{"by": "責任者"}, 200)
	e.call("POST", path, req(ctiTestIP, "443/tcp"), 403)
	if d := e.wait(c.ID); len(d.Observe) != 2 || len(got) != 2 {
		t.Fatalf("%+v", d.Observe)
	}
	for _, x := range e.ctiTools() {
		if strings.Contains(x.Name(), "observe") {
			t.Error("the agent can ask for an observation")
		}
	}
}

func TestCTINotify(t *testing.T) {
	var mu sync.Mutex
	got := []string{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, string(b))
	}))
	defer hook.Close()
	t.Setenv("ARTEX_NOTIFY_ALLOW_LOCAL", "1")
	var answer sync.Map
	answer.Store("v", ctiHost)
	e := newCTIServer(t, func(*http.Request) (int, string) { v, _ := answer.Load("v"); return 200, v.(string) })
	cfg, _ := json.Marshal(map[string]any{"url": hook.URL})
	id, err := e.m.pg.SaveNotificationChannel(t.Context(), &db.NotificationChannel{Name: "cti-test", Kind: "webhook", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = e.m.pg.SetSetting(settingCTINotify, "")
		_ = e.m.pg.DeleteNotificationChannel(context.Background(), id)
	})
	e.call("PUT", "/api/cti/notify", map[string]any{"channel": id + 100000}, 400)
	e.call("PUT", "/api/cti/notify", map[string]any{"channel": id}, 200)
	c := e.create(map[string]any{"question": "通知の試験", "target": ctiTestIP, "sources": []string{"shodan"}})
	e.wait(c.ID)
	again := func() {
		e.call("POST", "/api/cti/cases/"+c.ID+"/action", map[string]any{"action": "rerun"}, 200)
		e.wait(c.ID)
	}
	again() // the same answer: no news
	changed := strings.ReplaceAll(ctiHost, `"port":443`, `"port":8443`)
	answer.Store("v", changed)
	again()
	again() // confirmed by the second answer
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if e.count(`SELECT count(*) FROM cti.audit WHERE case_id=$1 AND action='notify'`, c.ID) > 0 {
			break
		}
	}
	time.Sleep(300 * time.Millisecond) // a second message would come now
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !strings.Contains(got[0], "通知の試験") || !strings.Contains(got[0], "Shodan") || strings.Contains(got[0], "8443") || strings.Contains(got[0], ctiTestIP) {
		t.Fatalf("messages: %q", got)
	}
}

func TestCTICompareImportAndMetrics(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	t.Setenv(envYARAPython, "/nonexistent/python")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	one, two := elfText(cti.NewID(), 30), elfText(cti.NewID(), 30)+" http://added.example.com/x "
	a, b := e.sampleCase("a.bin", one), e.sampleCase("b.bin", two)
	var d cti.SampleDiff
	_ = json.Unmarshal(e.call("GET", "/api/cti/samples/compare?a="+a.Samples[0].Hash+"&b="+b.Samples[0].Hash, nil, 200), &d)
	if d.Status != "ok" || !slices.ContainsFunc(d.Changes, func(c cti.SampleChange) bool {
		return c.Group == "string" && c.State == "added" && strings.Contains(c.Name, "added.example.com")
	}) {
		t.Fatalf("%+v", d)
	}
	e.call("GET", "/api/cti/samples/compare?a=x&b=y", nil, 400)
	e.call("GET", "/api/cti/samples/compare?a="+a.Samples[0].Hash+"&b="+cti.Hash([]byte("none")), nil, 404)

	path := "/api/cti/cases/" + a.ID + "/imports"
	report := func(sha string) string {
		return `{"info":{"version":"1"},"target":{"file":{"sha256":"` + sha + `"}},"network":{"domains":[{"domain":"ran.example.com"}]}}`
	}
	fields := map[string]string{"source": cti.SourceSandbox, "completion": "complete"}
	e.call("POST", path, ctiForm("report.json", report(b.Samples[0].Hash), fields), 422)
	e.call("POST", path, ctiForm("report.json", report(a.Samples[0].Hash), fields), 200)
	if v := e.wait(a.ID); !slices.Contains(ctiFacts(v, "sandbox_dns"), "ran.example.com") {
		t.Fatal("the report was not stored")
	}
	var m cti.Metrics
	if _ = json.Unmarshal(e.call("GET", "/api/cti/metrics", nil, 200), &m); m.Cases < 2 || m.Resolved > m.Refs {
		t.Fatalf("%+v", m)
	}
}

// A repetition sees what the first conclusion had, and changes nothing.
func TestCTIRepeatAnalysis(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })
	var mu sync.Mutex
	n, id, errs, seen := 0, "", []string{}, ""
	provider := retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		b, _ := json.Marshal(req)
		seen = string(b)
		runs, err := e.cti.store.Runs(ctx, id, time.Time{})
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, errors.New("no runs")
		}
		var host cti.Run
		for _, r := range runs {
			if r.Source == "shodan" && len(r.Rows) > 0 {
				host = r
			}
		}
		ref := []cti.Ref{{Run: host.ID, Line: host.Rows[0].Line}}
		conclude := func(s string) (llm.Message, string, llm.Usage, error) {
			return ctiToolUse(n, "cti_conclude", map[string]any{"summary": s, "refs": ref})
		}
		switch n {
		case 1:
			return conclude("最初の結論")
		case 4: // the repetition: 2 = end of analysis, 3 = verification
			return ctiToolUse(n, "cti_get_case", map[string]any{})
		case 5:
			for _, x := range []string{"最初の結論", "後から届いた証拠", "人の判断"} {
				if strings.Contains(seen, x) {
					errs = append(errs, "the repetition sees "+x)
				}
			}
			return ctiToolUse(n, "cti_lookup", map[string]any{"source": "shodan", "kind": "ip", "value": ctiTestIP})
		case 6:
			return ctiToolUse(n, "cti_search_local", map[string]any{"query": ctiTestIP})
		case 7:
			if strings.Count(seen, "nothing can be looked up") != 2 {
				errs = append(errs, "a lookup was possible")
			}
			return ctiToolUse(n, "cti_record_finding", map[string]any{"statement": "再分析の仮説", "state": "supported", "confidence": "low", "rationale": "記録", "alternative": "共有ホスト", "support": ref})
		case 8:
			return conclude("2回目の結論")
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("完了")}}, "end_turn", llm.Usage{}, nil
	}}
	e.chatAgent = agent.NewChatAgent(provider, "test", e.m.dir, nil, 200000)
	e.chatAgent.SetNonStreaming(func() bool { return true })
	mu.Lock()
	c := e.create(map[string]any{"question": "再現", "target": ctiTestIP, "sources": []string{"shodan"}, "analyze": true})
	id = c.ID
	mu.Unlock()
	d := e.wait(id)
	if d.Conclusion != "最初の結論" || d.ConcludedAt == nil {
		t.Fatalf("%s %q", d.AgentError, d.Conclusion)
	}
	path := "/api/cti/cases/" + id
	csv := "ip,transport,port,observed_at,result\n8.8.8.8,tcp,9443,2026-12-30T00:00:00Z,responded\n"
	e.call("POST", path+"/imports", ctiForm("後から届いた証拠.csv", csv, map[string]string{"source": cti.Measurement, "scope": "9443", "completion": "complete"}), 200)
	e.call("POST", path+"/findings", map[string]any{"statement": "人の判断", "state": "held", "reviewer": "担当", "rationale": "x"}, 201)
	before, sent := e.wait(id), len(e.sent)
	mu.Lock()
	n = 3
	mu.Unlock()
	e.call("POST", path+"/trial", nil, 200)
	d = e.wait(id)
	mu.Lock()
	defer mu.Unlock()
	if len(errs) > 0 {
		t.Error(errs)
	}
	if len(d.Trials) != 1 || d.Trials[0].Status != "complete" || d.Trials[0].Conclusion != "2回目の結論" || d.Trial != "" || len(d.TrialFindings) != 1 {
		t.Fatalf("%+v %+v n=%d", d.Trials, d.TrialFindings, n)
	}
	if d.Conclusion != before.Conclusion || d.Status != before.Status || d.Round != before.Round || d.Calls != before.Calls || len(d.Findings) != len(before.Findings) || len(e.sent) != sent {
		t.Fatalf("the case changed: %+v", d.Case)
	}
	if md := string(e.call("GET", path+"/report?format=md&lang=ja", nil, 200)); strings.Contains(md, "再分析の仮説") {
		t.Error("the repetition is in the report")
	}
}

func TestCTICapaNeedsIsolation(t *testing.T) {
	t.Setenv("ARTEX_GHIDRA_URL", "")
	t.Setenv(envYARAPython, "/nonexistent/python")
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	d := e.sampleCase("a.bin", elfText(cti.NewID(), 20))
	if x := d.Samples[0]; !strings.Contains(x.Reason, "capa_not_available") || len(ctiFacts(d, "sample_format")) != 1 {
		t.Fatalf("%+v", x)
	}
	if _, err := runCapa(t.Context(), []byte("x")); !errors.Is(err, errCTINoCapa) && !capaReady() {
		t.Fatal(err)
	}
}
