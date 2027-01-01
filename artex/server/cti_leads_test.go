package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/norma/llm"
)

// ctiActors answers as the four roles would. The role comes from the first
// message, as for the real model.
type ctiActors struct {
	mu    sync.Mutex
	turns map[string]int // of each conversation
	seen  map[string]int // conversations of each role
	first map[string]string
	act   func(role string, conversation, turn int, body string) (string, any) // "" ends the turn
}

func (a *ctiActors) provider(e *ctiEnv) {
	n := 0
	p := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		b, _ := json.Marshal(req.Messages)
		body, role := string(b), "analyze"
		for r, m := range map[string]string{"plan": agent.CTIPlanMessage, "work": agent.CTIWorkMessage, "verify": agent.CTIVerifyMessage} {
			if strings.Contains(body, strings.SplitN(m, "。", 2)[0]) {
				role = r
			}
		}
		n++
		turn := 0
		for _, m := range req.Messages {
			if m.Role == llm.RoleAssistant {
				turn++
			}
		}
		if turn == 0 {
			a.seen[role]++
		}
		name, in := a.act(role, a.seen[role], turn, body)
		if name == "" {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("完了")}}, "end_turn", llm.Usage{}, nil
		}
		return ctiToolUse(n, name, in)
	}}
	e.chatAgent = agent.NewChatAgent(p, "test", e.m.dir, nil, 200000)
	e.chatAgent.SetNonStreaming(func() bool { return true })
}

func TestCTIPlannerAndWorkers(t *testing.T) {
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		if strings.HasPrefix(r.URL.Path, "/dns/domain/") {
			return 200, `{"domain":"example.com","data":[{"subdomain":"www","type":"A","value":"8.8.8.8","last_seen":"2026-12-30T00:00:00"}]}`
		}
		return 200, strings.Replace(ctiHost, "seen.example.com", "lead.example.net", 1)
	})
	id := ""
	ref := func() []cti.Ref {
		runs, err := e.cti.store.Runs(context.Background(), id, time.Time{})
		if err != nil {
			t.Error(err)
		}
		for _, r := range runs {
			if r.Query == ctiTestIP && len(r.Rows) > 0 {
				return []cti.Ref{{Run: r.ID, Line: r.Rows[0].Line}}
			}
		}
		return nil
	}
	a := &ctiActors{seen: map[string]int{}}
	refused, answers := map[string]bool{}, ""
	a.act = func(role string, conversation, turn int, body string) (string, any) {
		for _, x := range []string{"plan", "work"} {
			if role == x && strings.Contains(body, "this role does not use this tool") {
				refused[x] = true
			}
		}
		lead := map[string]any{"question": "8.8.8.8は対象の専用サーバーか", "why": "共有なら関連の根拠が弱まる", "values": []string{"8.8.8.8"}, "basis": []cti.Ref{}, "from": []string{}}
		switch role {
		case "plan":
			switch {
			case turn == 0:
				return "cti_get_case", map[string]any{}
			case turn == 1 && conversation == 1: // a planner cannot look up or conclude
				return "cti_lookup", map[string]any{"source": "shodan", "kind": "domain", "value": "lead.example.net"}
			case turn == 1:
				answers = body
				return "cti_plan_leads", map[string]any{"leads": []any{}}
			case turn == 2 && conversation == 1:
				second := map[string]any{"question": "lead.example.netは何か", "why": "役割の判断に使う", "values": []string{"lead.example.net"}, "basis": []cti.Ref{}, "from": []string{}}
				return "cti_plan_leads", map[string]any{"leads": []any{lead, second}}
			case turn == 3 && conversation == 1: // one plan per loop
				return "cti_plan_leads", map[string]any{"leads": []any{lead}}
			}
		case "work":
			switch turn {
			case 0:
				return "cti_get_case", map[string]any{}
			case 1:
				return "cti_conclude", map[string]any{"summary": "作業役の結論", "refs": ref()}
			case 2: // both ask the same: only one may be sent
				return "cti_lookup", map[string]any{"source": "shodan", "kind": "domain", "value": "lead.example.net"}
			case 3:
				if strings.Contains(body, "何か") && regexp.MustCompile(`your_lead\W+[^}]*lead\.example\.netは何か`).MatchString(body) {
					return "cti_close_lead", map[string]any{"status": "unanswered", "answer": "名前の用途を示す記録がない", "refs": []cti.Ref{}}
				}
				return "cti_close_lead", map[string]any{"status": "answered", "answer": "443番の応答だけでは専用とは言えない", "refs": ref()}
			}
		case "analyze":
			if turn == 0 {
				return "cti_get_case", map[string]any{}
			} else if turn == 1 {
				return "cti_conclude", map[string]any{"summary": "確認事項を踏まえた結論", "refs": ref()}
			}
		}
		return "", nil
	}
	a.provider(e)
	a.mu.Lock()
	c := e.create(map[string]any{"question": "繰り返し", "target": "example.com", "sources": []string{"shodan"}, "analyze": true, "budget": cti.Budget{Minutes: 30, Calls: 20, Depth: 3, Turns: 10, Loops: 3}})
	id = c.ID
	a.mu.Unlock()
	d := e.wait(c.ID)
	if d.Status != cti.StatusComplete || d.Conclusion != "確認事項を踏まえた結論" {
		t.Fatalf("%s %s %q %q", d.Status, d.Reason, d.AgentError, d.Conclusion)
	}
	if a.seen["plan"] != 2 || a.seen["work"] != 2 || a.seen["analyze"] != 1 || !refused["plan"] || !refused["work"] {
		t.Fatalf("conversations %v refused %v", a.seen, refused)
	}
	leads := d.LeadsOf(0)
	status := []string{}
	for _, l := range leads {
		status = append(status, l.Status)
	}
	slices.Sort(status)
	if !slices.Equal(status, []string{"answered", "unanswered"}) || leads[0].Closed == nil || !strings.Contains(answers, "専用とは言えない") {
		t.Fatalf("%+v", leads)
	}
	n := 0
	for _, s := range e.sent {
		if strings.HasSuffix(s, "/dns/domain/lead.example.net") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the value of a lead was sent %d times: %v", n, e.sent)
	}
	if md := string(e.call("GET", "/api/cti/cases/"+c.ID+"/report?format=md&lang=ja", nil, 200)); !strings.Contains(md, "## 追跡調査") || !strings.Contains(md, "専用とは言えない") {
		t.Fatalf("report:\n%s", md)
	}

	// The next round asks anew, and a repetition of the analysis sees no answer.
	e.call("PATCH", "/api/cti/cases/"+c.ID, map[string]any{"loops": 6}, 400)
	e.call("PATCH", "/api/cti/cases/"+c.ID, map[string]any{"loops": 0}, 200)
	e.call("POST", "/api/cti/cases/"+c.ID+"/action", map[string]any{"action": "rerun"}, 200)
	if d = e.wait(c.ID); d.Round != 2 || len(d.LeadsOf(0)) != 0 || len(d.Leads) != 2 || a.seen["plan"] != 2 {
		t.Fatalf("round=%d leads=%d plans=%d", d.Round, len(d.Leads), a.seen["plan"])
	}
}

// A model that never uses the tools must not keep a case from its analysis.
func TestCTIPlannerThatDoesNothing(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })
	id := ""
	a := &ctiActors{seen: map[string]int{}}
	a.act = func(role string, conversation, turn int, _ string) (string, any) {
		switch {
		case role == "plan" && conversation == 1 && turn == 0:
			return "cti_plan_leads", map[string]any{"leads": []any{map[string]any{"question": "q", "why": "w", "values": []string{}, "basis": []cti.Ref{}, "from": []string{}}}}
		case role == "analyze" && turn == 0:
			runs, _ := e.cti.store.Runs(context.Background(), id, time.Time{})
			return "cti_conclude", map[string]any{"summary": "結論", "refs": []cti.Ref{{Run: runs[0].ID, Line: runs[0].Rows[0].Line}}}
		}
		return "", nil
	}
	a.provider(e)
	a.mu.Lock()
	c := e.create(map[string]any{"question": "無反応", "target": ctiTestIP, "sources": []string{"shodan"}, "analyze": true, "budget": cti.Budget{Minutes: 30, Calls: 20, Depth: 1, Turns: 10, Loops: 5}})
	id = c.ID
	a.mu.Unlock()
	d := e.wait(c.ID)
	if d.Status != cti.StatusComplete || a.seen["plan"] != 1 || a.seen["work"] != 1 || len(d.Leads) != 1 || d.Leads[0].Status != cti.LeadUnanswered {
		t.Fatalf("%s %s %v %+v", d.Status, d.Reason, a.seen, d.Leads)
	}
}

// A person asks, corrects and rejects while the agents work.
func TestCTIPersonAsks(t *testing.T) {
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		if strings.HasPrefix(r.URL.Path, "/dns/domain/") {
			return 200, `{"domain":"x","data":[{"subdomain":"www","type":"A","value":"8.8.4.4","last_seen":"2026-12-30T00:00:00"}]}`
		}
		return 200, ctiHost
	})
	id, ctx := "", context.Background()
	refOf := func(query string) []cti.Ref {
		runs, err := e.cti.store.Runs(ctx, id, time.Time{})
		if err != nil {
			t.Error(err)
		}
		for _, r := range runs {
			if r.Query == query && len(r.Rows)+len(r.Facts) > 0 {
				if len(r.Rows) > 0 {
					return []cti.Ref{{Run: r.ID, Line: r.Rows[0].Line}}
				}
				return []cti.Ref{{Run: r.ID, Line: r.Facts[0].Line}}
			}
		}
		return nil
	}
	leads := func() []cti.Lead {
		c, err := e.cti.store.Case(ctx, id)
		if err != nil {
			t.Error(err)
		}
		return c.Leads
	}
	find := func(question string) cti.Lead {
		for _, l := range leads() {
			if l.Question == question {
				return l
			}
		}
		return cti.Lead{}
	}
	a := &ctiActors{seen: map[string]int{}}
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	scope, plans := "", []string{}
	a.act = func(role string, conversation, turn int, body string) (string, any) {
		mine := func(q string) bool { return regexp.MustCompile(`your_lead\W+[^}]*` + q).MatchString(body) }
		switch role {
		case "plan":
			if turn == 0 {
				return "cti_get_case", map[string]any{}
			}
			if turn == 1 {
				plans = append(plans, body)
				switch len(plans) {
				case 1:
					return "cti_plan_leads", map[string]any{"leads": []any{map[string]any{"question": "計画役の問い", "why": "w", "values": []string{}, "basis": []cti.Ref{}, "from": []string{}}}}
				case 3: // the evidence of the person's question raises this one
					return "cti_plan_leads", map[string]any{"leads": []any{map[string]any{"question": "次の問い", "why": "w", "values": []string{}, "from": []string{}, "basis": refOf("person.example.net")}}}
				}
				return "cti_plan_leads", map[string]any{"leads": []any{}}
			}
		case "work":
			switch {
			case turn == 0:
				return "cti_get_case", map[string]any{}
			case mine("計画役の問い"):
				once.Do(func() { close(reached); a.mu.Unlock(); <-release; a.mu.Lock() })
				return "", nil
			case mine("人の問い") && turn == 1: // in no evidence, but a person named it
				return "cti_lookup", map[string]any{"source": "shodan", "kind": "domain", "value": "person.example.net"}
			case mine("人の問い") && turn == 2:
				return "cti_lookup", map[string]any{"source": "shodan", "kind": "domain", "value": "never-seen.example.net"}
			case mine("人の問い"):
				scope = body
				return "cti_close_lead", map[string]any{"status": "answered", "answer": "人の問いへの答え", "refs": refOf("person.example.net")}
			case turn == 1:
				return "cti_close_lead", map[string]any{"status": "answered", "answer": "次の答え", "refs": refOf("person.example.net")}
			}
		case "analyze":
			if turn == 0 {
				return "cti_conclude", map[string]any{"summary": "結論", "refs": refOf("person.example.net")}
			}
		}
		return "", nil
	}
	a.provider(e)
	a.mu.Lock()
	c := e.create(map[string]any{"question": "人の介入", "target": ctiTestIP, "sources": []string{"shodan"}, "analyze": true, "budget": cti.Budget{Minutes: 30, Calls: 20, Depth: 1, Turns: 10, Loops: 3}})
	id = c.ID
	a.mu.Unlock()
	path := "/api/cti/cases/" + c.ID + "/leads"
	select {
	case <-reached:
	case <-time.After(30 * time.Second):
		t.Fatal("no worker")
	}
	// While a worker is busy: ask, correct the question, take one back, reject the one in work.
	e.call("POST", path, map[string]any{"question": " "}, 400)
	e.call("POST", path, map[string]any{"question": "q", "values": []string{"値ではない"}}, 400)
	e.call("POST", path, map[string]any{"question": "q", "replaces": "missing"}, 404)
	e.call("POST", path, map[string]any{"question": "取り消す問い"}, 201)
	e.call("PATCH", path+"/"+find("取り消す問い").ID, map[string]any{"reject": true}, 200)
	e.call("POST", path, map[string]any{"question": "下書き"}, 201)
	e.call("PATCH", path+"/"+find("下書き").ID, map[string]any{"question": "人の問い", "values": []string{"hxxps://person[.]example[.]net/a"}}, 200)
	working := find("計画役の問い").ID
	e.call("PATCH", path+"/"+working, map[string]any{"question": "x"}, 409)
	e.call("PATCH", path+"/"+working, map[string]any{"reject": true}, 400) // needs a reason
	e.call("PATCH", path+"/"+working, map[string]any{"reject": true, "note": "目的と関係がない"}, 200)
	e.call("PATCH", path+"/"+working, map[string]any{"reject": true, "note": "再度"}, 409)
	close(release)

	d := e.wait(c.ID)
	if d.Status != cti.StatusComplete || d.Conclusion != "結論" {
		t.Fatalf("%s %s %q", d.Status, d.Reason, d.AgentError)
	}
	got := map[string]cti.Lead{}
	for _, l := range d.Leads {
		got[l.Question] = l
	}
	person, next := got["人の問い"], got["次の問い"]
	if len(d.Leads) != 3 || got["計画役の問い"].Status != cti.LeadRejected || person.Status != cti.LeadAnswered || person.Author != cti.LeadPerson || person.Loop != 2 || len(person.Runs) != 1 {
		t.Fatalf("%+v", d.Leads)
	}
	if next.Loop != 3 || !slices.Equal(next.From, []string{person.ID}) {
		t.Fatalf("the next question does not know where it came from: %+v", next)
	}
	if !strings.Contains(scope, "only the target and values already present") {
		t.Fatal("a value that nobody named was looked up")
	}
	if len(plans) != 3 || !strings.Contains(plans[1], "目的と関係がない") {
		t.Fatalf("%d plans; the planner must see why a question was rejected", len(plans))
	}
	md := string(e.call("GET", "/api/cti/cases/"+c.ID+"/report?format=md&lang=ja", nil, 200))
	for _, want := range []string{"Q1: 計画役の問い — 却下", "理由: 目的と関係がない", "Q2: 人の問い (人が追加)", "元の確認事項: Q2"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}

	// On a finished case a question waits for the next round, which works on it
	// even without a planner. A rejected answer is kept apart.
	e.call("PATCH", path+"/"+person.ID, map[string]any{"reject": true, "note": "根拠が足りない"}, 200)
	e.call("POST", path, map[string]any{"question": "人の問い 2", "values": []string{"person.example.net"}, "replaces": person.ID}, 201)
	e.call("PATCH", "/api/cti/cases/"+c.ID, map[string]any{"loops": 0}, 200)
	if l := find("人の問い 2"); l.Status != cti.LeadWaiting || !slices.Equal(l.From, []string{person.ID}) {
		t.Fatalf("%+v", l)
	}
	e.call("POST", "/api/cti/cases/"+c.ID+"/action", map[string]any{"action": "rerun"}, 200)
	if d = e.wait(c.ID); len(d.LeadsOf(0)) != 1 || d.LeadsOf(0)[0].Status != cti.LeadAnswered || len(plans) != 3 {
		t.Fatalf("%d plans, %+v", len(plans), d.LeadsOf(0))
	}
}
