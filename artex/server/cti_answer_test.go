package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cti"
	actool "github.com/Autumn-27/norma/tool"
)

// A long case once lost the question of each worker behind Norma's cut.
func TestCTILongCase(t *testing.T) {
	if n := actool.MaxOutput(nil); ctiAnswerMax+1000 > n {
		t.Fatalf("Norma cuts at %d", n)
	}
	e := newCTIServer(t, func(*http.Request) (int, string) { return 200, ctiHost })
	ctx, st := context.Background(), e.cti.store
	c := e.create(map[string]any{"question": "長い案件", "target": ctiTestIP, "sources": []string{"shodan"}})
	e.wait(c.ID)
	const runs, facts = 120, 150
	last := cti.Run{}
	for i := range runs {
		raw := fmt.Appendf(nil, "%s %d", c.ID, i)
		r := cti.Run{ID: cti.NewID(), Source: "shodan", Query: fmt.Sprintf("%d.%s.example.net", i, strings.Repeat("a", 60)), Status: "complete", Round: 1, Hash: cti.Hash(raw), Collected: time.Now().UTC(), Created: time.Now().UTC()}
		if i == runs-1 {
			for n := range facts {
				r.Facts = append(r.Facts, cti.Fact{Line: n + 1, Kind: "domain", Value: fmt.Sprintf("v%d.example.net", n), Relation: "dns", Detail: strings.Repeat("<詳細>", 60)})
			}
		}
		if added, _, err := st.AddRun(ctx, c.ID, r, raw); err != nil || !added {
			t.Fatal(added, err)
		}
		last = r
	}
	ref := []cti.Ref{{Run: last.ID, Line: 1}}
	_, err := st.AddFinding(ctx, c.ID, cti.Finding{Statement: "誤った引用", State: "held", Author: "agent", Support: append(ref, cti.Ref{Run: last.ID, Line: 999})})
	if !errors.Is(err, cti.ErrInvalid) || !strings.Contains(ctiToolError(err), "no line 999 in run \""+last.ID) {
		t.Fatalf("the wrong quote is not named: %v", err)
	}
	for i := range 12 {
		if _, err := st.AddFinding(ctx, c.ID, cti.Finding{Statement: fmt.Sprintf("仮説%d", i), State: "supported", Author: "agent", Rationale: strings.Repeat("理由", 400), Alternative: "別の説明", Support: ref}); err != nil {
			t.Fatal(err)
		}
	}
	mine := ""
	if _, err := st.Update(ctx, c.ID, "", "", func(c *cti.Case) error {
		for i := range 9 {
			l := cti.Lead{ID: cti.NewID(), Round: c.Round, Loop: 1 + i/3, Question: fmt.Sprintf("問い%d", i), Why: "w", Status: cti.LeadAnswered, Answer: strings.Repeat("答え", 300), Refs: ref}
			c.Leads, mine = append(c.Leads, l), l.ID
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	read := func(s ctiSession, in string) map[string]json.RawMessage {
		t.Helper()
		v, err := s.overview(ctx, json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		out := map[string]json.RawMessage{}
		if json.Unmarshal(b, &out) != nil || len(b) > ctiAnswerMax {
			t.Fatalf("%s %s: %d bytes", s.phase, in, len(b))
		}
		return out
	}
	list := func(raw json.RawMessage) (out []json.RawMessage) {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, phase := range []string{"plan", "work", "analyze", "verify"} {
		s := ctiSession{r: e.cti, id: c.ID, phase: phase}
		if phase == "work" {
			s.lead = mine
		}
		all := read(s, `{}`)
		if phase == "work" && !strings.Contains(string(all["your_lead"]), "問い8") {
			t.Fatalf("the worker does not see its question: %s", all["your_lead"])
		}
		var more []struct {
			Part               string
			Shown, Total, Next int
		}
		if json.Unmarshal(all["more"], &more) != nil || len(more) == 0 {
			t.Fatalf("%s: %s", phase, all["more"])
		}
		cut := map[string]bool{}
		for _, m := range more {
			cut[m.Part] = true
			got := list(all[m.Part])
			for len(got) < m.Total {
				page := read(s, fmt.Sprintf(`{"part":%q,"offset":%d}`, m.Part, len(got)))
				items := list(page["items"])
				if len(items) == 0 {
					t.Fatalf("%s %s stops at %d of %d", phase, m.Part, len(got), m.Total)
				}
				got = append(got, items...)
			}
			if m.Part == "runs" && (len(got) <= runs || !strings.Contains(string(got[len(got)-1]), last.ID)) {
				t.Fatalf("%s: %d runs", phase, len(got))
			}
		}
		if !cut["runs"] {
			t.Fatalf("%s: nothing was left out of runs", phase)
		}
	}
	if _, err := (ctiSession{r: e.cti, id: c.ID, phase: "work", lead: cti.NewID()}).overview(ctx, nil); err == nil {
		t.Fatal("a worker without a question got a case")
	}
	n := 0
	for n < facts {
		v, err := (ctiSession{r: e.cti, id: c.ID, phase: "analyze"}).evidence(ctx, fmt.Appendf(nil, `{"run":%q,"offset":%d,"limit":300}`, last.ID, n))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		next := v.(map[string]any)["next_offset"].(int)
		if len(b) > ctiAnswerMax || next <= n {
			t.Fatalf("%d bytes, %d after %d", len(b), next, n)
		}
		n = next
	}
}

func TestCTIAnswerParts(t *testing.T) {
	if b := ctiItem(map[string]string{"v": strings.Repeat("<", 50000)}); len(b) > ctiItemMax || !strings.Contains(string(b), "cut_json") {
		t.Fatalf("%d bytes", len(b))
	}
	text := strings.Repeat("手順\n", 3001)
	if got := ctiPieces(text); strings.Join(got, "") != text || len(got) != 10 {
		t.Fatalf("%d pieces", len(got))
	}
	code := ctiCode(map[string]any{"note": "n"}, strings.Repeat("if (a<b) {\n", 4000))
	if b, _ := json.Marshal(code); len(b) > ctiAnswerMax || code["cut"] != true {
		t.Fatalf("%d bytes, cut=%v", len(b), code["cut"])
	}
	if code = ctiCode(map[string]any{}, "return 1;"); code["cut"] != false || code["code"] != "return 1;" {
		t.Fatal(code)
	}
}

// The model is shown the saved definition, so an upgrade must reach it.
func TestCTIToolUpgrade(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 503, "" })
	if _, err := e.m.pg.Exec(`UPDATE tools SET schema='{}',enabled=false WHERE key='cti_plan_leads'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key='cti_plan_leads'`) })
	if err := e.m.pg.SetSetting("cti_tools_version", "older"); err != nil {
		t.Fatal(err)
	}
	if err := e.seedCTIAgent(); err != nil {
		t.Fatal(err)
	}
	var schema string
	var enabled bool
	if err := e.m.pg.QueryRow(`SELECT schema::text,enabled FROM tools WHERE key='cti_plan_leads'`).Scan(&schema, &enabled); err != nil || !strings.Contains(schema, `"basis"`) || enabled {
		t.Fatal(schema, enabled, err)
	}
}
