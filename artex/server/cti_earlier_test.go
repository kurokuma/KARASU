package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cti"
	"github.com/glaslos/tlsh"
)

// What a model learns from other cases stops where their evidence is private.
func TestCTIEarlierCases(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	ctx, st, mark := context.Background(), e.cti.store, cti.NewID()[:8]
	n := 0
	add := func(id string, private bool, source string, facts ...cti.Fact) cti.Run {
		t.Helper()
		n++
		raw := fmt.Appendf(nil, "%s %d", mark, n)
		for i := range facts {
			facts[i].Line = i + 1
			if facts[i].Relation == "" {
				facts[i].Relation = "dns"
			}
		}
		r := cti.Run{ID: cti.NewID(), Source: source, Query: mark, Status: "complete", Round: 1, Private: private, Hash: cti.Hash(raw), Collected: time.Now().UTC(), Created: time.Now().UTC(), Facts: facts}
		if added, _, err := st.AddRun(ctx, id, r, raw); err != nil || !added {
			t.Fatal(added, err)
		}
		return r
	}
	name := func(s string) cti.Fact { return cti.Fact{Kind: "domain", Value: s + "." + mark + ".example.net"} }
	open := func(question string, share bool) string {
		c := e.create(map[string]any{"question": question, "target": question + "." + mark + ".example.org", "sources": []string{"shodan"}, "analyze": false, "share_private": share})
		e.wait(c.ID)
		return c.ID
	}
	conclude := func(id string, r cti.Run) {
		t.Helper()
		if err := st.Conclude(ctx, id, "結論 "+id, []cti.Ref{{Run: r.ID, Line: 1}}); err != nil {
			t.Fatal(err)
		}
	}

	me := open("mine", false)
	ns := name("ns")
	ns.Relation = "nameserver"
	mine := add(me, false, "shodan", name("rare"), name("common"), ns)
	add(me, true, "import", name("my-secret"))
	add(me, false, "local_feeds", name("feed"))

	plain := open("plain", false)
	conclude(plain, add(plain, false, "shodan", name("rare"), name("common"), name("my-secret"), name("feed"), ns))
	hidden := open("hidden", false) // the same name, but from a file that stays private
	conclude(hidden, add(hidden, true, "import", name("rare")))
	mixed := open("mixed", false) // public overlap next to private evidence
	add(mixed, true, "import", name("rare"))
	conclude(mixed, add(mixed, false, "shodan", name("common")))
	shared := open("shared", true)
	conclude(shared, add(shared, true, "import", name("common")))
	apart := open("apart", false)
	conclude(apart, add(apart, false, "shodan", name("common")))
	if _, err := st.AddReview(ctx, apart, cti.Review{Other: me, Decision: "unlink", Reviewer: "担当者", Reason: "共有ホスト"}); err != nil {
		t.Fatal(err)
	}

	list, err := st.EarlierCases(ctx, me)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(list)
	if len(list) != 4 || list[0].ID != plain || list[3].ID != apart || strings.Contains(string(b), "my-secret") || strings.Contains(string(b), "feed.") || strings.Contains(string(b), "ns.") || strings.Contains(string(b), hidden) || strings.Contains(string(b), "結論") {
		t.Fatalf("%s", b)
	}
	first := list[0]
	if first.Total != 2 || first.Shared[0].Value != "rare."+mark+".example.net" || first.Shared[0].Cases != 2 || first.Shared[1].Cases != 5 || first.Shared[0].Ref == nil || *first.Shared[0].Ref != (cti.Ref{Run: mine.ID, Line: 1}) {
		t.Fatalf("%+v", first)
	}
	if list[3].Decision != "unlink" {
		t.Error("the decision of a person is missing")
	}

	// The same target counts although no evidence names it.
	again := e.create(map[string]any{"question": "again", "target": "plain." + mark + ".example.org", "sources": []string{"shodan"}, "analyze": false})
	e.wait(again.ID)
	if list, err = st.EarlierCases(ctx, again.ID); err != nil || len(list) != 1 || list[0].ID != plain || !list[0].Shared[0].Target || list[0].Shared[0].Ref != nil {
		t.Fatalf("%+v %v", list, err)
	}

	for _, phase := range []string{"plan", "work", "analyze", "verify"} {
		v, err := (ctiSession{r: e.cti, id: me, phase: phase}).overview(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(v); !strings.Contains(string(b), plain) || !strings.Contains(string(b), `"related_cases":[{`) {
			t.Errorf("%s: %s", phase, b)
		}
	}
	if v, err := (ctiSession{r: e.cti, id: me, phase: "analyze", trial: &cti.Trial{}}).overview(ctx, nil); err != nil {
		t.Fatal(err)
	} else if b, _ := json.Marshal(v); strings.Contains(string(b), plain) {
		t.Error("a repetition sees other cases")
	}
	page, err := (ctiSession{r: e.cti, id: me, phase: "plan"}).overview(ctx, json.RawMessage(`{"part":"related_cases","offset":1}`))
	if err != nil || len(page.(map[string]any)["items"].([]json.RawMessage)) != 3 {
		t.Fatal(page, err)
	}
	// What the value refers to can be quoted as the origin of a question.
	if _, err := st.Update(ctx, me, "", "", func(c *cti.Case) error { c.Status = cti.StatusRunning; return nil }); err != nil {
		t.Fatal(err)
	}
	_, err = st.Plan(ctx, me, 1, []cti.Lead{{Question: "偶然の一致か", Why: "関係の判断に使う", Basis: []cti.Ref{*first.Shared[0].Ref}}})
	if _, e := st.Update(ctx, me, "", "", func(c *cti.Case) error { c.Status = cti.StatusComplete; return nil }); err != nil || e != nil {
		t.Fatal(err, e)
	}
}

func TestCTIEarlierFiles(t *testing.T) {
	e := newCTIServer(t, func(*http.Request) (int, string) { return 404, `{}` })
	ctx, st := context.Background(), e.cti.store
	ids := []string{}
	h, err := tlsh.HashBytes([]byte(strings.Repeat("The quick brown fox jumps over the lazy dog. 0123456789 "+cti.NewID(), 40)))
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.ToUpper(h.String())
	last := "1"
	if strings.HasSuffix(digest, last) {
		last = "2"
	}
	digests := []string{"T1" + digest, "T1" + digest[:len(digest)-1] + last}
	for _, d := range digests {
		c := e.create(map[string]any{"question": "file", "target": cti.NewID()[:8] + ".example.org", "sources": []string{"shodan"}, "analyze": false})
		e.wait(c.ID)
		ids = append(ids, c.ID)
		body := []byte(c.ID)
		r := cti.Run{ID: cti.NewID(), Source: "shodan", Query: c.ID, Status: "complete", Round: 1, Hash: cti.Hash(body), Collected: time.Now().UTC(), Created: time.Now().UTC(), Facts: []cti.Fact{{Line: 1, Kind: cti.KindTLSH, Value: d, Relation: "file"}}}
		if _, _, err := st.AddRun(ctx, c.ID, r, body); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.EarlierCases(ctx, ids[0])
	i := slices.IndexFunc(list, func(x cti.Earlier) bool { return x.ID == ids[1] })
	if err != nil || i < 0 || list[i].Shared[0].Distance == 0 || list[i].Shared[0].Ref == nil {
		t.Fatalf("%v %v %+v", err, digests, list)
	}
}
