package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/cti"
)

func TestCTIAssets(t *testing.T) {
	e := newCTIServer(t, func(r *http.Request) (int, string) {
		switch {
		case r.URL.Host == "check.torproject.org":
			return 200, "8.8.8.8\n9.9.9.9\n"
		case strings.HasSuffix(r.URL.Path, "drop_v4.json"):
			return 200, `{"cidr":"1.1.1.0/24","sblid":"SBL1","rir":"arin"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}`
		case strings.HasSuffix(r.URL.Path, "drop_v6.json"):
			return 200, `{"cidr":"2001:678:254::/48","sblid":"SBL2","rir":"ripencc"}` + "\n" + `{"type":"metadata","timestamp":1798378004,"copyright":"(c) S"}`
		case r.URL.Host == "internetdb.shodan.io":
			return 200, `{"ip":"8.8.8.8","ports":[22],"hostnames":["vpn.asset-test.example","asset-test.example.evil.example"],"cpes":[],"tags":[],"vulns":[]}`
		}
		return 503, ""
	})
	resetFeeds(t, e)
	clean := func() {
		_, _ = e.m.pg.Exec(`DELETE FROM assets WHERE domain LIKE '%asset-test.example' OR ip IN ('8.8.8.8','1.1.1.1','8.8.4.4'); DELETE FROM companies WHERE nkey='cti-asset-test'; DELETE FROM cti.asset_hits`)
	}
	clean()
	t.Cleanup(clean)
	in := map[string]any{"question": "資産", "target": ctiTestIP, "sources": []string{"internetdb"}, "budget": map[string]int{"minutes": 5, "calls": 10, "depth": 1, "turns": 5}}
	assets := func(d cti.Detail) (out []string) {
		for _, r := range d.Runs {
			if r.Source != cti.SourceAssets {
				continue
			}
			if !r.Private {
				t.Error("the comparison with the assets is not private")
			}
			for _, f := range r.Facts {
				out = append(out, f.Relation+" "+f.Value)
			}
		}
		slices.Sort(out)
		return out
	}

	var company int64
	if err := e.m.pg.QueryRow(`INSERT INTO companies(name,nkey) VALUES('試験会社','cti-asset-test') RETURNING id`).Scan(&company); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.pg.Exec(`INSERT INTO assets(type,domain,ip,company_id) VALUES('root_domain','asset-test.example',NULL,$1),('subdomain','www.asset-test.example','8.8.8.8',$1),('ip',NULL,'1.1.1.1',$1),('ip',NULL,'8.8.4.4',$1)`, company); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.pg.Exec(`INSERT INTO company_scope(company_id,kind,net,raw) VALUES($1,'cidr','9.9.9.0/24','9.9.9.0/24')`, company); err != nil {
		t.Fatal(err)
	}
	var before int
	count := `SELECT count(*) FROM assets`
	if err := e.m.pg.QueryRow(count).Scan(&before); err != nil {
		t.Fatal(err)
	}
	d := e.wait(e.create(in).ID)
	// A name that only contains the registered one is no match.
	if got := assets(d); !slices.Equal(got, []string{"asset_below vpn.asset-test.example", "asset_resolves 8.8.8.8"}) {
		t.Fatalf("%q", got)
	}
	md := string(e.call("GET", "/api/cti/cases/"+d.ID+"/report?format=md&lang=ja&shared=1", nil, 200))
	if strings.Contains(md, "asset-test.example") || strings.Contains(md, "試験会社") {
		t.Fatal("the shared report names an asset")
	}
	if v := e.search("vpn.asset-test.example"); len(v.Cases) == 0 || v.Cases[0].Total != 1 {
		t.Fatalf("the comparison counts as evidence: %+v", v.Cases)
	}

	e.cti.updateFeeds(e.ctx)
	var v struct {
		Registered int
		Hits       []cti.AssetHit
		Cases      []cti.AssetCase
	}
	if err := json.Unmarshal(e.call("GET", "/api/cti/assets", nil, 200), &v); err != nil {
		t.Fatal(err)
	}
	hits := []string{}
	for _, h := range v.Hits {
		hits = append(hits, h.Match+" "+h.Asset+" "+h.Value)
	}
	slices.Sort(hits)
	if v.Registered < 5 || !slices.Equal(hits, []string{"listed 1.1.1.1 1.1.1.0/24", "range 9.9.9.0/24 9.9.9.9", "resolves www.asset-test.example 8.8.8.8"}) {
		t.Fatalf("%d %q", v.Registered, hits)
	}
	if !slices.ContainsFunc(v.Cases, func(c cti.AssetCase) bool { return c.Case == d.ID && c.Relation == "asset_below" }) {
		t.Fatalf("%+v", v.Cases)
	}
	fresh, err := e.cti.store.NewAssetHits(t.Context(), v.Hits)
	if err != nil || len(fresh) != 3 {
		t.Fatalf("%v %d", err, len(fresh))
	}
	if m := ctiAssetNews(fresh, "https://a.example"); strings.Contains(m.Items[0].Summary, "asset-test") || !strings.Contains(m.Items[0].Summary, "3件") {
		t.Fatalf("%+v", m)
	}
	if fresh, err = e.cti.store.NewAssetHits(t.Context(), v.Hits); err != nil || len(fresh) != 0 {
		t.Fatalf("known hits are news again: %v %d", err, len(fresh))
	}
	e.cti.watchAssets(t.Context(), time.Now().Add(2*time.Hour))
	var after int
	if err := e.m.pg.QueryRow(count).Scan(&after); err != nil || after != before {
		t.Fatalf("a case changed the asset graph: %d -> %d", before, after)
	}
}
