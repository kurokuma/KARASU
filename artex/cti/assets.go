package cti

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// SourceAssets is the comparison with ARTEX's asset graph. It only reads the
// graph: an address of an attacker must never become a target of a test.
const SourceAssets = "local_assets"

// LocalSource reports whether a run compares values that other runs brought.
func LocalSource(s string) bool { return s == SourceFeeds || s == SourceAssets }

type AssetMatch struct {
	// exact: the asset itself. below: a name under a registered domain. range:
	// inside a registered network. resolves: a registered name points there,
	// which many customers of one host can share.
	Match   string `json:"match"`
	For     string `json:"for"`
	Type    string `json:"type"` // of the asset, or "scope"
	Asset   string `json:"asset"`
	Company string `json:"company,omitempty"`
	Total   int    `json:"total"`
}

const ownAssets = `own AS MATERIALIZED (
 SELECT a.type,lower(a.domain) AS name,CASE WHEN a.type='subdomain' THEN NULL ELSE a.ip END AS ip,CASE WHEN a.type='subdomain' THEN a.ip END AS points,
  coalesce(CASE WHEN a.type='service' THEN a.url END,a.domain,a.ip)||CASE WHEN a.type='service' AND a.url IS NULL THEN ':'||a.port ELSE '' END AS shown,coalesce(c.name,'') AS company
 FROM assets a LEFT JOIN companies c ON c.id=a.company_id WHERE a.type IN ('root_domain','subdomain','ip','service')),
 roots AS MATERIALIZED (SELECT DISTINCT ON (name) * FROM (
  SELECT 'root_domain' AS type,name,company FROM own WHERE type='root_domain'
  UNION ALL SELECT 'scope',lower(s.domain),c.name FROM company_scope s JOIN companies c ON c.id=s.company_id WHERE s.kind='domain') x WHERE name<>'' ORDER BY name,type),
 nets AS MATERIALIZED (SELECT s.net,c.name AS company FROM company_scope s JOIN companies c ON c.id=s.company_id WHERE s.net IS NOT NULL)`

// matchAssets compares values with the registered assets.
func matchAssets(ctx context.Context, q querier, values []probe) ([]AssetMatch, error) {
	if len(values) == 0 {
		return []AssetMatch{}, nil
	}
	return collect(ctx, q, func(rows *sql.Rows, m *AssetMatch) error {
		return rows.Scan(&m.Match, &m.For, &m.Type, &m.Asset, &m.Company, &m.Total)
	}, `WITH v AS MATERIALIZED (SELECT DISTINCT value,host,ip FROM jsonb_to_recordset($1::jsonb) AS x(kind text,value text,host text,ip inet) WHERE host<>''),
 `+ownAssets+`,
 m AS (
 SELECT 'exact' AS match,v.value AS probe,o.type,o.shown,o.company FROM v JOIN own o ON o.name=v.host
 UNION SELECT 'exact',v.value,o.type,o.shown,o.company FROM v JOIN own o ON o.ip=v.host
 UNION SELECT 'resolves',v.value,o.type,o.shown,o.company FROM v JOIN own o ON o.points=v.host
 UNION SELECT CASE WHEN v.host=r.name THEN 'exact' ELSE 'below' END,v.value,r.type,r.name,r.company FROM v JOIN roots r ON v.ip IS NULL AND right('.'||v.host,length(r.name)+1)='.'||r.name
 UNION SELECT 'range',v.value,'scope',n.net::text,n.company FROM v JOIN nets n ON n.net>>=v.ip),
 n AS (SELECT m.*,row_number() OVER w AS n,count(*) OVER (PARTITION BY match,probe) AS total FROM m
 WINDOW w AS (PARTITION BY match,probe ORDER BY array_position(ARRAY['root_domain','ip','subdomain','service','scope'],type),shown))
SELECT match,probe,type,shown,company,total FROM n WHERE n<=$2 ORDER BY probe,match,n LIMIT 5000`, toJSON(values), sameWay)
}

// CountAssets is how much there is to compare with.
func (s Store) CountAssets(ctx context.Context) (n int, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM assets WHERE type IN ('root_domain','subdomain','ip','service'))+(SELECT count(*) FROM company_scope WHERE kind IN ('domain','ip','cidr'))`).Scan(&n)
	return n, err
}

var assetNotes = map[string]string{"asset_match": "登録済み資産と一致", "asset_below": "登録済みドメインの配下", "asset_range": "登録済みのIP範囲に含まれる",
	"asset_resolves": "登録済みサブドメインの解決先。共有ホスティングやCDNでは無関係の利用者も同じIPになる"}

// AssetRun compares what a case knows with the registered assets. The result
// names the operator's own assets, so it is always private. nil without assets.
func (s Store) AssetRun(ctx context.Context, c Case) (*Run, []byte, error) {
	n, err := s.CountAssets(ctx)
	if err != nil || n == 0 {
		return nil, nil, err
	}
	known, err := s.caseValues(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	values := []probe{}
	for a := range known {
		values = append(values, a)
	}
	onePerHost(values, c.Target.Value)
	matches, err := matchAssets(ctx, s.DB, values)
	if err != nil {
		return nil, nil, err
	}
	r := Run{ID: NewID(), Source: SourceAssets, Query: c.Target.Value, Status: "success", Private: true, Valid: true, Collected: time.Now().UTC(), Round: c.Round}
	for i, m := range matches {
		relation := "asset_" + m.Match
		if m.Match == "exact" {
			relation = "asset_match"
		}
		r.fact(i+1, kindOf(m.For), m.For, relation, nil, joined(assetNotes[relation], m.Asset, m.Company))
	}
	if len(matches) == 0 {
		r.Reason = "no_record"
	}
	raw := []byte(toJSON(map[string]any{"source": SourceAssets, "at": r.Collected, "compared_values": len(values), "registered": n, "matches": matches}))
	r.Hash = Hash(raw)
	return &r, raw, nil
}

// AssetHit is an entry of a public feed that names a registered asset.
type AssetHit struct {
	Match   string     `json:"match"` // as in AssetMatch, or "listed": the feed's range covers the asset
	Type    string     `json:"type"`
	Asset   string     `json:"asset"`
	Company string     `json:"company,omitempty"`
	Feed    string     `json:"feed"`
	Kind    string     `json:"kind"`
	Value   string     `json:"value"`
	Name    string     `json:"name,omitempty"`
	Detail  string     `json:"detail,omitempty"`
	Seen    *time.Time `json:"seen,omitempty"`
	First   time.Time  `json:"first"`
	Present bool       `json:"present"`
}

func (h AssetHit) key() string {
	return Hash([]byte(toJSON([]string{h.Feed, h.Kind, h.Value, h.Asset})))
}

const assetHits = 500

// AssetHits looks for the registered assets in the feeds, newest first.
func (s Store) AssetHits(ctx context.Context, feeds []string) (out []AssetHit, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout='30s'`); err != nil {
			return err
		}
		out, err = collect(ctx, tx, func(rows *sql.Rows, h *AssetHit) error {
			return rows.Scan(&h.Match, &h.Type, &h.Asset, &h.Company, &h.Feed, &h.Kind, &h.Value, &h.Name, &h.Detail, &h.Seen, &h.First, &h.Present)
		}, `WITH `+ownAssets+`,
 i AS MATERIALIZED (SELECT i.*,CASE WHEN i.host<>'' THEN i.host ELSE i.value END AS h,i.last_import>=f.done_at AS present FROM cti.feed_items i JOIN cti.feeds f ON f.key=i.feed
  WHERE i.feed IN (SELECT jsonb_array_elements_text($1::jsonb)) AND i.kind IN ('ip','domain','url','cidr')),
 m AS (
 SELECT 'exact' AS match,o.type,o.shown,o.company,i.id FROM i JOIN own o ON o.name=i.h
 UNION SELECT 'exact',o.type,o.shown,o.company,i.id FROM i JOIN own o ON o.ip=i.h
 UNION SELECT 'resolves',o.type,o.shown,o.company,i.id FROM i JOIN own o ON o.points=i.h
 UNION SELECT CASE WHEN i.h=r.name THEN 'exact' ELSE 'below' END,r.type,r.name,r.company,i.id FROM i JOIN roots r ON i.kind IN ('domain','url') AND right('.'||i.h,length(r.name)+1)='.'||r.name
 UNION SELECT 'range','scope',n.net::text,n.company,i.id FROM i JOIN nets n ON n.net>>=CASE WHEN i.kind='ip' THEN i.value::inet END
 UNION SELECT 'listed',o.type,o.shown,o.company,i.id FROM own o JOIN i ON i.net>>=CASE WHEN o.type='ip' AND pg_input_is_valid(o.ip,'inet') THEN o.ip::inet END),
 one AS (SELECT DISTINCT ON (m.id) m.* FROM m ORDER BY m.id,array_position(ARRAY['exact','below','range','listed','resolves'],match),array_position(ARRAY['root_domain','ip','subdomain','service','scope'],type),shown)
SELECT match,type,shown,company,i.feed,i.kind,i.value,i.name,i.detail,i.seen_at,i.first_import,i.present FROM one JOIN i USING(id)
ORDER BY i.present DESC,i.first_import DESC,i.id LIMIT $2`, toJSON(feeds), assetHits)
		return err
	})
	return out, err
}

// NewAssetHits remembers the current hits and returns those that were not
// known. An entry that is no longer listed is no news.
func (s Store) NewAssetHits(ctx context.Context, hits []AssetHit) ([]AssetHit, error) {
	keys := map[string]AssetHit{}
	for _, h := range hits {
		if h.Present {
			keys[h.key()] = h
		}
	}
	list := []string{}
	for k := range keys {
		list = append(list, k)
	}
	added, err := collect(ctx, s.DB, func(rows *sql.Rows, k *string) error { return rows.Scan(k) },
		`INSERT INTO cti.asset_hits(key) SELECT jsonb_array_elements_text($1::jsonb) ON CONFLICT DO NOTHING RETURNING key`, toJSON(list))
	out := []AssetHit{}
	for _, k := range added {
		out = append(out, keys[k])
	}
	slices.SortFunc(out, func(a, b AssetHit) int {
		return cmp.Or(strings.Compare(a.Feed, b.Feed), strings.Compare(a.Asset, b.Asset))
	})
	return out, err
}

// AssetCase is a case whose evidence names a registered asset.
type AssetCase struct {
	Case     string    `json:"case"`
	Question string    `json:"question"`
	Value    string    `json:"value"`
	Relation string    `json:"relation"`
	Detail   string    `json:"detail"`
	At       time.Time `json:"at"`
}

// AssetCases lists the matches of the newest comparison of every case.
func (s Store) AssetCases(ctx context.Context) ([]AssetCase, error) {
	return collect(ctx, s.DB, func(rows *sql.Rows, v *AssetCase) error {
		return rows.Scan(&v.Case, &v.Question, &v.Value, &v.Relation, &v.Detail, &v.At)
	}, `WITH r AS (SELECT DISTINCT ON (case_id) id,case_id,created_at FROM cti.runs WHERE source='local_assets' ORDER BY case_id,created_at DESC,id)
SELECT r.case_id,c.body->>'question',f.value,f.relation,f.detail,r.created_at FROM r JOIN cti.cases c ON c.id=r.case_id JOIN cti.facts f ON f.run_id=r.id
ORDER BY r.created_at DESC,f.id LIMIT 500`)
}
