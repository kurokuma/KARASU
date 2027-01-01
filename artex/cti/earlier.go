package cti

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"
)

const (
	earlierCases  = 6
	earlierShared = 6 // values of each case
)

// Earlier is another case that holds a value of this one, as a model may see
// it: nothing from private evidence that its case does not share, and nothing
// that was written there: question, findings and conclusion.
type Earlier struct {
	ID       string          `json:"id"`
	Decision string          `json:"decision,omitempty"` // of a person: link | unlink
	Shared   []EarlierShared `json:"shared"`
	Total    int             `json:"shared_total"`
}

type EarlierShared struct {
	Kind     string     `json:"kind"`
	Value    string     `json:"value"`
	Cases    int        `json:"cases,omitempty"` // that hold it, this one included
	Target   bool       `json:"is_target_there,omitempty"`
	Distance int        `json:"distance,omitempty"` // TLSH
	First    *time.Time `json:"first,omitempty"`
	Last     *time.Time `json:"last,omitempty"`
	Ref      *Ref       `json:"ref,omitempty"` // in this case
}

// The comparisons with the feeds and the assets repeat values of other evidence.
const earlierFacts = `WITH seen AS (
 SELECT r.id,r.case_id,r.created_at FROM cti.runs r JOIN cti.cases k ON k.id=r.case_id
 WHERE r.source NOT IN ('local_feeds','local_assets') AND (NOT coalesce((r.meta->>'private')::bool,false) OR (k.body->>'share_private')::bool)),
mine AS (
 SELECT DISTINCT ON (kind,value) kind,value,run,line FROM (
  SELECT x.kind,x.value,s.id::text AS run,x.line,s.created_at FROM cti.facts x JOIN seen s ON s.id=x.run_id
  WHERE s.case_id=$1 AND x.kind NOT IN ('attribute','certificate_sha1') AND x.relation<>'nameserver'
  UNION ALL SELECT kind,value,'',0,NULL FROM cti.cases WHERE id=$1) v
 ORDER BY kind,value,created_at DESC NULLS LAST,run,line)
`

// EarlierCases lists the cases that share a value with this one, the rarest
// values first. Sharing a value does not make them one case.
func (s Store) EarlierCases(ctx context.Context, caseID string) ([]Earlier, error) {
	type match struct {
		id    string
		total int
		v     EarlierShared
	}
	scan := func(rows *sql.Rows, m *match) error {
		var ref Ref
		err := rows.Scan(&m.id, &m.total, &m.v.Kind, &m.v.Value, &m.v.Cases, &m.v.Target, &m.v.First, &m.v.Last, &ref.Run, &ref.Line)
		if ref.Run != "" {
			m.v.Ref = &ref
		}
		return err
	}
	list, err := collect(ctx, s.DB, scan, earlierFacts+`,
theirs AS (
 SELECT case_id,kind,value,bool_or(target) AS target,min(at) AS first,max(at) AS last,run,line FROM (
  SELECT s.case_id,m.kind,m.value,false AS target,x.observed_at AS at,m.run,m.line FROM mine m
  JOIN cti.facts x ON x.kind=m.kind AND md5(x.value)=md5(m.value) AND x.value=m.value AND x.relation<>'nameserver' JOIN seen s ON s.id=x.run_id WHERE s.case_id<>$1
  UNION ALL SELECT c.id,m.kind,m.value,true,NULL,m.run,m.line FROM mine m JOIN cti.cases c ON c.kind=m.kind AND c.value=m.value WHERE c.id<>$1) v
 GROUP BY case_id,kind,value,run,line),
counted AS (SELECT *,1+count(*) OVER (PARTITION BY kind,value) AS cases FROM theirs),
ranked AS (SELECT *,row_number() OVER (PARTITION BY case_id ORDER BY target DESC,cases,kind,value) AS n,count(*) OVER (PARTITION BY case_id) AS total FROM counted)
SELECT case_id::text,total,kind,value,cases,target,first,last,run,line FROM ranked WHERE n<=$2 ORDER BY case_id,n`, caseID, earlierShared)
	if err != nil {
		return nil, err
	}

	// Files that are alike but not equal.
	digests, err := collect(ctx, s.DB, func(rows *sql.Rows, v *EarlierShared) error {
		v.Ref = &Ref{}
		return rows.Scan(&v.Value, &v.Ref.Run, &v.Ref.Line)
	}, earlierFacts+`SELECT value,run,line FROM mine WHERE kind=$2 ORDER BY value LIMIT 5`, caseID, KindTLSH)
	if err != nil {
		return nil, err
	}
	for _, d := range digests {
		h := parseTLSH(d.Value)
		if h == nil {
			continue
		}
		near, err := searchTLSH(ctx, s.DB, h, SearchOptions{Agent: true, Except: caseID})
		if err != nil {
			return nil, err
		}
		for _, p := range near {
			if p.Distance > 0 && !slices.ContainsFunc(list, func(m match) bool { return m.id == p.Case && m.v.Value == p.Value }) {
				list = append(list, match{id: p.Case, v: EarlierShared{Kind: KindTLSH, Value: p.Value, Distance: p.Distance, Ref: d.Ref}})
			}
		}
	}

	byID := map[string]*Earlier{}
	for _, m := range list {
		e := byID[m.id]
		if e == nil {
			e = &Earlier{ID: m.id, Total: m.total}
			byID[m.id] = e
		}
		if m.v.Distance > 0 {
			e.Total++
		}
		if m.v.Value = Mask(ctiShort(m.v.Value, 500)); len(e.Shared) < earlierShared+3 { // room for files that are alike
			e.Shared = append(e.Shared, m.v)
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	type about struct{ id, decision string }
	known, err := collect(ctx, s.DB, func(rows *sql.Rows, a *about) error {
		return rows.Scan(&a.id, &a.decision)
	}, `SELECT c.id::text,
 coalesce((SELECT decision FROM cti.reviews v WHERE (v.case_id=$1 AND v.other_id=c.id) OR (v.case_id=c.id AND v.other_id=$1) ORDER BY created_at DESC LIMIT 1),'')
FROM cti.cases c WHERE c.id::text IN (SELECT jsonb_array_elements_text($2::jsonb))`, caseID, toJSON(ids))
	if err != nil {
		return nil, err
	}
	out := make([]Earlier, 0, len(known))
	for _, a := range known {
		e := byID[a.id]
		e.Decision = a.decision
		out = append(out, *e)
	}
	weight := func(e Earlier) int { // a person's word, then the same target, then how rare the value is
		switch {
		case e.Decision == "link":
			return 0
		case e.Decision == "unlink":
			return 1 << 30
		case slices.ContainsFunc(e.Shared, func(v EarlierShared) bool { return v.Target }):
			return 1
		}
		rare := 1 << 20
		for _, v := range e.Shared {
			rare = min(rare, max(v.Cases, 2))
		}
		return rare
	}
	slices.SortFunc(out, func(a, b Earlier) int {
		return cmp.Or(cmp.Compare(weight(a), weight(b)), cmp.Compare(b.Total, a.Total), cmp.Compare(a.ID, b.ID))
	})
	return out[:min(len(out), earlierCases)], nil
}
