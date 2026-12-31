package cti

import (
	"context"
	"database/sql"
)

// Metrics are counted from the records of all cases (section 9 of the design).
type Metrics struct {
	Cases int `json:"cases"`
	// Refs are the lines that current findings and conclusions cite; Resolved
	// of them still lead to an intact original.
	Refs     int `json:"refs"`
	Resolved int `json:"resolved"`
	// Pairs of cases a person decided on, by the latest decision.
	Linked   int `json:"linked"`
	Unlinked int `json:"unlinked"`
	// Median use of a case. Nil without any such case.
	Analyzed int      `json:"analyzed"` // cases on which the agent worked
	Tokens   *float64 `json:"tokens"`
	Lookups  *float64 `json:"lookups"`
	Seconds  *float64 `json:"seconds"` // last round
	// Hours between the first end of a round and the first decision of a person.
	Reviewed int      `json:"reviewed"`
	Hours    *float64 `json:"hours"`
}

func (s Store) Metrics(ctx context.Context) (m Metrics, err error) {
	null := func(v sql.NullFloat64) *float64 {
		if !v.Valid {
			return nil
		}
		return &v.Float64
	}
	if err = s.DB.QueryRowContext(ctx, `WITH refs AS (
 SELECT f.case_id,x FROM cti.findings f CROSS JOIN LATERAL jsonb_array_elements(coalesce(f.body->'support','[]')||coalesce(f.body->'against','[]')) x
 WHERE NOT f.body ? 'trial' AND NOT EXISTS(SELECT FROM cti.findings n WHERE n.previous=f.id)
 UNION ALL SELECT c.id,x FROM cti.cases c CROSS JOIN LATERAL jsonb_array_elements(coalesce(c.body->'conclusion_refs','[]')) x),
 u AS (SELECT DISTINCT case_id,x->>'run' AS run,(x->>'line')::int AS line FROM refs),
 intact AS MATERIALIZED (SELECT r.id,r.case_id FROM cti.runs r JOIN cti.evidence e USING(sha) WHERE r.id::text IN (SELECT run FROM u) AND e.sha=encode(sha256(e.raw),'hex'))
SELECT (SELECT count(*) FROM cti.cases),count(*),count(*) FILTER (WHERE EXISTS(SELECT FROM intact i WHERE i.id::text=u.run AND i.case_id=u.case_id
 AND (EXISTS(SELECT FROM cti.facts f WHERE f.run_id=i.id AND f.line=u.line) OR EXISTS(SELECT FROM cti.observations o WHERE o.run_id=i.id AND o.line=u.line)))) FROM u`).Scan(&m.Cases, &m.Refs, &m.Resolved); err != nil {
		return m, err
	}
	if err = s.DB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE decision='link'),count(*) FILTER (WHERE decision='unlink') FROM
 (SELECT DISTINCT ON (least(case_id,other_id),greatest(case_id,other_id)) decision FROM cti.reviews ORDER BY least(case_id,other_id),greatest(case_id,other_id),created_at DESC) d`).Scan(&m.Linked, &m.Unlinked); err != nil {
		return m, err
	}
	var tokens, lookups, seconds, hours sql.NullFloat64
	if err = s.DB.QueryRowContext(ctx, `SELECT count(*),percentile_cont(0.5) WITHIN GROUP (ORDER BY n) FROM
 (SELECT x.case_id,sum(a.input_tokens+a.output_tokens) AS n FROM conversation_activities a JOIN cti.conversations x USING(conversation_id) WHERE a.kind='result' GROUP BY 1) t`).Scan(&m.Analyzed, &tokens); err != nil {
		return m, err
	}
	names := []string{}
	for _, p := range providerList {
		names = append(names, p.Key)
	}
	if err = s.DB.QueryRowContext(ctx, `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY (SELECT count(*) FROM cti.runs r WHERE r.case_id=c.id AND NOT r.imported AND r.source IN (SELECT jsonb_array_elements_text($1::jsonb)))),
 percentile_cont(0.5) WITHIN GROUP (ORDER BY (c.body->>'spent_seconds')::float) FROM cti.cases c WHERE c.status IN ('complete','partial','failed')`, toJSON(names)).Scan(&lookups, &seconds); err != nil {
		return m, err
	}
	if err = s.DB.QueryRowContext(ctx, `WITH done AS (SELECT case_id,min(created_at) AS at FROM cti.audit WHERE action='finish' GROUP BY 1),
 human AS (SELECT case_id,created_at FROM cti.findings WHERE body->>'author' NOT IN ('agent','verifier') UNION ALL SELECT case_id,created_at FROM cti.reviews),
 first AS (SELECT d.case_id,min(h.created_at)-d.at AS wait FROM done d JOIN human h ON h.case_id=d.case_id AND h.created_at>=d.at GROUP BY d.case_id,d.at)
SELECT count(*),percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM wait)/3600) FROM first`).Scan(&m.Reviewed, &hours); err != nil {
		return m, err
	}
	m.Tokens, m.Lookups, m.Seconds, m.Hours = null(tokens), null(lookups), null(seconds), null(hours)
	return m, nil
}
