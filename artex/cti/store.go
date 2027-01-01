package cti

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Store keeps cases and their evidence in ARTEX's PostgreSQL, schema cti.
type Store struct{ DB *sql.DB }

func (s Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func collect[T any](ctx context.Context, q querier, scan func(*sql.Rows, *T) error, query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func body[T any](rows *sql.Rows, v *T) error {
	var b []byte
	if err := rows.Scan(&b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func missing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	return err
}

func audit(ctx context.Context, tx *sql.Tx, id, action, detail string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO cti.audit(case_id,action,detail) VALUES($1,$2,$3)`, id, action, clean(detail))
	return err
}

// CreateCase queues a case. sample may be nil; it is stored in the same
// transaction, so the first round cannot start without it.
func (s Store) CreateCase(ctx context.Context, c Case, sampleName string, sample []byte) (Case, error) {
	c.Question = strings.TrimSpace(clean(c.Question))
	c.Branch = strings.TrimSpace(clean(c.Branch))
	b := c.Budget
	if c.Question == "" || len(c.Question) > 4096 || len(c.Branch) > 4096 || c.Window < 1 || c.Window > 8760 || len(c.Sources) == 0 ||
		b.Minutes < 1 || b.Minutes > 1440 || b.Calls < 0 || b.Calls > 10000 || b.Depth < 0 || b.Depth > 5 || b.Turns < 1 || b.Turns > 200 || b.Loops < 0 || b.Loops > MaxLoops {
		return c, ErrInvalid
	}
	for _, x := range c.Sources {
		if x != Measurement && !KnownSource(x) {
			return c, ErrInvalid
		}
	}
	now := time.Now().UTC()
	c.ID, c.Status, c.Stage, c.Round, c.Created, c.Updated, c.RoundStarted = NewID(), StatusQueued, "", 1, now, now, now
	if c.Schedule == "" {
		c.Schedule = "off"
	}
	if err := c.SetSchedule(c.Schedule, now); err != nil {
		return c, err
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if c.Parent != "" {
			// A branch gets what is left of its parent's budget and none of its
			// conclusions or sharing permission.
			p, err := getCase(ctx, tx, c.Parent, false)
			if err != nil {
				return err
			}
			if c.Branch == "" {
				return ErrInvalid
			}
			c.Budget = Budget{min(b.Minutes, max(1, int(p.Remaining()/time.Minute))), min(b.Calls, max(0, p.Budget.Calls-p.Calls)), min(b.Depth, p.Budget.Depth), min(b.Turns, p.Budget.Turns), min(b.Loops, p.Budget.Loops)}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.cases(id,parent,kind,value,status,body,due_at) VALUES($1,NULLIF($2,'')::uuid,$3,$4,$5,$6::jsonb,$7)`,
			c.ID, c.Parent, c.Target.Kind, c.Target.Value, c.Status, toJSON(c), c.DueAt); err != nil {
			return err
		}
		if err := audit(ctx, tx, c.ID, "create", c.Branch); err != nil {
			return err
		}
		if sample == nil {
			return nil
		}
		_, _, err := addSample(ctx, tx, c.ID, sampleName, sample)
		return err
	})
	return c, err
}

// SetSchedule plans the next automatic round.
func (c *Case) SetSchedule(v string, now time.Time) error {
	days := map[string]int{"24h": 1, "7d": 7, "30d": 30}[v]
	if v != "off" && days == 0 {
		return ErrInvalid
	}
	c.Schedule, c.DueAt = v, nil
	if days > 0 {
		due := now.AddDate(0, 0, days)
		c.DueAt = &due
	}
	return nil
}

func getCase(ctx context.Context, q querier, id string, lock bool) (Case, error) {
	var c Case
	if !ValidID(id) {
		return c, ErrMissing
	}
	query := `SELECT body FROM cti.cases WHERE id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	var b []byte
	if err := q.QueryRowContext(ctx, query, id).Scan(&b); err != nil {
		return c, missing(err)
	}
	return c, json.Unmarshal(b, &c)
}

func (s Store) Case(ctx context.Context, id string) (Case, error) {
	return getCase(ctx, s.DB, id, false)
}

func (s Store) Cases(ctx context.Context) ([]Case, error) {
	return collect(ctx, s.DB, body[Case], `SELECT body FROM cti.cases ORDER BY updated_at DESC LIMIT 500`)
}

func (s Store) CasesIn(ctx context.Context, status ...string) ([]Case, error) {
	return collect(ctx, s.DB, body[Case], `SELECT body FROM cti.cases WHERE status = ANY(string_to_array($1,',')) ORDER BY updated_at`, strings.Join(status, ","))
}

func (s Store) DueCases(ctx context.Context, now time.Time) ([]Case, error) {
	return collect(ctx, s.DB, body[Case], `SELECT body FROM cti.cases WHERE due_at<=$1 AND status IN ('complete','partial','failed') ORDER BY due_at LIMIT 20`, now)
}

// Update changes a case under a row lock. An empty action writes no audit row.
func (s Store) Update(ctx context.Context, id, action, detail string, f func(*Case) error) (Case, error) {
	var c Case
	err := s.tx(ctx, func(tx *sql.Tx) (err error) {
		if c, err = getCase(ctx, tx, id, true); err != nil {
			return err
		}
		if err = f(&c); err != nil {
			return err
		}
		c.Updated = time.Now().UTC()
		if _, err = tx.ExecContext(ctx, `UPDATE cti.cases SET body=$2::jsonb,status=$3,due_at=$4,updated_at=now() WHERE id=$1`, id, toJSON(c), c.Status, c.DueAt); err != nil {
			return err
		}
		if action == "" {
			return nil
		}
		return audit(ctx, tx, id, action, detail)
	})
	return c, err
}

// signature is what a snapshot says, without the times, banners and positions
// that differ between two identical answers.
func signature(r Run) string {
	list := []string{r.Status}
	for _, o := range r.Rows {
		list = append(list, toJSON([]any{o.IP, o.Transport, o.Port, o.Result, o.Service, o.Certificate, o.Host}))
	}
	for _, f := range r.Facts {
		if f.Kind != "attribute" {
			list = append(list, toJSON([]any{f.Kind, f.Value, f.Relation}))
		}
	}
	sort.Strings(list)
	return Hash([]byte(strings.Join(slices.Compact(list), "\n")))
}

// AddRun stores the original answer, its records and its facts. It reports
// whether the run is new and whether its content differs from the last answer.
func (s Store) AddRun(ctx context.Context, caseID string, r Run, raw []byte) (added, changed bool, err error) {
	if Hash(raw) != r.Hash || !ValidID(caseID) {
		return false, false, ErrInvalid
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := getCase(ctx, tx, caseID, true); err != nil {
			return err
		}
		previous, err := loadRuns(ctx, tx, caseID, time.Time{})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.evidence(sha,raw) VALUES($1,$2) ON CONFLICT DO NOTHING`, r.Hash, raw); err != nil {
			return err
		}
		rows, facts := r.Rows, r.Facts
		meta := r
		meta.Rows, meta.Facts = nil, nil
		res, err := tx.ExecContext(ctx, `INSERT INTO cti.runs(id,case_id,source,query,sha,imported,meta) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb) ON CONFLICT DO NOTHING`,
			r.ID, caseID, r.Source, r.Query, r.Hash, r.Imported, toJSON(meta))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		added = true
		// One statement per table: a full port scan has up to 65,535 records per host.
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.observations(run_id,line,body)
SELECT $1,(x->>'line')::int,x FROM jsonb_array_elements($2::jsonb) WITH ORDINALITY AS t(x,n) ORDER BY n`, r.ID, toJSON(orEmpty(rows))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.facts(run_id,line,kind,value,relation,observed_at,detail)
SELECT $1,(x->>'line')::int,x->>'kind',x->>'value',x->>'relation',(x->>'observed')::timestamptz,coalesce(x->>'detail','')
FROM jsonb_array_elements($2::jsonb) WITH ORDINALITY AS t(x,n) ORDER BY n`, r.ID, toJSON(orEmpty(facts))); err != nil {
			return err
		}
		// A change needs two answers: the first one is a baseline, and a source
		// that was down for a while says nothing about the target.
		old := latestRuns(slices.DeleteFunc(previous, func(p Run) bool { return p.Status == "failed" || snapshotKey(p) != snapshotKey(r) }))
		if len(old) > 0 && r.Status != "failed" {
			full, err := s.fill(ctx, tx, old[0])
			if err != nil {
				return err
			}
			changed = signature(full) != signature(r)
			if r.Source == "urlscan" || r.Source == SourceBBOT { // the latest scans, or whichever publishers answered: old ones drop out by themselves
				missing := func(r Run) bool {
					return slices.ContainsFunc(r.Facts, func(f Fact) bool { return f.Relation == "recon_no_answer" })
				}
				changed = !missing(full) && slices.ContainsFunc(r.Facts, func(f Fact) bool {
					return (f.Kind == KindIP || f.Kind == KindDomain) &&
						!slices.ContainsFunc(full.Facts, func(o Fact) bool { return o.Kind == f.Kind && o.Value == f.Value })
				})
			}
		}
		return audit(ctx, tx, caseID, "evidence", strings.Join([]string{r.Source, r.Name, r.Status, r.Hash}, " "))
	})
	return added, changed, err
}

func orEmpty[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func loadRuns(ctx context.Context, q querier, caseID string, until time.Time) ([]Run, error) {
	var limit *time.Time
	if !until.IsZero() {
		limit = &until
	}
	return collect(ctx, q, func(rows *sql.Rows, r *Run) error {
		var b []byte
		var valid bool
		var created time.Time
		if err := rows.Scan(&b, &valid, &created); err != nil {
			return err
		}
		if err := json.Unmarshal(b, r); err != nil {
			return err
		}
		r.Valid, r.Created = valid, created.UTC()
		return nil
	}, `SELECT r.meta, coalesce(e.sha=encode(sha256(e.raw),'hex'),false), r.created_at FROM cti.runs r LEFT JOIN cti.evidence e USING(sha)
WHERE r.case_id=$1 AND ($2::timestamptz IS NULL OR r.created_at<=$2) ORDER BY r.created_at, r.id`, caseID, limit)
}

func (s Store) fill(ctx context.Context, q querier, r Run) (Run, error) {
	var err error
	if r.Rows, err = collect(ctx, q, body[Observation], `SELECT body FROM cti.observations WHERE run_id=$1 ORDER BY id`, r.ID); err != nil {
		return r, err
	}
	r.Facts, err = collect(ctx, q, func(rows *sql.Rows, f *Fact) error {
		var at sql.NullTime
		if err := rows.Scan(&f.Line, &f.Kind, &f.Value, &f.Relation, &at, &f.Detail); err != nil {
			return err
		}
		if at.Valid {
			t := at.Time.UTC()
			f.Observed = &t
		}
		return nil
	}, `SELECT line,kind,value,relation,observed_at,detail FROM cti.facts WHERE run_id=$1 ORDER BY id`, r.ID)
	return r, err
}

func (s Store) Runs(ctx context.Context, caseID string, until time.Time) ([]Run, error) {
	runs, err := loadRuns(ctx, s.DB, caseID, until)
	if err != nil {
		return nil, err
	}
	for i := range runs {
		if runs[i], err = s.fill(ctx, s.DB, runs[i]); err != nil {
			return nil, err
		}
	}
	return runs, nil
}

func (s Store) Run(ctx context.Context, caseID, runID string) (Run, error) {
	if !ValidID(caseID) || !ValidID(runID) {
		return Run{}, ErrMissing
	}
	runs, err := loadRuns(ctx, s.DB, caseID, time.Time{})
	if err != nil {
		return Run{}, err
	}
	for _, r := range runs {
		if r.ID == runID {
			return s.fill(ctx, s.DB, r)
		}
	}
	return Run{}, ErrMissing
}

func (s Store) Findings(ctx context.Context, caseID string) ([]Finding, error) {
	return collect(ctx, s.DB, body[Finding], `SELECT body FROM cti.findings WHERE case_id=$1 AND NOT body ? 'trial' ORDER BY created_at`, caseID)
}

func (s Store) AddFinding(ctx context.Context, caseID string, f Finding) (Finding, error) {
	f.Statement, f.Rationale, f.Alternative, f.Open = strings.TrimSpace(clean(f.Statement)), clean(f.Rationale), clean(f.Alternative), clean(f.Open)
	f.Support, f.Against = orEmpty(f.Support), orEmpty(f.Against)
	if f.Statement == "" || len(f.Statement)+len(f.Rationale)+len(f.Alternative)+len(f.Open) > 32<<10 || strings.TrimSpace(f.Author) == "" ||
		!slices.Contains([]string{"pending", "supported", "refuted", "held"}, f.State) || !slices.Contains([]string{"", "low", "medium", "high"}, f.Confidence) ||
		len(f.Support)+len(f.Against) > 200 || f.State == "supported" && len(f.Support) == 0 || f.State == "refuted" && len(f.Against) == 0 {
		return f, ErrInvalid
	}
	var err error
	if f.Techniques, err = checkTechniques(f.Techniques, f.Support); err != nil {
		return f, err
	}
	f.ID, f.Created = NewID(), time.Now().UTC()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := getCase(ctx, tx, caseID, true); err != nil {
			return err
		}
		if f.Previous != "" {
			if !ValidID(f.Previous) {
				return ErrInvalid
			}
			var ok bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM cti.findings WHERE id=$1 AND case_id=$2 AND coalesce(body->>'trial','')=$3)`, f.Previous, caseID, f.Trial).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return ErrInvalid
			}
		}
		if err := checkRefs(ctx, tx, caseID, append(slices.Clone(f.Support), f.Against...)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO cti.findings(id,case_id,previous,body) VALUES($1,$2,NULLIF($3,'')::uuid,$4::jsonb)`, f.ID, caseID, f.Previous, toJSON(f))
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" { // a newer version already exists
			return ErrLocked
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, caseID, "finding", f.Author+" "+f.State+" "+f.ID)
	})
	return f, err
}

// checkRefs accepts only lines that exist in an intact original of the case.
// RefError names the quoted line that does not exist, so that an agent can
// correct it instead of trying one quote after the other.
type RefError struct{ Ref Ref }

func (e RefError) Error() string {
	return fmt.Sprintf("no line %d in run %.64q of this case", e.Ref.Line, e.Ref.Run)
}

func (RefError) Unwrap() error { return ErrInvalid }

func checkRefs(ctx context.Context, q querier, caseID string, refs []Ref) error {
	for _, r := range refs {
		if !ValidID(r.Run) {
			return RefError{r}
		}
		var ok bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM cti.runs r JOIN cti.evidence e USING(sha) WHERE r.id=$1 AND r.case_id=$2 AND e.sha=encode(sha256(e.raw),'hex')
AND (EXISTS(SELECT FROM cti.observations o WHERE o.run_id=r.id AND o.line=$3) OR EXISTS(SELECT FROM cti.facts f WHERE f.run_id=r.id AND f.line=$3)))`, r.Run, caseID, r.Line).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return RefError{r}
		}
	}
	return nil
}

func (s Store) Conclude(ctx context.Context, caseID, summary string, refs []Ref) error {
	summary = strings.TrimSpace(clean(summary))
	if summary == "" || len(summary) > 16<<10 || len(refs) == 0 || len(refs) > 100 {
		return ErrInvalid
	}
	if err := checkRefs(ctx, s.DB, caseID, refs); err != nil {
		return err
	}
	_, err := s.Update(ctx, caseID, "conclusion", "", func(c *Case) error {
		now := time.Now().UTC()
		c.Conclusion, c.ConcludeRefs, c.ConcludedRound, c.ConcludedAt = summary, refs, c.Round, &now
		return nil
	})
	return err
}

type Link struct {
	ID       string    `json:"id"`
	Question string    `json:"question"`
	Target   string    `json:"target"`
	Shared   []Feature `json:"shared"`
	Decision string    `json:"decision,omitempty"`
}

// Feature is one value found in both cases. Cases counts how many cases have
// it, so a common value (shared hosting, a big CDN) is visible as such.
type Feature struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Cases int    `json:"cases"`
	// Distance is set for a similar, not equal, file (TLSH).
	Distance int        `json:"distance,omitempty"`
	First    *time.Time `json:"first,omitempty"`
	Last     *time.Time `json:"last,omitempty"`
}

type Review struct {
	ID       string    `json:"id"`
	Other    string    `json:"other"`
	Decision string    `json:"decision"`
	Reviewer string    `json:"reviewer"`
	Reason   string    `json:"reason"`
	Created  time.Time `json:"created"`
}

// Related proposes cases that share a value. It never merges them.
func (s Store) Related(ctx context.Context, caseID string) ([]Link, error) {
	links, err := collect(ctx, s.DB, body[Link], `WITH f AS (
 SELECT r.case_id, x.kind, x.value, min(x.observed_at) AS first, max(x.observed_at) AS last FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id
 WHERE x.kind NOT IN ('attribute','certificate_sha1') AND x.relation<>'nameserver' GROUP BY 1,2,3
 UNION SELECT id, kind, value, NULL, NULL FROM cti.cases),
 mine AS (SELECT DISTINCT kind,value FROM f WHERE case_id=$1),
 stats AS (SELECT kind,value,count(DISTINCT case_id) AS cases,min(first) AS first,max(last) AS last FROM f JOIN mine USING(kind,value) GROUP BY 1,2),
 shared AS (SELECT DISTINCT f.case_id,s.* FROM f JOIN stats s USING(kind,value) WHERE f.case_id<>$1),
 ranked AS (SELECT *,row_number() OVER (PARTITION BY case_id ORDER BY cases,kind,value) AS n,count(*) OVER (PARTITION BY case_id) AS total FROM shared)
SELECT jsonb_build_object('id',c.id,'question',c.body->>'question','target',c.value,
 'decision',coalesce((SELECT decision FROM cti.reviews v WHERE (v.case_id=$1 AND v.other_id=c.id) OR (v.case_id=c.id AND v.other_id=$1) ORDER BY created_at DESC LIMIT 1),''),
 'shared',jsonb_agg(jsonb_build_object('kind',r.kind,'value',r.value,'cases',r.cases,'first',r.first,'last',r.last) ORDER BY r.n))
FROM ranked r JOIN cti.cases c ON c.id=r.case_id WHERE r.n<=20 GROUP BY c.id,r.total ORDER BY r.total DESC, c.updated_at DESC LIMIT 50`, caseID)
	if err != nil {
		return nil, err
	}
	return s.near(ctx, caseID, links)
}

func (s Store) AddReview(ctx context.Context, caseID string, v Review) (Review, error) {
	v.Reviewer, v.Reason = strings.TrimSpace(clean(v.Reviewer)), strings.TrimSpace(clean(v.Reason))
	if v.Decision != "link" && v.Decision != "unlink" || v.Reviewer == "" || v.Reason == "" || len(v.Reason) > 4096 || len(v.Reviewer) > 256 || v.Other == caseID {
		return v, ErrInvalid
	}
	v.ID, v.Created = NewID(), time.Now().UTC()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range []string{caseID, v.Other} {
			if _, err := getCase(ctx, tx, id, false); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.reviews(id,case_id,other_id,decision,reviewer,reason) VALUES($1,$2,$3,$4,$5,$6)`,
			v.ID, caseID, v.Other, v.Decision, v.Reviewer, v.Reason); err != nil {
			return err
		}
		return audit(ctx, tx, caseID, v.Decision, v.Other)
	})
	return v, err
}

type Sample struct {
	ID      string    `json:"id"`
	Hash    string    `json:"hash"`
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Status  string    `json:"status"` // queued | done | partial
	Reason  string    `json:"reason,omitempty"`
	Job     string    `json:"ghidra_job,omitempty"`
	Created time.Time `json:"created"`
}

func (s Store) AddSample(ctx context.Context, caseID, name string, raw []byte) (v Sample, added bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := getCase(ctx, tx, caseID, true); err != nil {
			return err
		}
		v, added, err = addSample(ctx, tx, caseID, name, raw)
		return err
	})
	return v, added, err
}

func addSample(ctx context.Context, tx *sql.Tx, caseID, name string, raw []byte) (Sample, bool, error) {
	v := Sample{ID: NewID(), Hash: Hash(raw), Name: clean(strings.ToValidUTF8(name, "?")), Size: int64(len(raw)), Status: "queued", Created: time.Now().UTC()}
	if len(raw) == 0 || len(raw) > MaxSample || len(v.Name) > 512 {
		return v, false, ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO cti.evidence(sha,raw) VALUES($1,$2) ON CONFLICT DO NOTHING`, v.Hash, raw); err != nil {
		return v, false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO cti.samples(id,case_id,sha,name,size,status) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, v.ID, caseID, v.Hash, v.Name, v.Size, v.Status)
	if err != nil {
		return v, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return v, false, nil
	}
	return v, true, audit(ctx, tx, caseID, "sample", v.Hash)
}

func (s Store) Samples(ctx context.Context, caseID string) ([]Sample, error) {
	return collect(ctx, s.DB, func(rows *sql.Rows, v *Sample) error {
		return rows.Scan(&v.ID, &v.Hash, &v.Name, &v.Size, &v.Status, &v.Reason, &v.Job, &v.Created)
	}, `SELECT id,sha,name,size,status,reason,ghidra_job,created_at FROM cti.samples WHERE case_id=$1 ORDER BY created_at,id`, caseID)
}

func (s Store) SetSample(ctx context.Context, id, status, reason, job string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE cti.samples SET status=$2,reason=$3,ghidra_job=$4 WHERE id=$1`, id, status, reason, job)
	return err
}

func (s Store) SampleBytes(ctx context.Context, hash string) (b []byte, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT raw FROM cti.evidence WHERE sha=$1 AND sha=encode(sha256(raw),'hex')`, hash).Scan(&b)
	return b, missing(err)
}

// Original returns the stored answer of a run. Samples are not runs, so the
// sample file itself cannot be downloaded again.
func (s Store) Original(ctx context.Context, caseID, runID string) (b []byte, err error) {
	if !ValidID(caseID) || !ValidID(runID) {
		return nil, ErrMissing
	}
	err = s.DB.QueryRowContext(ctx, `SELECT e.raw FROM cti.runs r JOIN cti.evidence e USING(sha) WHERE r.id=$1 AND r.case_id=$2 AND e.sha=encode(sha256(e.raw),'hex')`, runID, caseID).Scan(&b)
	return b, missing(err)
}

type Action struct {
	Action  string    `json:"action"`
	Detail  string    `json:"detail,omitempty"`
	Created time.Time `json:"created"`
}

type Conversation struct {
	ID      int64     `json:"id"`
	Phase   string    `json:"phase"`
	Created time.Time `json:"created"`
}

type Detail struct {
	Case
	Runs     []Run     `json:"runs"`
	Diffs    []Diff    `json:"diffs"`
	Findings []Finding `json:"findings"`
	Samples  []Sample  `json:"samples"`
	Related  []Link    `json:"related"`
	Similar  []Pair    `json:"similar"`
	// Techniques names the ATT&CK IDs that the findings use.
	Techniques    map[string]Technique `json:"techniques"`
	Reviews       []Review             `json:"reviews"`
	Audit         []Action             `json:"audit"`
	Conversations []Conversation       `json:"conversations"`
	Observe       []ObserveRequest     `json:"observe"`
	TrialFindings []Finding            `json:"trial_findings"`
	Gaps          []string             `json:"gaps"`
	Tokens        int64                `json:"tokens"`
}

func (s Store) Detail(ctx context.Context, id string) (Detail, error) {
	var d Detail
	var err error
	if d.Case, err = s.Case(ctx, id); err != nil {
		return d, err
	}
	if d.Runs, err = s.Runs(ctx, id, time.Time{}); err != nil {
		return d, err
	}
	d.Diffs, d.Gaps, d.Similar = Compare(d.Runs, d.Sources, d.Window), Unfinished(d.Case, d.Runs), similarFiles(d.Runs)
	if d.Findings, err = s.Findings(ctx, id); err != nil {
		return d, err
	}
	if d.TrialFindings, err = collect(ctx, s.DB, body[Finding], `SELECT body FROM cti.findings WHERE case_id=$1 AND body ? 'trial' ORDER BY created_at`, id); err != nil {
		return d, err
	}
	if d.Observe, err = s.ObserveRequests(ctx, id); err != nil {
		return d, err
	}
	d.Techniques = map[string]Technique{}
	for _, f := range d.Findings {
		for _, x := range f.Techniques {
			if t, ok := FindTechnique(x); ok {
				d.Techniques[x] = t
			}
		}
	}
	if d.Samples, err = s.Samples(ctx, id); err != nil {
		return d, err
	}
	if d.Related, err = s.Related(ctx, id); err != nil {
		return d, err
	}
	if d.Reviews, err = collect(ctx, s.DB, func(rows *sql.Rows, v *Review) error {
		return rows.Scan(&v.ID, &v.Other, &v.Decision, &v.Reviewer, &v.Reason, &v.Created)
	}, `SELECT id,other_id,decision,reviewer,reason,created_at FROM cti.reviews WHERE case_id=$1 ORDER BY created_at DESC`, id); err != nil {
		return d, err
	}
	if d.Audit, err = collect(ctx, s.DB, func(rows *sql.Rows, v *Action) error {
		return rows.Scan(&v.Action, &v.Detail, &v.Created)
	}, `SELECT action,detail,created_at FROM cti.audit WHERE case_id=$1 ORDER BY id DESC LIMIT 200`, id); err != nil {
		return d, err
	}
	if d.Conversations, err = collect(ctx, s.DB, func(rows *sql.Rows, v *Conversation) error {
		return rows.Scan(&v.ID, &v.Phase, &v.Created)
	}, `SELECT x.conversation_id,x.phase,x.created_at FROM cti.conversations x JOIN conversations c ON c.id=x.conversation_id WHERE x.case_id=$1 ORDER BY x.created_at DESC`, id); err != nil {
		return d, err
	}
	err = s.DB.QueryRowContext(ctx, `SELECT coalesce(sum(a.input_tokens+a.output_tokens),0) FROM conversation_activities a JOIN cti.conversations x USING(conversation_id) WHERE x.case_id=$1 AND a.kind='result'`, id).Scan(&d.Tokens)
	return d, err
}

type Replay struct {
	Rule     string    `json:"rule"`
	At       time.Time `json:"at"`
	Window   int       `json:"window"`
	Evidence []string  `json:"evidence"`
	Diffs    []Diff    `json:"diffs"`
}

// ReplayAt compares again with what was stored when a run came in. It uses
// saved evidence only and sends nothing.
func (s Store) ReplayAt(ctx context.Context, caseID, runID string) (Replay, error) {
	v := Replay{Rule: "cti-compare/2", Evidence: []string{}}
	c, err := s.Case(ctx, caseID)
	if err != nil {
		return v, err
	}
	if !ValidID(runID) {
		return v, ErrMissing
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT created_at FROM cti.runs WHERE id=$1 AND case_id=$2`, runID, caseID).Scan(&v.At); err != nil {
		return v, missing(err)
	}
	runs, err := s.Runs(ctx, caseID, v.At)
	if err != nil {
		return v, err
	}
	for _, r := range runs {
		v.Evidence = append(v.Evidence, r.Hash)
	}
	v.At, v.Window, v.Diffs = v.At.UTC(), c.Window, Compare(runs, c.Sources, c.Window)
	return v, nil
}

func (s Store) BindConversation(ctx context.Context, conversation int64, caseID, phase string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO cti.conversations(conversation_id,case_id,phase) VALUES($1,$2,$3)`, conversation, caseID, phase)
	return err
}

func (s Store) CaseOfConversation(ctx context.Context, conversation int64) (caseID, phase string, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT case_id,phase FROM cti.conversations WHERE conversation_id=$1`, conversation).Scan(&caseID, &phase)
	return caseID, phase, missing(err)
}
