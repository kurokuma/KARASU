package cti

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// SettingRetention is the number of days a finished case is kept, "" for ever.
const SettingRetention = "cti_retention_days"

var RetentionDays = []int{30, 90, 180, 365, 730}

// Purged says what went and what the caller still has to remove elsewhere.
type Purged struct {
	Runs          int      `json:"runs"`
	Samples       int      `json:"samples"`
	Findings      int      `json:"findings"`
	Originals     int      `json:"originals"`
	Branches      int      `json:"branches"` // kept, no longer tied to this case
	Conversations []int64  `json:"-"`
	Jobs          []string `json:"-"` // Ghidra jobs that no other case uses
}

const purgeable = `('complete','partial','failed','stopped','cancelled')`

// DeleteCase removes a case and everything that only belongs to it. Originals
// shared with another case stay, and so do branches and reviewed playbooks.
func (s Store) DeleteCase(ctx context.Context, id, trigger string, ok func(Case) bool) (Purged, error) {
	var p Purged
	err := s.tx(ctx, func(tx *sql.Tx) error {
		c, err := getCase(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if c.Status == StatusQueued || c.Status == StatusRunning || ok != nil && !ok(c) {
			return ErrLocked
		}
		if _, err := tx.ExecContext(ctx, `SET LOCAL cti.purge='on'`); err != nil {
			return err
		}
		if p.Conversations, err = collect(ctx, tx, func(rows *sql.Rows, v *int64) error { return rows.Scan(v) }, `SELECT conversation_id FROM cti.conversations WHERE case_id=$1`, id); err != nil {
			return err
		}
		if p.Jobs, err = collect(ctx, tx, func(rows *sql.Rows, v *string) error { return rows.Scan(v) }, `SELECT DISTINCT ghidra_job FROM cti.samples a WHERE case_id=$1 AND ghidra_job<>''
AND NOT EXISTS(SELECT FROM cti.samples b WHERE b.ghidra_job=a.ghidra_job AND b.case_id<>$1)`, id); err != nil {
			return err
		}
		hashes, err := collect(ctx, tx, func(rows *sql.Rows, v *string) error { return rows.Scan(v) }, `SELECT sha FROM cti.runs WHERE case_id=$1 UNION SELECT sha FROM cti.samples WHERE case_id=$1`, id)
		if err != nil {
			return err
		}
		for _, step := range []struct {
			n     *int
			query string
		}{
			{nil, `DELETE FROM cti.observations WHERE run_id IN (SELECT id FROM cti.runs WHERE case_id=$1)`},
			{nil, `DELETE FROM cti.facts WHERE run_id IN (SELECT id FROM cti.runs WHERE case_id=$1)`},
			{&p.Runs, `DELETE FROM cti.runs WHERE case_id=$1`},
			{&p.Samples, `DELETE FROM cti.samples WHERE case_id=$1`},
			{&p.Findings, `DELETE FROM cti.findings WHERE case_id=$1`},
			{nil, `DELETE FROM cti.reviews WHERE case_id=$1 OR other_id=$1`},
			{nil, `DELETE FROM cti.observe_requests WHERE case_id=$1`},
			{nil, `DELETE FROM cti.conversations WHERE case_id=$1`},
			{nil, `UPDATE cti.hunt_decisions SET case_id=NULL WHERE case_id=$1`},
			{nil, `DELETE FROM cti.playbooks WHERE case_id=$1 AND NOT EXISTS(SELECT FROM cti.playbooks WHERE case_id=$1 AND status<>'draft')`},
			{nil, `UPDATE cti.playbooks SET case_id=NULL WHERE case_id=$1`},
			{&p.Branches, `UPDATE cti.cases SET parent=NULL,body=body-'parent' WHERE parent=$1`},
			{nil, `DELETE FROM cti.audit WHERE case_id=$1`},
			{nil, `DELETE FROM cti.cases WHERE id=$1`},
		} {
			res, err := tx.ExecContext(ctx, step.query, id)
			if err != nil {
				return err
			}
			if step.n != nil {
				n, _ := res.RowsAffected()
				*step.n = int(n)
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM cti.evidence e WHERE e.sha IN (SELECT jsonb_array_elements_text($1::jsonb))
AND NOT EXISTS(SELECT FROM cti.runs r WHERE r.sha=e.sha) AND NOT EXISTS(SELECT FROM cti.samples x WHERE x.sha=e.sha)`, toJSON(hashes))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		p.Originals = int(n)
		_, err = tx.ExecContext(ctx, `INSERT INTO cti.deletions(case_id,trigger,body) VALUES($1,$2,$3::jsonb)`, id, trigger, toJSON(p))
		return err
	})
	return p, err
}

// Expired reports whether the retention period has passed for a case. A case
// that is checked regularly, or that a person marked, is kept.
func (c Case) Expired(days int, now time.Time) bool {
	return days > 0 && !c.Keep && c.DueAt == nil && c.Updated.Before(now.AddDate(0, 0, -days)) &&
		slices.Contains([]string{StatusComplete, StatusPartial, StatusFailed, StatusStopped, StatusCancelled}, c.Status)
}

// ExpiredCases lists what the retention period would delete now, oldest first.
func (s Store) ExpiredCases(ctx context.Context, days int, now time.Time) ([]Case, error) {
	list, err := collect(ctx, s.DB, body[Case], `SELECT body FROM cti.cases WHERE status IN `+purgeable+` AND due_at IS NULL ORDER BY updated_at`)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(c Case) bool { return !c.Expired(days, now) }), nil
}
