package cti

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

const maxTrials = 20

// Trial is one repetition of the agent's analysis with the evidence that the
// first conclusion had. It never replaces the conclusion or the findings.
type Trial struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Until      time.Time `json:"until"` // evidence stored later is hidden from it
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion,omitempty"`
	Refs       []Ref     `json:"refs,omitempty"`
}

// CurrentTrial is the repetition in progress, or nil.
func (c *Case) CurrentTrial() *Trial {
	if i := slices.IndexFunc(c.Trials, func(t Trial) bool { return t.ID == c.Trial }); i >= 0 {
		return &c.Trials[i]
	}
	return nil
}

// StartTrial queues a repetition of a finished analysis.
func (c *Case) StartTrial(now time.Time) error {
	if c.Conclusion == "" || !slices.Contains([]string{StatusComplete, StatusPartial, StatusFailed, StatusStopped}, c.Status) {
		return ErrLocked
	}
	until := now
	if c.ConcludedAt != nil {
		until = *c.ConcludedAt
	}
	t := Trial{ID: NewID(), At: now, Until: until, Status: StatusQueued}
	c.Trials = append(c.Trials[max(0, len(c.Trials)-maxTrials+1):], t)
	c.Trial, c.TrialBefore, c.Status = t.ID, [2]string{c.Status, c.Reason}, StatusQueued
	return nil
}

// EndTrial gives the case back the state it had.
func (c *Case) EndTrial(status string) {
	if t := c.CurrentTrial(); t != nil {
		t.Status = status
	}
	c.Status, c.Reason, c.Stage = c.TrialBefore[0], c.TrialBefore[1], ""
	c.Trial, c.TrialBefore = "", [2]string{}
}

// See drops what a repetition must not know: later evidence and every finding
// that it did not make itself.
func (d *Detail) See(t Trial, own []Finding) {
	d.Runs = slices.DeleteFunc(d.Runs, func(r Run) bool { return r.Created.After(t.Until) })
	d.Findings, d.Conclusion, d.ConcludeRefs = own, t.Conclusion, t.Refs
}

// ConcludedAt reads the time of the last conclusion from the history, for cases
// that are older than the field.
func (s Store) ConcludedAt(ctx context.Context, caseID string) (*time.Time, error) {
	if !ValidID(caseID) {
		return nil, ErrMissing
	}
	var at sql.NullTime
	err := s.DB.QueryRowContext(ctx, `SELECT max(created_at) FROM cti.audit WHERE case_id=$1 AND action='conclusion'`, caseID).Scan(&at)
	if err != nil || !at.Valid {
		return nil, err
	}
	return &at.Time, nil
}

func (s Store) TrialFindings(ctx context.Context, caseID, trial string) ([]Finding, error) {
	return collect(ctx, s.DB, body[Finding], `SELECT body FROM cti.findings WHERE case_id=$1 AND body->>'trial'=$2 ORDER BY created_at`, caseID, trial)
}

// ConcludeTrial stores the conclusion of the repetition in progress.
func (s Store) ConcludeTrial(ctx context.Context, caseID, trial, summary string, refs []Ref) error {
	summary = strings.TrimSpace(clean(summary))
	if summary == "" || len(summary) > 16<<10 || len(refs) == 0 || len(refs) > 100 {
		return ErrInvalid
	}
	if err := checkRefs(ctx, s.DB, caseID, refs); err != nil {
		return err
	}
	_, err := s.Update(ctx, caseID, "trial_conclusion", trial, func(c *Case) error {
		t := c.CurrentTrial()
		if t == nil || t.ID != trial {
			return ErrLocked
		}
		t.Conclusion, t.Refs = summary, refs
		return nil
	})
	return err
}
