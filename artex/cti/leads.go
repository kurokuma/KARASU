package cti

import (
	"context"
	"slices"
	"strings"
	"time"
)

// A lead is one open question of a case. As in ARTEX's own engine, a planner
// only asks and a worker takes one question and answers it from evidence.
const (
	LeadOpen       = "open"
	LeadAnswered   = "answered"
	LeadUnanswered = "unanswered"

	MaxLeads  = 3 // per turn of the planner
	MaxLoops  = 5
	keepLeads = 100
)

type Lead struct {
	ID       string     `json:"id"`
	Round    int        `json:"round"`
	Loop     int        `json:"loop"`
	Question string     `json:"question"`
	Why      string     `json:"why"`
	Values   []string   `json:"values"` // where to begin; a lookup checks them again
	Status   string     `json:"status"`
	Answer   string     `json:"answer,omitempty"`
	Refs     []Ref      `json:"refs"`
	Created  time.Time  `json:"created"`
	Closed   *time.Time `json:"closed,omitempty"`
}

// LeadsOf are the questions of this round; loop 0 means all of them.
func (c Case) LeadsOf(loop int) []Lead {
	return slices.DeleteFunc(slices.Clone(c.Leads), func(l Lead) bool { return l.Round != c.Round || loop > 0 && l.Loop != loop })
}

// Plan stores what the planner asks in one loop. A loop is planned once.
func (s Store) Plan(ctx context.Context, caseID string, loop int, leads []Lead) ([]Lead, error) {
	if len(leads) > MaxLeads {
		return nil, ErrInvalid
	}
	now := time.Now().UTC()
	for i, l := range leads {
		l.Question, l.Why = strings.TrimSpace(clean(l.Question)), strings.TrimSpace(clean(l.Why))
		if l.Question == "" || l.Why == "" || len(l.Question)+len(l.Why) > 4096 || len(l.Values) > 10 {
			return nil, ErrInvalid
		}
		values := []string{}
		for _, v := range l.Values {
			if v = strings.TrimSpace(clean(v)); v != "" && len(v) <= 2048 {
				values = append(values, v)
			}
		}
		leads[i] = Lead{ID: NewID(), Loop: loop, Question: l.Question, Why: l.Why, Values: values, Status: LeadOpen, Refs: []Ref{}, Created: now}
	}
	_, err := s.Update(ctx, caseID, "plan", "", func(c *Case) error {
		if c.Status != StatusRunning || len(c.LeadsOf(loop)) > 0 {
			return ErrLocked
		}
		for i := range leads {
			leads[i].Round = c.Round
		}
		c.Leads = append(c.Leads, leads...)
		c.Leads = c.Leads[max(0, len(c.Leads)-keepLeads):]
		return nil
	})
	return leads, err
}

// CloseLead stores the answer to one question. An answer needs evidence; "could
// not be found out" does not.
func (s Store) CloseLead(ctx context.Context, caseID, id, status, answer string, refs []Ref) error {
	answer = strings.TrimSpace(clean(answer))
	if status != LeadAnswered && status != LeadUnanswered || answer == "" || len(answer) > 8<<10 || len(refs) > 100 || status == LeadAnswered && len(refs) == 0 {
		return ErrInvalid
	}
	if err := checkRefs(ctx, s.DB, caseID, refs); err != nil {
		return err
	}
	_, err := s.Update(ctx, caseID, "lead", status, func(c *Case) error {
		i := slices.IndexFunc(c.Leads, func(l Lead) bool { return l.ID == id })
		if i < 0 {
			return ErrMissing
		}
		if c.Leads[i].Status != LeadOpen {
			return ErrLocked
		}
		now := time.Now().UTC()
		c.Leads[i].Status, c.Leads[i].Answer, c.Leads[i].Refs, c.Leads[i].Closed = status, answer, orEmpty(refs), &now
		return nil
	})
	return err
}

// DropLeads closes what the workers of a loop left open.
func (s Store) DropLeads(ctx context.Context, caseID string, loop int) error {
	_, err := s.Update(ctx, caseID, "", "", func(c *Case) error {
		now := time.Now().UTC()
		for i, l := range c.Leads {
			if l.Round == c.Round && l.Loop == loop && l.Status == LeadOpen {
				c.Leads[i].Status, c.Leads[i].Closed = LeadUnanswered, &now
			}
		}
		return nil
	})
	return err
}
