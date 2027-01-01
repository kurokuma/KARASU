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
	LeadWaiting    = "waiting" // asked by a person, not yet part of a loop
	LeadOpen       = "open"
	LeadAnswered   = "answered"
	LeadUnanswered = "unanswered"
	LeadRejected   = "rejected" // by a person

	LeadPerson = "person"

	MaxLeads   = 3 // per turn of the planner
	MaxLoops   = 5
	keepLeads  = 100
	maxWaiting = 20
)

type Lead struct {
	ID       string   `json:"id"`
	Author   string   `json:"author,omitempty"` // LeadPerson, or empty for the planner
	Round    int      `json:"round"`            // 0 while it waits
	Loop     int      `json:"loop"`
	Question string   `json:"question"`
	Why      string   `json:"why"`
	Values   []string `json:"values"` // where to begin; a lookup checks them again
	Status   string   `json:"status"`
	Answer   string   `json:"answer,omitempty"`
	Refs     []Ref    `json:"refs"`
	// From are the earlier questions this one came out of, Basis the evidence
	// that raised it and Runs the evidence that its worker brought.
	From    []string   `json:"from,omitempty"`
	Basis   []Ref      `json:"basis,omitempty"`
	Runs    []string   `json:"runs,omitempty"`
	Note    string     `json:"note,omitempty"` // why a person rejected it
	Created time.Time  `json:"created"`
	Closed  *time.Time `json:"closed,omitempty"`
}

// LeadsOf are the questions of this round; loop 0 means all of them.
func (c Case) LeadsOf(loop int) []Lead {
	return slices.DeleteFunc(slices.Clone(c.Leads), func(l Lead) bool { return l.Round != c.Round || loop > 0 && l.Loop != loop })
}

// trimLeads forgets the oldest questions, but never one that still waits.
func (c *Case) trimLeads() {
	over := len(c.Leads) - keepLeads
	c.Leads = slices.DeleteFunc(c.Leads, func(l Lead) bool {
		if over <= 0 || l.Status == LeadWaiting || l.Status == LeadOpen {
			return false
		}
		over--
		return true
	})
}

func (c Case) lead(id string) (int, error) {
	if i := slices.IndexFunc(c.Leads, func(l Lead) bool { return l.ID == id }); i >= 0 {
		return i, nil
	}
	return 0, ErrMissing
}

// Waiting tells whether a person's question waits for a loop.
func (c Case) Waiting() bool {
	return slices.ContainsFunc(c.Leads, func(l Lead) bool { return l.Status == LeadWaiting })
}

// AdoptLeads hands the waiting questions to a loop, as many as it takes. They
// move to the end, so that the numbers of the others stay as they were.
func (c *Case) AdoptLeads(loop int) {
	adopted := []Lead{}
	c.Leads = slices.DeleteFunc(c.Leads, func(l Lead) bool {
		if l.Status != LeadWaiting || len(adopted) == MaxLeads {
			return false
		}
		l.Status, l.Round, l.Loop = LeadOpen, c.Round, loop
		adopted = append(adopted, l)
		return true
	})
	c.Leads = append(c.Leads, adopted...)
}

// ReturnLeads is for a new round: what a stop left open is asked again if a
// person asked it, and closed if the planner did.
func (c *Case) ReturnLeads() {
	now := time.Now().UTC()
	for i, l := range c.Leads {
		if l.Status != LeadOpen {
			continue
		}
		if l.Author == LeadPerson {
			c.Leads[i].Status, c.Leads[i].Round, c.Leads[i].Loop = LeadWaiting, 0, 0
		} else {
			c.Leads[i].Status, c.Leads[i].Closed = LeadUnanswered, &now
		}
	}
}

// askedLead checks what a person typed. Unlike the planner's, these values may be
// new to the case: naming one is the same decision as choosing the target.
func askedLead(question, why string, values []string) (Lead, error) {
	l := Lead{Author: LeadPerson, Question: strings.TrimSpace(clean(question)), Why: strings.TrimSpace(clean(why)), Values: []string{}, Status: LeadWaiting, Refs: []Ref{}}
	if l.Question == "" || len(l.Question)+len(l.Why) > 4096 || len(values) > 10 {
		return l, ErrInvalid
	}
	for _, v := range values {
		t, err := Normalize(v)
		if err != nil {
			return l, ErrInvalid
		}
		if !slices.Contains(l.Values, t.Value) {
			l.Values = append(l.Values, t.Value)
		}
	}
	return l, nil
}

// AskLead adds a person's question. With replaces it is a better version of an
// earlier one, which is then no longer worked on.
func (s Store) AskLead(ctx context.Context, caseID, question, why string, values []string, replaces string) (Lead, error) {
	l, err := askedLead(question, why, values)
	if err != nil {
		return l, err
	}
	l.ID, l.Created = NewID(), time.Now().UTC()
	_, err = s.Update(ctx, caseID, "lead_add", l.Question, func(c *Case) error {
		if c.Status == StatusCancelled {
			return ErrLocked
		}
		waiting := 0
		for _, x := range c.Leads {
			if x.Status == LeadWaiting {
				waiting++
			}
		}
		if waiting >= maxWaiting {
			return ErrLocked
		}
		if replaces != "" {
			i, err := c.lead(replaces)
			if err != nil {
				return err
			}
			switch c.Leads[i].Status {
			case LeadWaiting: // that one can be edited
				return ErrLocked
			case LeadOpen:
				c.Leads[i].Status, c.Leads[i].Note, c.Leads[i].Closed = LeadRejected, "質問を修正した", &l.Created
			}
			l.From = []string{replaces}
		}
		c.Leads = append(c.Leads, l)
		c.trimLeads()
		return nil
	})
	return l, err
}

// EditLead changes a question that nobody works on yet.
func (s Store) EditLead(ctx context.Context, caseID, id, question, why string, values []string) error {
	n, err := askedLead(question, why, values)
	if err != nil {
		return err
	}
	_, err = s.Update(ctx, caseID, "lead_edit", n.Question, func(c *Case) error {
		i, err := c.lead(id)
		if err != nil {
			return err
		}
		if c.Leads[i].Status != LeadWaiting {
			return ErrLocked
		}
		c.Leads[i].Question, c.Leads[i].Why, c.Leads[i].Values = n.Question, n.Why, n.Values
		return nil
	})
	return err
}

// RejectLead sets a question or its answer aside. The planner sees the reason
// and does not ask it again. A question that still waits is taken back.
func (s Store) RejectLead(ctx context.Context, caseID, id, note string) error {
	note = strings.TrimSpace(clean(note))
	if len(note) > 2048 {
		return ErrInvalid
	}
	_, err := s.Update(ctx, caseID, "lead_reject", note, func(c *Case) error {
		i, err := c.lead(id)
		if err != nil {
			return err
		}
		switch c.Leads[i].Status {
		case LeadRejected:
			return ErrLocked
		case LeadWaiting:
			c.Leads = slices.Delete(c.Leads, i, i+1)
			return nil
		}
		if note == "" {
			return ErrInvalid
		}
		now := time.Now().UTC()
		c.Leads[i].Status, c.Leads[i].Note, c.Leads[i].Closed = LeadRejected, note, &now
		return nil
	})
	return err
}

// CreditLead records which question brought a piece of evidence. What was there
// before the question, or came from another one, is not counted.
func (s Store) CreditLead(ctx context.Context, caseID, id string, runs []Run) error {
	_, err := s.Update(ctx, caseID, "", "", func(c *Case) error {
		i, err := c.lead(id)
		if err != nil {
			return err
		}
		for _, r := range runs {
			taken := slices.ContainsFunc(c.Leads, func(l Lead) bool { return slices.Contains(l.Runs, r.ID) })
			if r.Status != "failed" && !taken && r.Collected.After(c.Leads[i].Created) && len(c.Leads[i].Runs) < 100 {
				c.Leads[i].Runs = append(c.Leads[i].Runs, r.ID)
			}
		}
		return nil
	})
	return err
}

// Plan stores what the planner asks in one loop. A loop is planned once.
func (s Store) Plan(ctx context.Context, caseID string, loop int, leads []Lead) ([]Lead, error) {
	if len(leads) > MaxLeads {
		return nil, ErrInvalid
	}
	now := time.Now().UTC()
	for i, l := range leads {
		l.Question, l.Why = strings.TrimSpace(clean(l.Question)), strings.TrimSpace(clean(l.Why))
		if l.Question == "" || l.Why == "" || len(l.Question)+len(l.Why) > 4096 || len(l.Values) > 10 || len(l.Basis) > 20 || len(l.From) > 10 {
			return nil, ErrInvalid
		}
		if err := checkRefs(ctx, s.DB, caseID, l.Basis); err != nil {
			return nil, err
		}
		values := []string{}
		for _, v := range l.Values {
			if v = strings.TrimSpace(clean(v)); v != "" && len(v) <= 2048 {
				values = append(values, v)
			}
		}
		leads[i] = Lead{ID: NewID(), Loop: loop, Question: l.Question, Why: l.Why, Values: values, Status: LeadOpen, Refs: []Ref{}, From: l.From, Basis: l.Basis, Created: now}
	}
	_, err := s.Update(ctx, caseID, "plan", "", func(c *Case) error {
		now := c.LeadsOf(loop)
		if c.Status != StatusRunning || slices.ContainsFunc(now, func(l Lead) bool { return l.Author == "" }) {
			return ErrLocked
		}
		if len(now)+len(leads) > MaxLeads {
			return ErrInvalid
		}
		before := slices.DeleteFunc(c.LeadsOf(0), func(l Lead) bool { return l.Loop >= loop })
		for i := range leads {
			from := []string{}
			for _, id := range leads[i].From {
				if !slices.ContainsFunc(before, func(l Lead) bool { return l.ID == id }) {
					return ErrMissing
				}
			}
			for _, l := range before { // also what the planner did not say: the evidence came from that question
				if slices.Contains(leads[i].From, l.ID) || slices.ContainsFunc(leads[i].Basis, func(r Ref) bool { return slices.Contains(l.Runs, r.Run) }) {
					from = append(from, l.ID)
				}
			}
			leads[i].Round, leads[i].From = c.Round, from
		}
		c.Leads = append(c.Leads, leads...)
		c.trimLeads()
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
		i, err := c.lead(id)
		if err != nil {
			return err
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
