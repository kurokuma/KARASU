package server

// The loop of the planner and the workers, ARTEX's way of exploring applied to
// evidence instead of a target: one conversation asks, others answer side by
// side, and the answers decide what is asked next.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
)

const (
	ctiPlanTurns = 12
	ctiWorkTurns = 15
	ctiLoopTime  = 90 * time.Second // the least that is worth starting a loop for
	ctiKeepTime  = 0.4              // of the time budget, for the analysis and its verification
)

func (c ctiSession) plan(ctx context.Context, in json.RawMessage) (any, error) {
	a, err := ctiArgs[struct{ Leads []cti.Lead }](in)
	if err != nil {
		return nil, err
	}
	k, err := c.r.store.Case(ctx, c.id)
	if err != nil {
		return nil, err
	}
	leads, err := c.r.store.Plan(ctx, c.id, k.Loop, a.Leads)
	return map[string]any{"saved": err == nil, "count": len(leads)}, err
}

func (r *ctiRunner) postLead(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Question, Why, Replaces string
		Values                  []string
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	l, err := r.store.AskLead(req.Context(), req.PathValue("id"), in.Question, in.Why, in.Values, in.Replaces)
	if err != nil {
		return err
	}
	r.stopLead(in.Replaces)
	writeJSON(w, 201, l)
	return nil
}

func (r *ctiRunner) patchLead(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Question, Why string
		Values        []string
		Reject        bool
		Note          string
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	id, lead := req.PathValue("id"), req.PathValue("lead")
	var err error
	if in.Reject {
		if err = r.store.RejectLead(req.Context(), id, lead, in.Note); err == nil {
			r.stopLead(lead)
		}
	} else {
		err = r.store.EditLead(req.Context(), id, lead, in.Question, in.Why, in.Values)
	}
	if err == nil {
		writeJSON(w, 200, map[string]bool{"saved": true})
	}
	return err
}

// stopLead ends the work on one question; the others go on.
func (r *ctiRunner) stopLead(id string) {
	if cancel, ok := r.working.Load(id); ok {
		cancel.(context.CancelFunc)()
	}
}

func (r *ctiRunner) work(ctx context.Context, c cti.Case, l cti.Lead) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.working.Store(l.ID, cancel)
	defer r.working.Delete(l.ID)
	now, err := r.store.Case(ctx, c.ID)
	if err != nil || !slices.ContainsFunc(now.LeadsOf(0), func(x cti.Lead) bool { return x.ID == l.ID && x.Status == cti.LeadOpen }) {
		return // rejected just before
	}
	if err := r.converse(ctx, c.ID, ctiWorkPhase+l.ID, agent.CTIWorkMessage, min(ctiWorkTurns, c.Budget.Turns)); err != nil && ctx.Err() == nil {
		log.Printf("[cti] case %s: work: %v", c.ID, err)
	}
}

// investigate never fails a case for what the model did: the analysis after it
// works with whatever was found. An error is one of the store.
func (r *ctiRunner) investigate(ctx context.Context, c cti.Case) error {
	keep := time.Duration(float64(c.Budget.Minutes) * ctiKeepTime * float64(time.Minute))
	staged, started, quiet := false, false, false
	// The planner has its number of loops. A person's questions are worked on
	// beyond it, and without a planner at all, as long as there is time.
	for loop := 1; ; loop++ {
		stop, skip := false, false
		now, err := r.store.Update(ctx, c.ID, "", "", func(c *cti.Case) error {
			if c.Status != cti.StatusRunning {
				return cti.ErrLocked
			}
			if slices.ContainsFunc(c.LeadsOf(0), func(l cti.Lead) bool { return l.Loop > loop }) { // done before a restart or a stop
				skip = true
				return nil
			}
			if c.Remaining()-keep < ctiLoopTime {
				stop = true
				return nil
			}
			c.Loop = loop
			if len(c.LeadsOf(loop)) == 0 {
				c.AdoptLeads(loop)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		if stop {
			break
		}
		open := func(l cti.Lead) bool { return l.Status == cti.LeadOpen }
		leads := now.LeadsOf(loop)
		plan := loop <= c.Budget.Loops && !quiet && (loop == 1 || now.Calls < now.Budget.Calls) && len(leads) < cti.MaxLeads &&
			!slices.ContainsFunc(leads, func(l cti.Lead) bool { return l.Author == "" })
		if !plan && !slices.ContainsFunc(leads, open) {
			if len(leads) > 0 { // all closed before a restart
				continue
			}
			break
		}
		if !staged {
			staged = true
			if err := r.stage(ctx, c.ID, "investigate"); err != nil {
				return err
			}
		}
		limited, cancel := context.WithTimeout(ctx, now.Remaining()-keep)
		before, err := r.store.Runs(ctx, c.ID, time.Time{})
		if err == nil && plan {
			if e := r.converse(limited, c.ID, "plan", agent.CTIPlanMessage, min(ctiPlanTurns, c.Budget.Turns)); e != nil && ctx.Err() == nil {
				log.Printf("[cti] case %s: plan: %v", c.ID, e)
				if errors.Is(e, errCTINoLLM) { // the analysis reports it
					cancel()
					return nil
				}
			}
			planned := len(leads)
			if now, err = r.store.Case(ctx, c.ID); err == nil {
				leads = now.LeadsOf(loop)
				quiet = len(leads) == planned && !slices.ContainsFunc(leads, open) // nothing more to ask
			}
		}
		if err != nil {
			cancel()
			return err
		}
		if slices.ContainsFunc(leads, open) {
			started = true
		}
		var wg sync.WaitGroup
		for _, l := range leads {
			if open(l) {
				wg.Go(func() { r.work(limited, c, l) })
			}
		}
		wg.Wait()
		cancel()
		if ctx.Err() != nil {
			return ctx.Err() // the open questions are taken up again
		}
		if err := r.store.DropLeads(ctx, c.ID, loop); err != nil {
			return err
		}
		if now, err = r.store.Case(ctx, c.ID); err != nil {
			return err
		}
		after, err := r.store.Runs(ctx, c.ID, time.Time{})
		if err != nil {
			return err
		}
		if len(after) == len(before) && !slices.ContainsFunc(now.LeadsOf(loop), func(l cti.Lead) bool { return l.Status == cti.LeadAnswered || l.Status == cti.LeadRejected }) {
			quiet = true
		}
	}
	if !started {
		return nil
	}
	return r.compareLocal(ctx, c) // with the values that the workers brought
}
