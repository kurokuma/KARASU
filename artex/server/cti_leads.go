package server

// The loop of the planner and the workers, ARTEX's way of exploring applied to
// evidence instead of a target: one conversation asks, others answer side by
// side, and the answers decide what is asked next.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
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

// investigate never fails a case for what the model did: the analysis after it
// works with whatever was found. An error is one of the store.
func (r *ctiRunner) investigate(ctx context.Context, c cti.Case) error {
	keep := time.Duration(float64(c.Budget.Minutes) * ctiKeepTime * float64(time.Minute))
	started := false
	for loop := 1; loop <= c.Budget.Loops; loop++ {
		now, err := r.store.Update(ctx, c.ID, "", "", func(c *cti.Case) error {
			if c.Status != cti.StatusRunning {
				return cti.ErrLocked
			}
			c.Loop = loop
			return nil
		})
		if err != nil {
			return err
		}
		if len(now.LeadsOf(loop+1)) > 0 { // done before a restart or a stop
			continue
		}
		left := now.Remaining() - keep
		if left < ctiLoopTime || loop > 1 && now.Calls >= now.Budget.Calls {
			break
		}
		limited, cancel := context.WithTimeout(ctx, left)
		before, err := r.store.Runs(ctx, c.ID, time.Time{})
		if err == nil && len(now.LeadsOf(loop)) == 0 {
			if e := r.converse(limited, c.ID, "plan", agent.CTIPlanMessage, min(ctiPlanTurns, c.Budget.Turns)); e != nil && ctx.Err() == nil {
				log.Printf("[cti] case %s: plan: %v", c.ID, e)
				if errors.Is(e, errCTINoLLM) { // the analysis reports it
					cancel()
					return nil
				}
			}
			now, err = r.store.Case(ctx, c.ID)
		}
		if err != nil || len(now.LeadsOf(loop)) == 0 {
			cancel()
			if err != nil {
				return err
			}
			break
		}
		started = true
		var wg sync.WaitGroup
		for _, l := range now.LeadsOf(loop) {
			if l.Status == cti.LeadOpen {
				wg.Go(func() {
					if e := r.converse(limited, c.ID, ctiWorkPhase+l.ID, agent.CTIWorkMessage, min(ctiWorkTurns, c.Budget.Turns)); e != nil && ctx.Err() == nil {
						log.Printf("[cti] case %s: work: %v", c.ID, e)
					}
				})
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
		if len(after) == len(before) && !slices.ContainsFunc(now.LeadsOf(loop), func(l cti.Lead) bool { return l.Status == cti.LeadAnswered }) {
			break
		}
	}
	if !started {
		return nil
	}
	return r.compareLocal(ctx, c) // with the values that the workers brought
}
