package server

// Candidates for the next case, themes over many hosts, and procedures drafted
// from finished cases. Choosing reads only what is on this server.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/db"
)

const (
	ctiHuntAutoMax = cti.HuntPicks
	ctiHuntShown   = 30
)

// huntSettings are the daily run, on until switched off, and how many of its
// picks become cases by themselves, none until the operator says so.
func (r *ctiRunner) huntSettings() (on bool, auto int, err error) {
	v, _, err := r.s.m.pg.GetSetting(cti.SettingHunt)
	if err != nil {
		return false, 0, err
	}
	n, _, err := r.s.m.pg.GetSetting(cti.SettingHuntAuto)
	auto, _ = strconv.Atoi(n)
	return v != "off", min(max(auto, 0), ctiHuntAutoMax), err
}

// dailyHunt runs once a day after 06:00 in Japan, or at the next start.
func (r *ctiRunner) dailyHunt(ctx context.Context, now time.Time) {
	on, auto, err := r.huntSettings()
	if err != nil || !on {
		return
	}
	r.huntBusy.Lock()
	defer r.huntBusy.Unlock()
	if now.Sub(r.huntTried) < time.Hour { // a failure is not repeated every minute
		return
	}
	last, err := r.store.LastDailyHunt(ctx)
	if err != nil || !last.Before(cti.HuntDay(now)) {
		return
	}
	r.huntTried = now
	h, err := r.store.RunHunt(ctx, r.activeFeeds(), "daily", now)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[cti] hunt: %v", err)
		}
		return
	}
	for _, p := range h.Picks[:min(len(h.Picks), auto)] {
		if err := r.adopt(ctx, h.ID, p); err != nil {
			log.Printf("[cti] hunt %s: start a case: %v", h.ID, err)
		}
	}
}

// adopt starts a case for a pick with the sources that are ready.
func (r *ctiRunner) adopt(ctx context.Context, hunt string, p cti.HuntHost) error {
	t, err := cti.Normalize(p.Host)
	if err != nil {
		return err
	}
	c := cti.Case{Question: p.Question, Target: t, Window: 24, Budget: cti.DefaultBudget}
	for _, s := range cti.Providers() {
		if r.ready(s) {
			c.Sources = append(c.Sources, s.Key)
		}
	}
	a, err := r.s.m.pg.GetAgentByKey(agent.CTIAgentKey)
	if err != nil {
		return err
	}
	c.Analyze = a != nil && a.Enabled && r.s.resolveChatAgent(&db.Conversation{AgentKey: agent.CTIAgentKey}) != nil
	if c, err = r.store.CreateCase(ctx, c, "", nil); err != nil {
		return err
	}
	r.kick()
	return r.store.Decide(ctx, hunt, cti.HuntDecision{Host: p.Host, Decision: "adopt", Reviewer: "auto", Case: c.ID})
}

func (r *ctiRunner) getHunt(w http.ResponseWriter, req *http.Request) error {
	on, auto, err := r.huntSettings()
	if err != nil {
		return err
	}
	list, err := r.store.Hunts(req.Context(), ctiHuntShown)
	if err != nil {
		return err
	}
	states, err := r.store.FeedStates(req.Context())
	if err != nil {
		return err
	}
	for i := range list { // the lists of older runs would make the answer large
		if i > 0 {
			list[i].Runners, list[i].Themes = []cti.HuntHost{}, []cti.Theme{}
		}
	}
	writeJSON(w, 200, map[string]any{"daily": on, "auto": auto, "runs": list, "imported": states[cti.FeedOpenDir].Items})
	return nil
}

func (r *ctiRunner) putHunt(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Daily *bool `json:"daily"`
		Auto  *int  `json:"auto"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	values := map[string]string{}
	if in.Daily != nil {
		values[cti.SettingHunt] = map[bool]string{true: "on", false: "off"}[*in.Daily]
	}
	if in.Auto != nil {
		if *in.Auto < 0 || *in.Auto > ctiHuntAutoMax {
			return cti.ErrInvalid
		}
		values[cti.SettingHuntAuto] = strconv.Itoa(*in.Auto)
	}
	if err := r.s.m.pg.SetSettingsAtomic(req.Context(), values); err != nil {
		return err
	}
	return r.getHunt(w, req)
}

func (r *ctiRunner) runHunt(w http.ResponseWriter, req *http.Request) error {
	if !r.huntBusy.TryLock() {
		return cti.ErrLocked
	}
	defer r.huntBusy.Unlock()
	h, err := r.store.RunHunt(req.Context(), r.activeFeeds(), "manual", time.Now())
	if err == nil {
		writeJSON(w, 201, h)
	}
	return err
}

func (r *ctiRunner) decideHunt(w http.ResponseWriter, req *http.Request) error {
	var in struct{ Host, Decision, Reviewer, Reason string }
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if !slices.Contains([]string{"skip", "hold"}, in.Decision) { // a pick is adopted by creating its case
		return cti.ErrInvalid
	}
	err := r.store.Decide(req.Context(), req.PathValue("id"), cti.HuntDecision{Host: in.Host, Decision: in.Decision, Reviewer: in.Reviewer, Reason: in.Reason})
	if err == nil {
		writeJSON(w, 201, map[string]any{"saved": true})
	}
	return err
}

func (r *ctiRunner) importHunt(w http.ResponseWriter, req *http.Request) error {
	_, raw, err := ctiFile(w, req, cti.MaxImport)
	if err != nil {
		return err
	}
	items, issues, err := cti.ParseOpenDir(raw)
	if err != nil {
		return err
	}
	if err := r.store.SaveOpenDir(req.Context(), items, time.Now()); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": len(items), "error_count": len(issues), "errors": issues[:min(len(issues), 100)]})
	return nil
}

func (r *ctiRunner) replayHunt(w http.ResponseWriter, req *http.Request) error {
	q := req.URL.Query()
	if !r.huntBusy.TryLock() {
		return cti.ErrLocked
	}
	defer r.huntBusy.Unlock()
	v, err := r.store.ReplayHunt(req.Context(), r.activeFeeds(), atoiDefault(q.Get("days"), 7), q.Get("basis") == "seen", time.Now())
	if err == nil {
		writeJSON(w, 200, v)
	}
	return err
}

func (r *ctiRunner) listPlaybooks(w http.ResponseWriter, req *http.Request) error {
	list, err := r.store.Playbooks(req.Context())
	if err == nil {
		writeJSON(w, 200, map[string]any{"playbooks": list})
	}
	return err
}

// draftPlaybook makes a draft from a finished case, by rules.
func (r *ctiRunner) draftPlaybook(w http.ResponseWriter, req *http.Request) error {
	d, err := r.store.Detail(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	title, text, err := cti.DraftPlaybook(d)
	if err != nil {
		return err
	}
	p, err := r.store.AddPlaybook(req.Context(), cti.Playbook{Case: d.ID, Kind: d.Target.Kind, Status: cti.PlaybookDraft, Title: title, Body: text, Author: "auto"})
	if err == nil {
		writeJSON(w, 201, p)
	}
	return err
}

// putPlaybook stores a person's version: edited, reviewed or retired.
func (r *ctiRunner) putPlaybook(w http.ResponseWriter, req *http.Request) error {
	var in struct{ Status, Title, Body, Reviewer string }
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if in.Reviewer == "auto" {
		return cti.ErrInvalid
	}
	p, err := r.store.AddPlaybook(req.Context(), cti.Playbook{Previous: req.PathValue("id"), Status: in.Status, Title: in.Title, Body: in.Body, Author: in.Reviewer})
	if err == nil {
		writeJSON(w, 201, p)
	}
	return err
}

// playbookFor is the text for the agent, or nil.
func (r *ctiRunner) playbookFor(ctx context.Context, c cti.Case) (any, error) {
	if c.Playbook == "" {
		return nil, nil
	}
	p, err := r.store.Playbook(ctx, c.Playbook)
	if errors.Is(err, cti.ErrMissing) {
		return nil, nil
	}
	return map[string]any{"title": p.Title, "text": p.Body, "reviewed_by_person": p.Status == cti.PlaybookReviewed}, err
}
