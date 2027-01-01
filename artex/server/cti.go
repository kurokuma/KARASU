package server

// Threat-intelligence cases, the module the KARASU fork adds to ARTEX. The
// rules and storage are in package cti; this file runs a case from start to
// end with ARTEX's own agent, settings and Ghidra sidecar.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ghidra"
)

const (
	ctiParallelCases = 2
	ctiPivots        = 5
)

type ctiRunner struct {
	s     *Server
	store cti.Store
	// transport and pause are replaced only by tests.
	transport  func() *cti.Client
	poll       time.Duration
	pacer      cti.Pacer
	yara       sync.Mutex
	analyzer   string   // socket of the isolated analyzer, "" without one
	recon      string   // socket of the runner of bbot, "" without one
	working    sync.Map // the questions that workers are on, each with what stops it
	asking     sync.Map // lookups under way, so that two workers do not send the same one
	feedBusy   sync.Mutex
	feedWake   chan struct{}
	huntBusy   sync.Mutex
	huntTried  time.Time
	expired    time.Time // last look for cases past the retention period
	assetsSeen time.Time // last comparison of the assets with the feeds

	mu         sync.Mutex
	running    map[string]context.CancelFunc
	cleaning   map[string]string // rule files being tried on clean files
	cleanError string            // the one whose last trial failed
	wake       chan struct{}
}

func (s *Server) startCTI() {
	s.cti = &ctiRunner{s: s, store: cti.Store{DB: s.m.pg.DB}, running: map[string]context.CancelFunc{}, cleaning: map[string]string{}, wake: make(chan struct{}, 1), feedWake: make(chan struct{}, 1),
		transport: func() *cti.Client { return &cti.Client{} }, poll: 3 * time.Second, analyzer: ctiAnalyzerPath(), recon: ctiReconPath()}
	if err := s.seedCTIAgent(); err != nil {
		log.Printf("[cti] seed agent: %v", err)
	}
	go s.cti.loop()
}

// loop starts queued cases and due re-checks. Cases that were running when the
// server stopped are queued again: every lookup is read-only, and one that
// already succeeded in this round is not repeated.
func (r *ctiRunner) loop() {
	ctx := r.s.ctx
	if list, err := r.store.CasesIn(ctx, cti.StatusRunning); err != nil {
		log.Printf("[cti] recover: %v", err)
	} else {
		for _, c := range list {
			_, _ = r.store.Update(ctx, c.ID, "recover", "", func(c *cti.Case) error { c.Status = cti.StatusQueued; return nil })
		}
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		r.dispatch(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-r.wake:
		}
	}
}

func (r *ctiRunner) kick() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *ctiRunner) dispatch(ctx context.Context) {
	now := time.Now().UTC()
	if due, err := r.store.DueCases(ctx, now); err == nil {
		for _, c := range due {
			_, _ = r.store.Update(ctx, c.ID, "scheduled", c.Schedule, func(c *cti.Case) error {
				newCTIRound(c, now)
				return c.SetSchedule(c.Schedule, now)
			})
		}
	}
	queued, err := r.store.CasesIn(ctx, cti.StatusQueued)
	if err != nil {
		return
	}
	for _, c := range queued {
		r.mu.Lock()
		_, busy := r.running[c.ID]
		if busy || len(r.running) >= ctiParallelCases {
			r.mu.Unlock()
			continue
		}
		runCtx, cancel := context.WithCancel(ctx)
		r.running[c.ID] = cancel
		r.mu.Unlock()
		go func(id string) {
			defer func() {
				cancel()
				r.mu.Lock()
				delete(r.running, id)
				r.mu.Unlock()
				r.kick()
			}()
			r.run(runCtx, id)
		}(c.ID)
	}
}

func newCTIRound(c *cti.Case, now time.Time) {
	c.Round++
	c.Status, c.Stage, c.Reason, c.AgentError = cti.StatusQueued, "", "", ""
	c.ReturnLeads()
	c.Calls, c.SpentSeconds, c.Loop, c.RoundStarted, c.Changed = 0, 0, 0, now, nil
}

func (r *ctiRunner) halt(id string) {
	r.mu.Lock()
	if cancel := r.running[id]; cancel != nil {
		cancel()
	}
	r.mu.Unlock()
}

// run takes one case through collection, sample analysis, pivoting, analysis
// and verification.
func (r *ctiRunner) run(ctx context.Context, id string) {
	c, err := r.store.Update(ctx, id, "start", "", func(c *cti.Case) error {
		if c.Status != cti.StatusQueued {
			return cti.ErrLocked
		}
		c.Status, c.Reason, c.AgentError = cti.StatusRunning, "", ""
		return nil
	})
	if err != nil {
		return
	}
	if c.Trial != "" {
		r.trial(ctx, c)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, max(c.Remaining(), 0))
	defer cancel()
	stopClock := r.clock(id)
	reason, err := r.stages(ctx, c)
	stopClock()

	// The case context may be over; the outcome must still be saved.
	save, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	status := cti.StatusComplete
	switch {
	case r.s.ctx.Err() != nil:
		return // shutting down: the next start picks the case up again
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		status, reason = cti.StatusPartial, "time_budget"
	case err != nil:
		log.Printf("[cti] case %s: %v", id, err)
		status, reason = cti.StatusFailed, "error"
	case reason != "resolved":
		status = cti.StatusPartial
	}
	if _, err := r.store.Update(save, id, "finish", reason, func(c *cti.Case) error {
		c.Stage = ""
		if c.Status == cti.StatusRunning { // a stop or cancel already set its own status
			c.Status, c.Reason = status, reason
		}
		return nil
	}); err != nil {
		log.Printf("[cti] case %s finish: %v", id, err)
		return
	}
	go r.tell(r.s.ctx, id)
}

// clock charges the time budget while the case runs, so a stop, a crash or a
// resume cannot reset it.
func (r *ctiRunner) clock(id string) (stop func()) {
	done, finished := make(chan struct{}), make(chan struct{})
	last := time.Now()
	charge := func() {
		n := int(math.Ceil(time.Since(last).Seconds()))
		last = time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = r.store.Update(ctx, id, "", "", func(c *cti.Case) error { c.SpentSeconds += n; return nil })
	}
	go func() {
		defer close(finished)
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				charge()
				return
			case <-t.C:
				charge()
			}
		}
	}()
	return func() { close(done); <-finished }
}

func (r *ctiRunner) stage(ctx context.Context, id, name string) error {
	_, err := r.store.Update(ctx, id, "stage", name, func(c *cti.Case) error {
		if c.Status != cti.StatusRunning {
			return cti.ErrLocked
		}
		c.Stage = name
		return nil
	})
	return err
}

func (r *ctiRunner) stages(ctx context.Context, c cti.Case) (string, error) {
	halted := func(err error) error { // a stop is not an error of the case
		if ctx.Err() != nil || errors.Is(err, cti.ErrLocked) {
			return nil
		}
		return err
	}
	var outOfCalls atomic.Bool
	lookup := func(source, kind, value string) error {
		_, err := r.lookup(ctx, c.ID, source, kind, value)
		if errors.Is(err, errCTIBudget) {
			outOfCalls.Store(true)
			return nil
		}
		for _, refused := range []error{cti.ErrInvalid, cti.ErrLocked, errCTIStop, errCTIQuota, errCTIScope, errCTIDepth} {
			if errors.Is(err, refused) {
				return nil // private address, no key, refused key: it stays listed as a gap
			}
		}
		return err
	}

	if err := r.stage(ctx, c.ID, "collect"); err != nil {
		return "", halted(err)
	}
	kind, value := c.Target.Host()
	// Side by side: a slow source must not use up the time of the others.
	var wg sync.WaitGroup
	failed := make([]error, len(c.Sources))
	for i, source := range c.Sources {
		if cti.Supports(source, kind) {
			wg.Go(func() { failed[i] = lookup(source, kind, value) })
		}
	}
	wg.Wait()
	if err := errors.Join(failed...); err != nil {
		return "", halted(err)
	}

	if err := r.stage(ctx, c.ID, "samples"); err != nil {
		return "", halted(err)
	}
	samplesOK, err := r.samples(ctx, c)
	if err != nil {
		return "", halted(err)
	}

	if err := r.stage(ctx, c.ID, "pivot"); err != nil {
		return "", halted(err)
	}
	if c.Budget.Depth > 0 && kind != cti.KindIP {
		runs, err := r.store.Runs(ctx, c.ID, time.Time{})
		if err != nil {
			return "", halted(err)
		}
		for _, ip := range ctiPivotIPs(c, runs) {
			for _, source := range c.Sources {
				if cti.Supports(source, cti.KindIP) && cti.Source(source).Pivots(r.plan(source)) {
					if err := lookup(source, cti.KindIP, ip); err != nil {
						return "", halted(err)
					}
				}
			}
		}
	}

	// After the lookups, so that the values they brought are compared too.
	if err := r.stage(ctx, c.ID, "feeds"); err != nil {
		return "", halted(err)
	}
	if err := r.compareLocal(ctx, c); err != nil {
		return "", halted(err)
	}

	agentOK := true
	if c.Analyze {
		if err := r.investigate(ctx, c); err != nil {
			return "", halted(err)
		}
		if err := r.stage(ctx, c.ID, "analyze"); err != nil {
			return "", halted(err)
		}
		if err := r.converse(ctx, c.ID, "analyze", agent.CTIAnalyzeMessage, c.Budget.Turns); err != nil {
			if ctx.Err() != nil {
				return "", nil
			}
			agentOK = false
			if _, err := r.store.Update(ctx, c.ID, "agent_failed", "", func(c *cti.Case) error { c.AgentError = cti.Mask(err.Error()); return nil }); err != nil {
				return "", halted(err)
			}
			if errors.Is(err, errCTINoLLM) {
				return "agent_skipped", nil
			}
		}
		d, err := r.store.Detail(ctx, c.ID)
		if err != nil {
			return "", halted(err)
		}
		drafted := slices.ContainsFunc(cti.CurrentFindings(d.Findings), func(f cti.Finding) bool { return f.Author == "agent" })
		if agentOK && drafted {
			if err := r.stage(ctx, c.ID, "verify"); err != nil {
				return "", halted(err)
			}
			if err := r.converse(ctx, c.ID, "verify", agent.CTIVerifyMessage, c.Budget.Turns); err != nil && ctx.Err() == nil {
				agentOK = false
				_, _ = r.store.Update(ctx, c.ID, "agent_failed", "", func(c *cti.Case) error { c.AgentError = cti.Mask(err.Error()); return nil })
			}
		}
	}

	current, err := r.store.Case(ctx, c.ID)
	if err != nil {
		return "", halted(err)
	}
	runs, err := r.store.Runs(ctx, c.ID, time.Time{})
	if err != nil {
		return "", halted(err)
	}
	open := cti.Unfinished(current, runs)
	// A source without a key stays listed as a gap, but the case does not wait
	// for a contract as long as another source answered.
	answered := slices.ContainsFunc(c.Sources, func(x string) bool { return cti.Supports(x, kind) && !slices.Contains(open, x) })
	gaps := slices.DeleteFunc(open, func(x string) bool {
		return cti.OptionalSource(x) || answered && !r.ready(cti.Source(x))
	})
	late, err := r.store.Samples(ctx, c.ID)
	if err != nil {
		return "", halted(err)
	}
	if slices.ContainsFunc(late, func(x cti.Sample) bool { return x.Status == "queued" }) { // added after the sample stage
		samplesOK = false
	}
	switch {
	case outOfCalls.Load():
		return "call_budget", nil
	case !agentOK:
		return "agent_failed", nil
	case c.Analyze && current.ConcludedRound != c.Round:
		return "no_conclusion", nil
	case len(gaps) > 0:
		return "sources_incomplete", nil
	case !samplesOK:
		return "sample_incomplete", nil
	}
	return "resolved", nil
}

// ctiPivotIPs picks the newest addresses tied to a domain or a file. Values
// from private evidence are used only when the operator allowed it.
func ctiPivotIPs(c cti.Case, runs []cti.Run) []string {
	type candidate struct {
		ip string
		at time.Time
	}
	best := map[string]time.Time{}
	for _, r := range runs {
		if r.Round != c.Round && !r.Imported && !r.Private || !r.Valid || r.Private && !c.SharePrivate || r.Depth > 0 {
			continue
		}
		for _, f := range r.Facts {
			if f.Kind != cti.KindIP || !cti.PublicIP(f.Value) {
				continue
			}
			at := time.Time{}
			if f.Observed != nil {
				at = *f.Observed
			}
			if old, ok := best[f.Value]; !ok || at.After(old) {
				best[f.Value] = at
			}
		}
	}
	list := make([]candidate, 0, len(best))
	for ip, at := range best {
		list = append(list, candidate{ip, at})
	}
	slices.SortFunc(list, func(a, b candidate) int {
		if n := b.at.Compare(a.at); n != 0 {
			return n
		}
		return strings.Compare(a.ip, b.ip)
	})
	out := []string{}
	for _, x := range list[:min(len(list), ctiPivots)] {
		out = append(out, x.ip)
	}
	return out
}

var (
	errCTIBudget = errors.New("the lookup budget of this case is used up")
	errCTINoLLM  = errors.New("no usable LLM profile")
	errCTIScope  = errors.New("only the target and values already present in the evidence can be looked up")
	errCTIDepth  = errors.New("the value is beyond the pivot depth of this case")
	errCTITrial  = errors.New("this is a repetition of the analysis with the stored evidence only; nothing can be looked up")
	errCTIStop   = errors.New("this source refused the API key in this round; the operator must check it")
	errCTIQuota  = errors.New("the free allowance of this source is used up; continue without it")
)

func (r *ctiRunner) reserve(ctx context.Context, id string, n int) error {
	_, err := r.store.Update(ctx, id, "", "", func(c *cti.Case) error {
		if c.Status != cti.StatusRunning {
			return cti.ErrLocked
		}
		if c.Calls+n > c.Budget.Calls {
			return errCTIBudget
		}
		c.Calls += n
		return nil
	})
	return err
}

// lookup is the only way out to a source, for the rules and for the agent. It
// checks the case, the value's origin, the depth and the budget before sending.
func (r *ctiRunner) lookup(ctx context.Context, id, source, kind, value string) ([]cti.Run, error) {
	turn, _ := r.asking.LoadOrStore(strings.Join([]string{id, source, value}, " "), make(chan struct{}, 1))
	select {
	case turn.(chan struct{}) <- struct{}{}:
		defer func() { <-turn.(chan struct{}) }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c, err := r.store.Case(ctx, id)
	if err != nil {
		return nil, err
	}
	t, err := cti.Normalize(value)
	if err != nil || t.Kind != kind || !slices.Contains(c.Sources, source) || !cti.Supports(source, kind) || kind == cti.KindIP && !cti.PublicIP(t.Value) {
		return nil, cti.ErrInvalid
	}
	if c.Status != cti.StatusRunning {
		return nil, cti.ErrLocked
	}
	if c.Trial != "" {
		return nil, errCTITrial
	}
	runs, err := r.store.Runs(ctx, id, time.Time{})
	if err != nil {
		return nil, err
	}
	targetKind, targetValue := c.Target.Host()
	depth := -1
	if kind == targetKind && t.Value == targetValue {
		depth = 0
	}
	for _, x := range runs {
		if x.Round == c.Round && x.Source == source && x.Status == "failed" && x.Reason == "auth" && x.Collected.After(c.ResumedAt) {
			return nil, errCTIStop
		}
		if x.Round == c.Round && x.Source == source && x.Status == "failed" && x.Reason == "quota" && x.Collected.After(c.ResumedAt) {
			return nil, errCTIQuota
		}
		if depth == 0 || !x.Valid || cti.LocalSource(x.Source) || x.Private && !c.SharePrivate {
			continue
		}
		for _, f := range x.Facts {
			if f.Kind == kind && f.Value == t.Value && (depth < 0 || x.Depth+1 < depth) {
				depth = x.Depth + 1
				break
			}
		}
	}
	if depth < 0 && slices.ContainsFunc(c.LeadsOf(0), func(l cti.Lead) bool {
		return l.Author == cti.LeadPerson && l.Status != cti.LeadRejected && slices.ContainsFunc(l.Values, func(v string) bool {
			x, err := cti.Normalize(v)
			k, v := x.Host()
			return err == nil && k == kind && v == t.Value
		})
	}) {
		depth = 0 // a person named it, as they named the target
	}
	if depth < 0 {
		return nil, errCTIScope
	}
	if depth > c.Budget.Depth {
		return nil, errCTIDepth
	}
	done := slices.DeleteFunc(slices.Clone(runs), func(x cti.Run) bool {
		return x.Round != c.Round || x.Imported || x.Source != source || x.Query != t.Value || x.Status == "failed"
	})
	if len(done) > 0 {
		return done, nil
	}
	var key, org string
	if !r.ready(cti.Source(source)) {
		return nil, cti.ErrLocked
	}
	if p := cti.Source(source); p.Setting != "" {
		if key, _, err = r.s.m.pg.GetSetting(p.Setting); err != nil {
			return nil, err
		}
		if key == "" {
			return nil, cti.ErrLocked
		}
	}
	if source == "censys" {
		org, _, _ = r.s.m.pg.GetSetting(cti.SettingCensysOrg)
	}
	if err := r.reserve(ctx, id, cti.CallCost(source, kind)); err != nil {
		return nil, err
	}
	fresh, raws, err := r.client(ctx, id, source).Lookup(ctx, source, kind, t.Value, key, org)
	for i := range fresh { // keep what arrived even if the case is being stopped
		fresh[i].Round, fresh[i].Depth = c.Round, depth
		if _, e := r.add(context.WithoutCancel(ctx), id, fresh[i], raws[i]); e != nil {
			return nil, e
		}
	}
	return fresh, err
}

// client keeps the budget of the case and the limits of the source.
func (r *ctiRunner) client(ctx context.Context, id, source string) *cti.Client {
	client := r.transport()
	client.Recon = r.recon
	client.Retry = func() bool { return r.reserve(ctx, id, 1) == nil }
	rate, quotas := cti.Source(source).Limits(r.plan(source))
	client.Before = func(ctx context.Context) error {
		if err := r.store.Spend(ctx, source, quotas, time.Now()); err != nil {
			return err
		}
		return client.Wait(ctx, r.pacer.Delay(source, rate, time.Now()))
	}
	return client
}

// plan is "paid" once the operator says so in the settings. Until then the
// limits of the free access apply.
func (r *ctiRunner) plan(source string) string {
	if v, _, err := r.s.m.pg.GetSetting(cti.SettingPlan(source)); err == nil && v == cti.PlanPaid {
		return cti.PlanPaid
	}
	return cti.PlanFree
}

func (r *ctiRunner) add(ctx context.Context, id string, run cti.Run, raw []byte) (bool, error) {
	added, changed, err := r.store.AddRun(ctx, id, run, raw)
	if err == nil && added && changed {
		_, err = r.store.Update(ctx, id, "", "", func(c *cti.Case) error {
			now := time.Now().UTC()
			c.LastChange = &now
			if !slices.Contains(c.Changed, run.Source) {
				c.Changed = append(c.Changed, run.Source)
			}
			return nil
		})
	}
	return added, err
}

// samples inspects the uploaded files. Nothing here runs a file: the static
// reader works in memory and Ghidra only disassembles.
func (r *ctiRunner) samples(ctx context.Context, c cti.Case) (bool, error) {
	list, err := r.store.Samples(ctx, c.ID)
	if err != nil {
		return false, err
	}
	ok, err := r.fetchSample(ctx, c, list)
	if err != nil {
		return false, err
	}
	if list, err = r.store.Samples(ctx, c.ID); err != nil || len(list) == 0 {
		return ok && err == nil, err
	}
	rules, err := r.store.EnabledRules(ctx)
	if err != nil {
		return false, err
	}
	runs, err := r.store.Runs(ctx, c.ID, time.Time{})
	if err != nil {
		return false, err
	}
	for i := 0; i < len(list); i++ {
		x := list[i]
		status, reasons, job, format := "done", []string{}, x.Job, cti.FormatOf(runs, x.Hash)
		if x.Status == "done" {
			for _, s := range strings.Split(x.Reason, ",") { // YARA and capa are asked again below
				if !strings.HasPrefix(s, "yara_") && !strings.HasPrefix(s, "capa_") {
					reasons = append(reasons, s)
				}
			}
		} else {
			raw, err := r.store.SampleBytes(ctx, x.Hash)
			if err != nil {
				return false, err
			}
			rep, err := r.inspect(ctx, x.Name, raw)
			if err != nil {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				log.Printf("[cti] case %s: %v", c.ID, err)
				if err := r.store.SetSample(ctx, x.ID, "partial", "analyzer_unavailable", job); err != nil {
					return false, err
				}
				ok = false
				continue
			}
			format = rep.Format
			run, b := cti.SampleRun(rep)
			run.Round = c.Round
			if !slices.ContainsFunc(runs, func(y cti.Run) bool { return y.Source == cti.SourceStatic && y.Hash == run.Hash }) {
				if _, err := r.add(ctx, c.ID, run, b); err != nil {
					return false, err
				}
			}
			if rep.Status != "ok" {
				status, reasons = "partial", append(reasons, rep.Reason)
			}
			if client := ghidra.FromEnv(); (rep.Format == "PE" || rep.Format == "ELF") && client.Configured() {
				var e error
				if job, e = r.decompile(ctx, client, c, x, raw); e != nil {
					if ctx.Err() != nil {
						_ = r.store.SetSample(context.WithoutCancel(ctx), x.ID, "queued", "", job)
						return false, ctx.Err()
					}
					log.Printf("[cti] case %s ghidra: %v", c.ID, e)
					status, reasons = "partial", append(reasons, "ghidra_failed")
				}
			} else if rep.Format == "PE" || rep.Format == "ELF" {
				reasons = append(reasons, "ghidra_not_configured")
			}
		}
		if why, err := r.capaSample(ctx, c, x, format, runs); err != nil {
			return false, err
		} else if why != "" {
			reasons = append(reasons, why)
			if why != "capa_not_available" {
				status = "partial"
			}
		}
		// A sample is matched again when the rules changed since the last round.
		why, err := r.yaraSample(ctx, c, x, rules, runs)
		if err != nil {
			return false, err
		}
		if why != "" {
			reasons = append(reasons, why)
			if why != "yara_not_available" || len(rules) > 0 { // rules were chosen but not applied
				status = "partial"
			}
		}
		if status != "done" {
			ok = false
		}
		if err := r.store.SetSample(ctx, x.ID, status, ctiReasons(reasons...), job); err != nil {
			return false, err
		}
		if i == len(list)-1 { // a sample can arrive while the others are read
			now, err := r.store.Samples(ctx, c.ID)
			if err != nil {
				return false, err
			}
			for _, y := range now {
				if !slices.ContainsFunc(list, func(z cti.Sample) bool { return z.ID == y.ID }) {
					list = append(list, y)
				}
			}
		}
	}
	return ok, nil
}

func (r *ctiRunner) decompile(ctx context.Context, client *ghidra.Client, c cti.Case, x cti.Sample, raw []byte) (string, error) {
	job := x.Job
	if job == "" {
		res, err := client.Upload(ctx, x.Hash+".bin", bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		var v struct {
			ID string `json:"job_id"`
		}
		if json.Unmarshal(res, &v) != nil || v.ID == "" {
			return "", errors.New("no job id in the answer")
		}
		job = v.ID
	}
	for {
		res, err := client.Job(ctx, job)
		if err != nil {
			return job, err
		}
		var v struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(res, &v)
		if v.Status == "done" {
			break
		}
		if v.Status != "queued" && v.Status != "running" {
			return "", errors.New("analysis ended with status " + v.Status)
		}
		select {
		case <-ctx.Done():
			return job, ctx.Err()
		case <-time.After(r.poll):
		}
	}
	summary, err := client.Summary(ctx, job)
	if err != nil {
		return job, err
	}
	functions, err := client.SecurityFunctions(ctx, job, "", "", "", 0, 0, 100)
	if err != nil {
		return job, err
	}
	run, b, err := cti.GhidraRun(x.Hash, x.Name, job, summary, functions)
	if err != nil {
		return job, err
	}
	run.Round = c.Round
	_, err = r.add(ctx, c.ID, run, b)
	return job, err
}

// converse runs one agent turn in a new ARTEX conversation bound to the case,
// so the whole transcript stays readable on the chat page.
func (r *ctiRunner) converse(ctx context.Context, id, phase, message string, turns int) error {
	s := r.s
	a, err := s.m.pg.GetAgentByKey(agent.CTIAgentKey)
	if err != nil {
		return err
	}
	if a == nil || !a.Enabled {
		return errCTINoLLM
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: agent.CTIAgentKey}) == nil {
		return errCTINoLLM
	}
	c, err := r.store.Case(ctx, id)
	if err != nil {
		return err
	}
	kind := phase
	if strings.HasPrefix(phase, ctiWorkPhase) {
		kind = "work"
	}
	title := []rune(map[string]string{"plan": "CTI計画: ", "work": "CTI調査: ", "analyze": "CTI分析: ", "verify": "CTI検証: ", ctiTrialPhase + "analyze": "CTI再分析: ", ctiTrialPhase + "verify": "CTI再検証: "}[kind] + c.Target.Value)
	conv, err := s.m.pg.CreateConversation(agent.CTIAgentKey, string(title[:min(len(title), 120)]), nil)
	if err != nil {
		return err
	}
	if err := r.store.BindConversation(ctx, conv.ID, id, phase); err != nil {
		return err
	}
	ca := s.resolveChatAgent(conv)
	if ca == nil {
		return errCTINoLLM
	}
	key := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[key] = true
	s.chatMu.Unlock()
	run, cancel := s.conversationRunContext(conv.ID, key)
	s.conversationWG.Add(1)
	defer s.conversationWG.Done()
	defer func() {
		cancel(agent.AbortChatTurnFinished)
		s.chatMu.Lock()
		delete(s.chatBusy, key)
		delete(s.chatCancel, key)
		s.chatMu.Unlock()
	}()
	defer context.AfterFunc(ctx, func() { cancel(agent.AbortChatStoppedByUser) })()

	emit := func(rec db.Activity) {
		if _, err := s.m.pg.AppendConvActivity(conv.ID, rec); err != nil {
			log.Printf("[conv %d] append activity failed: %v", conv.ID, err)
		}
	}
	emit(db.Activity{Worker: agent.CTIAgentKey, Kind: "user", Summary: firstLine(message, 200), Detail: message})
	limit := max(c.Remaining(), time.Second)
	if c.Trial != "" { // it has its own time and does not use up the round's
		limit = time.Duration(c.Budget.Minutes) * time.Minute
	}
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, max(time.Until(end), time.Second))
	}
	if n := s.agentRunSeconds(agent.CTIAgentKey); n > 0 {
		limit = min(limit, time.Duration(n)*time.Second)
	}
	_, err = ca.Chat(run, agent.CTIAgentKey, key, message, turns, limit, false, emit)
	_ = s.m.pg.TouchConversation(conv.ID)
	if err == nil && run.Err() != nil && ctx.Err() == nil {
		return errors.New("the conversation was stopped")
	}
	if err != nil && run.Err() == nil {
		emit(db.Activity{Worker: agent.CTIAgentKey, Kind: "text", IsError: true, Summary: "(error: " + err.Error() + ")", Detail: err.Error()})
	}
	return err
}
