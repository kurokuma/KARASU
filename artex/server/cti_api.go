package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ghidra"
	"github.com/Autumn-27/artex/server/perm"
)

const (
	ctiShownDiffs = 5000
	ctiShownFacts = 2000
)

func (s *Server) registerCTIRoutes(mux *apiMux) {
	type handler = func(*ctiRunner, http.ResponseWriter, *http.Request) error
	on := func(pattern string, h handler) {
		s.handle(mux, pattern, perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
			if s.pg(w) == nil {
				return
			}
			if s.cti == nil {
				writeErr(w, 503, "the threat-intelligence module is not running")
				return
			}
			if err := h(s.cti, w, r); err != nil {
				ctiError(w, err)
			}
		})
	}
	on("GET /api/cti/settings", (*ctiRunner).getSettings)
	on("PUT /api/cti/settings", (*ctiRunner).putSettings)
	on("GET /api/cti/yara", (*ctiRunner).listRules)
	on("POST /api/cti/yara", (*ctiRunner).putRules)
	on("GET /api/cti/yara/{id}", (*ctiRunner).getRules)
	on("PATCH /api/cti/yara/{id}", (*ctiRunner).patchRules)
	on("DELETE /api/cti/yara/{id}", (*ctiRunner).deleteRules)
	on("POST /api/cti/yara/{id}/check", (*ctiRunner).checkRules)
	on("GET /api/cti/samples/compare", (*ctiRunner).compareSamples)
	on("GET /api/cti/metrics", (*ctiRunner).getMetrics)
	on("GET /api/cti/retention", (*ctiRunner).getRetention)
	on("PUT /api/cti/retention", (*ctiRunner).putRetention)
	on("GET /api/cti/notify", (*ctiRunner).getNotify)
	on("PUT /api/cti/notify", (*ctiRunner).putNotify)
	on("GET /api/cti/approvals", (*ctiRunner).listApprovals)
	on("POST /api/cti/approvals", (*ctiRunner).addApproval)
	on("POST /api/cti/approvals/{id}/revoke", (*ctiRunner).revokeApproval)
	on("GET /api/cti/attack", (*ctiRunner).searchAttack)
	on("GET /api/cti/feeds", (*ctiRunner).listFeeds)
	on("GET /api/cti/feeds/news", (*ctiRunner).feedNews)
	on("PATCH /api/cti/feeds/{key}", (*ctiRunner).patchFeed)
	on("POST /api/cti/feeds/{key}/refresh", (*ctiRunner).refreshFeed)
	on("GET /api/cti/assets", (*ctiRunner).listAssets)
	on("GET /api/cti/search", (*ctiRunner).search)
	on("GET /api/cti/hunt", (*ctiRunner).getHunt)
	on("PUT /api/cti/hunt", (*ctiRunner).putHunt)
	on("POST /api/cti/hunt/run", (*ctiRunner).runHunt)
	on("POST /api/cti/hunt/imports", (*ctiRunner).importHunt)
	on("GET /api/cti/hunt/replay", (*ctiRunner).replayHunt)
	on("POST /api/cti/hunt/{id}/decisions", (*ctiRunner).decideHunt)
	on("GET /api/cti/playbooks", (*ctiRunner).listPlaybooks)
	on("POST /api/cti/playbooks/{id}", (*ctiRunner).putPlaybook)
	on("POST /api/cti/cases/{id}/playbook", (*ctiRunner).draftPlaybook)
	on("GET /api/cti/cases", (*ctiRunner).listCases)
	on("POST /api/cti/cases", (*ctiRunner).createCase)
	on("GET /api/cti/cases/{id}", (*ctiRunner).getCase)
	on("PATCH /api/cti/cases/{id}", (*ctiRunner).patchCase)
	on("DELETE /api/cti/cases/{id}", (*ctiRunner).deleteCase)
	on("POST /api/cti/cases/{id}/trial", (*ctiRunner).repeatAnalysis)
	on("POST /api/cti/cases/{id}/observe", (*ctiRunner).observe)
	on("POST /api/cti/cases/{id}/action", (*ctiRunner).actCase)
	on("POST /api/cti/cases/{id}/imports", (*ctiRunner).importFile)
	on("POST /api/cti/cases/{id}/samples", (*ctiRunner).uploadSample)
	on("POST /api/cti/cases/{id}/findings", (*ctiRunner).postFinding)
	on("POST /api/cti/cases/{id}/leads", (*ctiRunner).postLead)
	on("PATCH /api/cti/cases/{id}/leads/{lead}", (*ctiRunner).patchLead)
	on("POST /api/cti/cases/{id}/reviews", (*ctiRunner).postReview)
	on("GET /api/cti/cases/{id}/runs/{run}", (*ctiRunner).getRun)
	on("GET /api/cti/cases/{id}/runs/{run}/original", (*ctiRunner).getOriginal)
	on("GET /api/cti/cases/{id}/runs/{run}/replay", (*ctiRunner).getReplay)
	on("GET /api/cti/cases/{id}/report", (*ctiRunner).getReport)
}

func ctiError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeErr(w, 413, "the file is too large")
	case errors.Is(err, cti.ErrInvalid):
		writeErr(w, 400, "Invalid input")
	case errors.Is(err, cti.ErrMissing):
		writeErr(w, 404, "Not found")
	case errors.Is(err, cti.ErrNothing):
		writeErr(w, 422, "nothing_to_export")
	case errors.Is(err, cti.ErrLocked):
		writeErr(w, 409, "Not allowed in the current state")
	default:
		log.Printf("[cti] api: %v", err)
		writeErr(w, 500, "Internal error")
	}
}

func ctiDecode(r *http.Request, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return cti.ErrInvalid
	}
	return nil
}

func (r *ctiRunner) getSettings(w http.ResponseWriter, req *http.Request) error {
	type source struct {
		cti.Provider
		NeedsKey   bool        `json:"needs_key"`
		Configured bool        `json:"configured"`
		Plan       string      `json:"plan"`
		Quotas     []cti.Quota `json:"quotas"`
	}
	list := []source{}
	for _, p := range cti.Providers() {
		if p.Setting == "" && !r.ready(p) { // needs a container that this installation does not have
			continue
		}
		plan := r.plan(p.Key)
		_, quotas := p.Limits(plan)
		quotas, err := r.store.Usage(req.Context(), p.Key, quotas, time.Now())
		if err != nil {
			return err
		}
		list = append(list, source{p, p.Setting != "", p.Setting != "" && r.ready(p), plan, quotas})
	}
	org, _, err := r.s.m.pg.GetSetting(cti.SettingCensysOrg)
	if err != nil {
		return err
	}
	a, err := r.s.m.pg.GetAgentByKey(agent.CTIAgentKey)
	if err != nil {
		return err
	}
	abuse, _, err := r.s.m.pg.GetSetting(cti.SettingThreatFox)
	if err != nil {
		return err
	}
	analyzer, capa := "local", false
	if r.isolated() {
		analyzer = "down"
		if state := r.analyzerState(req.Context()); state.Up {
			capa = state.Capa
			analyzer = "isolated"
		}
	}
	writeJSON(w, 200, map[string]any{"analyzer": analyzer, "capa": capa, "sample_fetch": r.isolated() && abuse != "", "sources": list, "censys_organization": org, "source_url": ctiSourceURL(), "ghidra": ghidra.FromEnv().Configured(),
		"llm": a != nil && a.Enabled && r.s.resolveChatAgent(&db.Conversation{AgentKey: agent.CTIAgentKey}) != nil, "default_budget": cti.DefaultBudget})
	return nil
}

// putSettings stores the keys that are sent. An empty value removes a key; no
// answer ever contains one.
func (r *ctiRunner) putSettings(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Keys  map[string]string `json:"keys"`
		Plans map[string]string `json:"plans"`
		Org   *string           `json:"censys_organization"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	values := map[string]string{}
	for _, p := range cti.Providers() {
		if v, ok := in.Keys[p.Key]; ok && p.Setting != "" && p.KeyFrom == "" {
			values[p.Setting] = v
			delete(in.Keys, p.Key)
		}
		if v, ok := in.Plans[p.Key]; ok && p.Plans && (v == cti.PlanFree || v == cti.PlanPaid) {
			values[cti.SettingPlan(p.Key)] = v
			delete(in.Plans, p.Key)
		}
	}
	if len(in.Keys)+len(in.Plans) > 0 {
		return cti.ErrInvalid
	}
	if in.Org != nil {
		values[cti.SettingCensysOrg] = *in.Org
	}
	for k, v := range values {
		v = strings.TrimSpace(v)
		if len(v) > 1024 || strings.ContainsFunc(v, func(c rune) bool { return c <= ' ' || c > '~' }) {
			return cti.ErrInvalid
		}
		values[k] = v
	}
	if err := r.s.m.pg.SetSettingsAtomic(req.Context(), values); err != nil {
		return err
	}
	states, err := r.store.FeedStates(req.Context())
	if err != nil {
		return err
	}
	for _, f := range cti.Feeds() { // a feed that the old key could not open must not wait for its next turn
		if refused := states[f.Key].Status; f.Setting != "" && values[f.Setting] != "" && (refused == "" || refused == "auth" || refused == "forbidden") {
			if err := r.store.HurryFeed(req.Context(), f.Key, time.Now()); err != nil {
				return err
			}
			r.wakeFeeds()
		}
	}
	return r.getSettings(w, req)
}

func (r *ctiRunner) listCases(w http.ResponseWriter, req *http.Request) error {
	list, err := r.store.Cases(req.Context())
	if err == nil {
		writeJSON(w, 200, map[string]any{"cases": list})
	}
	return err
}

// ctiFile reads one multipart file. Go keeps larger parts in temporary files;
// they are removed again and a sample is never given an executable name.
func ctiFile(w http.ResponseWriter, req *http.Request, limit int64) (*multipart.FileHeader, []byte, error) {
	req.Body = http.MaxBytesReader(w, req.Body, limit+1<<20)
	if err := req.ParseMultipartForm(limit + 2<<20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, nil, err
		}
		return nil, nil, cti.ErrInvalid
	}
	defer req.MultipartForm.RemoveAll() //nolint:errcheck // best effort
	files := req.MultipartForm.File["file"]
	if len(files) != 1 || files[0].Size == 0 || files[0].Size > limit {
		return nil, nil, cti.ErrInvalid
	}
	f, err := files[0].Open()
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit))
	return files[0], b, err
}

type ctiCaseInput struct {
	Question     string      `json:"question"`
	Target       string      `json:"target"`
	Sources      []string    `json:"sources"`
	Window       int         `json:"window"`
	Budget       *cti.Budget `json:"budget"`
	Analyze      bool        `json:"analyze"`
	SharePrivate bool        `json:"share_private"`
	FetchSample  bool        `json:"fetch_sample"`
	Schedule     string      `json:"schedule"`
	Parent       string      `json:"parent"`
	Branch       string      `json:"branch"`
	Playbook     string      `json:"playbook"`
	Hunt         string      `json:"hunt"` // the run whose pick this case takes up
	HuntHost     string      `json:"hunt_host"`
}

// createCase takes JSON, or a multipart form with the same JSON in "case" and
// a sample in "file"; the sample's hash is then the target.
func (r *ctiRunner) createCase(w http.ResponseWriter, req *http.Request) error {
	var in ctiCaseInput
	var name string
	var sample []byte
	if strings.HasPrefix(req.Header.Get("Content-Type"), "multipart/form-data") {
		h, b, err := ctiFile(w, req, cti.MaxSample)
		if err != nil {
			return err
		}
		if json.Unmarshal([]byte(req.FormValue("case")), &in) != nil || in.Target != "" {
			return cti.ErrInvalid
		}
		name, sample, in.Target = h.Filename, b, cti.Hash(b)
	} else if err := ctiDecode(req, &in); err != nil {
		return err
	}
	t, err := cti.Normalize(in.Target)
	if err != nil {
		return err
	}
	if in.FetchSample && (t.Kind != cti.KindSHA256 || !r.isolated()) {
		return cti.ErrInvalid
	}
	if in.Playbook != "" {
		if err := r.store.UsablePlaybook(req.Context(), in.Playbook); err != nil {
			return err
		}
	}
	c := cti.Case{FetchSample: in.FetchSample, Playbook: in.Playbook, Question: in.Question, Target: t, Sources: in.Sources, Window: in.Window, Budget: cti.DefaultBudget, Analyze: in.Analyze,
		SharePrivate: in.SharePrivate, Schedule: in.Schedule, Parent: in.Parent, Branch: in.Branch}
	if in.Budget != nil {
		c.Budget = *in.Budget
	}
	if c.Window == 0 {
		c.Window = 24
	}
	slices.Sort(c.Sources)
	c.Sources = slices.Compact(c.Sources)
	c, err = r.store.CreateCase(req.Context(), c, name, sample)
	if err != nil {
		return err
	}
	r.kick()
	if in.Hunt != "" { // the case exists; a stale page must not make it look failed
		if err := r.store.Decide(req.Context(), in.Hunt, cti.HuntDecision{Host: in.HuntHost, Decision: "adopt", Reviewer: "operator", Case: c.ID}); err != nil {
			log.Printf("[cti] case %s: adopt %s: %v", c.ID, in.Hunt, err)
		}
	}
	writeJSON(w, 201, c)
	return nil
}

func (r *ctiRunner) getCase(w http.ResponseWriter, req *http.Request) error {
	d, err := r.store.Detail(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	// Records of a full scan would make every refresh huge. The comparison
	// carries them already; the rest is read per run.
	type info struct {
		cti.Run
		RowCount  int `json:"row_count"`
		FactCount int `json:"fact_count"`
	}
	runs := make([]info, len(d.Runs))
	for i, x := range d.Runs {
		runs[i] = info{x, len(x.Rows), len(x.Facts)}
		runs[i].Rows, runs[i].Facts = nil, x.Facts[:min(len(x.Facts), ctiShownFacts)]
	}
	total := len(d.Diffs)
	d.Diffs = d.Diffs[:min(total, ctiShownDiffs)]
	writeJSON(w, 200, struct {
		cti.Detail
		Runs      []info `json:"runs"`
		DiffTotal int    `json:"diff_total"`
	}{d, runs, total})
	return nil
}

func (r *ctiRunner) patchCase(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Schedule     *string `json:"schedule"`
		Analyze      *bool   `json:"analyze"`
		SharePrivate *bool   `json:"share_private"`
		FetchSample  *bool   `json:"fetch_sample"`
		Keep         *bool   `json:"keep"`
		Loops        *int    `json:"loops"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	b, _ := json.Marshal(in)
	c, err := r.store.Update(req.Context(), req.PathValue("id"), "settings", string(b), func(c *cti.Case) error {
		if in.Analyze != nil {
			c.Analyze = *in.Analyze
		}
		if in.SharePrivate != nil {
			c.SharePrivate = *in.SharePrivate
		}
		if in.Loops != nil {
			if *in.Loops < 0 || *in.Loops > cti.MaxLoops {
				return cti.ErrInvalid
			}
			c.Budget.Loops = *in.Loops
		}
		if in.Keep != nil {
			c.Keep = *in.Keep
		}
		if in.FetchSample != nil {
			if *in.FetchSample && (c.Target.Kind != cti.KindSHA256 || !r.isolated()) {
				return cti.ErrInvalid
			}
			c.FetchSample = *in.FetchSample
		}
		if in.Schedule != nil {
			if c.Status == cti.StatusCancelled && *in.Schedule != "off" {
				return cti.ErrLocked
			}
			return c.SetSchedule(*in.Schedule, time.Now().UTC())
		}
		return nil
	})
	if err == nil {
		writeJSON(w, 200, c)
	}
	return err
}

func (r *ctiRunner) actCase(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Action string `json:"action"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	id, now := req.PathValue("id"), time.Now().UTC()
	allowed := map[string][]string{
		"stop":   {cti.StatusQueued, cti.StatusRunning},
		"cancel": {cti.StatusQueued, cti.StatusRunning, cti.StatusStopped},
		"resume": {cti.StatusStopped, cti.StatusPartial, cti.StatusFailed},
		"rerun":  {cti.StatusStopped, cti.StatusPartial, cti.StatusFailed, cti.StatusComplete},
	}[in.Action]
	if allowed == nil {
		return cti.ErrInvalid
	}
	c, err := r.store.Update(req.Context(), id, in.Action, "", func(c *cti.Case) error {
		if !slices.Contains(allowed, c.Status) {
			return cti.ErrLocked
		}
		if c.Trial != "" { // only the repetition is stopped, the case stays as it was
			c.EndTrial(cti.StatusStopped)
			if in.Action == "stop" {
				return nil
			}
		}
		switch in.Action {
		case "stop":
			c.Status, c.Reason = cti.StatusStopped, "stopped"
		case "cancel":
			c.Status, c.Reason = cti.StatusCancelled, "cancelled"
			return c.SetSchedule("off", now)
		case "resume":
			if c.Remaining() <= 0 { // the budget is spent: only a new round gets a new one
				return cti.ErrLocked
			}
			c.Status, c.Reason, c.ResumedAt = cti.StatusQueued, "", now
		case "rerun":
			newCTIRound(c, now)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if in.Action == "stop" || in.Action == "cancel" {
		r.halt(id)
	} else {
		r.kick()
	}
	writeJSON(w, 200, c)
	return nil
}

func (r *ctiRunner) importFile(w http.ResponseWriter, req *http.Request) error {
	ctx, id := req.Context(), req.PathValue("id")
	c, err := r.store.Case(ctx, id)
	if err != nil {
		return err
	}
	h, raw, err := ctiFile(w, req, cti.MaxImport)
	if err != nil {
		return err
	}
	source := req.FormValue("source")
	if !cti.ImportSource(source) || !slices.Contains([]string{"", "complete", "partial"}, req.FormValue("completion")) {
		return cti.ErrInvalid
	}
	_, value := c.Target.Host()
	run := cti.Run{ID: cti.NewID(), Source: source, Query: value, Name: strings.ToValidUTF8(h.Filename, "?"), Hash: cti.Hash(raw), Status: "success",
		Round: c.Round, Imported: true, Private: true, Valid: true, Collected: time.Now().UTC(),
		Coverage: cti.Coverage{Scope: req.FormValue("scope"), Completion: req.FormValue("completion"), Site: req.FormValue("site"), Gaps: req.FormValue("gaps")}}
	if v := req.FormValue("collected"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil || t.After(time.Now().Add(5*time.Minute)) {
			return cti.ErrInvalid
		}
		run.Collected = t.UTC()
	}
	if err := run.ParseImport(raw); err != nil {
		return err
	}
	runs, err := r.store.Runs(ctx, id, time.Time{})
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, x := range runs {
		for _, f := range x.Facts {
			if f.Kind == cti.KindIP {
				known[f.Value] = true
			}
		}
	}
	if source == cti.SourceSandbox {
		samples, err := r.store.Samples(ctx, id)
		if err != nil {
			return err
		}
		if !cti.AboutSample(run, c.Target, samples) {
			writeErr(w, 422, "unrelated_report")
			return nil
		}
	}
	run.KeepRelated(c.Target, known)
	added, err := r.add(ctx, id, run, raw)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"added": added, "run": run.ID, "observations": len(run.Rows), "facts": len(run.Facts), "status": run.Status,
		"error_count": len(run.Errors), "errors": run.Errors[:min(len(run.Errors), 100)]})
	return nil
}

func (r *ctiRunner) uploadSample(w http.ResponseWriter, req *http.Request) error {
	if _, err := r.store.Case(req.Context(), req.PathValue("id")); err != nil {
		return err
	}
	h, raw, err := ctiFile(w, req, cti.MaxSample)
	if err != nil {
		return err
	}
	v, added, err := r.store.AddSample(req.Context(), req.PathValue("id"), h.Filename, raw)
	if err == nil {
		writeJSON(w, 200, map[string]any{"added": added, "sample": v})
	}
	return err
}

// postFinding records a person's decision. The name is typed because ARTEX has
// one shared sign-in.
func (r *ctiRunner) postFinding(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		cti.Finding
		Reviewer string `json:"reviewer"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	in.Author, in.Trial = strings.TrimSpace(in.Reviewer), ""
	if in.Author == "" || len(in.Author) > 256 || slices.Contains([]string{"agent", "verifier"}, strings.ToLower(in.Author)) {
		return cti.ErrInvalid
	}
	f, err := r.store.AddFinding(req.Context(), req.PathValue("id"), in.Finding)
	if err == nil {
		writeJSON(w, 201, f)
	}
	return err
}

func (r *ctiRunner) postReview(w http.ResponseWriter, req *http.Request) error {
	var v cti.Review
	if err := ctiDecode(req, &v); err != nil {
		return err
	}
	v, err := r.store.AddReview(req.Context(), req.PathValue("id"), v)
	if err == nil {
		writeJSON(w, 201, v)
	}
	return err
}

func (r *ctiRunner) getRun(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.Run(req.Context(), req.PathValue("id"), req.PathValue("run"))
	if err != nil {
		return err
	}
	from := max(0, atoiDefault(req.URL.Query().Get("offset"), 0))
	rows, facts := v.Rows, v.Facts
	page := func(n int) (int, int) { a := min(from, n); return a, min(n, a+200) }
	a, b := page(len(rows))
	v.Rows = rows[a:b]
	a, b = page(len(facts))
	v.Facts = facts[a:b]
	writeJSON(w, 200, map[string]any{"run": v, "row_count": len(rows), "fact_count": len(facts), "offset": from, "page": 200})
	return nil
}

func ctiDownload(w http.ResponseWriter, kind, name string, b []byte) error {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, err := w.Write(b)
	if err != nil {
		log.Printf("[cti] download: %v", err)
	}
	return nil
}

func (r *ctiRunner) getOriginal(w http.ResponseWriter, req *http.Request) error {
	b, err := r.store.Original(req.Context(), req.PathValue("id"), req.PathValue("run"))
	if err != nil {
		return err
	}
	return ctiDownload(w, "application/octet-stream", "evidence-"+req.PathValue("run")+".txt", b)
}

func (r *ctiRunner) getReplay(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.ReplayAt(req.Context(), req.PathValue("id"), req.PathValue("run"))
	if err == nil {
		writeJSON(w, 200, v)
	}
	return err
}

func (r *ctiRunner) getReport(w http.ResponseWriter, req *http.Request) error {
	q := req.URL.Query()
	d, err := r.store.Detail(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	shared := q.Get("shared") == "1"
	switch format := q.Get("format"); {
	case format == "md":
		zone := time.UTC
		if q.Get("tz") != "UTC" {
			if zone, err = time.LoadLocation("Asia/Tokyo"); err != nil {
				return err
			}
		}
		return ctiDownload(w, "text/markdown; charset=utf-8", "report-"+d.ID+".md", []byte(cti.Markdown(d, cti.ReportOptions{Lang: q.Get("lang"), Zone: zone, Shared: shared})))
	case shared: // the other formats are the indicators themselves
		return cti.ErrInvalid
	case format == "csv":
		return ctiDownload(w, "text/csv; charset=utf-8", "ioc-"+d.ID+".csv", cti.CSV(d))
	case format == "json":
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		return ctiDownload(w, "application/json", "evidence-"+d.ID+".json", b)
	default:
		return r.exportFor(w, req, d, format)
	}
}

// ctiSourceURL is where users of this modified ARTEX get its source (AGPL-3.0,
// section 13). The operator sets it; nothing is assumed about the fork.
func ctiSourceURL() string {
	u := strings.TrimSpace(os.Getenv("ARTEX_SOURCE_URL"))
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return ""
	}
	return u
}
