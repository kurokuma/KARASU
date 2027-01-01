package server

// Public feeds: the regular download, the comparison with a case and the
// search over all cases. Only the download leaves this server, and it never
// carries a value of a case.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/Autumn-27/artex/cti"
)

func (r *ctiRunner) startFeeds() {
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			r.updateFeeds(r.s.ctx)
			r.watchAssets(r.s.ctx, time.Now())
			r.dailyHunt(r.s.ctx, time.Now())
			r.expire(r.s.ctx, time.Now())
			select {
			case <-r.s.ctx.Done():
				return
			case <-tick.C:
			case <-r.feedWake:
			}
		}
	}()
}

// feedOn is the operator's choice. A feed that needs a key is off without one.
func (r *ctiRunner) feedOn(f cti.Feed) bool {
	if f.Setting != "" {
		if v, _, err := r.s.m.pg.GetSetting(f.Setting); err != nil || v == "" {
			return false
		}
	}
	v, ok, err := r.s.m.pg.GetSetting(cti.SettingFeed(f.Key))
	if err != nil {
		return false
	}
	if !ok || v == "" {
		return f.Default
	}
	return v == "on"
}

func (r *ctiRunner) activeFeeds() []string {
	out := []string{}
	for _, f := range cti.Feeds() {
		if r.feedOn(f) {
			out = append(out, f.Key)
		}
	}
	return out
}

// updateFeeds downloads what is due, one after another.
func (r *ctiRunner) updateFeeds(ctx context.Context) {
	r.feedBusy.Lock()
	defer r.feedBusy.Unlock()
	states, err := r.store.FeedStates(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[cti] feeds: %v", err)
		}
		return
	}
	for _, f := range cti.Feeds() {
		now := time.Now().UTC()
		if ctx.Err() != nil {
			return
		}
		if !r.feedOn(f) || states[f.Key].Due.After(now) {
			continue
		}
		var key string
		if f.Setting != "" {
			key, _, _ = r.s.m.pg.GetSetting(f.Setting)
		}
		var last time.Time
		if done := states[f.Key].Done; done != nil {
			last = *done
		}
		items, note, reason := r.transport().Fetch(ctx, f, key, last, now)
		if ctx.Err() != nil {
			return
		}
		if reason != "" {
			log.Printf("[cti] feed %s: %s", f.Key, reason)
		}
		if err := r.store.SaveFeed(ctx, f, items, note, reason, now); err != nil {
			log.Printf("[cti] feed %s: save: %v", f.Key, err)
			_ = r.store.SaveFeed(ctx, f, nil, "", "error", now)
		}
	}
}

// compareLocal adds the comparison with the feeds and with the registered
// assets to a case. Nothing is sent.
func (r *ctiRunner) compareLocal(ctx context.Context, c cti.Case) error {
	runs, raws, err := r.store.FeedRuns(ctx, c, r.activeFeeds())
	if err != nil {
		return err
	}
	if run, raw, err := r.store.AssetRun(ctx, c); err != nil {
		return err
	} else if run != nil {
		runs, raws = append(runs, *run), append(raws, raw)
	}
	for i := range runs {
		if _, err := r.add(ctx, c.ID, runs[i], raws[i]); err != nil {
			return err
		}
	}
	return nil
}

func ctiFeedReady(f cti.Feed, s cti.FeedState, now time.Time) bool {
	return s.Tried == nil || now.Sub(*s.Tried) >= f.Wait && (s.Done == nil || now.Sub(*s.Done) >= f.Wait)
}

func (r *ctiRunner) listFeeds(w http.ResponseWriter, req *http.Request) error {
	states, err := r.store.FeedStates(req.Context())
	if err != nil {
		return err
	}
	type feed struct {
		cti.Feed
		cti.FeedState
		Enabled  bool `json:"enabled"`
		NeedsKey bool `json:"needs_key"` // a key is needed and missing
		Hours    int  `json:"hours"`
		Ready    bool `json:"ready"` // may be downloaded now
	}
	out := []feed{}
	for _, f := range cti.Feeds() {
		s, missing := states[f.Key], false
		if f.Setting != "" {
			v, _, err := r.s.m.pg.GetSetting(f.Setting)
			missing = err != nil || v == ""
		}
		on := r.feedOn(f)
		out = append(out, feed{f, s, on, missing, max(1, int(f.Every.Round(time.Hour).Hours())), on && ctiFeedReady(f, s, time.Now())})
	}
	writeJSON(w, 200, map[string]any{"feeds": out})
	return nil
}

func (r *ctiRunner) patchFeed(w http.ResponseWriter, req *http.Request) error {
	f, ok := cti.FindFeed(req.PathValue("key"))
	if !ok {
		return cti.ErrMissing
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return cti.ErrInvalid
	}
	v := "off"
	if *in.Enabled {
		v = "on"
	}
	if err := r.s.m.pg.SetSetting(cti.SettingFeed(f.Key), v); err != nil {
		return err
	}
	r.wakeFeeds()
	return r.listFeeds(w, req)
}

// refreshFeed downloads a feed ahead of time, but not more often than its
// publisher allows.
func (r *ctiRunner) refreshFeed(w http.ResponseWriter, req *http.Request) error {
	f, ok := cti.FindFeed(req.PathValue("key"))
	if !ok {
		return cti.ErrMissing
	}
	states, err := r.store.FeedStates(req.Context())
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if !r.feedOn(f) || !ctiFeedReady(f, states[f.Key], now) {
		return cti.ErrLocked
	}
	if err := r.store.HurryFeed(req.Context(), f.Key, now); err != nil {
		return err
	}
	r.wakeFeeds()
	return r.listFeeds(w, req)
}

func (r *ctiRunner) wakeFeeds() {
	select {
	case r.feedWake <- struct{}{}:
	default:
	}
}

func (r *ctiRunner) feedNews(w http.ResponseWriter, req *http.Request) error {
	list, err := r.store.FeedNews(req.Context(), r.activeFeeds(), time.Now().AddDate(0, 0, -7))
	if err == nil {
		writeJSON(w, 200, map[string]any{"news": list})
	}
	return err
}

func (r *ctiRunner) search(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.Search(req.Context(), req.URL.Query().Get("q"), cti.SearchOptions{Feeds: append(r.activeFeeds(), cti.FeedOpenDir)})
	if errors.Is(err, cti.ErrBroad) {
		writeErr(w, 422, "the search took too long; use a longer or more specific word")
		return nil
	}
	if err == nil {
		writeJSON(w, 200, v)
	}
	return err
}

// ctiFeedCredit names the publishers of the feeds in an answer for the model.
func ctiFeedCredit(list []cti.FeedMatch) []string {
	out := []string{}
	for _, m := range list {
		if f, ok := cti.FindFeed(m.Feed); ok && !slices.Contains(out, f.Name) {
			out = append(out, f.Name)
		}
	}
	return out
}
