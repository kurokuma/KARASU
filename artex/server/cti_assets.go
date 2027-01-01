package server

// The operator's own assets against the public feeds and the cases. This only
// reads ARTEX's asset graph: nothing of a case is ever written into it.

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/notify"
)

func (r *ctiRunner) listAssets(w http.ResponseWriter, req *http.Request) error {
	n, err := r.store.CountAssets(req.Context())
	if err != nil {
		return err
	}
	hits, cases := []cti.AssetHit{}, []cti.AssetCase{}
	if n > 0 {
		if hits, err = r.store.AssetHits(req.Context(), r.activeFeeds()); err != nil {
			return err
		}
		if cases, err = r.store.AssetCases(req.Context()); err != nil {
			return err
		}
	}
	writeJSON(w, 200, map[string]any{"registered": n, "hits": hits, "cases": cases})
	return nil
}

// watchAssets compares once an hour and tells about new hits.
func (r *ctiRunner) watchAssets(ctx context.Context, now time.Time) {
	if now.Sub(r.assetsSeen) < time.Hour {
		return
	}
	r.assetsSeen = now
	hits, err := r.store.AssetHits(ctx, r.activeFeeds())
	if err == nil {
		hits, err = r.store.NewAssetHits(ctx, hits)
	}
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[cti] assets: %v", err)
		}
		return
	}
	pg := r.s.m.pg
	v, _, _ := pg.GetSetting(settingCTINotify)
	channel, _ := strconv.ParseInt(v, 10, 64)
	if len(hits) == 0 || channel == 0 || !pg.GetBool(settingNotifyEnabled, true) {
		return
	}
	if err := r.send(ctx, channel, ctiAssetNews(hits, r.s.notifierBaseURL(pg))); err != nil {
		log.Printf("[cti] assets: notification: %v", err)
	}
}

// ctiAssetNews counts and names the feeds, never the asset: a message leaves
// this server.
func ctiAssetNews(hits []cti.AssetHit, base string) notify.Message {
	feeds := []string{}
	for _, h := range hits {
		if f, ok := cti.FindFeed(h.Feed); ok && !slices.Contains(feeds, f.Name) {
			feeds = append(feeds, f.Name)
		}
	}
	slices.Sort(feeds)
	m := notify.Message{HomeURL: base, Items: []notify.Item{{Name: "脅威インテリジェンス: 登録済み資産が公開フィードに掲載", VulnClass: "資産とフィードの一致", Severity: "info",
		Summary: fmt.Sprintf("新しい一致 %d件。掲載元: %s", len(hits), strings.Join(feeds, "、"))}}}
	if base != "" {
		m.Items[0].DetailURL = base + "/function/cti?tab=assets"
	}
	return m
}
