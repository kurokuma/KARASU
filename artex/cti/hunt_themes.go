package cti

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	themeMost  = 6
	themeHosts = 5
	// A feed needs this much history before a rise can be told from its start.
	themeHistory = 3 * 24 * time.Hour
)

func hostNames(list []*HuntHost) []string {
	out := []string{}
	for _, h := range list[:min(len(list), themeHosts)] {
		out = append(out, h.Host)
	}
	return out
}

// themes looks for patterns over many hosts. list is ranked.
func themes(items []HuntItem, list []*HuntHost, groups map[int][]*HuntHost, k HuntKnown, at time.Time) []Theme {
	out := []Theme{}
	start := map[string]time.Time{}
	for _, x := range items {
		if x.Known.After(at) || !x.At.After(at.Add(-huntWindow)) {
			continue
		}
		if s, ok := start[x.Feed]; !ok || x.At.Before(s) {
			start[x.Feed] = x.At
		}
	}
	describe := func(t Theme, hosts []*HuntHost) Theme {
		t.Hosts, t.Cases, t.Feeds = hostNames(hosts), orEmpty(t.Cases), []string{}
		for _, h := range hosts {
			if h.Japan {
				t.Japan++
			}
			for _, f := range h.Feeds {
				addNew(&t.Feeds, f, 10)
			}
		}
		if t.Japan > 0 && t.Code != "japan" {
			t.Ask = append(t.Ask, HuntNote{Code: "theme_japan"})
		}
		return t
	}

	// Families, and tags where the publisher knows no family.
	type count struct {
		text           string
		recent, before []*HuntHost
		days           float64
		oldest         bool
	}
	counts := map[string]*count{}
	for _, h := range list {
		words := h.Labels
		if len(words) == 0 {
			words = h.Tags
		}
		days, long := 0.0, true
		for _, f := range h.Feeds {
			if at.Sub(start[f]) < themeHistory {
				long = false
			}
			days = max(days, (at.Sub(start[f])-huntRecent).Hours()/24)
		}
		for _, w := range words {
			c := counts[strings.ToLower(w)]
			if c == nil {
				c = &count{text: w, oldest: true}
				counts[strings.ToLower(w)] = c
			}
			if at.Sub(h.First) <= huntRecent {
				c.recent = append(c.recent, h)
			} else {
				c.before = append(c.before, h)
			}
			c.days, c.oldest = max(c.days, days), c.oldest && long
		}
	}
	surges, past := []Theme{}, []Theme{}
	for low, c := range counts {
		n, days := len(c.recent), huntRecent.Hours()/24
		if cases := k.Labels[low]; len(cases) > 0 && n > 0 {
			past = append(past, describe(Theme{Code: "past_family", Text: c.text, N: n, Before: len(c.before), Cases: cases,
				Against: []HuntNote{{Code: "theme_same_name"}}, Ask: []HuntNote{{Code: "theme_past"}}}, c.recent))
			continue
		}
		if !c.oldest || c.days < 1 || n < 5 {
			continue
		}
		expected := int(math.Round(float64(len(c.before)) / c.days * days))
		if n >= 2*max(expected, 1) {
			t := Theme{Code: "surge", Text: c.text, N: n, Before: expected, Against: []HuntNote{{Code: "theme_reporting"}}, Ask: []HuntNote{{Code: "theme_surge"}}}
			if slices.Contains(huntDualUse, low) {
				t.Against = append(t.Against, HuntNote{Code: "dual_use", Text: c.text})
			}
			surges = append(surges, describe(t, c.recent))
		}
	}
	bigger := func(a, b Theme) int { return cmp.Or(cmp.Compare(b.N, a.N), strings.Compare(a.Text, b.Text)) }
	slices.SortFunc(surges, bigger)
	slices.SortFunc(past, bigger)

	japan := []*HuntHost{}
	for _, h := range list {
		if h.Japan {
			japan = append(japan, h)
		}
	}
	if len(japan) > 0 {
		out = append(out, describe(Theme{Code: "japan", N: len(japan), Against: []HuntNote{{Code: "theme_japan_victims"}}, Ask: []HuntNote{{Code: "theme_japan"}}}, japan))
	}
	out = append(out, past[:min(len(past), 2)]...)

	made := []Theme{}
	for _, g := range groups {
		if len(g) < 3 || slices.ContainsFunc(g, func(h *HuntHost) bool { return len(h.Labels) > 0 || h.Files < 2 }) {
			continue
		}
		g = slices.Clone(g)
		rankHosts(g)
		made = append(made, describe(Theme{Code: "cluster", Text: strings.Join(g[0].names[:min(len(g[0].names), 4)], ", "), N: len(g),
			Against: []HuntNote{{Code: "theme_kit"}}, Ask: []HuntNote{{Code: "theme_cluster"}}}, g))
	}
	slices.SortFunc(made, bigger)
	out = append(out, made[:min(len(made), 2)]...)
	out = append(out, surges[:min(len(surges), 2)]...)

	kev := Theme{Code: "kev", Hosts: []string{}, Cases: []string{}, Feeds: []string{"kev"}, Against: []HuntNote{{Code: "theme_kev_scope"}}, Ask: []HuntNote{{Code: "theme_kev"}}}
	names := []string{}
	for _, x := range k.KEV {
		if x.Seen != nil && !x.Seen.After(at) && x.Seen.After(at.Add(-huntWindow)) {
			kev.N++
			addNew(&names, x.Value+" "+x.Name, 4)
		}
	}
	if kev.Text = strings.Join(names, ", "); kev.N > 0 {
		out = append(out, kev)
	}
	return out[:min(len(out), themeMost)]
}
