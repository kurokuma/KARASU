package cti

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Reconnaissance that never touches the target: names collected by others, read
// through ARTEX's own bbot, and the routing of an address.

const (
	SourceBBOT = "bbot"
	// ReconHost is not a real host: Client.once sends it to the socket of the
	// container that runs bbot.
	ReconHost = "cti-recon"
	maxNames  = 1000
)

// ReconModules are the bbot modules that may run, all marked passive by bbot.
// wayback is left out: it brings in the module that opens the URLs it finds.
var ReconModules = []string{"anubisdb", "certspotter", "hackertarget", "rapiddns", "subdomaincenter"}

// ReconAnswer is what the container says about one domain.
type ReconAnswer struct {
	Domain string      `json:"domain"`
	Names  []ReconName `json:"names"`
	Failed []string    `json:"failed"` // modules without a usable answer
	Cut    bool        `json:"cut"`    // more names than are kept, or out of time
}

type ReconName struct {
	Name   string `json:"name"`
	Module string `json:"module"` // the first one that named it
}

// ReconBase is the name an owner registered. For a customer of a hosting
// service (x.blogspot.com) it is the customer's name, never the service's.
func ReconBase(host string) string {
	if v, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return v
	}
	return ""
}

func requestBBOT(_, v, _, _ string) []request {
	base := ReconBase(v)
	if base == "" {
		return nil
	}
	return []request{{url: "http://" + ReconHost + "/names?domain=" + url.QueryEscape(base), parse: parseBBOT, timeout: 4 * time.Minute, once: true}}
}

func parseBBOT(r *Run, v any) {
	base := text(dig(v, "domain"))
	if _, ok := dig(v, "names").([]any); !ok || base == "" {
		r.Status, r.Reason = "failed", "format"
		return
	}
	failed := texts(dig(v, "failed"))
	for i, m := range objects(dig(v, "names")) {
		name := strings.TrimPrefix(strings.ToLower(field(m, "name")), "*.")
		if name == r.Query || name != base && !strings.HasSuffix(name, "."+base) || len(r.Facts) >= maxNames {
			continue
		}
		r.fact(i+1, KindDomain, name, "known_name", nil, "bbot / "+field(m, "module"))
	}
	if len(r.Facts) == 0 && len(failed) == len(ReconModules) {
		r.Status, r.Reason = "failed", "unavailable"
		return
	}
	if cut, _ := dig(v, "cut").(bool); cut {
		r.cutShort()
	}
	if len(failed) > 0 {
		r.fact(0, "attribute", strings.Join(failed, ", "), "recon_no_answer", nil, "応答しなかった配布元。ここにない名前が存在しないとは言えない")
	}
}

func requestRIPEstat(_, v, _, _ string) []request {
	return []request{{url: "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + url.QueryEscape(v), parse: parseRIPEstat}}
}

// parseRIPEstat reads who announces the address now. It says nothing about who
// uses it, or about the past.
func parseRIPEstat(r *Run, v any) {
	d, ok := dig(v, "data").(record)
	if !ok || text(dig(v, "status")) != "ok" {
		r.Status, r.Reason = "failed", "format"
		return
	}
	at, _ := parseTime("", field(d, "query_time"))
	if announced, _ := d["announced"].(bool); !announced {
		r.fact(0, "attribute", "no", "route_announced", at, r.Query)
		return
	}
	r.fact(0, "attribute", field(d, "resource"), "route_prefix", at, r.Query)
	for i, a := range objects(d["asns"]) {
		n, err := strconv.Atoi(field(a, "asn"))
		if err != nil || n <= 0 {
			continue
		}
		r.fact(i+1, "attribute", strings.TrimSpace("AS"+strconv.Itoa(n)+" "+field(a, "holder")), "route_origin", at, field(d, "resource"))
	}
}

// ReconNames makes the answer of the container: names of the domain only, each
// once, in a stable order.
func ReconNames(domain string, found []ReconName) (out []ReconName, cut bool) {
	seen := map[string]bool{}
	for _, x := range found {
		t, err := Normalize(strings.TrimPrefix(x.Name, "*."))
		if err != nil || t.Kind != KindDomain || seen[t.Value] || !strings.HasSuffix(t.Value, "."+domain) {
			continue
		}
		seen[t.Value] = true
		out = append(out, ReconName{t.Value, x.Module})
	}
	slices.SortFunc(out, func(a, b ReconName) int { return strings.Compare(a.Name, b.Name) })
	if len(out) > maxNames {
		return out[:maxNames], true
	}
	return orEmpty(out), false
}
