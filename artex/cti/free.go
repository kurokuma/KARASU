package cti

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Sources that need no contract: Shodan InternetDB and urlscan.io without a
// key, and the abuse.ch services, which share one free key.

const formType = "application/x-www-form-urlencoded"

func abuseForm(address, key string, form url.Values, parse func(*Run, any)) []request {
	return []request{{method: "POST", url: address, body: form.Encode(), header: map[string]string{"Auth-Key": key, "Content-Type": formType}, parse: parse}}
}

func requestInternetDB(_, v, _, _ string) []request {
	return []request{{url: "https://internetdb.shodan.io/" + url.PathEscape(v), parse: parseInternetDB}}
}

func requestURLhaus(kind, v, key, _ string) []request {
	if kind == KindSHA256 {
		return abuseForm("https://urlhaus-api.abuse.ch/v1/payload/", key, url.Values{"sha256_hash": {v}}, parseURLhausPayload)
	}
	return abuseForm("https://urlhaus-api.abuse.ch/v1/host/", key, url.Values{"host": {v}}, parseURLhausHost)
}

func requestBazaar(_, v, key, _ string) []request {
	return abuseForm("https://mb-api.abuse.ch/api/v1/", key, url.Values{"query": {"get_info"}, "hash": {v}}, parseBazaar)
}

func requestYARAify(_, v, key, _ string) []request {
	b, _ := json.Marshal(map[string]string{"query": "lookup_hash", "search_term": v})
	return []request{{method: "POST", url: "https://yaraify-api.abuse.ch/api/v1/", body: string(b),
		header: map[string]string{"Auth-Key": key, "Content-Type": "application/json"}, parse: parseYARAify}}
}

// requestURLScan searches finished public scans. It never submits one: a new
// scan would connect to the target and show the investigation to others.
func requestURLScan(kind, v, _, _ string) []request {
	name := map[string]string{KindIP: "page.ip", KindDomain: "page.domain", KindSHA256: "hash"}[kind]
	return []request{{url: "https://urlscan.io/api/v1/search/?size=100&q=" + url.QueryEscape(name+`:"`+v+`"`), parse: parseURLScan}}
}

// parseInternetDB reads a weekly summary. It gives neither the transport nor
// the time of a port, and derives CVEs from version strings.
func parseInternetDB(r *Run, v any) {
	m, ok := v.(record)
	list, isList := m["ports"].([]any)
	if !ok || !isList || text(m["ip"]) == "" {
		r.Status, r.Reason = "failed", "format"
		return
	}
	for i, x := range list {
		port, err := strconv.Atoi(text(x))
		if err != nil || port < 1 || port > 65535 {
			r.reject(i+1, "port")
			continue
		}
		r.Rows = append(r.Rows, Observation{Line: i + 1, IP: r.Query, Port: port, Result: "responded", Locator: "ports[" + strconv.Itoa(i) + "]"})
	}
	for _, h := range texts(m["hostnames"]) {
		r.fact(0, KindDomain, h, "hostname", nil, r.Query)
	}
	for _, k := range [][2]string{{"cpes", "cpe"}, {"tags", "tag"}, {"vulns", "possible_cve"}} {
		for _, s := range texts(m[k[0]]) {
			r.fact(0, "attribute", s, "internetdb_"+k[1], nil, r.Query)
		}
	}
}

func parseURLScan(r *Run, v any) {
	if _, ok := dig(v, "results").([]any); !ok {
		r.Status, r.Reason = "failed", "format"
		return
	}
	if more, _ := dig(v, "has_more").(bool); more {
		r.cutShort()
	}
	seen := map[[2]string]bool{}
	for i, m := range objects(dig(v, "results")) { // newest first
		at, _ := parseTime("", text(dig(m, "task", "time")))
		page := func(k string) string { return text(dig(m, "page", k)) }
		detail := strings.TrimSpace(page("title") + " / " + page("server") + " / " + page("asnname"))
		add := func(kind, value, relation string) {
			if value != "" && value != r.Query && !seen[[2]string{relation, value}] {
				seen[[2]string{relation, value}] = true
				r.fact(i+1, kind, value, relation, at, detail)
			}
		}
		add(KindIP, page("ip"), "urlscan_ip")
		add(KindDomain, page("domain"), "urlscan_domain")
		add(KindURL, page("url"), "urlscan_page")
		if s := text(dig(m, "task", "url")); s != page("url") {
			add(KindURL, s, "urlscan_submitted")
		}
	}
}

func abuseTime(s string) *time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// abuseOK reads the status that abuse.ch puts into an HTTP 200 answer.
func abuseOK(r *Run, v any) bool {
	switch s := text(dig(v, "query_status")); {
	case s == "ok":
		return true
	case s == "invalid_host" && strings.Contains(r.Query, ":"): // URLhaus knows no IPv6
		r.Reason = "not_supported"
	case strings.HasPrefix(s, "no_result"), strings.HasSuffix(s, "not_found"):
		r.Reason = "no_record"
	case strings.Contains(s, "auth"):
		r.Status, r.Reason = "failed", "auth"
	default:
		r.Status, r.Reason = "failed", "format"
	}
	return false
}

func tagText(v any) string {
	if s := text(v); s != "" {
		return s
	}
	return strings.Join(texts(v), ", ")
}

func parseURLhausHost(r *Run, v any) {
	if !abuseOK(r, v) {
		return
	}
	for i, m := range objects(dig(v, "urls")) {
		r.fact(i+1, KindURL, field(m, "url"), "urlhaus_url", abuseTime(field(m, "date_added")),
			strings.Join([]string{field(m, "threat"), field(m, "url_status"), tagText(m["tags"])}, " / "))
	}
	if t := abuseTime(text(dig(v, "firstseen"))); t != nil {
		r.fact(0, "attribute", t.Format(time.RFC3339), "urlhaus_first_seen", t, r.Query)
	}
}

// fileFacts records what the abuse.ch services say about one file.
func (r *Run) fileFacts(line int, v any, source string) {
	at := abuseTime(firstText(record{"x": v}, []string{"x", "first_seen"}, []string{"x", "firstseen"}))
	if s := text(dig(v, "signature")); s != "" {
		r.fact(line, "malware", s, source, at, r.Query)
	}
	if at != nil {
		r.fact(line, "attribute", at.Format(time.RFC3339), source+"_first_seen", at, r.Query)
	}
	for _, k := range []string{"file_name", "file_type", "delivery_method", "origin_country", "ssdeep", "telfhash", "gimphash", "dhash_icon"} {
		r.fact(line, "attribute", text(dig(v, k)), source+"_"+k, nil, r.Query)
	}
	for _, k := range []string{KindImphash, KindTLSH} {
		r.similarity(line, k, text(dig(v, k)), source+"_"+k, r.Query)
	}
	r.fact(line, "attribute", tagText(dig(v, "tags")), source+"_tags", nil, r.Query)
}

func parseURLhausPayload(r *Run, v any) {
	if !abuseOK(r, v) {
		return
	}
	r.fileFacts(0, v, "urlhaus")
	for i, m := range objects(dig(v, "urls")) {
		r.fact(i+1, KindURL, field(m, "url"), "urlhaus_url", abuseTime(field(m, "firstseen")), strings.TrimSpace(field(m, "url_status")+" "+field(m, "filename")))
	}
}

func (r *Run) yaraFacts(line int, v any, detail string) {
	for _, m := range objects(v) {
		// "xxx" stands for a match with a rule that is not public.
		if name := field(m, "rule_name"); name != "xxx" {
			r.fact(line, "attribute", name, "yara_rule", nil, strings.TrimSpace(detail+" "+field(m, "description")))
		}
	}
}

func parseBazaar(r *Run, v any) {
	if !abuseOK(r, v) {
		return
	}
	list := objects(dig(v, "data"))
	if m, ok := dig(v, "data").(record); ok {
		list = []record{m}
	}
	for i, m := range list {
		r.fileFacts(i+1, m, "malwarebazaar")
		r.yaraFacts(i+1, m["yara_rules"], "")
	}
}

func parseYARAify(r *Run, v any) {
	if !abuseOK(r, v) {
		return
	}
	r.fileFacts(0, dig(v, "data", "metadata"), "yaraify")
	seen := []string{}
	for i, m := range objects(dig(v, "data", "tasks")) {
		r.yaraFacts(i+1, m["static_results"], "")
		for _, s := range texts(m["clamav_results"]) {
			if !slices.Contains(seen, s) {
				seen = append(seen, s)
				r.fact(i+1, "attribute", s, "clamav", nil, r.Query)
			}
		}
		for _, u := range objects(m["unpack_results"]) {
			hash := field(u, "unpacked_sha256")
			r.fact(i+1, KindSHA256, hash, "unpacked_file", abuseTime(field(m, "time_stamp")), field(u, "unpacked_file_name"))
			r.yaraFacts(i+1, u["unpacked_yara_matches"], "unpacked "+hash)
		}
	}
}
