package cti

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Provider is one read-only intelligence source. Every request is built here
// from a normalised value: neither a model nor a document chooses a host.
type Provider struct {
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	Setting  string   `json:"-"` // settings key of the API key; "" when none is needed
	Kinds    []string `json:"kinds"`
	Ports    bool     `json:"ports"`    // its records take part in the comparison
	Optional bool     `json:"optional"` // a failure leaves a gap but not a partial case
	Plans    bool     `json:"plans"`    // a paid contract lifts the limits below
	KeyFrom  string   `json:"key_from"` // the source whose API key this one shares
	pivot    bool     // related addresses are looked up here without being asked
	scarce   bool     // the free allowance is too small for that
	rate     Rate
	quotas   []Quota
	calls    int // what one lookup costs when it is not one per request
	requests func(kind, value, key, extra string) []request
}

func (p Provider) supports(kind string) bool { return slices.Contains(p.Kinds, kind) }

type request struct {
	part    string // "" is the main answer
	method  string
	url     string
	header  map[string]string
	body    string
	parse   func(*Run, any)
	follow  bool // RDAP answers with a redirect to the registry
	timeout time.Duration
	limit   int64 // of the answer; 0 is maxAnswer
	once    bool  // asking again at once would not help
}

const (
	SettingShodan     = "cti_shodan_api_key"
	SettingCensys     = "cti_censys_token"
	SettingCensysOrg  = "cti_censys_organization"
	SettingVirusTotal = "cti_virustotal_api_key"
	SettingThreatFox  = "cti_threatfox_auth_key"
)

// SettingPlan is the settings key that tells a paid contract from free access.
func SettingPlan(source string) string { return "cti_" + source + "_plan" }

func bearer(k string) map[string]string { return map[string]string{"Authorization": "Bearer " + k} }

var providerList = []Provider{
	{Key: "internetdb", Name: "Shodan InternetDB", Kinds: []string{KindIP}, Ports: true, pivot: true, rate: Rate{1, time.Second}, requests: requestInternetDB},
	{Key: "urlscan", Name: "urlscan.io", Kinds: []string{KindIP, KindDomain, KindSHA256}, Optional: true, rate: Rate{30, time.Minute},
		quotas: []Quota{{Period: "hour", N: 100}, {Period: "day", N: 500}}, requests: requestURLScan},
	{Key: "shodan", Name: "Shodan", Setting: SettingShodan, Kinds: []string{KindIP, KindDomain}, Ports: true, Plans: true, pivot: true, rate: Rate{1, time.Second},
		requests: func(kind, v, key, _ string) []request {
			q := "?key=" + url.QueryEscape(key)
			if kind == KindIP {
				return []request{{url: "https://api.shodan.io/shodan/host/" + url.PathEscape(v) + q}}
			}
			return []request{{url: "https://api.shodan.io/dns/domain/" + url.PathEscape(v) + q, parse: parseShodanDomain}}
		}},
	{Key: "censys", Name: "Censys", Setting: SettingCensys, Kinds: []string{KindIP}, Ports: true, Plans: true, pivot: true, scarce: true, quotas: []Quota{{Period: "month", N: 100}},
		requests: func(_, v, key, org string) []request {
			h := bearer(key)
			h["Accept"] = "application/vnd.censys.api.v3.host.v1+json"
			if org != "" {
				h["X-Organization-ID"] = org
			}
			return []request{{url: "https://api.platform.censys.io/v3/global/asset/host/" + url.PathEscape(v), header: h}}
		}},
	{Key: "virustotal", Name: "VirusTotal", Setting: SettingVirusTotal, Kinds: []string{KindIP, KindDomain, KindSHA256},
		Plans: true, rate: Rate{4, time.Minute}, quotas: []Quota{{Period: "day", N: 500}},
		requests: func(kind, v, key, _ string) []request {
			base := "https://www.virustotal.com/api/v3/" + map[string]string{KindIP: "ip_addresses/", KindDomain: "domains/", KindSHA256: "files/"}[kind] + url.PathEscape(v)
			parts := []string{"resolutions", "communicating_files"}
			if kind == KindSHA256 {
				parts = []string{"contacted_ips", "contacted_domains"}
			}
			h := map[string]string{"x-apikey": key}
			out := []request{{url: base, header: h, parse: parseVTObject}}
			for _, p := range parts {
				out = append(out, request{part: p, url: base + "/" + p + "?limit=40", header: h, parse: parseVTRelation(p)})
			}
			return out
		}},
	{Key: "threatfox", Name: "ThreatFox", Setting: SettingThreatFox, Kinds: []string{KindIP, KindDomain, KindSHA256}, pivot: true,
		requests: func(kind, v, key, _ string) []request {
			q := map[string]any{"query": "search_ioc", "search_term": v}
			if kind == KindSHA256 {
				q = map[string]any{"query": "search_hash", "hash": v}
			}
			b, _ := json.Marshal(q)
			return []request{{method: "POST", url: "https://threatfox-api.abuse.ch/api/v1/", body: string(b),
				header: map[string]string{"Auth-Key": key, "Content-Type": "application/json"}, parse: parseThreatFox}}
		}},
	{Key: "urlhaus", Name: "URLhaus", Setting: SettingThreatFox, KeyFrom: "threatfox", Kinds: []string{KindIP, KindDomain, KindSHA256}, pivot: true, requests: requestURLhaus},
	{Key: "malwarebazaar", Name: "MalwareBazaar", Setting: SettingThreatFox, KeyFrom: "threatfox", Kinds: []string{KindSHA256}, requests: requestBazaar},
	{Key: "yaraify", Name: "YARAify", Setting: SettingThreatFox, KeyFrom: "threatfox", Kinds: []string{KindSHA256}, requests: requestYARAify},
	{Key: "rdap", Name: "RDAP", Kinds: []string{KindIP, KindDomain}, Optional: true,
		requests: func(kind, v, _, _ string) []request {
			if kind == KindDomain {
				v = registered(v)
			}
			return []request{{url: "https://rdap.org/" + kind + "/" + url.PathEscape(v), header: map[string]string{"Accept": "application/rdap+json"}, follow: true, parse: parseRDAP}}
		}},
	{Key: "crtsh", Name: "crt.sh", Kinds: []string{KindDomain}, Optional: true,
		requests: func(_, v, _, _ string) []request {
			return []request{{url: "https://crt.sh/?output=json&q=" + url.QueryEscape(v), parse: parseCrtsh, timeout: 45 * time.Second}}
		}},
	{Key: SourceBBOT, Name: "bbot", Kinds: []string{KindDomain}, Optional: true, rate: Rate{4, time.Minute}, quotas: []Quota{{Period: "day", N: 45}}, calls: len(ReconModules), requests: requestBBOT},
	{Key: "ripestat", Name: "RIPEstat", Kinds: []string{KindIP}, Optional: true, pivot: true, rate: Rate{4, time.Second}, requests: requestRIPEstat},
}

var providers = func() map[string]Provider {
	m := map[string]Provider{}
	for _, p := range providerList {
		m[p.Key] = p
	}
	return m
}()

func Providers() []Provider { return slices.Clone(providerList) }

func Source(key string) Provider { return providers[key] }

func IsPortSource(s string) bool { return providers[s].Ports }
func KnownSource(s string) bool  { _, ok := providers[s]; return ok }
func OptionalSource(s string) bool {
	return providers[s].Optional
}
func Supports(source, kind string) bool { return providers[source].supports(kind) }

// CallCost is how many requests one lookup spends.
func CallCost(source, kind string) int {
	if !Supports(source, kind) {
		return 0
	}
	if n := providers[source].calls; n > 0 {
		return n
	}
	return len(providers[source].requests(kind, "x", "", ""))
}

// ImportSource reports whether a saved file of this source can be imported.
func ImportSource(s string) bool {
	return s == Measurement || s == "shodan" || s == "censys" || s == SourceSandbox
}

// Client performs the lookups. Transport is replaced only by tests.
type Client struct {
	Transport http.RoundTripper
	Sleep     func(context.Context, time.Duration) error
	Recon     string // socket of the container that runs bbot, "" without one
	// Retry reserves one more call from the budget; false stops retrying.
	Retry func() bool
	// Before runs ahead of every request, retries included. It keeps the
	// source's limits; ErrQuota becomes the reason of the failed run.
	Before func(context.Context) error
}

func dialPublic(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(host); err != nil || !PublicIP(a.Unmap().String()) {
		return errors.New("destination is not a public address")
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

const maxAnswer = 16 << 20

// Lookup asks one source about one value. It returns one run per request, with
// the original answer. A failed request is a run too: a gap must stay visible.
func (c *Client) Lookup(ctx context.Context, source, kind, value, key, extra string) ([]Run, [][]byte, error) {
	p, ok := providers[source]
	if !ok || !p.supports(kind) {
		return nil, nil, ErrInvalid
	}
	t, err := Normalize(value)
	if err != nil || t.Kind != kind || kind == KindIP && !PublicIP(t.Value) {
		return nil, nil, ErrInvalid
	}
	if p.Setting != "" && key == "" {
		return nil, nil, fmt.Errorf("%w: no API key for %s", ErrLocked, p.Name)
	}
	var runs []Run
	var raws [][]byte
	for _, q := range p.requests(kind, t.Value, key, extra) {
		run := Run{ID: NewID(), Source: source, Query: t.Value, Name: q.part, Status: "success", Valid: true}
		raw, status, reason := c.do(ctx, q)
		if ctx.Err() != nil {
			return runs, raws, ctx.Err()
		}
		run.Collected = time.Now().UTC()
		switch {
		case reason != "":
			run.Status, run.Reason = "failed", reason
			if key != "" {
				raw = bytes.ReplaceAll(raw, []byte(key), []byte("[redacted]"))
			}
			if len(raw) == 0 {
				raw, _ = json.Marshal(map[string]any{"source": source, "query": t.Value, "status": "failed", "reason": reason, "at": run.Collected})
			}
		case status == http.StatusNotFound:
			run.Reason = "no_record"
		default:
			parseAnswer(&run, q, raw)
		}
		if len(raw) == 0 {
			raw = []byte("{}")
		}
		run.Hash = Hash(raw)
		runs, raws = append(runs, run), append(raws, raw)
		if run.Status == "failed" { // the other parts would fail the same way
			break
		}
	}
	return runs, raws, nil
}

func parseAnswer(run *Run, q request, raw []byte) {
	defer func() {
		if recover() != nil {
			*run = Run{ID: run.ID, Source: run.Source, Query: run.Query, Name: run.Name, Status: "failed", Reason: "format", Collected: run.Collected, Valid: true}
		}
	}()
	if q.parse == nil {
		collected := run.Collected
		if run.ParseImport(raw) != nil {
			run.Status, run.Reason, run.Rows, run.Facts = "failed", "format", nil, nil
		}
		run.Collected = collected
		return
	}
	v, err := decodeJSON(raw)
	if err != nil {
		run.Status, run.Reason = "failed", "format"
		return
	}
	q.parse(run, v)
	if len(run.Facts) == 0 && run.Status == "success" && run.Reason == "" {
		run.Reason = "no_record"
	}
}

// Wait sleeps unless there is nothing to wait for.
func (c *Client) Wait(ctx context.Context, d time.Duration) error {
	switch {
	case d <= 0:
		return ctx.Err()
	case c.Sleep != nil:
		return c.Sleep(ctx, d)
	}
	return sleep(ctx, d)
}

// do sends one request with bounded retries. Errors are reduced to a code: a
// Go URL error would carry the Shodan key.
func (c *Client) do(ctx context.Context, q request) (raw []byte, status int, reason string) {
	for attempt := 0; ; attempt++ {
		var retry time.Duration
		if c.Before != nil {
			if err := c.Before(ctx); errors.Is(err, ErrQuota) {
				return nil, 0, "quota"
			} else if err != nil {
				return nil, 0, "error"
			}
		}
		raw, status, retry, reason = c.once(ctx, q)
		if q.once || reason != "rate_limit" && reason != "unavailable" && reason != "network" || attempt == 2 || retry > time.Minute {
			return raw, status, reason
		}
		if retry == 0 {
			retry = time.Duration(2<<attempt) * time.Second
		}
		if c.Wait(ctx, retry) != nil {
			return raw, status, "network"
		}
		if c.Retry != nil && !c.Retry() {
			return raw, status, reason
		}
	}
}

func (c *Client) once(ctx context.Context, q request) ([]byte, int, time.Duration, string) {
	timeout := q.timeout
	if timeout == 0 {
		timeout = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := q.method
	if method == "" {
		method = "GET"
	}
	req, err := http.NewRequestWithContext(ctx, method, q.url, strings.NewReader(q.body))
	if err != nil {
		return nil, 0, 0, "network"
	}
	req.Header.Set("User-Agent", "ARTEX-CTI")
	for k, v := range q.header {
		req.Header.Set(k, v)
	}
	transport := c.Transport
	if transport == nil {
		t := &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: dialPublic}).DialContext, TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true}
		if req.URL.Host == ReconHost {
			t = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", c.Recon)
			}}
		}
		defer t.CloseIdleConnections()
		transport = t
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !q.follow || len(via) > 4 || r.URL.Scheme != "https" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, 0, "network"
	}
	defer resp.Body.Close()
	limit := q.limit
	if limit == 0 {
		limit = maxAnswer
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, 0, "network"
	}
	if int64(len(raw)) > limit {
		return nil, resp.StatusCode, 0, "too_large"
	}
	seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil { // urlscan.io
		seconds, _ = strconv.Atoi(resp.Header.Get("X-Rate-Limit-Reset-After"))
	}
	retry := time.Duration(max(seconds, 0)) * time.Second
	switch code := resp.StatusCode; {
	case code == 200 || code == 404:
		return raw, code, 0, ""
	case code == 401, code == 403 && bytes.Contains(raw, []byte("unknown_auth_key")): // abuse.ch does not know the key
		return raw, code, 0, "auth"
	case code == 402 || code == 403:
		return raw, code, 0, "forbidden"
	case code == 429:
		return raw, code, retry, "rate_limit"
	case code >= 500:
		return raw, code, retry, "unavailable"
	default:
		return raw, code, 0, "http_" + strconv.Itoa(code)
	}
}

func unix(v any) *time.Time {
	n, err := strconv.ParseInt(text(v), 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	t := time.Unix(n, 0).UTC()
	return &t
}

func objects(v any) []record {
	list, _ := v.([]any)
	out := make([]record, len(list)) // keep positions: they are the evidence lines
	for i, x := range list {
		out[i], _ = x.(record)
	}
	return out
}

func parseShodanDomain(r *Run, v any) {
	domain := text(dig(v, "domain"))
	for i, m := range objects(dig(v, "data")) {
		name := domain
		if s := field(m, "subdomain"); s != "" {
			name = s + "." + domain
		}
		seen, _ := parseTime("shodan", field(m, "last_seen"))
		typ, value := field(m, "type"), field(m, "value")
		r.fact(i+1, KindDomain, name, "subdomain", seen, typ+" "+value)
		switch typ {
		case "A", "AAAA":
			r.fact(i+1, KindIP, value, "dns_"+strings.ToLower(typ), seen, name)
		case "CNAME", "NS", "MX":
			r.fact(i+1, KindDomain, value, "dns_"+strings.ToLower(typ), seen, name)
		}
	}
}

func vtStats(attrs any) string {
	s := dig(attrs, "last_analysis_stats")
	if s == nil {
		return ""
	}
	n := func(k string) string {
		if x := text(dig(s, k)); x != "" {
			return x
		}
		return "0"
	}
	return fmt.Sprintf("malicious=%s suspicious=%s harmless=%s undetected=%s", n("malicious"), n("suspicious"), n("harmless"), n("undetected"))
}

func parseVTObject(r *Run, v any) {
	a := dig(v, "data", "attributes")
	at := unix(dig(a, "last_analysis_date"))
	if s := vtStats(a); s != "" {
		r.fact(0, "attribute", s, "vt_detections", at, r.Query)
	}
	for _, k := range []string{"meaningful_name", "type_description", "as_owner", "asn", "country", "registrar", "reputation"} {
		if s := text(dig(a, k)); s != "" {
			r.fact(0, "attribute", s, "vt_"+k, nil, r.Query)
		}
	}
	if s := text(dig(a, "popular_threat_classification", "suggested_threat_label")); s != "" {
		r.fact(0, "attribute", s, "vt_threat_label", at, r.Query)
	}
	if t := unix(dig(a, "first_submission_date")); t != nil {
		r.fact(0, "attribute", t.Format(time.RFC3339), "vt_first_submission", t, r.Query)
	}
	if s := text(dig(a, "last_https_certificate", "thumbprint")); s != "" {
		r.fact(0, KindCertSHA1, s, "certificate", unix(dig(a, "last_https_certificate_date")), r.Query)
	}
	if s := text(dig(a, "last_https_certificate", "thumbprint_sha256")); s != "" {
		r.fact(0, KindCert, s, "certificate", unix(dig(a, "last_https_certificate_date")), r.Query)
	}
}

// cutShort says that the source has more entries than this answer, so that a
// value missing here is not taken for proof that there is no relation.
func (r *Run) cutShort() {
	r.fact(0, "attribute", "先頭の一部だけを取得", "incomplete_list", nil, "情報源には続きがある。ここにない値について、関係がないとは言えない")
}

func parseVTRelation(part string) func(*Run, any) {
	return func(r *Run, v any) {
		if text(dig(v, "links", "next")) != "" || text(dig(v, "meta", "cursor")) != "" {
			r.cutShort()
		}
		for i, m := range objects(dig(v, "data")) {
			a := m["attributes"]
			switch part {
			case "resolutions":
				at := unix(dig(a, "date"))
				ip, host := text(dig(a, "ip_address")), text(dig(a, "host_name"))
				if ip != r.Query {
					r.fact(i+1, KindIP, ip, "resolution", at, host)
				}
				if host != r.Query {
					r.fact(i+1, KindDomain, host, "resolution", at, ip)
				}
			case "communicating_files":
				r.fact(i+1, KindSHA256, text(m["id"]), "communicating_file", unix(dig(a, "last_analysis_date")),
					strings.TrimSpace(text(dig(a, "meaningful_name"))+" "+vtStats(a)))
			case "contacted_ips":
				r.fact(i+1, KindIP, text(m["id"]), "contacted_ip", nil, vtStats(a))
			case "contacted_domains":
				r.fact(i+1, KindDomain, text(m["id"]), "contacted_domain", nil, vtStats(a))
			}
		}
	}
}

// sameHost reports whether an indicator is the host itself, a service or URL
// on it, or a name below it.
func sameHost(host, ioc string) bool {
	if h, _, err := net.SplitHostPort(ioc); err == nil && !strings.Contains(ioc, "://") {
		ioc = h
	}
	t, err := Normalize(ioc)
	if err != nil {
		return false
	}
	_, v := t.Host()
	return v == host || strings.HasSuffix(v, "."+host)
}

func parseThreatFox(r *Run, v any) {
	if !abuseOK(r, v) {
		return
	}
	target, _ := Normalize(r.Query)
	for i, m := range objects(dig(v, "data")) {
		seen := abuseTime(field(m, "first_seen"))
		detail := strings.TrimSpace(fmt.Sprintf("%s / %s / confidence=%s / %s", field(m, "malware_printable"), field(m, "threat_type"), field(m, "confidence_level"), field(m, "reporter")))
		ioc := field(m, "ioc")
		if target.Kind != KindSHA256 && !sameHost(target.Value, ioc) {
			continue // the search also matches parts: 8.8.8.80 for 8.8.8.8
		}
		switch typ := field(m, "ioc_type"); {
		case typ == "ip:port":
			host, _, _ := net.SplitHostPort(ioc)
			r.fact(i+1, KindIP, host, "threatfox_ioc", seen, ioc+" "+detail)
		case typ == "domain", typ == "url":
			r.fact(i+1, typ, ioc, "threatfox_ioc", seen, detail)
		case strings.HasPrefix(typ, "sha256"):
			r.fact(i+1, KindSHA256, ioc, "threatfox_ioc", seen, detail)
		}
		r.fact(i+1, "malware", field(m, "malware_printable"), "threatfox", seen, ioc+" "+detail)
		for _, x := range objects(m["malware_samples"]) {
			r.fact(i+1, KindSHA256, field(x, "sha256_hash"), "threatfox_sample", nil, ioc)
		}
	}
}

// registered is the name a registry knows: neither a name below it nor a
// hosting service's own suffix (blogspot.com) counts as a registry.
func isSuffix(host string) bool {
	suffix, _ := publicsuffix.PublicSuffix(host)
	return suffix == host
}

func registered(host string) string {
	labels := strings.Split(host, ".")
	for i := range labels { // the longest official suffix comes first
		part := strings.Join(labels[i:], ".")
		if suffix, official := publicsuffix.PublicSuffix(part); suffix == part && (official || i == len(labels)-1) {
			return strings.Join(labels[max(i-1, 0):], ".")
		}
	}
	return host
}

func parseRDAP(r *Run, v any) {
	m, ok := v.(record)
	if !ok || text(m["objectClassName"]) == "" {
		r.Status, r.Reason = "failed", "format"
		return
	}
	for _, k := range []string{"handle", "name", "country", "startAddress", "endAddress"} {
		if s := field(m, k); s != "" {
			r.fact(0, "attribute", s, "rdap_"+k, nil, r.Query)
		}
	}
	if s := strings.ToLower(field(m, "ldhName")); s != "" && s != r.Query {
		r.fact(0, "attribute", s, "rdap_domain", nil, r.Query)
	}
	for _, e := range objects(m["events"]) {
		action := field(e, "eventAction")
		if action == "last update of RDAP database" {
			continue // moves with every lookup and says nothing about the target
		}
		if t, ok := parseTime("", field(e, "eventDate")); ok {
			r.fact(0, "attribute", t.Format(time.RFC3339), "rdap_"+strings.ReplaceAll(action, " ", "_"), t, r.Query)
		}
	}
	for _, n := range objects(m["nameservers"]) {
		r.fact(0, KindDomain, strings.ToLower(field(n, "ldhName")), "nameserver", nil, r.Query)
	}
	for _, e := range objects(m["entities"]) {
		if !slices.Contains(texts(e["roles"]), "registrar") {
			continue
		}
		card, _ := e["vcardArray"].([]any)
		if len(card) < 2 {
			continue
		}
		props, _ := card[1].([]any)
		for _, p := range props {
			if x, _ := p.([]any); len(x) > 3 && text(x[0]) == "fn" {
				r.fact(0, "attribute", text(x[3]), "rdap_registrar", nil, r.Query)
			}
		}
	}
}

func parseCrtsh(r *Run, v any) {
	if _, ok := v.([]any); !ok {
		r.Status, r.Reason = "failed", "format"
		return
	}
	seen := map[string]bool{}
	for i, m := range objects(v) {
		var at *time.Time
		if t, err := time.Parse("2006-01-02T15:04:05", field(m, "not_before")); err == nil {
			at = &t
		}
		for _, name := range strings.Split(field(m, "name_value"), "\n") {
			name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*.")
			if name == "" || seen[name] || len(seen) >= 2000 {
				continue
			}
			seen[name] = true
			r.fact(i+1, KindDomain, name, "certificate_name", at, field(m, "issuer_name"))
		}
	}
}
