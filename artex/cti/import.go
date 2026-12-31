package cti

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxImport  = 32 << 20
	maxRecords = 150000
)

type record = map[string]any

// clean replaces NUL, which JSON can carry as an escape but PostgreSQL text and
// jsonb cannot store. The original file keeps it.
func clean(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }

func text(v any) string {
	switch x := v.(type) {
	case string:
		return clean(x)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func field(m record, names ...string) string {
	for _, key := range names {
		if s := text(m[key]); s != "" {
			return s
		}
	}
	return ""
}

// dig follows a path of object keys.
func dig(v any, path ...string) any {
	for _, key := range path {
		m, ok := v.(record)
		if !ok {
			return nil
		}
		v = m[key]
	}
	return v
}

func firstText(m record, paths ...[]string) string {
	for _, p := range paths {
		if s := text(dig(m, p...)); s != "" {
			return s
		}
	}
	return ""
}

func texts(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, x := range list {
		if s := text(x); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func decodeJSON(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, ErrInvalid
	}
	return v, nil
}

func parseTime(source, s string) (*time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil && source == "shodan" { // Shodan sends UTC without a zone
		t, err = time.Parse("2006-01-02T15:04:05.999999999", s)
	}
	if err != nil {
		return nil, false
	}
	t = t.UTC()
	return &t, true
}

func (r *Run) reject(line int, code string) {
	r.Errors = append(r.Errors, Issue{line, code})
	if r.Status == "success" {
		r.Status = "partial"
	}
}

func (r *Run) fact(line int, kind, value, relation string, observed *time.Time, detail string) {
	value = strings.TrimSpace(clean(value))
	switch kind {
	case KindIP, KindDomain, KindSHA256:
		if kind == KindDomain {
			value = strings.TrimPrefix(value, "*.")
		}
		t, err := Normalize(value)
		if err != nil || t.Kind != kind {
			return
		}
		value = t.Value
	case KindURL:
		t, err := Normalize(value)
		if err != nil || t.Kind != KindURL {
			return
		}
		value = t.Value
	case KindCert, KindCertSHA1:
		value = strings.ToLower(strings.ReplaceAll(value, ":", ""))
	}
	if value == "" || len(value) > 2048 || len(r.Facts) >= maxRecords {
		return
	}
	if len(detail) > 1024 {
		detail = strings.ToValidUTF8(detail[:1024], "")
	}
	r.Facts = append(r.Facts, Fact{Line: line, Kind: kind, Value: value, Relation: relation, Observed: observed, Detail: clean(detail)})
}

// add reads one service record. locator tells where in the original it is.
func (r *Run) add(m record, line int, parent, locator string) {
	if src := field(m, "source"); src != "" && src != r.Source {
		r.reject(line, "source")
		return
	}
	ip := text(m["ip_str"])
	if s, ok := m["ip"].(string); ok && ip == "" { // Shodan's "ip" is an integer
		ip = s
	}
	if ip == "" {
		ip = parent
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Zone() != "" {
		r.reject(line, "ip")
		return
	}
	port, err := strconv.Atoi(field(m, "port"))
	if err != nil || port < 1 || port > 65535 {
		r.reject(line, "port")
		return
	}
	proto := strings.ToLower(field(m, "transport", "transport_protocol"))
	if proto == "quic" {
		proto = "udp"
	}
	if proto != "tcp" && proto != "udp" {
		r.reject(line, "transport")
		return
	}
	result := field(m, "result")
	if result == "" && r.Source != Measurement {
		result = "responded"
	}
	if result != "responded" && (r.Source != Measurement || (result != "no_response" && result != "unmeasured")) {
		r.reject(line, "result")
		return
	}
	var observed *time.Time
	if s := field(m, "observed_at", "timestamp", "scan_time"); s != "" {
		t, ok := parseTime(r.Source, s)
		if !ok {
			r.reject(line, "time")
			return
		}
		observed = t
	}
	for _, key := range []string{"sample_sha256", "html_sha256", "script_sha256"} {
		if s := field(m, key); s != "" && !hex64.MatchString(s) {
			r.reject(line, "invalid_hash")
			return
		}
	}
	cert := strings.ToLower(strings.ReplaceAll(firstText(m,
		[]string{"cert_sha256"}, []string{"certificate"}, []string{"certificate", "fingerprint_sha256"},
		[]string{"ssl", "cert", "fingerprint", "sha256"}, []string{"cert", "fingerprint_sha256"},
		[]string{"tls", "fingerprint_sha256"}, []string{"tls", "certificates", "leaf_fp_sha_256"},
		[]string{"tls", "certificate", "fingerprint_sha256"}), ":", ""))
	hosts := texts(m["hostnames"])
	host := field(m, "host", "hostname")
	if host == "" && len(hosts) > 0 {
		host = hosts[0]
	}
	row := Observation{IP: a.Unmap().String(), Transport: proto, Port: port, Line: line, Result: result, Observed: observed,
		Service: field(m, "service", "product", "service_name", "protocol"), Certificate: cert,
		Host: strings.ToLower(strings.TrimSuffix(host, ".")), Original: field(m, "original", "banner", "data"),
		Translation: field(m, "translation_ja"), Origin: field(m, "origin"), Locator: field(m, "locator")}
	if row.Locator == "" {
		row.Locator = locator
	}
	r.Rows = append(r.Rows, row)

	r.fact(line, KindIP, row.IP, "service_ip", observed, fmt.Sprintf("%s/%d", proto, port))
	if row.Host != "" && !slices.Contains(hosts, host) {
		hosts = append(hosts, host)
	}
	for _, h := range hosts {
		r.fact(line, KindDomain, h, "hostname", observed, row.IP)
	}
	if cert != "" {
		r.fact(line, KindCert, cert, "certificate", observed, row.IP)
	}
	if s := firstText(m, []string{"ssl", "cert", "fingerprint", "sha1"}); s != "" {
		r.fact(line, KindCertSHA1, s, "certificate", observed, row.IP)
	}
	for key, relation := range map[string]string{"sample_sha256": "sample", "html_sha256": "html", "script_sha256": "script"} {
		if s := field(m, key); s != "" {
			kind := KindSHA256
			if relation != "sample" {
				kind = relation + "_hash"
			}
			r.fact(line, kind, strings.ToLower(s), relation, observed, row.IP)
		}
	}
	if s := field(m, "signature"); s != "" {
		r.fact(line, "signature", s, "signature", observed, row.IP)
	}
	if s := field(m, "dns"); s != "" {
		r.fact(line, KindDomain, s, "dns", observed, row.IP)
	}
}

func (r *Run) addAny(v any, line int, ip, locator string) {
	m, ok := v.(record)
	if !ok {
		r.reject(line, "json")
		return
	}
	r.add(m, line, ip, locator)
}

// envelope reads the wrapper that providers and exports put around the records.
func (r *Run) envelope(m record, line int) error {
	if meta, ok := m["coverage"].(record); ok {
		r.Coverage = Coverage{Scope: field(meta, "scope"), Completion: field(meta, "completion"), Site: field(meta, "site"), Gaps: field(meta, "gaps")}
	}
	if src := field(m, "source"); src != "" && src != r.Source {
		return ErrInvalid
	}
	if s := field(m, "collected_at"); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return ErrInvalid
		}
		r.Collected, r.collectSet = t.UTC(), true
	}
	if s, ok := m["status"].(string); ok && s != "" {
		switch strings.ToLower(s) {
		case "ok", "success": // Censys v2 answers {"code":200,"status":"OK"}
		case "failed", "partial":
			r.Status, r.Reason = strings.ToLower(s), field(m, "reason")
		default:
			return ErrInvalid
		}
	}
	path := ""
	for _, key := range []string{"result", "resource"} {
		if inner, ok := m[key].(record); ok {
			m, path = inner, path+key+"."
		}
	}
	ip := text(m["ip_str"])
	if s, ok := m["ip"].(string); ok && ip == "" {
		ip = s
	}
	for _, key := range []string{"observations", "services", "data"} {
		if list, ok := m[key].([]any); ok {
			for i, x := range list {
				r.addAny(x, i+1, ip, fmt.Sprintf("%s%s[%d]", path, key, i))
			}
			r.hostFacts(m, ip)
			return nil
		}
	}
	if r.Status == "failed" {
		return nil
	}
	if ip != "" && m["port"] == nil { // a host without any service record
		r.hostFacts(m, ip)
		return nil
	}
	r.add(m, line, "", fmt.Sprintf("line=%d", line))
	return nil
}

func (r *Run) hostFacts(m record, ip string) {
	names := append(texts(m["hostnames"]), texts(dig(m, "dns", "names"))...)
	names = append(names, texts(dig(m, "dns", "reverse_dns", "names"))...)
	seen := map[string]bool{}
	for _, h := range names {
		if h = strings.ToLower(h); !seen[h] {
			seen[h] = true
			r.fact(0, KindDomain, h, "hostname", nil, ip)
		}
	}
	for _, p := range [][]string{{"org"}, {"asn"}, {"autonomous_system", "asn"}, {"autonomous_system", "name"}, {"country_code"}, {"location", "country_code"}} {
		if s := text(dig(m, p...)); s != "" {
			r.fact(0, "attribute", s, strings.Join(p, "."), nil, ip)
		}
	}
}

// ParseImport reads a saved provider answer or an approved measurement:
// JSON, JSON Lines or CSV. Bad records are set aside with their line.
func (r *Run) ParseImport(b []byte) error {
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return ErrInvalid
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return ErrInvalid
	}
	var err error
	switch {
	case r.Source == SourceSandbox:
		err = r.parseSandbox(trimmed)
	case (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed):
		err = r.parseDocument(trimmed)
	case trimmed[0] == '{' || trimmed[0] == '[':
		r.parseLines(b)
	default:
		err = r.parseCSV(b)
	}
	if err != nil {
		return err
	}
	if g := r.Coverage.Gaps; r.Status == "success" && (g != "" && g != "none" && g != "なし" || r.Coverage.Completion == "partial") {
		r.Status = "partial"
	}
	if len(r.Rows)+len(r.Errors) > maxRecords || r.Status == "failed" && len(r.Rows) > 0 {
		return ErrInvalid
	}
	return nil
}

func (r *Run) parseDocument(b []byte) error {
	v, err := decodeJSON(b)
	if err != nil {
		return err
	}
	if list, ok := v.([]any); ok {
		for i, x := range list {
			r.addAny(x, i+1, "", fmt.Sprintf("[%d]", i))
		}
		return nil
	}
	return r.envelope(v.(record), 1)
}

// parseLines reads JSON Lines. A malformed line does not hide the later ones.
func (r *Run) parseLines(b []byte) {
	for i, line := range bytes.Split(b, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, err := decodeJSON(line)
		if err != nil || !json.Valid(line) {
			r.reject(i+1, "json")
			continue
		}
		r.addAny(v, i+1, "", fmt.Sprintf("line=%d", i+1))
	}
}

func (r *Run) parseCSV(b []byte) error {
	reader := csv.NewReader(bytes.NewReader(b))
	keys, err := reader.Read()
	if err != nil {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for i, k := range keys {
		k = strings.TrimSpace(k)
		if seen[k] {
			return ErrInvalid
		}
		keys[i], seen[k] = k, true
	}
	if !seen["ip"] || !seen["port"] || !seen["transport"] {
		return ErrInvalid
	}
	for {
		values, err := reader.Read()
		if err == io.EOF {
			return nil
		}
		if pe, ok := err.(*csv.ParseError); ok {
			r.reject(pe.StartLine, "csv")
			continue
		}
		if err != nil {
			return ErrInvalid
		}
		line, _ := reader.FieldPos(0)
		m, end := record{}, line
		for i, k := range keys {
			m[k] = values[i]
			end += strings.Count(values[i], "\n")
		}
		before := len(r.Rows)
		r.add(m, line, "", fmt.Sprintf("line=%d", line))
		if len(r.Rows) > before {
			r.Rows[before].EndLine = end
		}
	}
}

// KeepRelated sets aside records about hosts that have nothing to do with the
// case, so a wrong file cannot slip into it.
func (r *Run) KeepRelated(t Target, known map[string]bool) {
	kind, value := t.Host()
	related := func(o Observation) bool {
		switch kind {
		case KindIP:
			return o.IP == value
		case KindDomain:
			return known[o.IP] || o.Host == value || strings.HasSuffix(o.Host, "."+value)
		}
		return known[o.IP]
	}
	dropped := map[int]bool{}
	r.Rows = slices.DeleteFunc(r.Rows, func(o Observation) bool {
		if related(o) {
			return false
		}
		dropped[o.Line] = true
		return true
	})
	for line := range dropped {
		r.reject(line, "unrelated")
	}
	slices.SortFunc(r.Errors, func(a, b Issue) int { return a.Line - b.Line })
	r.Facts = slices.DeleteFunc(r.Facts, func(f Fact) bool { return dropped[f.Line] })
}
