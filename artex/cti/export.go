package cti

import (
	"bytes"
	"cmp"
	"crypto/sha1" //nolint:gosec // UUID version 5 is defined with SHA-1
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrNothing says that a case holds nothing the chosen format can carry.
var ErrNothing = errors.New("nothing to export")

// ExportOptions choose what may leave the server in a file made for others.
type ExportOptions struct {
	Lang    string
	Private bool   // also use imported files and sample results
	TLP     string // clear | green | amber | red; STIX only
}

func (o ExportOptions) say(ja, en string) string {
	if o.Lang == "en" {
		return en
	}
	return ja
}

// claim is a value that a source lists as malicious, or that the settings of a
// malicious program name. Everything else in a case is only an observation:
// a neighbour of a bad address must not become a detection rule.
type claim struct {
	Kind, Value string
	Families    []string
	Sources     []claimSource
	From        time.Time
	Changed     time.Time
}

type claimSource struct {
	Source, Detail, Hash string
	Number, Line         int
}

func usable(d Detail, private bool) []Run {
	out := []Run{}
	for _, r := range d.Runs {
		if r.Valid && (private || !r.Private) {
			out = append(out, r)
		}
	}
	return out
}

// exportable are the kinds that STIX has an object for.
var exportable = []string{KindIP, KindDomain, KindURL, KindSHA256, KindCert, KindCertSHA1}

// listed says whether the fact itself carries a source's claim.
func listed(f Fact) bool {
	switch f.Relation {
	case "threatfox_ioc", "threatfox_sample", "urlhaus_url", "config_c2", "config_c2_url":
		return true
	case "feed_match":
		tor, _ := FindFeed("tor_exit") // an exit node says nothing about its users
		return f.Detail != tor.Name && !strings.HasPrefix(f.Detail, tor.Name+" / ")
	}
	return false
}

func claims(d Detail, private bool) []claim {
	number := map[string]int{}
	for i, r := range d.Runs {
		number[r.ID] = i + 1
	}
	index := map[[2]string]int{}
	out := []claim{}
	add := func(r Run, f Fact, kind, value, family string) {
		if !slices.Contains(exportable, kind) || kind == KindIP && !PublicIP(value) {
			return
		}
		k := [2]string{kind, value}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, claim{Kind: kind, Value: value})
		}
		c := &out[i]
		from := r.Collected
		if f.Observed != nil {
			from = *f.Observed
		}
		if c.From.IsZero() || from.Before(c.From) {
			c.From = from
		}
		if r.Created.After(c.Changed) {
			c.Changed = r.Created
		}
		if family = strings.TrimSpace(family); family != "" && !strings.HasPrefix(strings.ToLower(family), "unknown") && !slices.Contains(c.Families, family) {
			c.Families = append(c.Families, family)
		}
		s := claimSource{Source: r.Source, Detail: f.Detail, Hash: r.Hash, Number: number[r.ID], Line: f.Line}
		if !slices.ContainsFunc(c.Sources, func(x claimSource) bool { return x.Number == s.Number && x.Line == s.Line }) {
			c.Sources = append(c.Sources, s)
		}
	}
	// A URL case asks the sources about its host. On a shared service such as a
	// code host, the other URLs listed there belong to other people.
	_, host := d.Target.Host()
	stranger := func(f Fact) bool {
		if d.Target.Kind != KindURL || f.Kind != KindURL || f.Value == d.Target.Value || strings.HasPrefix(f.Relation, "config_") {
			return false
		}
		t, err := Normalize(f.Value)
		if err != nil {
			return false
		}
		_, h := t.Host()
		return h == host || strings.HasSuffix(h, "."+host)
	}
	for _, r := range usable(d, private) {
		family := map[int]string{} // ThreatFox names the family on the line of the value
		for _, f := range r.Facts {
			if f.Kind == "malware" && f.Relation == "threatfox" {
				family[f.Line] = f.Value
			}
		}
		for _, f := range r.Facts {
			switch {
			case stranger(f):
			case listed(f):
				name := family[f.Line]
				if strings.HasPrefix(f.Relation, "config_") {
					name = f.Detail
				}
				add(r, f, f.Kind, f.Value, name)
			case f.Kind == "malware" && f.Relation != "threatfox" && hex64.MatchString(r.Query):
				add(r, f, KindSHA256, strings.ToLower(r.Query), f.Value)
			case f.Relation == "malwarebazaar_first_seen" && hex64.MatchString(r.Query):
				add(r, f, KindSHA256, strings.ToLower(r.Query), "")
			}
		}
	}
	return out
}

// uuid5 gives the same ID for the same object in every export, so a platform
// updates its copy instead of adding a second one.
func uuid5(space, name string) string {
	ns, _ := hex.DecodeString(strings.ReplaceAll(space, "-", ""))
	h := sha1.New() //nolint:gosec
	h.Write(ns)
	h.Write([]byte(name))
	b := h.Sum(nil)[:16]
	b[6] = b[6]&15 | 0x50
	b[8] = b[8]&63 | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

const (
	stixSpace   = "00abedb4-aa42-466c-9c01-fed23315a9b7" // given by the STIX 2.1 standard
	maxObserved = 5000
)

type stixObject = map[string]any

func stixTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// observable makes the STIX object of a value. Its ID follows from the value
// by the rule of the standard.
func observable(kind, value string) stixObject {
	o := stixObject{"spec_version": "2.1"}
	var key any
	switch kind {
	case KindIP:
		a, err := netip.ParseAddr(value)
		if err != nil {
			return nil
		}
		o["type"] = "ipv4-addr"
		if a.Is6() {
			o["type"] = "ipv6-addr"
		}
	case KindDomain:
		o["type"] = "domain-name"
	case KindURL:
		o["type"] = "url"
	case KindSHA256, KindCert, KindCertSHA1:
		o["type"] = "x509-certificate"
		name, size := "SHA-256", 64
		if kind == KindSHA256 {
			o["type"] = "file"
		} else if kind == KindCertSHA1 {
			name, size = "SHA-1", 40
		}
		if _, err := hex.DecodeString(value); err != nil || len(value) != size {
			return nil
		}
		o["hashes"] = map[string]string{name: value}
		key = map[string]any{"hashes": o["hashes"]}
	default:
		return nil
	}
	if key == nil {
		o["value"] = value
		key = map[string]any{"value": value}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(key)
	o["id"] = fmt.Sprint(o["type"], "--", uuid5(stixSpace, strings.TrimSpace(b.String())))
	return o
}

func stixPattern(kind, value string) string {
	value = strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value)
	path := map[string]string{KindIP: "ipv4-addr:value", KindDomain: "domain-name:value", KindURL: "url:value", KindSHA256: "file:hashes.'SHA-256'",
		KindCert: "x509-certificate:hashes.'SHA-256'", KindCertSHA1: "x509-certificate:hashes.'SHA-1'"}[kind]
	if kind == KindIP && strings.Contains(value, ":") {
		path = "ipv6-addr:value"
	}
	return "[" + path + " = '" + value + "']"
}

// The marking objects that the STIX 2.1 standard itself defines (TLP 1.0
// names; "white" is what TLP 2.0 calls "clear").
var tlpMarks = map[string][2]string{
	"clear": {"white", "613f2e26-407d-48c7-9eca-b8e91df99dc9"}, "green": {"green", "34098fce-860f-48ae-8e50-ebd3cc5e41da"},
	"amber": {"amber", "f88d31f6-486f-44da-b317-01333bde0b82"}, "red": {"red", "5e57c739-391a-4eb3-b6be-7d15ca92d5ed"},
}

// STIX writes the case as a STIX 2.1 bundle. Only listed values become
// indicators; the other values are observables without a verdict.
func STIX(d Detail, o ExportOptions) ([]byte, error) {
	mark, ok := tlpMarks[o.TLP]
	if !ok {
		return nil, ErrInvalid
	}
	t := ReportOptions{Lang: o.Lang}
	markID := "marking-definition--" + mark[1]
	runs := usable(d, o.Private)
	readable := intactRefs(runs) // also leaves out text that rests on private evidence
	modified := d.Updated
	for _, r := range runs {
		if r.Created.After(modified) {
			modified = r.Created
		}
	}
	findings := []Finding{}
	for _, f := range CurrentFindings(d.Findings) {
		if refs := slices.Concat(f.Support, f.Against); len(refs) > 0 && readable.all(refs) {
			findings = append(findings, f)
			if f.Created.After(modified) {
				modified = f.Created
			}
		}
	}

	who := stixObject{"type": "identity", "spec_version": "2.1", "id": "identity--" + uuid5(stixSpace, "artex-cti"), "name": "ARTEX CTI", "identity_class": "system",
		"created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z"}
	objects := []stixObject{{"type": "marking-definition", "spec_version": "2.1", "id": markID, "created": "2017-01-20T00:00:00.000Z",
		"definition_type": "tlp", "name": "TLP:" + strings.ToUpper(mark[0]), "definition": map[string]string{"tlp": mark[0]}}, who}
	have := map[string]bool{}
	refs := []string{}
	put := func(x stixObject) string {
		id := x["id"].(string)
		if !have[id] {
			have[id] = true
			x["object_marking_refs"] = []string{markID}
			objects = append(objects, x)
			refs = append(refs, id)
		}
		return id
	}
	domain := func(kind, key string, created, changed time.Time, more stixObject) stixObject {
		if changed.Before(created) {
			changed = created
		}
		x := stixObject{"type": kind, "spec_version": "2.1", "id": kind + "--" + uuid5(d.ID, kind+"|"+key), "created_by_ref": who["id"],
			"created": stixTime(created), "modified": stixTime(changed)}
		for k, v := range more {
			x[k] = v
		}
		return x
	}
	observed, skipped := 0, 0
	see := func(kind, value string) string {
		x := observable(kind, value)
		if x == nil {
			return ""
		}
		if id := x["id"].(string); have[id] {
			return id
		}
		if observed >= maxObserved {
			skipped++
			return ""
		}
		observed++
		return put(x)
	}
	link := func(kind, from, to string, at *time.Time) {
		if from == "" || to == "" {
			return
		}
		x := domain("relationship", kind+from+to, d.Created, d.Created, stixObject{"relationship_type": kind, "source_ref": from, "target_ref": to})
		if at != nil {
			x["description"] = o.say("情報源が示す時刻 ", "Time given by the source ") + stixTime(*at)
		}
		put(x)
	}

	target := see(d.Target.Kind, d.Target.Value)
	for _, c := range claims(d, o.Private) {
		see(c.Kind, c.Value)
		sources, cites := []string{}, []map[string]any{}
		for _, s := range c.Sources {
			name := t.t(s.Source)
			if !slices.Contains(sources, name) {
				sources = append(sources, name)
			}
			if len(cites) < 10 {
				cites = append(cites, map[string]any{"source_name": name, "description": strings.TrimSpace(fmt.Sprintf("E%d:%d SHA-256 %s %s", s.Number, s.Line, s.Hash, s.Detail))})
			}
		}
		// The ID covers the value only: a later export updates the indicator.
		id := put(domain("indicator", c.Kind+c.Value, d.Created, c.Changed, stixObject{
			"name": c.Value, "description": o.say("この値を挙げた情報源: ", "Listed by: ") + strings.Join(sources, ", ") + o.say("。独自に悪性を確認したものではない。", ". Not verified independently."),
			"indicator_types": []string{"malicious-activity"}, "pattern": stixPattern(c.Kind, c.Value), "pattern_type": "stix", "valid_from": stixTime(c.From), "external_references": cites}))
		for _, family := range c.Families {
			link("indicates", id, put(domain("malware", family, d.Created, d.Created, stixObject{"name": family, "is_family": true})), nil)
		}
	}
	for _, r := range runs {
		for _, f := range r.Facts {
			id := see(f.Kind, f.Value)
			host, ip := "", ""
			switch {
			case f.Kind == KindIP && (f.Relation == "resolution" || f.Relation == "dns_a" || f.Relation == "dns_aaaa"):
				ip, host = id, f.Detail
				if n, err := Normalize(host); err != nil || n.Kind != KindDomain {
					continue
				}
				host = see(KindDomain, host)
			case f.Kind == KindDomain && f.Relation == "resolution":
				host, ip = id, see(KindIP, f.Detail)
			}
			link("resolves-to", host, ip, f.Observed)
		}
	}

	for _, f := range findings {
		about := []string{}
		for _, r := range runs {
			for _, x := range r.Facts {
				if slices.Contains(f.Support, Ref{r.ID, x.Line}) {
					if v := observable(x.Kind, x.Value); v != nil && have[v["id"].(string)] && !slices.Contains(about, v["id"].(string)) {
						about = append(about, v["id"].(string))
					}
				}
			}
		}
		if len(about) == 0 {
			about = append(about, cmp.Or(target, who["id"].(string)))
		}
		author := o.say("担当者", "analyst")
		if f.Author == "agent" || f.Author == "verifier" {
			author = t.t(f.Author)
		}
		text := f.Statement
		for _, p := range [][2]string{{t.t("confidence"), t.t(f.Confidence)}, {t.t("rationale"), f.Rationale}, {t.t("alternative"), f.Alternative}, {t.t("open"), f.Open}, {t.t("attack"), strings.Join(f.Techniques, ", ")}} {
			if p[1] != "" {
				text += "\n" + p[0] + ": " + p[1]
			}
		}
		put(domain("note", f.ID, f.Created, f.Created, stixObject{"abstract": t.t(f.State), "content": Mask(text), "authors": []string{author}, "object_refs": about}))
		if f.State != "supported" {
			continue
		}
		for _, id := range f.Techniques {
			if q, ok := FindTechnique(id); ok {
				put(domain("attack-pattern", q.ID, d.Created, d.Created, stixObject{"name": q.Name,
					"external_references": []map[string]any{{"source_name": "mitre-attack", "external_id": q.ID, "url": q.URL}}}))
			}
		}
	}

	if len(refs) == 0 {
		return nil, ErrNothing
	}
	about := t.t("unwritten")
	if d.Conclusion != "" && len(d.ConcludeRefs) > 0 && readable.all(d.ConcludeRefs) {
		about = Mask(d.Conclusion) + "\n" + t.t("machine")
	}
	if skipped > 0 {
		about += "\n" + fmt.Sprintf(o.say("観測値が多いため%d件を省いた。", "%d observations were left out because of their number."), skipped)
	}
	objects = append(objects, domain("report", "case", d.Created, modified, stixObject{"name": cmp.Or(strings.TrimSpace(Mask(d.Question)), d.ID), "description": about,
		"report_types": []string{"threat-report"}, "published": stixTime(modified), "object_refs": refs, "object_marking_refs": []string{markID}}))
	return json.MarshalIndent(stixObject{"type": "bundle", "id": "bundle--" + NewID(), "objects": objects}, "", "  ")
}

type sigmaRule struct {
	Title          string            `yaml:"title"`
	ID             string            `yaml:"id"`
	Status         string            `yaml:"status"`
	Description    string            `yaml:"description"`
	Author         string            `yaml:"author"`
	Date           string            `yaml:"date"`
	Logsource      map[string]string `yaml:"logsource"`
	Detection      sigmaDetection    `yaml:"detection"`
	FalsePositives []string          `yaml:"falsepositives"`
	Level          string            `yaml:"level"`
}

type sigmaDetection struct {
	Selection any    `yaml:"selection"`
	Condition string `yaml:"condition"`
}

var sigmaEscape = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`)

// Sigma writes one rule per kind of log. Certificates are left out: no log
// source of the Sigma taxonomy has their hash.
func Sigma(d Detail, o ExportOptions) ([]byte, error) {
	ips, domains, urls, hashes := []string{}, []string{}, []map[string]string{}, []string{}
	for _, c := range claims(d, o.Private) {
		switch c.Kind {
		case KindIP:
			ips = append(ips, c.Value)
		case KindDomain:
			domains = append(domains, c.Value)
		case KindSHA256:
			hashes = append(hashes, "SHA256="+strings.ToUpper(c.Value))
		case KindURL:
			u, err := url.Parse(c.Value)
			if err != nil || u.Hostname() == "" {
				continue
			}
			m := map[string]string{"cs-host": sigmaEscape.Replace(u.Hostname())}
			// Without the path the rule would fit every page of a shared host.
			if path := u.RequestURI(); path != "/" {
				m["c-uri|contains"] = sigmaEscape.Replace(path)
			}
			urls = append(urls, m)
		}
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n", o.say("ARTEX CTIが情報源に挙がった値から作ったルール案。使う前に手元のログで誤検知を確認する。", "Draft rules that ARTEX CTI made from values that sources list. Check for false positives in your own logs first."))
	e := yaml.NewEncoder(&b)
	e.SetIndent(4)
	n := 0
	var fail error
	add := func(size int, key, ja, en, level string, source map[string]string, selection any) {
		if size == 0 || fail != nil {
			return
		}
		n++
		fail = e.Encode(sigmaRule{Title: o.say(ja, en) + " (" + d.ID[:8] + ")", ID: uuid5(d.ID, "sigma|"+key), Status: "experimental",
			Description: o.say("調査案件 ", "Investigation ") + d.ID + o.say(" で情報源が挙げた値との一致。", ": match with a value that a source lists."),
			Author:      "ARTEX CTI", Date: time.Now().UTC().Format(time.DateOnly), Logsource: source,
			Detection:      sigmaDetection{selection, "selection"},
			FalsePositives: []string{o.say("共有サーバー、CDN、持ち主が変わったIPやドメイン", "Shared hosting, CDNs, and addresses or domains that changed hands")}, Level: level})
	}
	add(len(ips), "ip", "情報源に挙がったIPへの通信", "Connection to a listed address", "medium", map[string]string{"category": "firewall"}, map[string]any{"dst_ip": ips})
	add(len(domains), "domain", "情報源に挙がったドメインの名前解決", "DNS query for a listed domain", "medium", map[string]string{"category": "dns"}, map[string]any{"query": domains})
	add(len(urls), "url", "情報源に挙がったURLへの通信", "Request to a listed URL", "high", map[string]string{"category": "proxy"}, urls)
	add(len(hashes), "hash", "情報源に挙がったファイルの実行", "Execution of a listed file", "high", map[string]string{"category": "process_creation", "product": "windows"}, map[string]any{"Hashes|contains": hashes})
	if n == 0 {
		return nil, ErrNothing
	}
	return b.Bytes(), cmp.Or(fail, e.Close())
}
