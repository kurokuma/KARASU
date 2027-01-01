// Package cti is the threat-intelligence module of the KARASU fork of ARTEX.
//
// It holds what must not depend on a model: normalising targets, reading the
// answers of read-only intelligence sources, comparing them with approved
// measurements, static sample inspection, evidence references and the report.
// The server package runs it with ARTEX's own database, sign-in, agents and UI.
package cti

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

const (
	KindIP     = "ip"
	KindDomain = "domain"
	KindURL    = "url"
	KindSHA256 = "sha256"
	KindCert   = "certificate"
)

// Measurement is the import of an approved scan. This module never scans.
const Measurement = "approved_measurement_import"

const (
	SourceStatic = "sample_static"
	SourceGhidra = "sample_ghidra"
	SourceYARA   = "sample_yara"
	SourceCapa   = "sample_capa"
	// SourceDownload records the fetch of a sample, not what it says.
	SourceDownload = "sample_download"
)

const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusStopped   = "stopped"
	StatusComplete  = "complete"
	StatusPartial   = "partial"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

var (
	ErrInvalid = errors.New("invalid input")
	ErrMissing = errors.New("not found")
	ErrLocked  = errors.New("not allowed in the current state")
)

type Target struct {
	Kind    string `json:"kind"`
	Raw     string `json:"raw"`
	Value   string `json:"value"`
	Unicode string `json:"unicode,omitempty"`
}

// Host is what a source is asked about: a URL is never fetched, only its host
// is looked up.
func (t Target) Host() (kind, value string) {
	if t.Kind != KindURL {
		return t.Kind, t.Value
	}
	u, err := url.Parse(t.Value)
	if err != nil {
		return KindURL, t.Value
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return KindIP, u.Hostname()
	}
	return KindDomain, u.Hostname()
}

type Budget struct {
	Minutes int `json:"minutes"`
	Calls   int `json:"calls"`
	Depth   int `json:"depth"`
	Turns   int `json:"turns"`
	// Loops is how often the planner may ask new questions; 0 skips that part.
	Loops int `json:"loops"`
}

var DefaultBudget = Budget{Minutes: 45, Calls: 80, Depth: 3, Turns: 40, Loops: 2}

type Case struct {
	ID       string   `json:"id"`
	Parent   string   `json:"parent,omitempty"`
	Branch   string   `json:"branch,omitempty"`
	Question string   `json:"question"`
	Target   Target   `json:"target"`
	Status   string   `json:"status"`
	Stage    string   `json:"stage"`
	Reason   string   `json:"reason"`
	Sources  []string `json:"sources"`
	Window   int      `json:"window"`
	Budget   Budget   `json:"budget"`
	// Analyze lets the agent work on the case; without it only the rule-based part runs.
	Analyze bool `json:"analyze"`
	// SharePrivate lets imported files and sample results reach the model and
	// lets values found in them be looked up at the sources.
	SharePrivate bool `json:"share_private"`
	// FetchSample gets the file behind a target hash from MalwareBazaar.
	FetchSample bool `json:"fetch_sample,omitempty"`
	// Playbook is the reviewed procedure that guides the agent.
	Playbook     string     `json:"playbook,omitempty"`
	Schedule     string     `json:"schedule"`
	DueAt        *time.Time `json:"due_at,omitempty"`
	Round        int        `json:"round"`
	Calls        int        `json:"calls"`
	SpentSeconds int        `json:"spent_seconds"`
	RoundStarted time.Time  `json:"round_started"`
	ResumedAt    time.Time  `json:"resumed_at"`
	LastChange   *time.Time `json:"last_change,omitempty"`
	// Changed lists the sources whose answer differed in this round.
	Changed []string `json:"changed,omitempty"`
	// Keep protects the case from the retention period.
	Keep bool `json:"keep,omitempty"`
	Loop int  `json:"loop,omitempty"` // of the planner, in this round
	// Leads are the questions of the planner and the answers of the workers.
	Leads []Lead `json:"leads,omitempty"`
	// Trials are repetitions of the analysis; Trial is the one in progress.
	Trials       []Trial    `json:"trials,omitempty"`
	Trial        string     `json:"trial,omitempty"`
	TrialBefore  [2]string  `json:"trial_before,omitzero"` // status and reason to return to
	ConcludedAt  *time.Time `json:"concluded_at,omitempty"`
	Conclusion   string     `json:"conclusion,omitempty"`
	ConcludeRefs []Ref      `json:"conclusion_refs,omitempty"`
	// ConcludedRound tells a conclusion of this round from an older one.
	ConcludedRound int       `json:"concluded_round,omitempty"`
	AgentError     string    `json:"agent_error,omitempty"`
	Created        time.Time `json:"created"`
	Updated        time.Time `json:"updated"`
}

// Remaining is the time budget left in this round. Stopping and resuming keeps
// what was already spent.
func (c Case) Remaining() time.Duration {
	return time.Duration(c.Budget.Minutes)*time.Minute - time.Duration(c.SpentSeconds)*time.Second
}

type Issue struct {
	Line int    `json:"line"`
	Code string `json:"code"`
}

type Run struct {
	ID         string        `json:"id"`
	Source     string        `json:"source"`
	Query      string        `json:"query"`
	Name       string        `json:"name,omitempty"`
	Hash       string        `json:"hash"`
	Status     string        `json:"status"` // success | partial | failed
	Reason     string        `json:"reason,omitempty"`
	Round      int           `json:"round"`
	Depth      int           `json:"depth"`
	Imported   bool          `json:"imported"`
	Private    bool          `json:"private"`
	Coverage   Coverage      `json:"coverage"`
	Collected  time.Time     `json:"collected"`
	Created    time.Time     `json:"created"`
	Errors     []Issue       `json:"errors,omitempty"`
	Valid      bool          `json:"valid"` // the stored original still matches its hash
	Rows       []Observation `json:"rows,omitempty"`
	Facts      []Fact        `json:"facts,omitempty"`
	collectSet bool
}

type Coverage struct {
	Scope      string `json:"scope,omitempty"`
	Completion string `json:"completion,omitempty"`
	Site       string `json:"site,omitempty"`
	Gaps       string `json:"gaps,omitempty"`
}

type Observation struct {
	Line        int        `json:"line"`
	EndLine     int        `json:"end_line,omitempty"`
	IP          string     `json:"ip"`
	Transport   string     `json:"transport"`
	Port        int        `json:"port"`
	Observed    *time.Time `json:"observed,omitempty"`
	Result      string     `json:"result"`
	Service     string     `json:"service,omitempty"`
	Certificate string     `json:"certificate,omitempty"`
	Host        string     `json:"host,omitempty"`
	Original    string     `json:"original,omitempty"`
	Translation string     `json:"translation_ja,omitempty"`
	Origin      string     `json:"origin,omitempty"`
	Locator     string     `json:"locator,omitempty"`
}

type Fact struct {
	Line     int        `json:"line"`
	Kind     string     `json:"kind"`
	Value    string     `json:"value"`
	Relation string     `json:"relation"`
	Observed *time.Time `json:"observed,omitempty"`
	Detail   string     `json:"detail,omitempty"`
}

type Ref struct {
	Run  string `json:"run"`
	Line int    `json:"line"`
}

type Finding struct {
	ID          string    `json:"id"`
	Previous    string    `json:"previous,omitempty"`
	Statement   string    `json:"statement"`
	Alternative string    `json:"alternative"`
	State       string    `json:"state"` // pending | supported | refuted | held
	Confidence  string    `json:"confidence"`
	Rationale   string    `json:"rationale"`
	Open        string    `json:"open"`
	Japan       bool      `json:"japan"`
	Author      string    `json:"author"` // agent | verifier | the reviewer's name
	Support     []Ref     `json:"support"`
	Against     []Ref     `json:"against"`
	Techniques  []string  `json:"techniques,omitempty"` // MITRE ATT&CK Enterprise IDs
	Trial       string    `json:"trial,omitempty"`      // set when a repetition made it
	Created     time.Time `json:"created"`
}

var (
	hex64   = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	numeric = regexp.MustCompile(`^[0-9.]+$`)
)

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidID(s string) bool { return idPattern.MatchString(s) }

// Normalize classifies a target. The original text is kept in Raw.
func Normalize(raw string) (Target, error) {
	t := Target{Raw: raw}
	v := refang.Replace(strings.TrimSpace(norm.NFKC.String(raw)))
	if len(v) > 4 && strings.EqualFold(v[:4], "hxxp") {
		v = "http" + v[4:]
	}
	if v == "" || len(v) > 4096 || strings.ContainsRune(v, 0) {
		return t, ErrInvalid
	}
	if hex64.MatchString(v) {
		t.Kind, t.Value = KindSHA256, strings.ToLower(v)
		return t, nil
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		t.Kind, t.Value = KindIP, a.Unmap().String()
		return t, nil
	}
	var u *url.URL
	host := v
	if strings.Contains(v, "://") {
		var err error
		u, err = url.Parse(v)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.HasSuffix(u.Host, ":") {
			return t, ErrInvalid
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return t, ErrInvalid
			}
		}
	}
	host = strings.TrimSuffix(host, ".")
	ascii, err := idna.Lookup.ToASCII(host)
	if a, perr := netip.ParseAddr(host); perr == nil && a.Zone() == "" {
		ascii = a.Unmap().String()
	} else if err != nil || !strings.Contains(ascii, ".") || strings.Contains(ascii, "..") || len(ascii) > 253 ||
		strings.HasPrefix(ascii, ".") || numeric.MatchString(ascii) {
		return t, ErrInvalid
	}
	if name, _ := idna.Lookup.ToUnicode(ascii); name != ascii {
		t.Unicode = name
	}
	t.Kind, t.Value = KindDomain, ascii
	if u != nil {
		t.Kind = KindURL
		switch p := u.Port(); {
		case p != "":
			u.Host = net.JoinHostPort(ascii, p)
		case strings.Contains(ascii, ":"):
			u.Host = "[" + ascii + "]"
		default:
			u.Host = ascii
		}
		t.Value = u.String()
	}
	return t, nil
}

// refang undoes the notation used to keep indicators from being clickable.
var refang = strings.NewReplacer("[.]", ".", "(.)", ".", "[dot]", ".", "[:]", ":", "[://]", "://")

// PublicIP reports whether an address may be asked about at an outside source.
func PublicIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(a) })
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("100::/64"),
}

type Hit struct {
	Run    string `json:"run"`
	Source string `json:"source"`
	Observation
}

type Diff struct {
	IP         string   `json:"ip"`
	Transport  string   `json:"transport"`
	Port       int      `json:"port"`
	State      string   `json:"state"`
	Hits       []Hit    `json:"hits"`
	DeltaHours *float64 `json:"delta_hours,omitempty"`
}

type diffKey struct {
	ip, transport string
	port          int
}

// snapshotKey identifies what a run is a snapshot of. A saved file of a source
// competes with a live lookup of the same value.
func snapshotKey(r Run) [3]string {
	switch {
	case r.Source == Measurement:
		return [3]string{r.Source}
	case r.Imported || r.Source == SourceStatic || r.Source == SourceGhidra || r.Source == SourceCapa:
		return [3]string{r.Source, r.Query}
	}
	return [3]string{r.Source, r.Query, r.Name}
}

// latestRuns keeps the newest run of every snapshot key.
func latestRuns(runs []Run) []Run {
	best := map[[3]string]int{}
	for i, r := range runs {
		k := snapshotKey(r)
		j, ok := best[k]
		if !ok || r.Collected.After(runs[j].Collected) || (r.Collected.Equal(runs[j].Collected) && r.Created.After(runs[j].Created)) {
			best[k] = i
		}
	}
	out := make([]Run, 0, len(best))
	for i, r := range runs {
		if best[snapshotKey(r)] == i {
			out = append(out, r)
		}
	}
	return out
}

// Compare puts approved measurements beside the port records of the outside
// sources. Only the sources chosen for the case count towards completeness.
func Compare(runs []Run, chosen []string, window int) []Diff {
	latest := latestRuns(runs)
	need := []string{}
	for _, s := range chosen {
		if IsPortSource(s) {
			need = append(need, s)
		}
	}
	if len(need) == 0 { // no live lookup was chosen: a saved answer is the outside record
		for _, r := range latest {
			if IsPortSource(r.Source) && !slices.Contains(need, r.Source) {
				need = append(need, r.Source)
			}
		}
	}
	covered := func(ip string) bool {
		for _, s := range need {
			ok := false
			for _, r := range latest {
				if r.Source != s || !r.Valid || r.Status != "success" {
					continue
				}
				if r.Query == ip || slices.ContainsFunc(r.Rows, func(o Observation) bool { return o.IP == ip }) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		return len(need) > 0
	}
	grouped := map[diffKey][]Hit{}
	for _, r := range latest {
		if !r.Valid || r.Status == "failed" || (r.Source != Measurement && !IsPortSource(r.Source)) {
			continue
		}
		for _, row := range r.Rows {
			k := diffKey{row.IP, row.Transport, row.Port}
			grouped[k] = append(grouped[k], Hit{r.ID, r.Source, row})
		}
	}
	// InternetDB does not say whether a port is TCP or UDP. Its record stands
	// beside every known service on that port, and alone only without one.
	for k, hits := range grouped {
		if k.transport != "" {
			continue
		}
		found := false
		for _, proto := range []string{"tcp", "udp"} {
			known := diffKey{k.ip, proto, k.port}
			if len(grouped[known]) > 0 {
				grouped[known], found = append(grouped[known], hits...), true
			}
		}
		if found {
			delete(grouped, k)
		}
	}
	complete := map[string]bool{}
	out := make([]Diff, 0, len(grouped))
	for k, hits := range grouped {
		d := Diff{IP: k.ip, Transport: k.transport, Port: k.port, Hits: hits}
		var m *Hit
		external := false
		for i := range hits {
			h := &hits[i]
			if h.Source != Measurement {
				external = true
				continue
			}
			if m == nil || (h.Observed != nil && (m.Observed == nil || h.Observed.After(*m.Observed))) {
				m = h
			}
		}
		if _, ok := complete[k.ip]; !ok {
			complete[k.ip] = covered(k.ip)
		}
		switch {
		case m == nil || m.Result == "unmeasured":
			d.State = "unmeasured"
		case m.Result == "no_response":
			d.State = "no_response"
		case m.Observed == nil:
			d.State = "time_unknown"
		case !external && !complete[k.ip]:
			d.State = "incomplete"
		case !external:
			d.State = "measurement_only"
		default:
			d.State = compareAttributes(&d, m, window)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		if a.Transport != b.Transport {
			return a.Transport < b.Transport
		}
		return a.Port < b.Port
	})
	return out
}

func compareAttributes(d *Diff, m *Hit, window int) string {
	known, unknown, changed := false, false, false
	for _, h := range d.Hits {
		if h.Source == Measurement {
			continue
		}
		if h.Observed == nil {
			unknown = true
			continue
		}
		delta := h.Observed.Sub(*m.Observed).Abs().Hours()
		if d.DeltaHours == nil || delta < *d.DeltaHours {
			d.DeltaHours = &delta
		}
		if delta > float64(window) {
			continue
		}
		known = true
		for _, p := range [][2]string{{m.Service, h.Service}, {m.Host, h.Host}, {m.Certificate, h.Certificate}} {
			if p[0] != "" && p[1] != "" && !strings.EqualFold(p[0], p[1]) {
				changed = true
			}
		}
	}
	switch {
	case changed:
		return "changed"
	case known:
		return "match"
	case unknown:
		return "time_unknown"
	}
	return "outside"
}

// Unfinished lists the chosen outside sources whose lookup of the case target
// is absent, failed, partial or no longer matches its hash.
func Unfinished(c Case, runs []Run) []string {
	kind, value := c.Target.Host()
	out := []string{}
	for _, s := range c.Sources {
		p, ok := providers[s]
		if !ok || !p.supports(kind) {
			continue
		}
		done := false
		for _, r := range latestRuns(runs) {
			if r.Source == s && (r.Imported || r.Query == value && r.Name == "") && r.Valid && r.Status == "success" {
				done = true
			}
		}
		if !done {
			out = append(out, s)
		}
	}
	return out
}

var secretText = regexp.MustCompile(`(?i)((?:authorization|cookie|password|passwd|secret|token|api[_-]?key)["']?\s*[:=]\s*)[^\r\n]+`)
var userInfo = regexp.MustCompile(`(?i)(https?://)[^/\s@]+@`)

// Mask hides credentials that a captured banner may contain.
func Mask(s string) string {
	return userInfo.ReplaceAllString(secretText.ReplaceAllString(s, "$1••••"), "$1••••@")
}
