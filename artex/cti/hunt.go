package cti

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Choosing what to investigate next. The entries of the local feeds are put
// together per host, hosts of the same make are put together, and what is left
// is ranked by rules. No model takes part and nothing is sent outside, so the
// same data always gives the same answer, and every point has a reason.

// FeedOpenDir holds lists of open directories that the operator imported. It is
// used only here: a case and its agent never see it as a public feed.
const FeedOpenDir = "opendir"

const (
	HuntPicks    = 5
	huntWindow   = 7 * 24 * time.Hour
	huntRecent   = 48 * time.Hour
	huntMinimum  = 3 // fewer points than this are not worth a person's time
	huntPerLabel = 2 // picks of one malware family
	huntCrowd    = 20
	huntRunners  = 20
)

// HuntItem is one feed entry. At is when it was active; Known is when this
// server could have used it.
type HuntItem struct {
	Feed, Kind, Value, Host, Name, Detail string
	At, Known                             time.Time
}

// HuntNote is a reason with its numbers. The page has the words for each code.
type HuntNote struct {
	Code   string `json:"code"`
	N      int    `json:"n,omitempty"`
	Text   string `json:"text,omitempty"`
	Points int    `json:"points,omitempty"`
}

type HuntHost struct {
	Host     string    `json:"host"`
	Kind     string    `json:"kind"`
	Question string    `json:"question,omitempty"`
	Files    int       `json:"files"`
	Types    []string  `json:"types"`
	Labels   []string  `json:"labels"` // names that the publishers gave, mostly malware families
	Tags     []string  `json:"tags"`
	Feeds    []string  `json:"feeds"`
	C2       bool      `json:"c2"`
	Entries  int       `json:"entries"`
	Older    int       `json:"older"` // entries from before the window
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Examples []string  `json:"examples"`
	Alike    int       `json:"alike"` // other hosts of the same make
	Like     []string  `json:"like"`
	Cases    []string  `json:"cases"` // cases that share a value or a family
	// Priority is what to look at first; Certainty is how firmly the publishers
	// call it malicious. Neither follows from the other.
	Priority  int        `json:"priority"`
	Certainty string     `json:"certainty"`
	Japan     bool       `json:"japan"`
	Reasons   []HuntNote `json:"reasons"`
	Against   []HuntNote `json:"against"`
	Ask       []HuntNote `json:"ask"`
	Left      string     `json:"left,omitempty"` // why it was not picked

	names      []string
	confidence int
	paths      bool
	group      int
}

// Theme is a pattern over many hosts that no case has looked at yet.
type Theme struct {
	Code    string     `json:"code"` // surge | cluster | japan | past_family | kev
	Text    string     `json:"text,omitempty"`
	N       int        `json:"n"`
	Before  int        `json:"before"` // hosts expected from the days before
	Hosts   []string   `json:"hosts"`
	Cases   []string   `json:"cases"`
	Feeds   []string   `json:"feeds"`
	Japan   int        `json:"japan"`
	Against []HuntNote `json:"against"`
	Ask     []HuntNote `json:"ask"`
}

type HuntResult struct {
	Rule    string         `json:"rule"`
	At      time.Time      `json:"at"`
	Entries int            `json:"entries"`
	Hosts   int            `json:"hosts"`
	Picks   []HuntHost     `json:"picks"`
	Runners []HuntHost     `json:"runners"` // the best of the rest, with the reason
	Left    map[string]int `json:"left"`
	Themes  []Theme        `json:"themes"`
}

// HuntKnown is what this server knew besides the entries.
type HuntKnown struct {
	Targets map[string]string   // host -> case that looked at it
	Values  map[string][]string // host -> cases whose evidence has it
	Labels  map[string][]string // family in lower case -> cases
	Older   map[string]int
	Tor     map[string]bool
	Drop    []netip.Prefix
	Phish   map[string]bool // JPCERT/CC
	Past    map[string][]HuntHost
	KEV     []FeedItem
}

var huntTypes = map[string]string{
	"exe": "windows", "dll": "windows", "msi": "windows", "ps1": "windows", "bat": "windows", "cmd": "windows", "vbs": "windows", "vbe": "windows", "hta": "windows", "lnk": "windows", "scr": "windows", "wsf": "windows", "msil": "windows", ".net": "windows",
	"sh": "linux", "elf": "linux", "arm": "linux", "arm4": "linux", "arm5": "linux", "arm6": "linux", "arm7": "linux", "arm64": "linux", "aarch64": "linux", "mips": "linux", "mipsel": "linux", "mpsl": "linux", "x86": "linux", "x86_64": "linux", "i586": "linux", "i686": "linux", "ppc": "linux", "sh4": "linux", "m68k": "linux", "spc": "linux", "sparc": "linux",
	"apk": "android", "dex": "android", "dmg": "macos", "pkg": "macos", "macos": "macos",
	"js": "script", "py": "script", "php": "script", "jar": "script",
	"doc": "document", "docx": "document", "docm": "document", "xls": "document", "xlsx": "document", "xlsm": "document", "rtf": "document", "pdf": "document", "one": "document",
	"zip": "archive", "rar": "archive", "7z": "archive", "gz": "archive", "tar": "archive", "tgz": "archive", "iso": "archive", "img": "archive", "cab": "archive",
}

// Tags that say what a file is or how it was found, not which malware it is.
var huntPlain = map[string]bool{"32-bit": true, "64-bit": true, "32": true, "64": true, "x64": true, "github": true, "ua-wget": true, "ua-curl": true, "honeypot": true, "cowrie": true, "telnet": true, "ssh": true, "opendir": true, "open-dir": true, "http": true, "https": true,
	"infostealer": true, "stealer": true, "ddos": true, "botnet": true, "loader": true, "dropper": true, "rat": true, "malware": true, "payload": true, "c2": true, "script": true, "vscode": true, "chrome-extension": true, "browser-extension": true, "signed": true, "encrypted": true, "ascii": true, "base64": true, "pw-protected": true, "shellscript": true, "unknown malware": true, "unknown": true, "unknown stealer": true, "unknown rat": true, "unknown loader": true, "geofenced": true}

// Programs that authorised testers use as well.
var huntDualUse = []string{"artex", "cobalt strike", "cobaltstrike", "sliver", "havoc", "metasploit", "meterpreter", "mythic", "brute ratel", "nighthawk", "empire", "covenant", "gophish", "evilginx", "adaptixc2", "viper", "nimplant", "villain", "merlin", "poshc2", "burp", "interactsh", "acunetix", "nessus", "bloodhound"}

// Hosts where strangers share one name, besides the ordinary ones.
var huntShared = []string{"githubusercontent.com", "gitlab.com", "bitbucket.org", "pastebin.com", "paste.ee", "discord.com", "discordapp.com", "discordapp.net", "dropbox.com", "dropboxusercontent.com", "googleusercontent.com", "mediafire.com", "mega.nz", "catbox.moe", "transfer.sh", "gofile.io", "telegram.org", "t.me", "onedrive.live.com", "sharepoint.com", "1drv.ms", "archive.org", "ipfs.io", "sourceforge.net", "codeberg.org", "huggingface.co", "npmjs.org", "npmjs.com", "pypi.org", "pythonhosted.org", "steamcommunity.com", "jsdelivr.net", "unpkg.com", "cloudinary.com", "tmpfiles.org", "temp.sh", "file.io", "wetransfer.com"}

var (
	huntConfidence = regexp.MustCompile(` / confidence=(\d{1,3})(?: / (.*))?$`)
	huntJapan      = regexp.MustCompile(`(^|[.-])(co|or|ne|ac|go|ed|lg)[.-]jp[.-]`)
	huntSpace      = regexp.MustCompile(`\s*[,;]\s*`)
)

func sharedHost(host string) bool {
	return isOrdinary(host) || slices.ContainsFunc(huntShared, func(s string) bool { return host == s || strings.HasSuffix(host, "."+s) })
}

func addNew(list *[]string, v string, most int) {
	if v != "" && len(*list) < most && !slices.ContainsFunc(*list, func(x string) bool { return strings.EqualFold(x, v) }) {
		*list = append(*list, v)
	}
}

// label files one word of a publisher under families, file types or tags.
func (h *HuntHost) label(word string, family bool) {
	word = strings.TrimSpace(word)
	low := strings.ToLower(word)
	if low == "" || len(low) > 60 {
		return
	}
	if t := huntTypes[low]; t != "" {
		addNew(&h.Types, t, 10)
		return
	}
	if family && !huntPlain[low] && len(low) > 2 {
		addNew(&h.Labels, word, 12)
		return
	}
	if !strings.HasPrefix(low, "unknown") && !slices.ContainsFunc(h.Labels, func(x string) bool { return strings.EqualFold(x, word) }) {
		addNew(&h.Tags, word, 12)
	}
}

func (h *HuntHost) add(x HuntItem) {
	h.Entries++
	addNew(&h.Feeds, x.Feed, 10)
	if h.First.IsZero() || x.At.Before(h.First) {
		h.First = x.At
	}
	if x.At.After(h.Last) {
		h.Last = x.At
	}
	addNew(&h.Examples, x.Value, 5)
	if x.Feed == "threatfox" || x.Feed == "feodo" { // the name is one family, which may hold a comma
		h.label(x.Name, true)
	} else {
		for _, w := range huntSpace.Split(x.Name, -1) {
			h.label(w, true)
		}
	}
	if m := huntConfidence.FindStringSubmatch(x.Detail); m != nil && x.Feed == "threatfox" {
		n, _ := strconv.Atoi(m[1])
		h.confidence = max(h.confidence, n)
		for _, w := range huntSpace.Split(m[2], -1) {
			h.label(w, false)
		}
	}
	h.C2 = h.C2 || x.Feed == "feodo" || x.Feed == "threatfox" && strings.Contains(x.Detail, " / botnet_cc / ")
	if x.Kind != KindURL {
		return
	}
	u, err := url.Parse(x.Value)
	if err != nil {
		return
	}
	name := path.Base(u.Path)
	if name == "." || name == "/" {
		return
	}
	h.paths = h.paths || strings.Count(strings.Trim(u.Path, "/"), "/") > 0
	if !slices.Contains(h.names, name) && len(h.names) < 500 {
		h.names = append(h.names, name)
		h.Files++
	}
	low := strings.ToLower(name)
	for _, w := range []string{strings.TrimPrefix(path.Ext(low), "."), low} {
		if t := huntTypes[w]; t != "" {
			addNew(&h.Types, t, 10)
			break
		}
	}
}

func huntHosts(items []HuntItem, at time.Time) (map[string]*HuntHost, int) {
	out, n := map[string]*HuntHost{}, 0
	for _, x := range items {
		if x.Known.After(at) || x.At.After(at) || !x.At.After(at.Add(-huntWindow)) || x.Host == "" {
			continue
		}
		n++
		h := out[x.Host]
		if h == nil {
			h = &HuntHost{Host: x.Host, Kind: KindDomain, Types: []string{}, Labels: []string{}, Tags: []string{}, Feeds: []string{}, Examples: []string{}, Like: []string{}, Cases: []string{}, Reasons: []HuntNote{}, Against: []HuntNote{}, Ask: []HuntNote{}}
			if _, err := netip.ParseAddr(x.Host); err == nil {
				h.Kind = KindIP
			}
			out[x.Host] = h
		}
		h.add(x)
	}
	return out, n
}

// groupHosts finds hosts of the same make: names below one registered domain,
// the same file names, or without files the same family and tags.
func groupHosts(list []*HuntHost) map[int][]*HuntHost {
	parent := make([]int, len(list))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	join := func(a, b int) { parent[max(root(a), root(b))] = min(root(a), root(b)) }
	first := map[string]int{}
	same := func(key string, i int) {
		if j, ok := first[key]; ok {
			join(i, j)
		} else {
			first[key] = i
		}
	}
	byName := map[string][]int{}
	lower := func(v []string) string {
		v = slices.Clone(v)
		for i := range v {
			v[i] = strings.ToLower(v[i])
		}
		slices.Sort(v)
		return strings.Join(v, "\x00")
	}
	for i, h := range list {
		if h.Kind == KindDomain {
			if d, err := publicsuffix.EffectiveTLDPlusOne(h.Host); err == nil {
				same("domain "+d, i)
			}
		}
		if h.Files > 0 {
			same("files "+lower(h.names), i)
			for _, n := range h.names {
				byName[n] = append(byName[n], i)
			}
		} else if len(h.Labels)+len(h.Tags) > 0 {
			same(h.Kind+" "+lower(h.Labels)+"\x01"+lower(h.Tags), i)
		}
	}
	shared := map[[2]int]int{}
	for _, on := range byName {
		if len(on) > 200 { // a name that is everywhere ties nothing together
			continue
		}
		for i, a := range on {
			for _, b := range on[i+1:] {
				shared[[2]int{a, b}]++
			}
		}
	}
	for p, n := range shared {
		if a, b := list[p[0]].Files, list[p[1]].Files; n >= 2 && 2*n >= a+b-n {
			join(p[0], p[1])
		}
	}
	out := map[int][]*HuntHost{}
	for i, h := range list {
		h.group = root(i)
		out[h.group] = append(out[h.group], h)
	}
	return out
}

func (h *HuntHost) why(points int, code string, n int, text string) {
	h.Priority += points
	h.Reasons = append(h.Reasons, HuntNote{code, n, text, points})
}

func (h *HuntHost) rate(k HuntKnown, at time.Time) {
	kinds := slices.DeleteFunc(slices.Clone(h.Types), func(t string) bool { return t == "archive" })
	if len(kinds) > 1 {
		h.why(min(6, 2*(len(kinds)-1)), "mixed", len(kinds), "")
	}
	switch {
	case h.Files >= 30:
		h.why(3, "files", h.Files, "")
	case h.Files >= 10:
		h.why(2, "files", h.Files, "")
	case h.Files >= 3:
		h.why(1, "files", h.Files, "")
	}
	if h.C2 && h.Files > 0 {
		h.why(4, "both_roles", 0, "")
	}
	if len(h.Labels) > 1 {
		h.why(2, "families", len(h.Labels), "") // no more: two names are often one family
	}
	if len(h.Labels) == 0 {
		h.why(2, "unnamed", 0, "")
	}
	if h.Older == 0 && at.Sub(h.First) <= huntRecent {
		h.why(2, "new", 0, "")
	}
	switch {
	case h.Alike >= huntCrowd:
		h.why(-4, "crowd", h.Alike, "")
	case h.Alike > 0:
		h.why(1, "alike", h.Alike, "")
	case h.Files >= 3:
		h.why(2, "rare", 0, "")
	}
	switch {
	case k.Phish[h.Host]:
		h.Japan = true
		h.why(4, "japan_phishing", 0, "")
	case strings.HasSuffix(h.Host, ".jp"):
		h.Japan = true
		h.why(4, "japan_domain", 0, "")
	case huntJapan.MatchString(h.Host):
		h.Japan = true
		h.why(3, "japan_name", 0, "")
	}
	if list := k.Values[h.Host]; len(list) > 0 {
		h.Cases = append(h.Cases, list...)
		h.why(3, "case_value", len(list), "")
	}
	for _, l := range h.Labels {
		if list := k.Labels[strings.ToLower(l)]; len(list) > 0 {
			h.why(1, "case_family", len(list), l)
			for _, id := range list {
				if !slices.Contains(h.Cases, id) {
					h.Cases = append(h.Cases, id)
				}
			}
			break
		}
	}
	h.Cases = h.Cases[:min(len(h.Cases), 10)]

	h.Certainty = "low"
	if h.confidence >= 75 || slices.Contains(h.Feeds, "urlhaus") || slices.Contains(h.Feeds, "feodo") {
		h.Certainty = "medium"
	}
	if h.confidence >= 90 && len(h.Labels) > 0 || slices.Contains(h.Feeds, "feodo") {
		h.Certainty = "high"
	}

	no := func(code string, n int, text string) {
		h.Against = append(h.Against, HuntNote{Code: code, N: n, Text: text})
	}
	if k.Tor[h.Host] {
		no("tor", 0, "")
	}
	if a, err := netip.ParseAddr(h.Host); err == nil {
		if slices.ContainsFunc(k.Drop, func(p netip.Prefix) bool { return p.Contains(a) }) {
			h.why(0, "drop", 0, "")
		}
		no("ip_reuse", 0, "")
	} else if h.paths {
		no("maybe_compromised", 0, "")
	} else {
		no("shared_hosting", 0, "")
	}
	for _, w := range append(slices.Clone(h.Labels), h.Tags...) {
		if slices.Contains(huntDualUse, strings.ToLower(w)) {
			no("dual_use", 0, w)
			break
		}
	}
	switch {
	case h.Entries == 1:
		no("one_entry", 0, "")
	case len(h.Feeds) > 1 && !slices.Contains(h.Feeds, FeedOpenDir):
		no("same_publisher", 0, "")
	}
	if h.confidence > 0 && h.confidence < 75 {
		no("low_confidence", h.confidence, "")
	}

	ask := func(code string) { h.Ask = append(h.Ask, HuntNote{Code: code}) }
	if h.Japan {
		ask("japan")
	}
	if h.C2 && h.Files > 0 {
		ask("both_roles")
	}
	if len(kinds) > 1 {
		ask("mixed")
	}
	if len(h.Labels) == 0 {
		ask("unnamed")
	}
	if len(h.Cases) > 0 {
		ask("case")
	}
	if h.Alike > 0 && h.Alike < huntCrowd {
		ask("alike")
	}
	if len(h.Ask) == 0 {
		ask("role")
	}
}

// changed tells whether a host now shows something that it did not show when it
// was picked before.
func (h *HuntHost) changed(past []HuntHost) bool {
	new := func(now []string, was func(HuntHost) []string) bool {
		return slices.ContainsFunc(now, func(v string) bool {
			return !slices.ContainsFunc(past, func(p HuntHost) bool {
				return slices.ContainsFunc(was(p), func(x string) bool { return strings.EqualFold(x, v) })
			})
		})
	}
	return h.C2 && !slices.ContainsFunc(past, func(p HuntHost) bool { return p.C2 }) ||
		new(h.Labels, func(p HuntHost) []string { return p.Labels }) || new(h.Types, func(p HuntHost) []string { return p.Types })
}

func rankHosts(list []*HuntHost) {
	slices.SortFunc(list, func(a, b *HuntHost) int {
		return cmp.Or(cmp.Compare(b.Priority, a.Priority), b.Last.Compare(a.Last), strings.Compare(a.Host, b.Host))
	})
}

// Hunt picks the hosts worth a look at one moment. Entries that became known
// later are left out, so a past day can be played again.
func Hunt(items []HuntItem, k HuntKnown, at time.Time) HuntResult {
	hosts, entries := huntHosts(items, at)
	out := HuntResult{Rule: "cti-hunt/1", At: at.UTC(), Entries: entries, Hosts: len(hosts), Picks: []HuntHost{}, Runners: []HuntHost{}, Left: map[string]int{}}
	list := []*HuntHost{}
	for _, name := range slices.Sorted(maps.Keys(hosts)) {
		h := hosts[name]
		if h.Kind == KindIP && !PublicIP(h.Host) {
			out.Left["reserved"]++
			continue
		}
		if sharedHost(h.Host) {
			out.Left["shared_host"]++
			continue
		}
		h.Older = k.Older[h.Host]
		slices.Sort(h.names)
		list = append(list, h)
	}
	groups := groupHosts(list)
	for _, h := range list {
		same := groups[h.group]
		h.Alike = len(same) - 1
		for _, o := range same[:min(len(same), 9)] {
			if o != h && len(h.Like) < 8 {
				h.Like = append(h.Like, o.Host)
			}
		}
		h.rate(k, at)
	}
	rankHosts(list)
	taken, labels := map[int]bool{}, map[string]int{}
	for _, h := range list {
		label := ""
		if len(h.Labels) > 0 {
			label = strings.ToLower(h.Labels[0])
		}
		past := k.Past[h.Host]
		switch {
		case k.Targets[h.Host] != "":
			h.Left, h.Cases = "known_case", []string{k.Targets[h.Host]}
		case len(past) > 0 && !h.changed(past):
			h.Left = "picked_before"
		case h.Priority < huntMinimum:
			h.Left = "low"
		case taken[h.group]:
			h.Left = "same_make"
		case label != "" && labels[label] >= huntPerLabel:
			h.Left = "same_family"
		case len(out.Picks) == HuntPicks:
			h.Left = "rank"
		default:
			if len(past) > 0 {
				h.Reasons = append(h.Reasons, HuntNote{Code: "changed"})
			}
			taken[h.group] = true
			labels[label]++
			h.Question = h.question()
			out.Picks = append(out.Picks, *h)
			continue
		}
		out.Left[h.Left]++
		if len(out.Runners) < huntRunners {
			out.Runners = append(out.Runners, *h)
		}
	}
	out.Themes = themes(items, list, groups, k, at)
	return out
}

var huntAsks = map[string]string{
	"japan":      "日本の組織や利用者が標的なのか、乗っ取られた側なのか",
	"both_roles": "ファイルの配布とC2の両方に載っている理由と、同じ運用者かどうか",
	"mixed":      "複数の環境向けのファイルが置かれている目的と、想定される標的",
	"unnamed":    "分類名のないファイルや通信が何か",
	"case":       "過去の案件との共通点が、実際の関連を示すか",
	"alike":      "似た構成のホストが同じ運用者のものか",
	"role":       "このホストの役割と、関連するインフラ",
}

// question is the first draft of what a case should answer. It holds no text
// that a publisher or an attacker wrote, because it is an instruction to the agent.
func (h *HuntHost) question() string {
	parts := []string{}
	for _, a := range h.Ask[:min(len(h.Ask), 3)] {
		parts = append(parts, huntAsks[a.Code])
	}
	return fmt.Sprintf("公開フィードから選んだ調査候補 %s。次の点を確認する: %s。", h.Host, strings.Join(parts, "、"))
}
