package cti

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	KindCertSHA1 = "certificate_sha1"
	KindCVE      = "cve"
	KindNetwork  = "cidr"
)

// SourceFeeds is the comparison of a case with the feeds kept on this server.
const SourceFeeds = "local_feeds"

// Feed is a public list that is downloaded as a whole. The request never holds
// a value of a case, so the publisher learns nothing about an investigation.
type Feed struct {
	Key     string        `json:"key"`
	Name    string        `json:"name"`
	Home    string        `json:"home"`
	Every   time.Duration `json:"-"`
	Setting string        `json:"-"` // settings key of the API key; "" when none is needed
	Default bool          `json:"-"` // on until the operator decides otherwise
	// Current says that the list is complete each time: an entry that is
	// missing from the newest copy has been taken off.
	Current bool `json:"current"`
	// Wait is the shortest time between two downloads the publisher allows.
	Wait     time.Duration `json:"-"`
	optional bool          // a missing part (a month not published yet) is no failure
	requests func(key string, last, now time.Time) []request
	parse    func(raw []byte, add func(FeedItem)) (note string, err error)
}

type FeedItem struct {
	ID     string     `json:"id"`
	Kind   string     `json:"kind"`
	Value  string     `json:"value"`
	Host   string     `json:"host,omitempty"`
	Net    string     `json:"net,omitempty"`
	Name   string     `json:"name"`
	Detail string     `json:"detail"`
	Seen   *time.Time `json:"seen,omitempty"`
}

func SettingFeed(key string) string { return "cti_feed_" + key }

const (
	feedAnswer = 64 << 20
	feedKeep   = 365 * 24 * time.Hour // entries a feed has not shown for this long are removed
	maxItems   = 500_000
)

func plainFeed(urls ...string) func(string, time.Time, time.Time) []request {
	return func(string, time.Time, time.Time) []request {
		out := []request{}
		for _, u := range urls {
			out = append(out, request{url: u})
		}
		return out
	}
}

var feedList = []Feed{
	{Key: "threatfox", Name: "ThreatFox", Home: "https://threatfox.abuse.ch/", Every: 6 * time.Hour, Wait: 5 * time.Minute, Setting: SettingThreatFox, Default: true,
		requests: func(key string, last, now time.Time) []request {
			days := 7 // the most the API gives; also after a long pause
			if !last.IsZero() {
				days = min(7, int(now.Sub(last).Hours()/24)+2)
			}
			return []request{{method: "POST", url: "https://threatfox-api.abuse.ch/api/v1/", body: fmt.Sprintf(`{"query":"get_iocs","days":%d}`, days),
				header: map[string]string{"Auth-Key": key, "Content-Type": "application/json"}}}
		}, parse: feedThreatFox},
	{Key: "urlhaus", Name: "URLhaus", Home: "https://urlhaus.abuse.ch/", Every: time.Hour, Wait: 5 * time.Minute, Setting: SettingThreatFox, Default: true,
		requests: func(key string, _, _ time.Time) []request {
			return []request{{url: "https://urlhaus-api.abuse.ch/v1/urls/recent/", header: map[string]string{"Auth-Key": key}}}
		}, parse: feedURLhaus},
	{Key: "malwarebazaar", Name: "MalwareBazaar", Home: "https://bazaar.abuse.ch/", Every: 50 * time.Minute, Wait: 5 * time.Minute, Setting: SettingThreatFox, Default: true,
		requests: func(key string, _, _ time.Time) []request { // the last 60 minutes
			return abuseForm("https://mb-api.abuse.ch/api/v1/", key, url.Values{"query": {"get_recent"}, "selector": {"time"}}, nil)
		}, parse: feedBazaar},
	{Key: "feodo", Name: "Feodo Tracker", Home: "https://feodotracker.abuse.ch/", Every: 6 * time.Hour, Wait: 5 * time.Minute, Default: true, Current: true,
		requests: plainFeed("https://feodotracker.abuse.ch/downloads/ipblocklist.json"), parse: feedFeodo},
	{Key: "sslbl", Name: "SSLBL", Home: "https://sslbl.abuse.ch/", Every: 24 * time.Hour, Wait: 5 * time.Minute, Default: true, Current: true,
		requests: plainFeed("https://sslbl.abuse.ch/blacklist/sslblacklist.csv"), parse: feedSSLBL},
	{Key: "kev", Name: "CISA KEV", Home: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", Every: 24 * time.Hour, Wait: time.Hour, Default: true, Current: true,
		// CISA's own copy on GitHub: its web site refuses automated downloads.
		requests: plainFeed("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"), parse: feedKEV},
	{Key: "spamhaus_drop", Name: "Spamhaus DROP", Home: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", Every: 25 * time.Hour, Wait: 24 * time.Hour, Default: true, Current: true,
		requests: plainFeed("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"), parse: feedDROP},
	{Key: "tor_exit", Name: "Tor exit nodes", Home: "https://check.torproject.org/torbulkexitlist", Every: 6 * time.Hour, Wait: time.Hour, Default: true, Current: true,
		requests: plainFeed("https://check.torproject.org/torbulkexitlist"), parse: feedTor},
	// The repository names no licence, so the operator decides.
	{Key: "jpcert_phishing", Name: "JPCERT/CC phishurl-list", Home: "https://github.com/JPCERTCC/phishurl-list", Every: 7 * 24 * time.Hour, Wait: time.Hour, optional: true,
		requests: func(_ string, last, now time.Time) []request {
			months := 12
			if !last.IsZero() {
				months = 4 // a month appears some time after its end
			}
			out := []request{}
			first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
			for i := range months {
				out = append(out, request{url: "https://raw.githubusercontent.com/JPCERTCC/phishurl-list/main/" + first.AddDate(0, -i, 0).Format("2006/200601") + ".csv"})
			}
			return out
		}, parse: feedJPCERT},
}

func Feeds() []Feed { return slices.Clone(feedList) }

func FindFeed(key string) (Feed, bool) {
	i := slices.IndexFunc(feedList, func(f Feed) bool { return f.Key == key })
	if i < 0 {
		return Feed{}, false
	}
	return feedList[i], true
}

// Fetch downloads and reads one feed. A feed that arrived only in part is a
// failure: storing it would make the rest look as if it had been taken off.
func (c *Client) Fetch(ctx context.Context, f Feed, key string, last, now time.Time) (items []FeedItem, note, reason string) {
	defer func() {
		if recover() != nil {
			items, note, reason = nil, "", "format"
		}
	}()
	seen, got := map[string]bool{}, 0
	add := func(x FeedItem) {
		if x, ok := x.normal(f.Key); ok && !seen[x.ID] && len(items) < maxItems {
			seen[x.ID] = true
			items = append(items, x)
		}
	}
	for _, q := range f.requests(key, last, now) {
		q.timeout, q.limit = 90*time.Second, feedAnswer
		raw, status, why := c.do(ctx, q)
		switch {
		case why != "":
			return nil, "", why
		case status == http.StatusNotFound && f.optional:
			continue
		case status == http.StatusNotFound:
			return nil, "", "http_404"
		}
		got++
		n, err := f.parse(raw, add)
		if err != nil {
			if errors.Is(err, errFeedAuth) {
				return nil, "", "auth"
			}
			return nil, "", "format"
		}
		if n != "" {
			note = n
		}
	}
	if got == 0 {
		return nil, "", "http_404"
	}
	return items, note, ""
}

var (
	errFeedAuth = errors.New("the source refused the key")
	hex40       = regexp.MustCompile(`^[a-f0-9]{40}$`)
	cvePattern  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

// normal brings an entry into the form that evidence uses.
func (x FeedItem) normal(feed string) (FeedItem, bool) {
	x.Value, x.Name, x.Detail = strings.TrimSpace(clean(x.Value)), ctiShort(x.Name, 200), ctiShort(x.Detail, 1000)
	x.Host, x.Net = "", ""
	switch x.Kind {
	case KindIP, KindDomain, KindSHA256, KindURL:
		t, err := Normalize(x.Value)
		if err != nil || t.Kind != x.Kind {
			return x, false
		}
		if x.Value = t.Value; t.Kind == KindURL {
			_, x.Host = t.Host()
		}
	case KindCertSHA1:
		if x.Value = strings.ToLower(x.Value); !hex40.MatchString(x.Value) {
			return x, false
		}
	case KindCVE:
		if x.Value = strings.ToUpper(x.Value); !cvePattern.MatchString(x.Value) {
			return x, false
		}
	case KindNetwork:
		p, err := netip.ParsePrefix(x.Value)
		if err != nil {
			return x, false
		}
		x.Value = p.Masked().String()
		x.Net = x.Value
	default:
		return x, false
	}
	if len(x.Value) > 2048 {
		return x, false
	}
	x.ID = Hash([]byte(strings.Join([]string{feed, x.Kind, x.Value, x.Name}, "\x00")))[:32]
	return x, true
}

func ctiShort(s string, n int) string {
	if s = strings.TrimSpace(clean(s)); len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func joined(list ...string) string {
	return strings.Join(slices.DeleteFunc(list, func(s string) bool { return s == "" }), " / ")
}

// abuseList reads an answer of the abuse.ch APIs, which put errors into 200.
func abuseList(raw []byte, field string) ([]record, error) {
	v, err := decodeJSON(raw)
	if err != nil {
		return nil, err
	}
	var r Run
	if !abuseOK(&r, v) {
		if r.Reason == "auth" {
			return nil, errFeedAuth
		}
		if r.Reason != "no_record" {
			return nil, ErrInvalid
		}
	}
	return objects(dig(v, field)), nil
}

func feedThreatFox(raw []byte, add func(FeedItem)) (string, error) {
	list, err := abuseList(raw, "data")
	for _, m := range list {
		x := FeedItem{Value: field(m, "ioc"), Name: field(m, "malware_printable"), Seen: abuseTime(field(m, "first_seen"))}
		x.Detail = joined(field(m, "ioc"), field(m, "threat_type"), "confidence="+field(m, "confidence_level"), tagText(m["tags"]))
		switch typ := field(m, "ioc_type"); typ {
		case "ip:port":
			host, _, err := net.SplitHostPort(x.Value)
			if err != nil {
				continue
			}
			x.Kind, x.Value = KindIP, host
		case "domain", "url":
			x.Kind = typ
		case "sha256_hash":
			x.Kind = KindSHA256
		default:
			continue
		}
		add(x)
	}
	return "", err
}

func feedURLhaus(raw []byte, add func(FeedItem)) (string, error) {
	list, err := abuseList(raw, "urls")
	for _, m := range list {
		add(FeedItem{Kind: KindURL, Value: field(m, "url"), Name: tagText(m["tags"]), Seen: abuseTime(field(m, "date_added")),
			Detail: joined(field(m, "threat"), field(m, "url_status"), field(m, "urlhaus_reference"))})
	}
	return "", err
}

func feedBazaar(raw []byte, add func(FeedItem)) (string, error) {
	list, err := abuseList(raw, "data")
	for _, m := range list {
		add(FeedItem{Kind: KindSHA256, Value: field(m, "sha256_hash"), Name: field(m, "signature"), Seen: abuseTime(field(m, "first_seen")),
			Detail: joined(field(m, "file_name"), field(m, "file_type"), tagText(m["tags"]))})
	}
	return "", err
}

func feedFeodo(raw []byte, add func(FeedItem)) (string, error) {
	v, err := decodeJSON(raw)
	if _, ok := v.([]any); !ok || err != nil {
		return "", ErrInvalid
	}
	for _, m := range objects(v) {
		add(FeedItem{Kind: KindIP, Value: field(m, "ip_address"), Name: field(m, "malware"), Seen: abuseTime(field(m, "first_seen")),
			Detail: joined("C2 port "+field(m, "port"), field(m, "status"), "last_online="+field(m, "last_online"), field(m, "as_name"))})
	}
	return "", nil
}

func feedSSLBL(raw []byte, add func(FeedItem)) (string, error) {
	if !bytes.Contains(raw[:min(len(raw), 2048)], []byte("SSLBL")) { // an error page is not an empty list
		return "", ErrInvalid
	}
	rows, err := feedCSV(raw, 3)
	for _, x := range rows {
		add(FeedItem{Kind: KindCertSHA1, Value: x[1], Name: x[2], Seen: abuseTime(x[0])})
	}
	return "", err
}

func feedCSV(raw []byte, columns int) ([][]string, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))))
	r.Comment, r.LazyQuotes, r.FieldsPerRecord = '#', true, -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, ErrInvalid
	}
	return slices.DeleteFunc(rows, func(x []string) bool { return len(x) < columns }), nil
}

func feedKEV(raw []byte, add func(FeedItem)) (string, error) {
	v, err := decodeJSON(raw)
	list, ok := dig(v, "vulnerabilities").([]any)
	if err != nil || !ok {
		return "", ErrInvalid
	}
	for _, m := range objects(list) {
		ransom := ""
		if strings.EqualFold(field(m, "knownRansomwareCampaignUse"), "known") {
			ransom = "ransomware"
		}
		add(FeedItem{Kind: KindCVE, Value: field(m, "cveID"), Name: strings.TrimSpace(field(m, "vendorProject") + " " + field(m, "product")), Seen: abuseTime(field(m, "dateAdded")),
			Detail: joined(field(m, "vulnerabilityName"), ransom)})
	}
	return "", nil
}

// feedDROP keeps the copyright and date: Spamhaus asks for them to stay with
// the data.
func feedDROP(raw []byte, add func(FeedItem)) (string, error) {
	note, n := "", 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, err := decodeJSON(line)
		m, ok := v.(record)
		if err != nil || !ok {
			return "", ErrInvalid
		}
		if field(m, "type") == "metadata" {
			if note = field(m, "copyright"); note != "" {
				if at := unix(m["timestamp"]); at != nil {
					note += " " + at.UTC().Format(time.RFC3339)
				}
			}
			continue
		}
		n++
		add(FeedItem{Kind: KindNetwork, Value: field(m, "cidr"), Name: field(m, "sblid"), Detail: field(m, "rir")})
	}
	if note == "" || n == 0 { // the last line is missing: the download was cut
		return "", ErrInvalid
	}
	return note, nil
}

func feedTor(raw []byte, add func(FeedItem)) (string, error) {
	n := 0
	for _, line := range strings.Fields(string(raw)) {
		if _, err := netip.ParseAddr(line); err != nil {
			return "", ErrInvalid
		}
		n++
		add(FeedItem{Kind: KindIP, Value: line, Name: "Tor exit"})
	}
	if n == 0 {
		return "", ErrInvalid
	}
	return "", nil
}

func feedJPCERT(raw []byte, add func(FeedItem)) (string, error) {
	rows, err := feedCSV(raw, 3)
	if err != nil || len(rows) == 0 || !strings.EqualFold(rows[0][1], "URL") {
		return "", ErrInvalid
	}
	for _, x := range rows[1:] { // the zone of the date is not stated, so it stays text
		add(FeedItem{Kind: KindURL, Value: x[1], Name: x[2], Detail: "phishing / " + x[0]})
	}
	return "", nil
}

type FeedState struct {
	Key     string     `json:"-"`
	Due     time.Time  `json:"due"`
	Tried   *time.Time `json:"tried,omitempty"`
	Done    *time.Time `json:"done,omitempty"`
	Status  string     `json:"status"` // "ok" or the reason of the last failure
	Note    string     `json:"note,omitempty"`
	Items   int        `json:"items"`
	Present int        `json:"present"` // still in the newest copy
}

func (s Store) FeedStates(ctx context.Context) (map[string]FeedState, error) {
	keys := []string{}
	for _, f := range feedList {
		keys = append(keys, f.Key)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO cti.feeds(key) SELECT jsonb_array_elements_text($1::jsonb) ON CONFLICT DO NOTHING`, toJSON(keys)); err != nil {
		return nil, err
	}
	list, err := collect(ctx, s.DB, func(rows *sql.Rows, v *FeedState) error {
		return rows.Scan(&v.Key, &v.Due, &v.Tried, &v.Done, &v.Status, &v.Note, &v.Items, &v.Present)
	}, `SELECT f.key,f.due_at,f.tried_at,f.done_at,f.status,f.note,count(i.id),count(i.id) FILTER (WHERE i.last_import=f.done_at)
FROM cti.feeds f LEFT JOIN cti.feed_items i ON i.feed=f.key GROUP BY f.key`)
	out := map[string]FeedState{}
	for _, v := range list {
		out[v.Key] = v
	}
	return out, err
}

// SaveFeed stores one complete download, or why it failed. Older entries stay.
func (s Store) SaveFeed(ctx context.Context, f Feed, items []FeedItem, note, reason string, now time.Time) error {
	now = now.UTC().Truncate(time.Microsecond)
	return s.tx(ctx, func(tx *sql.Tx) error {
		if reason != "" {
			again := min(f.Every, max(time.Hour, f.Wait/24))
			if reason == "auth" || reason == "forbidden" || reason == "format" {
				again = f.Every // asking again soon would change nothing
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO cti.feeds(key,due_at,tried_at,status) VALUES($1,$2,$3,$4)
ON CONFLICT(key) DO UPDATE SET due_at=$2,tried_at=$3,status=$4`, f.Key, now.Add(again), now, reason)
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.feeds(key,due_at,tried_at,done_at,status,note) VALUES($1,$2,$3,$3,'ok',$4)
ON CONFLICT(key) DO UPDATE SET due_at=$2,tried_at=$3,done_at=$3,status='ok',note=$4`, f.Key, now.Add(f.Every), now, note); err != nil {
			return err
		}
		for part := range slices.Chunk(items, 5000) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cti.feed_items(id,feed,kind,value,host,net,name,detail,seen_at,first_import,last_import)
SELECT x.id,$1,x.kind,x.value,coalesce(x.host,''),x.net,x.name,x.detail,x.seen,$2,$2
FROM jsonb_to_recordset($3::jsonb) AS x(id text,kind text,value text,host text,net cidr,name text,detail text,seen timestamptz)
ON CONFLICT(id) DO UPDATE SET detail=excluded.detail,seen_at=coalesce(excluded.seen_at,cti.feed_items.seen_at),last_import=excluded.last_import`, f.Key, now, toJSON(part)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM cti.feed_items WHERE feed=$1 AND last_import<$2`, f.Key, now.Add(-feedKeep))
		return err
	})
}

// HurryFeed makes a feed due now.
func (s Store) HurryFeed(ctx context.Context, key string, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO cti.feeds(key,due_at) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET due_at=$2`, key, now)
	return err
}

// FeedMatch is one entry of a feed that fits a value.
type FeedMatch struct {
	Feed    string     `json:"feed"`
	Match   string     `json:"match"` // exact | host | range
	For     string     `json:"for"`   // the value that was looked for
	Kind    string     `json:"kind"`
	Value   string     `json:"value"`
	Name    string     `json:"name,omitempty"`
	Detail  string     `json:"detail,omitempty"`
	Seen    *time.Time `json:"seen,omitempty"`
	First   time.Time  `json:"first"`
	Last    time.Time  `json:"last"`
	Present bool       `json:"present"` // still in the newest copy
	Total   int        `json:"total"`   // entries of this feed that fit the value the same way
}

type probe struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Host  string `json:"host"`
	IP    string `json:"ip,omitempty"`
}

func ask(kind, value string) (probe, bool) {
	a := probe{Kind: kind, Value: value}
	switch kind {
	case KindDomain:
		a.Host = value
	case KindIP:
		a.Host, a.IP = value, value
	case KindURL:
		t, err := Normalize(value)
		if err != nil {
			return a, false
		}
		k, h := t.Host()
		if a.Host = h; k == KindIP {
			a.IP = h
		}
	case KindSHA256, KindCertSHA1, KindCVE:
	default:
		return a, false
	}
	return a, true
}

// sameWay is how many entries of one feed are shown for one value: a shared
// host can have thousands.
const sameWay = 5

func scanFeed(rows *sql.Rows, m *FeedMatch) error {
	return rows.Scan(&m.Feed, &m.Match, &m.For, &m.Kind, &m.Value, &m.Name, &m.Detail, &m.Seen, &m.First, &m.Last, &m.Present, &m.Total)
}

// matchFeeds compares values with the given feeds.
func matchFeeds(ctx context.Context, q querier, feeds []string, values []probe) ([]FeedMatch, error) {
	if len(feeds) == 0 || len(values) == 0 {
		return []FeedMatch{}, nil
	}
	return collect(ctx, q, scanFeed, `WITH v AS MATERIALIZED (SELECT DISTINCT * FROM jsonb_to_recordset($1::jsonb) AS x(kind text,value text,host text,ip inet)),
 m AS (
 SELECT 'exact' AS match,v.value AS probe,i.* FROM v JOIN cti.feed_items i ON i.kind=v.kind AND md5(i.value)=md5(v.value) AND i.value=v.value
 UNION ALL SELECT 'host',v.value,i.* FROM v JOIN cti.feed_items i ON v.kind='url' AND i.kind IN ('ip','domain') AND md5(i.value)=md5(v.host) AND i.value=v.host
 UNION ALL SELECT 'host',v.value,i.* FROM v JOIN cti.feed_items i ON v.host<>'' AND i.host<>'' AND md5(i.host)=md5(v.host) AND i.host=v.host AND i.value<>v.value
 UNION ALL SELECT 'range',v.value,i.* FROM v JOIN cti.feed_items i ON i.net IS NOT NULL AND i.net >>= v.ip),
 n AS (SELECT m.*,row_number() OVER w AS n,count(*) OVER (PARTITION BY feed,match,probe) AS total FROM m
 WHERE feed IN (SELECT jsonb_array_elements_text($2::jsonb)) WINDOW w AS (PARTITION BY feed,match,probe ORDER BY last_import DESC,seen_at DESC NULLS LAST,id))
SELECT n.feed,match,probe,kind,value,name,detail,seen_at,first_import,last_import,last_import>=f.done_at,total
FROM n JOIN cti.feeds f ON f.key=n.feed WHERE n<=$3 ORDER BY probe,n.feed,match,n LIMIT 5000`, toJSON(values), toJSON(feeds), sameWay)
}

// onePerHost lets one URL of a host look for the host. A source can name
// hundreds of URLs of one shared host, and each would find the same entries. A
// host that good programs name too says nothing: only the value itself counts.
func onePerHost(list []probe, target string) {
	slices.SortFunc(list, func(a, b probe) int {
		if (a.Value == target) != (b.Value == target) {
			if a.Value == target {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Kind+a.Value, b.Kind+b.Value)
	})
	seen := map[string]bool{}
	for i, a := range list {
		if a.Host != "" && a.Value != target && isOrdinary(a.Host) {
			list[i].Host = ""
			continue
		}
		if a.Kind != KindURL || a.Host == "" {
			continue
		}
		if seen[a.Host] {
			list[i].Host = ""
		}
		seen[a.Host] = true
	}
}

// caseValues is what a case knows. The mark says that only private evidence
// has the value.
func (s Store) caseValues(ctx context.Context, c Case) (map[probe]bool, error) {
	runs, err := s.Runs(ctx, c.ID, time.Time{})
	if err != nil {
		return nil, err
	}
	private := map[probe]bool{}
	put := func(kind, value string, hidden bool) {
		if kind == "attribute" && cvePattern.MatchString(value) {
			kind = KindCVE
		}
		if a, ok := ask(kind, value); ok {
			if was, known := private[a]; !known || was {
				private[a] = hidden
			}
		}
	}
	samples, err := s.Samples(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	put(c.Target.Kind, c.Target.Value, slices.ContainsFunc(samples, func(x Sample) bool { return x.Hash == c.Target.Value }))
	for _, r := range runs {
		if !r.Valid || LocalSource(r.Source) {
			continue
		}
		for _, f := range r.Facts {
			put(f.Kind, f.Value, r.Private)
		}
		for _, o := range r.Rows {
			put(KindIP, o.IP, r.Private)
		}
	}
	return private, nil
}

// FeedRuns compares what a case knows with the feeds. Values that are only in
// private evidence give a run of their own that is private too.
func (s Store) FeedRuns(ctx context.Context, c Case, feeds []string) ([]Run, [][]byte, error) {
	states, err := s.FeedStates(ctx)
	if err != nil {
		return nil, nil, err
	}
	feeds = slices.DeleteFunc(slices.Clone(feeds), func(k string) bool { return states[k].Done == nil })
	if len(feeds) == 0 {
		return nil, nil, nil
	}
	private, err := s.caseValues(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	values := map[bool][]probe{false: {}}
	for a, hidden := range private {
		values[hidden] = append(values[hidden], a)
	}
	for _, list := range values {
		onePerHost(list, c.Target.Value)
	}
	state := []map[string]any{}
	for _, k := range feeds {
		state = append(state, map[string]any{"feed": k, "downloaded": states[k].Done, "note": states[k].Note})
	}
	var out []Run
	var raws [][]byte
	for _, hidden := range []bool{false, true} {
		list, ok := values[hidden]
		if !ok {
			continue
		}
		matches, err := matchFeeds(ctx, s.DB, feeds, list)
		if err != nil {
			return nil, nil, err
		}
		r := Run{ID: NewID(), Source: SourceFeeds, Query: c.Target.Value, Status: "success", Private: hidden, Valid: true, Collected: time.Now().UTC(), Round: c.Round}
		if hidden {
			r.Name = "private"
		}
		for i, m := range matches {
			f, _ := FindFeed(m.Feed)
			detail := []string{f.Name, m.Name}
			relation := "feed_match"
			switch m.Match {
			case "host":
				relation = "feed_same_host"
				detail = append(detail, m.Value)
			case "range":
				relation = "feed_network"
				detail = append(detail, m.Value)
			}
			detail = append(detail, m.Detail)
			if m.Seen != nil { // the time of the fact is this date, not the time of a measurement
				detail = append(detail, "配布元が最初に確認または掲載した日 "+m.Seen.UTC().Format(time.DateOnly))
			}
			if f.Current && !m.Present {
				detail = append(detail, "掲載終了、最後の確認 "+m.Last.UTC().Format(time.RFC3339))
			}
			if m.Total > 1 {
				detail = append(detail, fmt.Sprintf("同じ種類の一致 %d件", m.Total))
			}
			kind := kindOf(m.For)
			if kind == KindCVE { // a guess from a version relates no cases
				kind = "attribute"
			}
			r.fact(i+1, kind, m.For, relation, m.Seen, joined(detail...))
		}
		if len(matches) == 0 {
			r.Reason = "no_record"
		}
		raw := []byte(toJSON(map[string]any{"source": SourceFeeds, "at": r.Collected, "compared_values": len(list), "feeds": state, "matches": matches}))
		r.Hash = Hash(raw)
		out, raws = append(out, r), append(raws, raw)
	}
	return out, raws, nil
}

func kindOf(v string) string {
	switch {
	case cvePattern.MatchString(v):
		return KindCVE
	case hex40.MatchString(v):
		return KindCertSHA1
	}
	t, err := Normalize(v)
	if err != nil {
		return ""
	}
	return t.Kind
}
