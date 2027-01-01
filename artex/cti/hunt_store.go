package cti

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	SettingHunt     = "cti_hunt"      // "off" stops the daily run
	SettingHuntAuto = "cti_hunt_auto" // how many daily picks become cases by themselves
	huntItemsMost   = 200_000
	huntReplayDays  = 30
)

// huntFeeds are the feeds whose entries name hosts that serve or control
// malware. The others only add notes.
var huntFeeds = []string{"urlhaus", "threatfox", "feodo", FeedOpenDir}

// huntData is everything that Hunt needs, for any moment since from.
type huntData struct {
	items   []HuntItem
	known   HuntKnown
	targets []huntCase
	facts   []huntCase
	seen    bool
}

type huntCase struct {
	id, kind, value string
	at              time.Time
}

// loadHunt reads the entries that were active since from. With seen, the date
// of the publisher stands for the time of the download: an estimate for the
// days before this server had the feed.
func (s Store) loadHunt(ctx context.Context, feeds []string, from time.Time, seen bool) (huntData, error) {
	d := huntData{seen: seen, known: HuntKnown{Tor: map[string]bool{}, Phish: map[string]bool{}}}
	use := []string{FeedOpenDir}
	for _, f := range feeds {
		if slices.Contains(huntFeeds, f) {
			use = append(use, f)
		}
	}
	var err error
	d.items, err = collect(ctx, s.DB, func(rows *sql.Rows, x *HuntItem) error {
		err := rows.Scan(&x.Feed, &x.Kind, &x.Value, &x.Host, &x.Name, &x.Detail, &x.At, &x.Known)
		if x.At, x.Known = x.At.UTC(), x.Known.UTC(); seen {
			x.Known = x.At
		}
		return err
	}, `SELECT feed,kind,value,coalesce(nullif(host,''),value),name,detail,coalesce(seen_at,first_import) AS at,first_import FROM cti.feed_items
WHERE feed IN (SELECT jsonb_array_elements_text($1::jsonb)) AND kind IN ('ip','domain','url') AND coalesce(seen_at,first_import)>$2 ORDER BY at DESC,id LIMIT $3`,
		toJSON(use), from, huntItemsMost)
	if err != nil {
		return d, err
	}
	notes, err := collect(ctx, s.DB, func(rows *sql.Rows, x *FeedItem) error {
		return rows.Scan(&x.ID, &x.Kind, &x.Value, &x.Host, &x.Name, &x.Seen)
	}, `SELECT i.feed,i.kind,i.value,i.host,i.name,i.seen_at FROM cti.feed_items i JOIN cti.feeds f ON f.key=i.feed WHERE i.feed IN (SELECT jsonb_array_elements_text($1::jsonb))
AND (i.feed IN ('tor_exit','spamhaus_drop') AND i.last_import>=f.done_at OR i.feed='kev' AND i.seen_at>$2)
UNION ALL SELECT DISTINCT feed,'','',host,'',NULL::timestamptz FROM cti.feed_items WHERE feed='jpcert_phishing' AND $3`, toJSON(feeds), from, slices.Contains(feeds, "jpcert_phishing"))
	if err != nil {
		return d, err
	}
	for _, x := range notes {
		switch x.ID { // the feed
		case "tor_exit":
			d.known.Tor[x.Value] = true
		case "spamhaus_drop":
			if p, err := netip.ParsePrefix(x.Value); err == nil {
				d.known.Drop = append(d.known.Drop, p)
			}
		case "kev":
			d.known.KEV = append(d.known.KEV, x)
		case "jpcert_phishing":
			d.known.Phish[x.Host] = true
		}
	}
	scan := func(rows *sql.Rows, x *huntCase) error { return rows.Scan(&x.id, &x.kind, &x.value, &x.at) }
	if d.targets, err = collect(ctx, s.DB, scan, `SELECT id::text,kind,value,created_at FROM cti.cases WHERE status<>'cancelled' ORDER BY created_at`); err != nil {
		return d, err
	}
	d.facts, err = collect(ctx, s.DB, scan, `SELECT r.case_id::text,x.kind,x.value,min(r.created_at) FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id
WHERE r.source NOT IN ('local_feeds','local_assets') AND x.kind IN ('ip','domain','malware') GROUP BY 1,2,3 ORDER BY 4`)
	return d, err
}

// at is what was known at one moment, apart from the entries themselves.
func (s Store) huntKnown(ctx context.Context, d huntData, at time.Time, past map[string][]HuntHost) (HuntKnown, error) {
	k := d.known
	k.Targets, k.Values, k.Labels, k.Older, k.Past = map[string]string{}, map[string][]string{}, map[string][]string{}, map[string]int{}, past
	for _, c := range d.targets {
		if !c.at.After(at) {
			_, host := (Target{Kind: c.kind, Value: c.value}).Host()
			k.Targets[host] = c.id
		}
	}
	for _, f := range d.facts {
		if f.at.After(at) {
			continue
		}
		if to, v := k.Values, f.value; f.kind != "malware" {
			to[v] = append(to[v], f.id)
		} else if v = strings.ToLower(v); !strings.HasPrefix(v, "unknown") && !huntPlain[v] && !slices.Contains(k.Labels[v], f.id) {
			k.Labels[v] = append(k.Labels[v], f.id)
		}
	}
	type older struct {
		host string
		n    int
	}
	known := "first_import"
	if d.seen {
		known = "coalesce(seen_at,first_import)"
	}
	list, err := collect(ctx, s.DB, func(rows *sql.Rows, x *older) error { return rows.Scan(&x.host, &x.n) },
		`SELECT coalesce(nullif(host,''),value),count(*) FROM cti.feed_items WHERE feed IN (SELECT jsonb_array_elements_text($1::jsonb)) AND kind IN ('ip','domain','url')
AND `+known+`<=$2 AND coalesce(seen_at,first_import)<=$3 GROUP BY 1`, toJSON(huntFeeds), at, at.Add(-huntWindow))
	for _, x := range list {
		k.Older[x.host] = x.n
	}
	return k, err
}

// HuntDay is the start of the day that a moment belongs to, 06:00 in Japan, so
// that the picks wait for the morning.
func HuntDay(t time.Time) time.Time {
	const jst = 21 * time.Hour // 06:00 JST is 21:00 UTC
	return t.UTC().Add(-jst).Truncate(24 * time.Hour).Add(jst)
}

type HuntDecision struct {
	Host     string    `json:"host"`
	Decision string    `json:"decision"`
	Reviewer string    `json:"reviewer"`
	Reason   string    `json:"reason,omitempty"`
	Case     string    `json:"case,omitempty"`
	Created  time.Time `json:"created"`
}

type HuntRun struct {
	ID      string `json:"id"`
	Trigger string `json:"trigger"`
	HuntResult
	Decisions []HuntDecision `json:"decisions"`
}

const huntRuns = `SELECT h.id::text,h.trigger,h.body,coalesce((SELECT jsonb_agg(jsonb_build_object('host',d.host,'decision',d.decision,'reviewer',d.reviewer,'reason',d.reason,'case',coalesce(d.case_id::text,''),'created',d.created_at) ORDER BY d.id)
 FROM cti.hunt_decisions d WHERE d.hunt_id=h.id),'[]'::jsonb) FROM cti.hunts h `

func scanHunt(rows *sql.Rows, h *HuntRun) error {
	var body, decisions []byte
	if err := rows.Scan(&h.ID, &h.Trigger, &body, &decisions); err != nil {
		return err
	}
	return errors.Join(json.Unmarshal(body, &h.HuntResult), json.Unmarshal(decisions, &h.Decisions))
}

// Hunts lists the newest runs with their decisions.
func (s Store) Hunts(ctx context.Context, limit int) ([]HuntRun, error) {
	return collect(ctx, s.DB, scanHunt, huntRuns+`ORDER BY h.at DESC LIMIT $1`, limit)
}

// LastDailyHunt is the time of the newest automatic run.
func (s Store) LastDailyHunt(ctx context.Context) (time.Time, error) {
	var at sql.NullTime
	err := s.DB.QueryRowContext(ctx, `SELECT max(at) FROM cti.hunts WHERE trigger='daily'`).Scan(&at)
	return at.Time.UTC(), err
}

// RunHunt picks candidates now and stores the result. A host picked on an
// earlier day comes back only when something about it changed.
func (s Store) RunHunt(ctx context.Context, feeds []string, trigger string, now time.Time) (HuntRun, error) {
	now = now.UTC().Truncate(time.Microsecond)
	h := HuntRun{ID: NewID(), Trigger: trigger, Decisions: []HuntDecision{}}
	d, err := s.loadHunt(ctx, feeds, now.Add(-huntWindow), false)
	if err != nil {
		return h, err
	}
	old, err := collect(ctx, s.DB, scanHunt, huntRuns+`WHERE h.at>$1 ORDER BY h.at`, now.AddDate(-1, 0, 0))
	if err != nil {
		return h, err
	}
	past, day := map[string][]HuntHost{}, HuntDay(now)
	for _, o := range old {
		for _, p := range o.Picks {
			decided := slices.ContainsFunc(o.Decisions, func(x HuntDecision) bool { return x.Host == p.Host })
			if decided || o.At.Before(day) {
				past[p.Host] = append(past[p.Host], p)
			}
		}
	}
	k, err := s.huntKnown(ctx, d, now, past)
	if err != nil {
		return h, err
	}
	h.HuntResult = Hunt(d.items, k, now)
	_, err = s.DB.ExecContext(ctx, `INSERT INTO cti.hunts(id,trigger,at,body) VALUES($1,$2,$3,$4::jsonb)`, h.ID, trigger, now, toJSON(h.HuntResult))
	return h, err
}

// Decide records what a person, or the automatic start, did with a pick.
func (s Store) Decide(ctx context.Context, hunt string, d HuntDecision) error {
	d.Reviewer, d.Reason = strings.TrimSpace(clean(d.Reviewer)), strings.TrimSpace(clean(d.Reason))
	if !ValidID(hunt) || d.Reviewer == "" || len(d.Reviewer) > 256 || len(d.Reason) > 4096 || d.Decision != "adopt" && d.Reason == "" ||
		!slices.Contains([]string{"adopt", "skip", "hold"}, d.Decision) || d.Case != "" && !ValidID(d.Case) {
		return ErrInvalid
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO cti.hunt_decisions(hunt_id,host,decision,reviewer,reason,case_id)
SELECT h.id,$2,$3,$4,$5,NULLIF($6,'')::uuid FROM cti.hunts h WHERE h.id=$1 AND EXISTS(SELECT FROM jsonb_array_elements(h.body->'picks') p WHERE p->>'host'=$2)`,
		hunt, d.Host, d.Decision, d.Reviewer, d.Reason, d.Case)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23503" {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrMissing
	}
	return nil
}

// HuntScore is how one way of picking did on the days that were played again.
type HuntScore struct {
	Picks   int `json:"picks"`
	Adopted int `json:"adopted"` // became the target of a case afterwards
	// Confirmed counts picks on which another feed, or the first family name,
	// appeared only after the pick.
	Confirmed int `json:"confirmed"`
	// Hours is the middle time from the first entry to the pick.
	Hours float64 `json:"hours"`
	hours []float64
}

type HuntReplay struct {
	Rule   string     `json:"rule"`
	Basis  string     `json:"basis"` // import | seen
	Days   []HuntPast `json:"days"`
	Rules  HuntScore  `json:"rules"`
	Newest HuntScore  `json:"newest"` // the five newest hosts, for comparison
	Cut    bool       `json:"cut"`    // not every entry was read
}

type HuntPast struct {
	At      time.Time `json:"at"`
	Entries int       `json:"entries"`
	Picks   []string  `json:"picks"`
}

func (v *HuntScore) add(h HuntHost, d huntData, later map[string]*HuntHost, at time.Time) {
	v.Picks++
	v.hours = append(v.hours, max(0, at.Sub(h.First).Hours()))
	if slices.ContainsFunc(d.targets, func(c huntCase) bool {
		_, host := (Target{Kind: c.kind, Value: c.value}).Host()
		return host == h.Host && c.at.After(at)
	}) {
		v.Adopted++
	}
	if l := later[h.Host]; l != nil && (len(h.Labels) == 0 && len(l.Labels) > 0 ||
		slices.ContainsFunc(l.Feeds, func(f string) bool { return !slices.Contains(h.Feeds, f) })) {
		v.Confirmed++
	}
}

func (v *HuntScore) close() {
	if slices.Sort(v.hours); len(v.hours) > 0 {
		v.Hours = v.hours[len(v.hours)/2]
	}
}

// ReplayHunt picks again for each past day with what was known on that day.
func (s Store) ReplayHunt(ctx context.Context, feeds []string, days int, seen bool, now time.Time) (HuntReplay, error) {
	v := HuntReplay{Rule: "cti-hunt/1", Basis: "import", Days: []HuntPast{}}
	if seen {
		v.Basis = "seen"
	}
	if days < 1 || days > huntReplayDays {
		return v, ErrInvalid
	}
	last := HuntDay(now)
	first := last.AddDate(0, 0, 1-days)
	d, err := s.loadHunt(ctx, feeds, first.Add(-huntWindow), seen)
	if err != nil {
		return v, err
	}
	v.Cut = len(d.items) == huntItemsMost
	past := map[string][]HuntHost{}
	for at := first; !at.After(last); at = at.AddDate(0, 0, 1) {
		if ctx.Err() != nil {
			return v, ctx.Err()
		}
		k, err := s.huntKnown(ctx, d, at, past)
		if err != nil {
			return v, err
		}
		r := Hunt(d.items, k, at)
		if r.Entries == 0 {
			continue
		}
		after := []HuntItem{} // only what became known later
		for _, x := range d.items {
			if x.Known.After(at) {
				x.At, x.Known = now, now
				after = append(after, x)
			}
		}
		later, _ := huntHosts(after, now)
		day := HuntPast{At: at, Entries: r.Entries, Picks: []string{}}
		for _, p := range r.Picks {
			day.Picks = append(day.Picks, p.Host)
			v.Rules.add(p, d, later, at)
			past[p.Host] = append(past[p.Host], p)
		}
		v.Days = append(v.Days, day)

		hosts, _ := huntHosts(d.items, at)
		fresh := []*HuntHost{}
		for _, h := range hosts {
			if !sharedHost(h.Host) && k.Targets[h.Host] == "" && (h.Kind != KindIP || PublicIP(h.Host)) {
				fresh = append(fresh, h)
			}
		}
		rankHosts(fresh) // no points were given, so the newest come first
		for _, h := range fresh[:min(len(fresh), HuntPicks)] {
			v.Newest.add(*h, d, later, at)
		}
	}
	v.Rules.close()
	v.Newest.close()
	return v, nil
}

// ParseOpenDir reads a list of open directories: one URL or host per line, CSV
// with a "url" column, or JSON (Lines) with "url". Optional are "seen" and "name".
func ParseOpenDir(raw []byte) (items []FeedItem, issues []Issue, err error) {
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF")))
	if len(raw) == 0 || len(raw) > MaxImport {
		return nil, nil, ErrInvalid
	}
	seen := map[string]bool{}
	add := func(line int, value, at, name string) {
		value = strings.TrimSpace(value)
		t, err := Normalize(value)
		if err != nil || t.Kind == KindSHA256 {
			issues = append(issues, Issue{line, "invalid_url"})
			return
		}
		x := FeedItem{Kind: t.Kind, Value: t.Value, Name: name}
		if at = strings.TrimSpace(at); at != "" {
			when, err := time.Parse(time.RFC3339, at)
			if err != nil {
				when, err = time.Parse(time.DateOnly, at)
			}
			if err != nil || when.After(time.Now().Add(5*time.Minute)) {
				issues = append(issues, Issue{line, "invalid_time"})
				return
			}
			when = when.UTC()
			x.Seen = &when
		}
		x, ok := x.normal(FeedOpenDir)
		if !ok {
			issues = append(issues, Issue{line, "invalid_url"})
			return
		}
		if !seen[x.ID] && len(items) < maxRecords {
			seen[x.ID] = true
			items = append(items, x)
		}
	}
	object := func(line int, m record) {
		add(line, field(m, "url", "host", "ip"), field(m, "seen", "observed_at", "date"), field(m, "name", "tags"))
	}
	head, _, _ := bytes.Cut(raw, []byte("\n"))
	columns := strings.Split(strings.ToLower(strings.TrimSpace(string(head))), ",")
	for i := range columns {
		columns[i] = strings.Trim(strings.TrimSpace(columns[i]), `"`)
	}
	switch {
	case raw[0] == '[':
		v, err := decodeJSON(raw)
		if err != nil {
			return nil, nil, err
		}
		for i, m := range objects(v) {
			object(i+1, m)
		}
	case raw[0] == '{':
		for i, line := range bytes.Split(raw, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			v, err := decodeJSON(line)
			if m, ok := v.(record); ok && err == nil {
				object(i+1, m)
			} else {
				issues = append(issues, Issue{i + 1, "invalid_json"})
			}
		}
	case slices.Contains(columns, "url"):
		r := csv.NewReader(bytes.NewReader(raw))
		r.FieldsPerRecord, r.LazyQuotes = -1, true
		rows, err := r.ReadAll()
		if err != nil {
			return nil, nil, ErrInvalid
		}
		for i, row := range rows[1:] {
			m := record{}
			for j, v := range row[:min(len(row), len(columns))] {
				m[columns[j]] = v
			}
			object(i+2, m)
		}
	default:
		for i, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				add(i+1, line, "", "")
			}
		}
	}
	if len(items) == 0 {
		return nil, issues, ErrInvalid
	}
	return items, issues, nil
}

// SaveOpenDir adds an imported list to the earlier ones.
func (s Store) SaveOpenDir(ctx context.Context, items []FeedItem, now time.Time) error {
	return s.SaveFeed(ctx, Feed{Key: FeedOpenDir, Every: feedKeep}, items, "", "", now)
}
