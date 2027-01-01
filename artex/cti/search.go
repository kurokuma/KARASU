package cti

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glaslos/tlsh"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/text/unicode/norm"
)

// ErrBroad means that a search took too long and was stopped.
var ErrBroad = errors.New("the search is too broad")

// Place is where a value was found in a case.
type Place struct {
	Case     string     `json:"-"`
	Where    string     `json:"where"` // case | finding | sample | fact | observation
	Kind     string     `json:"kind,omitempty"`
	Value    string     `json:"value"`
	Relation string     `json:"relation,omitempty"`
	Source   string     `json:"source,omitempty"`
	Run      string     `json:"run,omitempty"`
	Line     int        `json:"line,omitempty"`
	Detail   string     `json:"detail,omitempty"`
	Distance int        `json:"distance,omitempty"` // TLSH
	Seen     *time.Time `json:"seen,omitempty"`
}

type CaseHit struct {
	ID       string    `json:"id"`
	Question string    `json:"question,omitempty"`
	Target   string    `json:"target,omitempty"`
	Status   string    `json:"status,omitempty"`
	Updated  time.Time `json:"updated"`
	Places   []Place   `json:"places"`
	Total    int       `json:"total"`
}

type SearchResult struct {
	Kind  string      `json:"kind"` // how the words were read: a target kind, "cidr", "tlsh", or "text"
	Value string      `json:"value"`
	Cases []CaseHit   `json:"cases"`
	Feeds []FeedMatch `json:"feeds"`
	// More says that a limit cut the list.
	More bool `json:"more"`
}

type SearchOptions struct {
	Feeds []string
	// Agent limits the answer to what a model may read: evidence that is not
	// private, and none of the words people wrote in other cases.
	Agent bool
	// Except leaves out one case.
	Except string
}

const (
	searchRows   = 2000
	searchCases  = 100
	searchPlaces = 20
	searchFeeds  = 200
	searchTime   = "15s"
)

var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// Search looks through every stored case and the local feeds. It asks nobody.
func (s Store) Search(ctx context.Context, words string, o SearchOptions) (SearchResult, error) {
	out := SearchResult{Kind: "text", Value: strings.TrimSpace(clean(norm.NFKC.String(words))), Cases: []CaseHit{}, Feeds: []FeedMatch{}}
	if n := utf8.RuneCountInString(out.Value); n < 2 || n > 500 {
		return out, ErrInvalid
	}
	digest := parseTLSH(out.Value)
	prefix, badPrefix := netip.ParsePrefix(out.Value)
	if k := kindOf(strings.ToUpper(out.Value)); k == KindCVE {
		out.Kind, out.Value = k, strings.ToUpper(out.Value)
	} else if k := kindOf(strings.ToLower(out.Value)); k == KindCertSHA1 {
		out.Kind, out.Value = k, strings.ToLower(out.Value)
	} else if digest != nil {
		out.Kind = KindTLSH
	} else if badPrefix == nil {
		prefix = prefix.Masked()
		out.Kind, out.Value = KindNetwork, prefix.String()
	} else if t, err := Normalize(out.Value); err == nil {
		out.Kind, out.Value = t.Kind, t.Value
	}

	var places []Place
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout='`+searchTime+`'`); err != nil {
			return err
		}
		var err error
		switch out.Kind {
		case KindTLSH:
			places, err = searchTLSH(ctx, tx, digest, o)
		case KindNetwork:
			places, err = searchNetwork(ctx, tx, out.Value, o)
		default:
			places, err = searchText(ctx, tx, out.Kind, out.Value, o)
		}
		if err != nil {
			return err
		}
		out.More = len(places) >= searchRows
		if err := s.groupPlaces(ctx, tx, &out, places, o); err != nil {
			return err
		}
		return s.searchFeeds(ctx, tx, &out, o)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" && ctx.Err() == nil {
		return out, ErrBroad
	}
	return out, err
}

func scanPlace(rows *sql.Rows, p *Place) error {
	var at sql.NullTime
	if err := rows.Scan(&p.Case, &p.Where, &p.Kind, &p.Value, &p.Relation, &p.Source, &p.Run, &p.Line, &p.Detail, &at); err != nil {
		return err
	}
	if at.Valid {
		t := at.Time.UTC()
		p.Seen = &t
	}
	return nil
}

// The comparison with the feeds repeats values that other evidence has.
const (
	visibleRun = ` AND r.source NOT IN ('local_feeds','local_assets') AND (NOT $1::bool OR NOT coalesce((r.meta->>'private')::bool,false) OR EXISTS(SELECT FROM cti.cases k WHERE k.id=r.case_id AND (k.body->>'share_private')::bool)) AND r.case_id::text<>$2`
	factPlaces = `SELECT r.case_id::text,'fact',x.kind,x.value,x.relation,r.source,r.id::text,x.line,x.detail,x.observed_at
FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id WHERE true` + visibleRun
)

func searchNetwork(ctx context.Context, q querier, network string, o SearchOptions) ([]Place, error) {
	var out []Place
	for _, query := range []string{
		factPlaces + ` AND CASE WHEN x.kind='ip' THEN x.value::inet <<= $3::cidr ELSE false END ORDER BY r.created_at DESC,x.id LIMIT $4`,
		`SELECT r.case_id::text,'observation','ip',b.body->>'ip',(b.body->>'transport')||'/'||(b.body->>'port'),r.source,r.id::text,b.line,
 left(concat_ws(' / ',b.body->>'service',b.body->>'host'),600),(b.body->>'observed')::timestamptz
FROM cti.observations b JOIN cti.runs r ON r.id=b.run_id WHERE true` + visibleRun + ` AND (b.body->>'ip')::inet <<= $3::cidr ORDER BY r.created_at DESC,b.id LIMIT $4`,
		`SELECT c.id::text,'case',c.kind,c.value,'','','',0,c.body->>'question',NULL::timestamptz FROM cti.cases c
WHERE NOT $1::bool AND c.id::text<>$2 AND CASE WHEN c.kind='ip' THEN c.value::inet <<= $3::cidr ELSE false END ORDER BY c.updated_at DESC LIMIT $4`,
	} {
		found, err := collect(ctx, q, scanPlace, query, o.Agent, o.Except, network, searchRows)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func searchText(ctx context.Context, q querier, kind, value string, o SearchOptions) ([]Place, error) {
	like, exact := "%"+likeEscape.Replace(value)+"%", ""
	switch {
	case kind == KindIP && strings.Contains(value, "."): // 8.8.8.8 is not a part of 18.8.8.80
		exact = `(^|[^0-9.])` + regexp.QuoteMeta(value) + `($|[^0-9.]|\.($|[^0-9]))`
	case kind == KindIP:
		exact = `(^|[^0-9a-fA-F:])` + regexp.QuoteMeta(value) + `($|[^0-9a-fA-F:])`
	case kind == KindCVE:
		exact = regexp.QuoteMeta(value) + `($|[^0-9])`
	}
	fits := func(text string) string {
		return ` (` + text + ` ILIKE $3 AND ($4='' OR ` + text + ` ~* $4))`
	}
	facts := factPlaces + ` AND (` + fits("x.value") + ` OR ` + fits("x.detail") + `) ORDER BY x.value ILIKE $3 DESC,r.created_at DESC,x.id LIMIT $5`
	const said = `concat_ws(E'\n',b.body->>'ip',b.body->>'service',b.body->>'host',b.body->>'certificate',b.body->>'original',b.body->>'translation_ja')`
	rows := `SELECT r.case_id::text,'observation','ip',b.body->>'ip',(b.body->>'transport')||'/'||(b.body->>'port'),r.source,r.id::text,b.line,
 left(concat_ws(' / ',b.body->>'service',b.body->>'host',b.body->>'original'),600),(b.body->>'observed')::timestamptz
FROM cti.observations b JOIN cti.runs r ON r.id=b.run_id WHERE true` + visibleRun + ` AND` + fits(said) + ` ORDER BY r.created_at DESC,b.id LIMIT $5`
	list := []string{facts, rows}
	if !o.Agent {
		const none = `,'','','',0`
		list = append(list,
			`SELECT c.id::text,'case',c.kind,c.value`+none+`,concat_ws(' / ',c.body->>'question',c.body->>'conclusion'),NULL::timestamptz FROM cti.cases c
WHERE NOT $1::bool AND c.id::text<>$2 AND`+fits(`concat_ws(E'\n',c.value,c.body->'target'->>'raw',c.body->'target'->>'unicode',c.body->>'question',c.body->>'conclusion')`)+` ORDER BY c.updated_at DESC LIMIT $5`,
			`SELECT f.case_id::text,'finding',f.body->>'state',f.body->>'statement'`+none+`,coalesce(f.body->>'rationale',''),NULL::timestamptz FROM cti.findings f
WHERE NOT $1::bool AND f.case_id::text<>$2 AND NOT f.body ? 'trial' AND NOT EXISTS(SELECT FROM cti.findings n WHERE n.previous=f.id) AND`+fits(`concat_ws(E'\n',f.body->>'statement',f.body->>'rationale',f.body->>'alternative',f.body->>'open')`)+` ORDER BY f.created_at DESC LIMIT $5`,
			`SELECT p.case_id::text,'sample','sha256',p.sha`+none+`,p.name,NULL::timestamptz FROM cti.samples p
WHERE NOT $1::bool AND p.case_id::text<>$2 AND`+fits(`(p.sha||E'\n'||p.name)`)+` ORDER BY p.created_at DESC LIMIT $5`)
	}
	var out []Place
	for _, query := range list {
		found, err := collect(ctx, q, scanPlace, query, o.Agent, o.Except, like, exact, searchRows)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func searchTLSH(ctx context.Context, q querier, digest *tlsh.TLSH, o SearchOptions) ([]Place, error) {
	all, err := collect(ctx, q, scanPlace, factPlaces+` AND x.kind=$3 ORDER BY r.created_at DESC,x.id LIMIT 50000`, o.Agent, o.Except, KindTLSH)
	if err != nil {
		return nil, err
	}
	out := []Place{}
	for _, p := range all {
		if h := parseTLSH(p.Value); h != nil {
			if p.Distance = digest.Diff(h); p.Distance <= NearTLSH {
				out = append(out, p)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Place) int { return a.Distance - b.Distance })
	return out[:min(len(out), searchRows)], nil
}

// groupPlaces puts the hits under their cases. The same value from the same
// source in several rounds is one place, the newest.
func (s Store) groupPlaces(ctx context.Context, q querier, out *SearchResult, places []Place, o SearchOptions) error {
	found, order, seen := map[string]*CaseHit{}, []string{}, map[[5]string]bool{}
	for _, p := range places {
		k := [5]string{p.Case, p.Where, p.Source, p.Relation, p.Value}
		if seen[k] {
			continue
		}
		seen[k] = true
		h := found[p.Case]
		if h == nil {
			h = &CaseHit{ID: p.Case, Places: []Place{}}
			found[p.Case], order = h, append(order, p.Case)
		}
		if h.Total++; len(h.Places) < searchPlaces {
			p.Value, p.Detail = Mask(ctiShort(p.Value, 500)), Mask(ctiShort(p.Detail, 500))
			h.Places = append(h.Places, p)
		}
	}
	list, err := collect(ctx, q, func(rows *sql.Rows, h *CaseHit) error {
		return rows.Scan(&h.ID, &h.Question, &h.Target, &h.Status, &h.Updated)
	}, `SELECT id::text,body->>'question',value,status,updated_at FROM cti.cases WHERE id::text IN (SELECT jsonb_array_elements_text($1::jsonb)) ORDER BY updated_at DESC`, toJSON(order))
	if err != nil {
		return err
	}
	for _, c := range list {
		h := found[c.ID]
		if h.Updated = c.Updated.UTC(); !o.Agent {
			h.Question, h.Target, h.Status = c.Question, c.Target, c.Status
		}
		if len(out.Cases) == searchCases {
			out.More = true
			break
		}
		out.Cases = append(out.Cases, *h)
	}
	return nil
}

func (s Store) searchFeeds(ctx context.Context, q querier, out *SearchResult, o SearchOptions) error {
	if len(o.Feeds) == 0 || out.Kind == KindTLSH {
		return nil
	}
	if a, ok := ask(out.Kind, out.Value); ok {
		list, err := matchFeeds(ctx, q, o.Feeds, []probe{a})
		if err != nil {
			return err
		}
		out.Feeds = append(out.Feeds, list...)
	}
	where := ""
	switch out.Kind {
	case KindNetwork:
		where = `(i.net && $1::cidr OR CASE WHEN i.kind='ip' THEN i.value::inet <<= $1::cidr ELSE false END)`
	case "text", KindDomain: // a domain also finds the names below it
		where = `(i.value ILIKE $1 OR i.name ILIKE $1 OR i.detail ILIKE $1)`
	default:
		return nil
	}
	value := out.Value
	if out.Kind != KindNetwork {
		value = "%" + likeEscape.Replace(value) + "%"
	}
	more, err := collect(ctx, q, scanFeed, `SELECT i.feed,$3::text,$4::text,i.kind,i.value,i.name,i.detail,i.seen_at,i.first_import,i.last_import,i.last_import>=f.done_at,1
FROM cti.feed_items i JOIN cti.feeds f ON f.key=i.feed WHERE i.feed IN (SELECT jsonb_array_elements_text($2::jsonb)) AND `+where+`
ORDER BY i.last_import DESC,i.seen_at DESC NULLS LAST,i.id LIMIT $5`, value, toJSON(o.Feeds), out.Kind, out.Value, searchFeeds)
	if err != nil {
		return err
	}
	known := map[[4]string]bool{}
	key := func(m FeedMatch) [4]string { return [4]string{m.Feed, m.Kind, m.Value, m.Name} }
	for _, m := range out.Feeds {
		known[key(m)] = true
	}
	for _, m := range more {
		if !known[key(m)] {
			out.Feeds = append(out.Feeds, m)
		}
	}
	out.More = out.More || len(more) == searchFeeds
	return nil
}

// News is a value of a stored case that a feed listed later.
type News struct {
	Case     string    `json:"case"`
	Question string    `json:"question"`
	Kind     string    `json:"kind"`
	Value    string    `json:"value"`
	Feed     string    `json:"feed"`
	Name     string    `json:"name,omitempty"`
	Listed   string    `json:"listed"` // the entry; a URL on the host for a domain
	First    time.Time `json:"first"`
}

func (s Store) FeedNews(ctx context.Context, feeds []string, since time.Time) ([]News, error) {
	if len(feeds) == 0 {
		return []News{}, nil
	}
	return collect(ctx, s.DB, func(rows *sql.Rows, n *News) error {
		return rows.Scan(&n.Case, &n.Question, &n.Kind, &n.Value, &n.Feed, &n.Name, &n.Listed, &n.First)
	}, `WITH i AS MATERIALIZED (SELECT feed,kind,value,host,name,first_import FROM cti.feed_items
 WHERE first_import>=$2 AND kind<>'cidr' AND feed IN (SELECT jsonb_array_elements_text($1::jsonb))),
 k AS (SELECT kind,value,i.* FROM i UNION ALL SELECT x.kind,i.host,i.* FROM i CROSS JOIN (VALUES ('ip'),('domain')) x(kind) WHERE i.host<>''),
 w(kind,value,feed,item_kind,listed,host,name,first_import) AS (SELECT * FROM k),
 h AS (
 SELECT r.case_id,w.kind,w.value,w.feed,w.name,w.listed,w.first_import FROM w JOIN cti.facts x ON x.kind=w.kind AND md5(x.value)=md5(w.value) AND x.value=w.value
  JOIN cti.runs r ON r.id=x.run_id WHERE r.source NOT IN ('local_feeds','local_assets') AND r.created_at<w.first_import
 UNION SELECT c.id,w.kind,w.value,w.feed,w.name,w.listed,w.first_import FROM w JOIN cti.cases c ON c.kind=w.kind AND c.value=w.value WHERE c.created_at<w.first_import),
 one AS (SELECT DISTINCT ON (case_id,kind,value,feed) * FROM h ORDER BY case_id,kind,value,feed,first_import DESC,listed)
SELECT c.id::text,c.body->>'question',one.kind,one.value,one.feed,one.name,one.listed,one.first_import FROM one JOIN cti.cases c ON c.id=one.case_id
ORDER BY one.first_import DESC,c.updated_at DESC,one.value LIMIT 100`, toJSON(feeds), since)
}
