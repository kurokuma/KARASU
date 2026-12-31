package cti

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/glaslos/tlsh"
)

const (
	KindTLSH    = "tlsh"
	KindImphash = "imphash"
	KindConfig  = "config"
)

// NearTLSH is the largest TLSH distance that is proposed as "similar". It is a
// reading order for a person, not a verdict.
const NearTLSH = 50

// tlshOf returns the digest in the form other tools print, or "" when the data
// is too short or too uniform for one.
func tlshOf(b []byte) string {
	if len(b) < 50 {
		return ""
	}
	h, err := tlsh.HashBytes(b)
	if err != nil {
		return ""
	}
	// The reference implementation refuses data that leaves half of the 128
	// buckets empty; this library does not. Those buckets are the zero codes.
	empty := 0
	for _, c := range h.Binary()[3:] {
		for range 4 {
			if c&3 == 0 {
				empty++
			}
			c >>= 2
		}
	}
	if empty >= 64 {
		return ""
	}
	return "T1" + strings.ToUpper(h.String())
}

func parseTLSH(s string) *tlsh.TLSH {
	s = strings.TrimPrefix(strings.ToUpper(s), "T1")
	if len(s) != 70 {
		return nil
	}
	h, err := tlsh.ParseStringToTlsh(s)
	if err != nil {
		return nil
	}
	return h
}

// dotnetImphash is shared by nearly every .NET program: it only imports
// _CorExeMain, so it relates nothing.
const dotnetImphash = "f34d5f2d4577ed6d9ceec516c1f5a744"

// similarity records a fuzzy or import hash so that it can match other cases,
// and as a plain attribute when it cannot tell files apart.
func (r *Run) similarity(line int, kind, value, relation, detail string) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch kind {
	case KindTLSH:
		h := parseTLSH(value)
		if h == nil {
			return
		}
		value = "T1" + strings.ToUpper(h.String())
	case KindImphash:
		if len(value) != 32 {
			return
		}
		if value == dotnetImphash {
			kind, detail = "attribute", detail+" (.NET共通の値)"
		}
	}
	r.fact(line, kind, value, relation, nil, detail)
}

// Pair is two files of one case that look alike.
type Pair struct {
	A        string `json:"a"`
	B        string `json:"b"`
	Distance int    `json:"distance"`
}

// similarFiles compares the files of one case with each other.
func similarFiles(runs []Run) []Pair {
	type file struct {
		name string
		h    *tlsh.TLSH
	}
	files, seen := []file{}, map[string]bool{}
	for _, r := range runs {
		for _, f := range r.Facts {
			if f.Kind != KindTLSH || !r.Valid || seen[r.Query] || len(files) == 500 {
				continue
			}
			if h := parseTLSH(f.Value); h != nil {
				seen[r.Query] = true
				files = append(files, file{r.Query, h})
			}
		}
	}
	out := []Pair{}
	for i, a := range files {
		for _, b := range files[i+1:] {
			if d := a.h.Diff(b.h); d <= NearTLSH {
				out = append(out, Pair{a.name, b.name, d})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Pair) int { return a.Distance - b.Distance })
	return out[:min(len(out), 200)]
}

const relatedLimit = 50

// near adds the cases that hold a file close to one of this case. Equal digests
// are already among links.
func (s Store) near(ctx context.Context, caseID string, links []Link) ([]Link, error) {
	type row struct {
		id, value   string
		first, last *time.Time
	}
	scan := func(rows *sql.Rows, v *row) error { return rows.Scan(&v.id, &v.value, &v.first, &v.last) }
	mine, err := collect(ctx, s.DB, scan, `SELECT DISTINCT r.case_id::text,x.value,NULL::timestamptz,NULL::timestamptz
FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id WHERE x.kind=$2 AND r.case_id=$1 LIMIT 500`, caseID, KindTLSH)
	if err != nil || len(mine) == 0 {
		return links, err
	}
	others, err := collect(ctx, s.DB, scan, `SELECT r.case_id::text,x.value,min(r.created_at),max(r.created_at)
FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id WHERE x.kind=$2 AND r.case_id<>$1 GROUP BY 1,2 ORDER BY 4 DESC LIMIT 20000`, caseID, KindTLSH)
	if err != nil {
		return links, err
	}
	digests := []*tlsh.TLSH{}
	for _, m := range mine {
		if h := parseTLSH(m.value); h != nil {
			digests = append(digests, h)
		}
	}
	found := map[string][]Feature{}
	for _, o := range others {
		h := parseTLSH(o.value)
		if h == nil {
			continue
		}
		best := NearTLSH + 1
		for _, m := range digests {
			best = min(best, m.Diff(h))
		}
		if best > 0 && best <= NearTLSH {
			found[o.id] = append(found[o.id], Feature{Kind: KindTLSH, Value: o.value, Cases: 2, Distance: best, First: o.first, Last: o.last})
		}
	}
	for id := range found {
		slices.SortFunc(found[id], func(a, b Feature) int { return a.Distance - b.Distance })
		found[id] = found[id][:min(len(found[id]), 20)]
	}
	for i := range links {
		links[i].Shared = append(links[i].Shared, found[links[i].ID]...)
		delete(found, links[i].ID)
	}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int {
		if d := found[a][0].Distance - found[b][0].Distance; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	ids = ids[:min(len(ids), max(0, relatedLimit-len(links)))]
	if len(ids) == 0 {
		return links, nil
	}
	want, _ := json.Marshal(ids)
	extra, err := collect(ctx, s.DB, body[Link], `SELECT jsonb_build_object('id',c.id,'question',c.body->>'question','target',c.value,
 'decision',coalesce((SELECT decision FROM cti.reviews v WHERE (v.case_id=$1 AND v.other_id=c.id) OR (v.case_id=c.id AND v.other_id=$1) ORDER BY created_at DESC LIMIT 1),''))
FROM jsonb_array_elements_text($2::jsonb) WITH ORDINALITY w(id,n) JOIN cti.cases c ON c.id=w.id::uuid ORDER BY w.n`, caseID, string(want))
	for _, l := range extra {
		l.Shared = found[l.ID]
		links = append(links, l)
	}
	return links, err
}
