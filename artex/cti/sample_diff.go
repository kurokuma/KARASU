package cti

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"
)

// SampleDiff compares two inspected files. It uses the stored reports only.
type SampleDiff struct {
	A SampleSide `json:"a"`
	B SampleSide `json:"b"`
	// Status is "unknown" when one of the files could not be read completely.
	// What is missing then says nothing, so no structure is compared.
	Status   string         `json:"status"` // ok | unknown
	Reasons  []string       `json:"reasons,omitempty"`
	Distance *int           `json:"distance,omitempty"` // TLSH
	Same     map[string]int `json:"same"`               // equal entries per group
	Changes  []SampleChange `json:"changes"`
	Skipped  []string       `json:"skipped,omitempty"` // groups that only one side has
	Cut      []string       `json:"cut,omitempty"`     // groups whose lists were shortened when they were made
}

type SampleSide struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Format string `json:"format"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type SampleChange struct {
	Group string `json:"group"` // property | metadata | section | import | config | feature | string | capability | yara
	Name  string `json:"name"`
	State string `json:"state"` // added | removed | changed
	A     string `json:"a,omitempty"`
	B     string `json:"b,omitempty"`
}

// sampleFile is what is stored about one file.
type sampleFile struct {
	report SampleReport
	runs   map[string]Run // newest usable run of the other analyzers, by source
}

func compareSamples(a, b sampleFile) SampleDiff {
	side := func(r SampleReport) SampleSide {
		return SampleSide{r.SHA256, r.Name, r.Size, r.Format, r.Status, r.Reason}
	}
	d := SampleDiff{A: side(a.report), B: side(b.report), Status: "ok", Same: map[string]int{}, Changes: []SampleChange{}}
	for _, r := range []SampleReport{a.report, b.report} {
		if r.Status != "ok" {
			d.Status = "unknown"
			d.Reasons = append(d.Reasons, r.Reason)
		}
	}
	if x, y := parseTLSH(a.report.TLSH), parseTLSH(b.report.TLSH); x != nil && y != nil {
		n := x.Diff(y)
		d.Distance = &n
	}
	add := func(group string, x, y map[string]string) {
		names := []string{}
		for k := range x {
			names = append(names, k)
		}
		for k := range y {
			if _, both := x[k]; !both {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		for _, k := range names {
			va, inA := x[k]
			vb, inB := y[k]
			switch {
			case inA && inB && va == vb:
				d.Same[group]++
			case inA && inB:
				d.Changes = append(d.Changes, SampleChange{group, k, "changed", va, vb})
			case inA:
				d.Changes = append(d.Changes, SampleChange{group, k, "removed", va, ""})
			default:
				d.Changes = append(d.Changes, SampleChange{group, k, "added", "", vb})
			}
		}
	}
	property := func(r SampleReport) map[string]string {
		return map[string]string{"size": fmt.Sprint(r.Size), "format": r.Format, "entropy": fmt.Sprintf("%.2f", r.Entropy)}
	}
	add("property", property(a.report), property(b.report))
	if d.Status == "ok" {
		add("metadata", metadataOf(a.report), metadataOf(b.report))
		add("section", sectionsOf(a.report), sectionsOf(b.report))
		add("import", setOf(a.report.Imports), setOf(b.report.Imports))
		add("config", configsOf(a.report), configsOf(b.report))
		add("feature", featuresOf(a.report), featuresOf(b.report))
		add("string", stringsOf(a.report), stringsOf(b.report))
		if max(len(a.report.Imports), len(b.report.Imports)) >= maxImports {
			d.Cut = append(d.Cut, "import")
		}
		s, t := a.report.Strings, b.report.Strings
		if max(len(s.URLs), len(s.IPs), len(s.Domains), len(t.URLs), len(t.IPs), len(t.Domains)) >= maxIndicators {
			d.Cut = append(d.Cut, "string")
		}
	}
	for _, g := range []struct{ group, source, relation string }{{"capability", SourceCapa, relationCapability}, {"yara", SourceYARA, "yara_match"}} {
		x, inA := a.runs[g.source]
		y, inB := b.runs[g.source]
		if !inA && !inB {
			continue
		}
		// Two YARA results only compare when the same rules were used.
		if !inA || !inB || factOf(x, relationRuleset) != factOf(y, relationRuleset) {
			d.Skipped = append(d.Skipped, g.group)
			continue
		}
		add(g.group, relationSet(x, g.relation), relationSet(y, g.relation))
	}
	return d
}

func setOf(list []string) map[string]string {
	m := map[string]string{}
	for _, v := range list {
		m[v] = ""
	}
	return m
}

func metadataOf(r SampleReport) map[string]string {
	m := map[string]string{}
	for k, v := range r.Metadata {
		if s, ok := v.(string); ok {
			m[k] = s
		} else {
			m[k] = toJSON(v)
		}
	}
	return m
}

// sectionsOf numbers repeated names, which packers like to use.
func sectionsOf(r SampleReport) map[string]string {
	m, seen := map[string]string{}, map[string]int{}
	for _, s := range r.Sections {
		seen[s.Name]++
		name := s.Name
		if n := seen[s.Name]; n > 1 {
			name = fmt.Sprintf("%s (%d)", name, n)
		}
		m[name] = fmt.Sprintf("size=%d entropy=%.2f sha256=%s", s.Size, s.Entropy, s.SHA256)
	}
	return m
}

func configsOf(r SampleReport) map[string]string {
	lists := map[string][]string{}
	for _, c := range r.Configs {
		for _, x := range c.Items {
			k := c.Family + " " + x.Key
			lists[k] = append(lists[k], x.Value)
		}
	}
	m := map[string]string{}
	for k, v := range lists {
		slices.Sort(v)
		m[k] = toJSON(v)
		if len(v) == 1 {
			m[k] = v[0]
		}
	}
	return m
}

func featuresOf(r SampleReport) map[string]string {
	m := map[string]string{}
	for _, f := range r.Features {
		m[f.Kind+":"+f.Value] = ""
	}
	return m
}

func stringsOf(r SampleReport) map[string]string {
	return setOf(slices.Concat(r.Strings.URLs, r.Strings.IPs, r.Strings.Domains))
}

func factOf(r Run, relation string) string {
	for _, f := range r.Facts {
		if f.Relation == relation {
			return f.Value
		}
	}
	return ""
}

func relationSet(r Run, relation string) map[string]string {
	m := map[string]string{}
	for _, f := range r.Facts {
		if f.Relation == relation {
			m[f.Value] = ""
		}
	}
	return m
}

// CompareSamples reads what is stored about two files, in whichever case they
// are. A file without an intact report is missing.
func (s Store) CompareSamples(ctx context.Context, a, b string) (SampleDiff, error) {
	var list [2]sampleFile
	for i, sha := range []string{a, b} {
		if !hex64.MatchString(sha) {
			return SampleDiff{}, ErrInvalid
		}
		var err error
		if list[i], err = s.inspected(ctx, sha); err != nil {
			return SampleDiff{}, err
		}
	}
	return compareSamples(list[0], list[1]), nil
}

func (s Store) inspected(ctx context.Context, sha string) (v sampleFile, err error) {
	var raw []byte
	err = s.DB.QueryRowContext(ctx, `SELECT e.raw FROM cti.runs r JOIN cti.evidence e USING(sha)
WHERE r.source=$1 AND r.query=$2 AND e.sha=encode(sha256(e.raw),'hex') ORDER BY r.created_at DESC LIMIT 1`, SourceStatic, sha).Scan(&raw)
	if err != nil {
		return v, missing(err)
	}
	if err := json.Unmarshal(raw, &v.report); err != nil {
		return v, err
	}
	runs, err := collect(ctx, s.DB, func(rows *sql.Rows, r *Run) error {
		var b []byte
		var at time.Time
		if err := rows.Scan(&b, &at); err != nil {
			return err
		}
		return json.Unmarshal(b, r)
	}, `SELECT DISTINCT ON (source) meta,created_at FROM cti.runs WHERE source IN ($1,$2) AND query=$3 AND meta->>'status'<>'failed' ORDER BY source,created_at DESC`, SourceCapa, SourceYARA, sha)
	if err != nil {
		return v, err
	}
	v.runs = map[string]Run{}
	for _, r := range runs {
		if v.runs[r.Source], err = s.fill(ctx, s.DB, r); err != nil {
			return v, err
		}
	}
	return v, nil
}
