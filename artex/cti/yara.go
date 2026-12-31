package cti

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxRuleFile  = 16 << 20
	maxRuleTotal = 64 << 20
)

// YARAScript is the program that does the matching in its own process.
//
//go:embed yara_scan.py
var YARAScript string

// RuleFile is one file of YARA rules that the operator added.
type RuleFile struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Rules   int       `json:"rules"`
	Size    int       `json:"size"`
	Enabled bool      `json:"enabled"`
	Created time.Time `json:"created"`
	Body    string    `json:"-"`
	// Clean is the last trial on clean files, nil if this version had none.
	Clean *CleanReport `json:"clean,omitempty"`
}

// CleanReport says how often rules matched files that are known to be clean.
type CleanReport struct {
	At        time.Time      `json:"at"`
	Files     int            `json:"files"`
	Bytes     int64          `json:"bytes"`
	Formats   map[string]int `json:"formats"`
	Listed    int            `json:"listed"` // files found; fewer are tried when the time is up
	Truncated bool           `json:"truncated"`
	Matches   []CleanMatch   `json:"matches"`
	Errors    []string       `json:"errors,omitempty"`
}

type CleanMatch struct {
	Rule     string   `json:"rule"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// CleanInput asks the script to try the rules on the files below dirs.
func CleanInput(rules []RuleFile, dirs []string, limit time.Duration) []byte {
	list := []map[string]string{}
	for _, r := range rules {
		list = append(list, map[string]string{"name": r.Name, "body": r.Body})
	}
	b, _ := json.Marshal(map[string]any{"clean": dirs, "seconds": limit.Seconds(), "rules": list})
	return append(b, '\n')
}

func (s Store) SetClean(ctx context.Context, v RuleFile, rep CleanReport) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE cti.yara_rules SET clean=$3::jsonb WHERE id=$1 AND sha=$2`, v.ID, v.Hash, toJSON(rep))
	return err
}

// YARAReport is what the script answers.
type YARAReport struct {
	SHA256  string `json:"sha256"`
	Ruleset string `json:"ruleset"`
	YARA    string `json:"yara"`
	Imphash string `json:"imphash,omitempty"`
	NoHash  string `json:"imphash_error,omitempty"`
	Files   []struct {
		Name  string `json:"name"`
		Rules int    `json:"rules"`
		Error string `json:"error,omitempty"`
	} `json:"files"`
	Matches   []YARAMatch `json:"matches"`
	Truncated bool        `json:"truncated"`
}

type YARAMatch struct {
	File    string         `json:"file"`
	Rule    string         `json:"rule"`
	Tags    []string       `json:"tags,omitempty"`
	Meta    map[string]any `json:"meta,omitempty"`
	Count   int            `json:"string_count"`
	Strings []struct {
		ID     string `json:"id"`
		Offset int64  `json:"offset"`
		Length int    `json:"length"`
		Data   string `json:"data"`
	} `json:"strings,omitempty"`
}

// YARAInput is the script's standard input: one line of JSON, then the file.
// A nil sample only checks that the rules compile.
func YARAInput(rules []RuleFile, sample []byte) []byte {
	type item struct {
		Name string `json:"name"`
		Body string `json:"body"`
	}
	list := []item{}
	for _, r := range rules {
		list = append(list, item{r.Name, r.Body})
	}
	b, _ := json.Marshal(map[string]any{"scan": sample != nil, "rules": list})
	return append(append(b, '\n'), sample...)
}

// Ruleset identifies the enabled rules, so that a change of them is noticed.
func Ruleset(rules []RuleFile) string {
	var b bytes.Buffer
	for _, r := range rules {
		fmt.Fprintf(&b, "%s %s\n", r.Hash, r.Name)
	}
	return Hash(b.Bytes())
}

const relationRuleset = "yara_ruleset"

// YARADone returns the earlier run that matched a sample with exactly these
// rules, so that unchanged rules are not applied again.
func YARADone(runs []Run, sample, ruleset string) (Run, bool) {
	i := slices.IndexFunc(runs, func(r Run) bool {
		return r.Source == SourceYARA && r.Query == sample && slices.ContainsFunc(r.Facts, func(f Fact) bool {
			return f.Relation == relationRuleset && f.Value == ruleset
		})
	})
	if i < 0 {
		return Run{}, false
	}
	return runs[i], true
}

var attackID = regexp.MustCompile(`\b[Tt][0-9]{4}(?:\.[0-9]{3})?\b`)

// UncheckedTechniques are the ATT&CK IDs in a text that no current finding has.
func UncheckedTechniques(text string, findings []Finding) (out []string) {
	for _, id := range attackID.FindAllString(text, -1) {
		id = strings.ToUpper(id)
		if !slices.Contains(out, id) && !slices.ContainsFunc(CurrentFindings(findings), func(f Finding) bool { return slices.Contains(f.Techniques, id) }) {
			out = append(out, id)
		}
	}
	return out
}

// YARARun turns the answer into evidence. A match says that the rule's
// condition holds; what that means is up to the rule and the reader.
func YARARun(rep YARAReport, name string) (Run, []byte) {
	raw, _ := json.Marshal(rep)
	r := Run{ID: NewID(), Source: SourceYARA, Query: rep.SHA256, Name: name, Hash: Hash(raw), Status: "success", Private: true, Valid: true, Collected: time.Now().UTC()}
	r.fact(1, "attribute", rep.Ruleset, relationRuleset, nil, "YARA "+rep.YARA)
	r.similarity(1, KindImphash, rep.Imphash, "sample_imphash", rep.SHA256)
	line := 1
	for _, f := range rep.Files {
		line++
		if f.Error != "" {
			r.Status, r.Reason = "partial", "yara_rule_error"
			r.Errors = append(r.Errors, Issue{line, "yara_rule_error"})
			r.fact(line, "attribute", f.Name, "yara_rule_error", nil, f.Error)
			continue
		}
		r.fact(line, "attribute", f.Name, "yara_rule_file", nil, fmt.Sprintf("rules=%d", f.Rules))
	}
	if rep.NoHash != "" || rep.Truncated {
		r.Status = "partial"
		if r.Reason == "" {
			r.Reason = "yara_incomplete"
		}
	}
	for _, m := range rep.Matches {
		line++
		detail := []string{m.File}
		keys := []string{}
		for k := range m.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ids := attackID.FindAllString(strings.Join(m.Tags, " "), -1)
		for _, k := range keys {
			v := fmt.Sprint(m.Meta[k])
			switch low := strings.ToLower(k); {
			case strings.Contains(low, "attack") || strings.Contains(low, "mitre") || strings.Contains(low, "technique"):
				ids = append(ids, attackID.FindAllString(v, -1)...)
			case low == "description" || low == "author" || low == "reference" || low == "license":
				detail = append(detail, k+"="+v)
			}
		}
		for _, s := range m.Strings[:min(len(m.Strings), 5)] {
			detail = append(detail, fmt.Sprintf("%s@0x%x", s.ID, s.Offset))
		}
		r.fact(line, "attribute", m.Rule, "yara_match", nil, strings.Join(detail, " · "))
		seen := map[string]bool{}
		for _, id := range ids {
			if t, ok := FindTechnique(id); ok && !seen[t.ID] {
				seen[t.ID] = true
				r.fact(line, "attribute", t.ID, "yara_attack", nil, t.Name+" · ルールの作者が付けた分類。ルール名: "+m.Rule)
			}
		}
	}
	return r, raw
}

func scanRule(rows *sql.Rows, v *RuleFile) error {
	var b []byte
	if err := rows.Scan(&v.ID, &v.Name, &v.Hash, &v.Rules, &v.Size, &v.Enabled, &v.Created, &v.Body, &b); err != nil || b == nil {
		return err
	}
	return json.Unmarshal(b, &v.Clean)
}

// RuleFiles lists the rule files; the bodies only when they are needed.
func (s Store) RuleFiles(ctx context.Context) ([]RuleFile, error) {
	return collect(ctx, s.DB, scanRule, `SELECT id,name,sha,rules,octet_length(body),enabled,created_at,'',clean FROM cti.yara_rules ORDER BY name`)
}

func (s Store) EnabledRules(ctx context.Context) ([]RuleFile, error) {
	return collect(ctx, s.DB, scanRule, `SELECT id,name,sha,rules,octet_length(body),enabled,created_at,body,clean FROM cti.yara_rules WHERE enabled ORDER BY name`)
}

func (s Store) RuleBody(ctx context.Context, id string) (v RuleFile, err error) {
	if !ValidID(id) {
		return v, ErrMissing
	}
	list, err := collect(ctx, s.DB, scanRule, `SELECT id,name,sha,rules,octet_length(body),enabled,created_at,body,clean FROM cti.yara_rules WHERE id=$1`, id)
	if err == nil && len(list) == 0 {
		err = ErrMissing
	}
	if err != nil {
		return v, err
	}
	return list[0], nil
}

// NewRuleFile checks the form of a rule file. Whether it compiles is known only
// after the script has read it.
func NewRuleFile(name string, body []byte) (RuleFile, error) {
	name = strings.TrimSpace(clean(strings.ToValidUTF8(name, "?")))
	body = bytes.TrimPrefix(body, []byte("\uFEFF"))
	if name == "" || len(name) > 200 || len(body) == 0 || len(body) > MaxRuleFile || !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return RuleFile{}, ErrInvalid
	}
	return RuleFile{ID: NewID(), Name: name, Hash: Hash(body), Size: len(body), Enabled: true, Created: time.Now().UTC(), Body: string(body)}, nil
}

// SaveRuleFile stores a checked file. The same name replaces the older file.
func (s Store) SaveRuleFile(ctx context.Context, v RuleFile) (RuleFile, error) {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE cti.yara_rules IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var total int64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(octet_length(body)),0) FROM cti.yara_rules WHERE name<>$1`, v.Name).Scan(&total); err != nil {
			return err
		}
		if total+int64(v.Size) > maxRuleTotal {
			return ErrInvalid
		}
		return tx.QueryRowContext(ctx, `INSERT INTO cti.yara_rules(id,name,body,sha,rules) VALUES($1,$2,$3,$4,$5)
ON CONFLICT(name) DO UPDATE SET body=excluded.body,sha=excluded.sha,rules=excluded.rules,created_at=now(),clean=NULL RETURNING id,enabled,created_at`,
			v.ID, v.Name, v.Body, v.Hash, v.Rules).Scan(&v.ID, &v.Enabled, &v.Created)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "22021" { // text the database cannot hold
		return v, ErrInvalid
	}
	return v, err
}

func (s Store) EnableRuleFile(ctx context.Context, id string, on bool) error {
	return s.changeRule(ctx, `UPDATE cti.yara_rules SET enabled=$2 WHERE id=$1`, id, on)
}

func (s Store) DeleteRuleFile(ctx context.Context, id string) error {
	return s.changeRule(ctx, `DELETE FROM cti.yara_rules WHERE id=$1`, id)
}

func (s Store) changeRule(ctx context.Context, query, id string, args ...any) error {
	if !ValidID(id) {
		return ErrMissing
	}
	res, err := s.DB.ExecContext(ctx, query, append([]any{id}, args...)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrMissing)
	}
	return nil
}
