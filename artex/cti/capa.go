package cti

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

const relationCapability = "capa_capability"

// CapaReport is the part of capa's answer that is kept. The full answer repeats
// the text of every rule.
type CapaReport struct {
	SHA256    string     `json:"sha256"`
	Version   string     `json:"version"`
	Format    string     `json:"format"`
	Arch      string     `json:"arch"`
	OS        string     `json:"os"`
	Functions int        `json:"functions"`
	Rules     []CapaRule `json:"rules"`
}

type CapaRule struct {
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	ATTACK    []string `json:"attack,omitempty"`
	MBC       []string `json:"mbc,omitempty"`
	Count     int      `json:"count"`
	Addresses []string `json:"addresses,omitempty"`
}

// ParseCapa reads the JSON that "capa -j" prints about the file with this hash.
func ParseCapa(raw []byte, sha string) (CapaReport, error) {
	type tag struct {
		ID, Objective, Behavior, Method string
	}
	var in struct {
		Meta struct {
			Version  string
			Sample   struct{ SHA256 string }
			Analysis struct {
				Format, Arch, OS string
				Counts           struct{ Functions []json.RawMessage } `json:"feature_counts"`
			}
		}
		Rules map[string]struct {
			Meta struct {
				Name, Namespace string
				ATTACK, MBC     []tag
				Lib             bool
				Subscope        bool `json:"is_subscope_rule"`
			}
			Matches [][]json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return CapaReport{}, fmt.Errorf("capa: unreadable answer: %w", err)
	}
	a := in.Meta.Analysis
	out := CapaReport{SHA256: in.Meta.Sample.SHA256, Version: in.Meta.Version, Format: a.Format, Arch: a.Arch, OS: a.OS, Functions: len(a.Counts.Functions), Rules: []CapaRule{}}
	if out.SHA256 != sha || out.Version == "" || in.Rules == nil {
		return CapaReport{}, fmt.Errorf("capa: answer for another file")
	}
	for _, x := range in.Rules {
		// Internal rules are notes about capa itself, such as "packed file".
		if x.Meta.Lib || x.Meta.Subscope || strings.HasPrefix(x.Meta.Namespace, "internal/") {
			continue
		}
		r := CapaRule{Name: x.Meta.Name, Namespace: x.Meta.Namespace, Count: len(x.Matches)}
		for _, t := range x.Meta.ATTACK {
			r.ATTACK = append(r.ATTACK, t.ID)
		}
		for _, t := range x.Meta.MBC {
			r.MBC = append(r.MBC, strings.TrimSpace(t.Objective+"::"+t.Behavior+" ["+t.ID+"]"))
		}
		for _, m := range x.Matches[:min(len(x.Matches), 10)] {
			var at struct{ Value json.Number }
			if len(m) > 0 && json.Unmarshal(m[0], &at) == nil {
				if n, err := at.Value.Int64(); err == nil {
					r.Addresses = append(r.Addresses, fmt.Sprintf("0x%x", n))
				}
			}
		}
		out.Rules = append(out.Rules, r)
	}
	slices.SortFunc(out.Rules, func(a, b CapaRule) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// CapaRun turns the report into evidence. A capability is what the code could
// do, found without running it.
func CapaRun(rep CapaReport, name string) (Run, []byte) {
	raw, _ := json.Marshal(rep)
	r := Run{ID: NewID(), Source: SourceCapa, Query: rep.SHA256, Name: name, Hash: Hash(raw), Status: "success", Private: true, Valid: true, Collected: time.Now().UTC()}
	r.fact(1, "attribute", "capa "+rep.Version, "capa_version", nil, fmt.Sprintf("format=%s arch=%s os=%s functions=%d", rep.Format, rep.Arch, rep.OS, rep.Functions))
	line, by := 1, map[string][]string{}
	for _, x := range rep.Rules {
		line++
		detail := []string{x.Namespace, fmt.Sprintf("%d", x.Count)}
		detail = append(detail, x.Addresses...)
		detail = append(detail, x.MBC...)
		r.fact(line, "attribute", x.Name, relationCapability, nil, strings.Join(detail, " · "))
		for _, id := range x.ATTACK {
			if t, ok := FindTechnique(id); ok {
				by[t.ID] = append(by[t.ID], x.Name)
			}
		}
	}
	ids := make([]string, 0, len(by))
	for id := range by {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		line++
		t, _ := FindTechnique(id)
		r.fact(line, "attribute", id, "capa_attack", nil, t.Name+" · capaのルールの作者が付けた分類。コードにあるだけで、実行は確かめていない。ルール: "+strings.Join(by[id], ", "))
	}
	return r, raw
}

// FormatOf is the format that the static reader found for a file.
func FormatOf(runs []Run, sample string) string {
	for _, r := range runs {
		if r.Source == SourceStatic && r.Query == sample {
			return factOf(r, "sample_format")
		}
	}
	return ""
}

// CapaDone reports whether this case has an intact result for the file.
func CapaDone(runs []Run, sample string) bool {
	return slices.ContainsFunc(runs, func(r Run) bool { return r.Source == SourceCapa && r.Query == sample && r.Valid })
}
