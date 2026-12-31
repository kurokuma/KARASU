package cti

import (
	"slices"
	"strings"

	"github.com/Autumn-27/artex/knowledge"
)

// Technique is one MITRE ATT&CK Enterprise entry from ARTEX's own data.
type Technique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactics     []string `json:"tactics"`
	URL         string   `json:"url"`
	Description string   `json:"description,omitempty"`
}

func technique(e knowledge.Entry) Technique {
	return Technique{ID: e.ID, Name: e.Name, Tactics: e.Category, URL: "https://attack.mitre.org/techniques/" + strings.ReplaceAll(e.ID, ".", "/") + "/"}
}

// SearchTechniques finds techniques by ID or English words.
func SearchTechniques(query string, limit int) ([]Technique, error) {
	p, err := knowledge.Default()
	if err != nil {
		return nil, err
	}
	out := []Technique{}
	if query = strings.TrimSpace(query); query == "" || len(query) > 200 {
		return out, nil
	}
	list, _, err := p.Search("attack", query, limit)
	for _, e := range list {
		t := technique(e)
		if d := []rune(e.Description); len(d) > 300 {
			t.Description = string(d[:300]) + "…"
		} else {
			t.Description = e.Description
		}
		out = append(out, t)
	}
	return out, err
}

func FindTechnique(id string) (Technique, bool) {
	p, err := knowledge.Default()
	if err != nil {
		return Technique{}, false
	}
	list, _, err := p.Search("attack", id, 1)
	if err != nil || len(list) != 1 || !strings.EqualFold(list[0].ID, strings.TrimSpace(id)) {
		return Technique{}, false
	}
	return technique(list[0]), true
}

// checkTechniques accepts only IDs that exist, and only on a finding that
// quotes the evidence for them.
func checkTechniques(ids []string, support []Ref) ([]string, error) {
	out := []string{}
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			continue
		}
		t, ok := FindTechnique(id)
		if !ok {
			return nil, ErrInvalid
		}
		out = append(out, t.ID)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > 20 || len(out) > 0 && len(support) == 0 {
		return nil, ErrInvalid
	}
	return out, nil
}
