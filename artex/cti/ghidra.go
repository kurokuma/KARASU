package cti

import (
	"encoding/json"
	"fmt"
	"time"
)

// GhidraRun records what the Ghidra sidecar found in a sample. The function
// ranking is a reading order, not a verdict.
func GhidraRun(hash, name, job string, summary, functions json.RawMessage) (Run, []byte, error) {
	raw, err := json.Marshal(map[string]any{"job_id": job, "summary": summary, "functions": functions})
	r := Run{ID: NewID(), Source: SourceGhidra, Query: hash, Name: name, Hash: Hash(raw), Status: "success", Private: true, Valid: true, Collected: time.Now().UTC()}
	if err != nil {
		return r, nil, err
	}
	if v, err := decodeJSON(summary); err == nil {
		m, _ := v.(record)
		for k, x := range m {
			if s := text(x); s != "" {
				r.fact(0, "attribute", s, "ghidra_"+k, nil, hash)
			}
		}
	}
	if v, err := decodeJSON(functions); err == nil {
		list, ok := v.([]any)
		for _, key := range []string{"functions", "items", "results", "data"} {
			if !ok {
				list, ok = dig(v, key).([]any)
			}
		}
		for i, m := range objects(list) {
			address := field(m, "address", "entry", "entry_point", "addr")
			r.fact(i+1, "attribute", field(m, "name", "function"), "ghidra_function", nil, fmt.Sprintf("address=%s score=%s band=%s", address, field(m, "score"), field(m, "band")))
		}
	}
	return r, raw, nil
}
