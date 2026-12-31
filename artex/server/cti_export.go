package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/Autumn-27/artex/cti"
)

const ctiDraftSamples = 10 // each needs its own pass of YARA

// exportFor writes the formats that other tools read.
func (r *ctiRunner) exportFor(w http.ResponseWriter, req *http.Request, d cti.Detail, format string) error {
	q := req.URL.Query()
	o := cti.ExportOptions{Lang: q.Get("lang"), Private: q.Get("private") == "1", TLP: q.Get("tlp")}
	var b []byte
	var err error
	kind, name := "", ""
	switch format {
	case "stix":
		kind, name = "application/stix+json;version=2.1", "stix-"+d.ID+".json"
		b, err = cti.STIX(d, o)
	case "sigma":
		kind, name = "application/yaml; charset=utf-8", "sigma-"+d.ID+".yml"
		b, err = cti.Sigma(d, o)
	case "yara":
		kind, name = "text/plain; charset=utf-8", "draft-"+d.ID+".yar"
		b, err = r.draftYARA(req, d, o)
	default:
		return cti.ErrInvalid
	}
	if err != nil {
		return err
	}
	return ctiDownload(w, kind, name, b)
}

// draftYARA makes a rule per sample and tries each on the file it came from. A
// rule that does not find its own sample is an error, not a draft.
func (r *ctiRunner) draftYARA(req *http.Request, d cti.Detail, o cti.ExportOptions) ([]byte, error) {
	if !o.Private || len(d.Samples) == 0 { // everything in such a rule comes from the sample
		return nil, cti.ErrNothing
	}
	ctx := req.Context()
	list, seen := []cti.DraftRule{}, []string{}
	tried := r.yaraReady(ctx)
	exact, left := 0, 0
	for _, x := range d.Samples {
		if slices.Contains(seen, x.Hash) {
			continue
		}
		seen = append(seen, x.Hash)
		if len(list) >= ctiDraftSamples {
			left++
			continue
		}
		raw, err := r.store.SampleBytes(ctx, x.Hash)
		if err != nil {
			return nil, err
		}
		rule, err := r.draft(ctx, d.ID, raw, cti.ImphashOf(d.Runs, x.Hash))
		if err != nil {
			return nil, err
		}
		if rule.Exact {
			exact++
		}
		list = append(list, rule)
		if !tried {
			continue
		}
		rep, err := r.matchYARA(ctx, []cti.RuleFile{{Name: "draft", Body: string(cti.YARAFile([]cti.DraftRule{rule}, ""))}}, raw)
		if errors.Is(err, errCTINoYARA) {
			tried = false
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(rep.Matches) != 1 || rep.Matches[0].Rule != rule.Name {
			return nil, fmt.Errorf("draft rule %s does not match its sample: %+v", rule.Name, rep.Files)
		}
	}
	en := o.Lang == "en"
	say := func(ja, english string) string {
		if en {
			return english
		}
		return ja
	}
	note := say("ARTEX CTIが検体から自動で作ったルール案。正常なファイルでの誤検知は確認していない。", "Draft rules that ARTEX CTI made from samples. They were not tested on clean files.")
	if tried {
		note += "\n" + say("各ルールが元の検体に一致することは確認済み。", "Each rule was checked to match the sample it came from.")
	} else {
		note += "\n" + say("YARAを使えないため、ルールの動作は未確認。", "YARA is not available here, so the rules were never run.")
	}
	if exact > 0 {
		note += "\n" + fmt.Sprintf(say("%d件は特徴が足りず、同じファイルだけに一致する。", "%d rule(s) only match the very same file: the sample has too few features."), exact)
	}
	if left > 0 {
		note += "\n" + fmt.Sprintf(say("検体が多いため%d件を省いた。", "%d sample(s) were left out because of their number."), left)
	}
	return cti.YARAFile(list, note), nil
}
