package server

import (
	"errors"
	"fmt"
	"log"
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
	files := []cti.RuleFile{}
	for _, x := range list {
		files = append(files, cti.RuleFile{Name: x.Name, Body: string(cti.YARAFile([]cti.DraftRule{x}, ""))})
	}
	var clean cti.CleanReport
	if tried {
		var err error
		if clean, err = r.tryClean(ctx, files, ctiCleanDraft); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			log.Printf("[cti] case %s: drafts on clean files: %v", d.ID, err)
			clean = cti.CleanReport{}
		}
	}
	en := o.Lang == "en"
	say := func(ja, english string) string {
		if en {
			return english
		}
		return ja
	}
	note := say("ARTEX CTIが検体から自動で作ったルール案。", "Draft rules that ARTEX CTI made from samples.")
	if tried {
		note += "\n" + say("各ルールが元の検体に一致することは確認済み。", "Each rule was checked to match the sample it came from.")
	} else {
		note += "\n" + say("YARAを使えないため、ルールの動作は未確認。", "YARA is not available here, so the rules were never run.")
	}
	if clean.Files == 0 {
		note += "\n" + say("正常なファイルでの誤検知は確認していない。", "They were not tested on clean files.")
	} else {
		note += "\n" + fmt.Sprintf(say("正常なファイル%d件（PE %d件、ELF %d件）と照合し、一致したルールは%d件。", "Tried on %d clean files (PE %d, ELF %d); %d rule(s) matched."), clean.Files, clean.Formats["PE"], clean.Formats["ELF"], len(clean.Matches))
		note += say("解析環境にあるファイルだけの結果で、自分の環境での誤検知がないことは示さない。", " Those are the files of the analysis image; this does not rule out false positives in your environment.")
		for _, m := range clean.Matches {
			note += "\n" + fmt.Sprintf(say("誤検知: %s が %d件に一致（例: %s）", "False positive: %s matched %d file(s), e.g. %s"), m.Rule, m.Count, m.Examples[0])
		}
	}
	if exact > 0 {
		note += "\n" + fmt.Sprintf(say("%d件は特徴が足りず、同じファイルだけに一致する。", "%d rule(s) only match the very same file: the sample has too few features."), exact)
	}
	if left > 0 {
		note += "\n" + fmt.Sprintf(say("検体が多いため%d件を省いた。", "%d sample(s) were left out because of their number."), left)
	}
	return cti.YARAFile(list, note), nil
}
