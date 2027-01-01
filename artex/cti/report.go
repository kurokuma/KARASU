package cti

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the container image has no zone files
)

type ReportOptions struct {
	Lang   string // ja | en
	Zone   *time.Location
	Shared bool // hide every indicator and free text
}

var reportText = map[string][2]string{
	"title": {"調査報告", "Investigation report"}, "conclusion": {"結論", "Conclusion"}, "facts": {"観測事実", "Observed facts"},
	"ideas": {"仮説と反証", "Hypotheses and counterevidence"}, "japan": {"日本への影響", "Impact on Japan"}, "open": {"未確認事項", "Unresolved"},
	"evidence": {"証拠一覧", "Evidence"}, "stop": {"終了理由", "Stop reason"},
	"unwritten":        {"結論は未作成。観測結果のみを示す。悪性の有無、公開開始日、閉鎖は判断していない。", "No conclusion was written. Only observations are listed. Maliciousness, opening date and closure are not judged."},
	"old_round":        {"この結論は以前の調査回のもの。最新の証拠は反映していない。", "This conclusion is from an earlier round and does not cover the latest evidence."},
	"none":             {"なし", "None"},
	"japan_none":       {"判断できる証拠なし", "No evidence to judge"},
	"missing_evidence": {"証拠を確認できないため裏付け済みとして扱わない", "Evidence cannot be verified; not treated as supported"},
	"support":          {"支持", "Support"}, "against": {"反証", "Against"}, "alternative": {"別の説明", "Alternative"}, "confidence": {"判断の確からしさ", "Confidence"},
	"rationale": {"理由", "Rationale"}, "author": {"記録者", "Recorded by"}, "calls": {"外部照会", "External lookups"}, "tokens": {"トークン", "Tokens"},
	"machine": {"結論と仮説はモデルが作成した案を含む。採用前に原本を確認すること。", "The conclusion and hypotheses include model drafts. Check the originals before use."},
	"more":    {"ほか%d件（JSON出力に全件あり）", "%d more (the JSON export has all)"},

	"agent": {"分析Agent", "Analysis agent"}, "verifier": {"検証Agent", "Verification agent"},
	"low": {"低", "Low"}, "medium": {"中", "Medium"}, "high": {"高", "High"},
	"pending": {"未検証", "Unverified"}, "supported": {"支持", "Supported"}, "refuted": {"反証", "Refuted"}, "held": {"保留", "On hold"},
	"success": {"成功", "Success"}, "partial": {"部分取得", "Partial"}, "failed": {"失敗", "Failed"},
	"unmeasured": {"未測定", "Not measured"}, "no_response": {"今回は応答なし", "No response this time"}, "time_unknown": {"観測時刻不明", "Unknown time"},
	"incomplete": {"外部照合が一部未完了", "External comparison incomplete"}, "measurement_only": {"実測のみ", "Measurement only"},
	"changed": {"属性差分", "Attribute difference"}, "match": {"一致", "Match"}, "outside": {"時刻差あり", "Outside time window"},

	Measurement: {"許可済み実測", "Approved measurement"}, SourceStatic: {"検体の静的解析", "Static sample analysis"}, SourceGhidra: {"Ghidra解析", "Ghidra analysis"}, SourceYARA: {"YARA照合", "YARA matching"}, SourceCapa: {"capaの機能判定", "capa capabilities"}, SourceSandbox: {"サンドボックスの報告書", "Sandbox report"}, SourceDownload: {"検体の取得", "Sample download"}, SourceFeeds: {"手元のフィードとの照合", "Local feed comparison"}, SourceAssets: {"登録済み資産との照合", "Registered asset comparison"},
	"leads": {"追跡調査", "Follow-up questions"}, LeadAnswered: {"回答あり", "Answered"}, LeadUnanswered: {"判明せず", "Not found out"},
	LeadRejected: {"却下", "Rejected"}, "asked_by_person": {"人が追加", "asked by a person"}, "came_from": {"元の確認事項", "Came from"},
	"attack": {"ATT&CK対応", "ATT&CK mapping"}, "attack_note": {"仮説に付けた技術。状態が「支持」でないものは確認済みではない。", "Techniques attached to hypotheses. Anything not marked as supported is unconfirmed."},
	"unsupported_format": {"対応していない形式", "Unsupported format"}, "unsupported_archive": {"対応していない形式", "Unsupported format"},
	"invalid_header": {"ファイルの構造を読めない", "The file structure cannot be read"}, "section_bounds": {"ファイルの構造を読めない", "The file structure cannot be read"}, "parser_error": {"ファイルの構造を読めない", "The file structure cannot be read"}, "invalid_archive": {"ファイルの構造を読めない", "The file structure cannot be read"}, "invalid_manifest": {"ファイルの構造を読めない", "The file structure cannot be read"}, "invalid_length": {"ファイルの構造を読めない", "The file structure cannot be read"}, "truncated": {"ファイルの構造を読めない", "The file structure cannot be read"},
	"yara_rule_error": {"一部のYARAルールで照合に失敗", "Some YARA rules failed"}, "yara_incomplete": {"YARA照合が一部未完了", "YARA matching is incomplete"},

	"resolved": {"予定した処理を完了", "All planned steps finished"}, "sources_incomplete": {"必須の情報源に失敗または未実施あり", "A required source failed or was not queried"},
	"time_budget": {"時間の上限に到達", "Time budget exhausted"}, "call_budget": {"照会回数の上限に到達", "Lookup budget exhausted"},
	"agent_failed": {"分析Agentが完了しなかった", "The analysis agent did not finish"}, "agent_skipped": {"LLMが未設定のため規則による処理のみ実施", "No LLM is configured; only the rule-based steps ran"},
	"sample_incomplete": {"検体解析が一部未完了", "Sample analysis is incomplete"},
	"no_conclusion":     {"分析Agentが今回の結論を保存しなかった", "The analysis agent saved no conclusion in this round"},
	"stopped":           {"操作により停止", "Stopped by the operator"}, "cancelled": {"操作により取消", "Cancelled by the operator"}, "error": {"内部エラー", "Internal error"},
	"no_record": {"該当記録なし", "No record"}, "auth": {"認証失敗", "Authentication failed"}, "forbidden": {"契約範囲外または拒否", "Outside the plan or refused"},
	"rate_limit": {"API制限", "Rate limited"}, "quota": {"無料枠の上限に到達", "Free allowance used up"}, "unavailable": {"情報源が応答不可", "Source unavailable"}, "network": {"通信失敗", "Network failure"}, "format": {"応答形式が不正", "Unexpected answer format"},
	"too_large": {"応答が大きすぎる", "Answer too large"},
}

func (o ReportOptions) t(key string) string {
	v, ok := reportText[key]
	if !ok {
		if p, known := providers[key]; known {
			return p.Name
		}
		return key
	}
	if o.Lang == "en" {
		return v[1]
	}
	return v[0]
}

var markdownEscape = strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "*", "\\*", "_", "\\_", "`", "\\`", "<", "&lt;", ">", "&gt;", "#", "\\#", "|", "\\|", "!", "\\!", "\r", " ", "\n", " ")

func plain(s string) string { return markdownEscape.Replace(Mask(s)) }

const reportLimit = 300

// CurrentFindings drops the versions that a newer one replaced.
func CurrentFindings(all []Finding) []Finding {
	old := map[string]bool{}
	for _, f := range all {
		old[f.Previous] = true
	}
	return slices.DeleteFunc(slices.Clone(all), func(f Finding) bool { return old[f.ID] })
}

type refIndex map[Ref]bool

// intactRefs are the lines whose original still matches its hash.
func intactRefs(runs []Run) refIndex {
	m := refIndex{}
	for _, r := range runs {
		if !r.Valid {
			continue
		}
		for _, o := range r.Rows {
			m[Ref{r.ID, o.Line}] = true
		}
		for _, f := range r.Facts {
			m[Ref{r.ID, f.Line}] = true
		}
	}
	return m
}

func (m refIndex) all(refs []Ref) bool {
	return !slices.ContainsFunc(refs, func(r Ref) bool { return !m[r] })
}

// Markdown writes the report. It is generated from stored records, so a claim
// without intact evidence is marked instead of being shown as supported.
func Markdown(d Detail, o ReportOptions) string {
	if o.Zone == nil {
		o.Zone = time.UTC
	}
	number := map[string]int{}
	for i, r := range d.Runs {
		number[r.ID] = i + 1
	}
	intact := intactRefs(d.Runs)
	when := func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return o.t("time_unknown")
		}
		return t.In(o.Zone).Format("2006-01-02 15:04:05 MST")
	}
	link := func(r Ref) string {
		if !intact[r] {
			return "⚠ " + o.t("missing_evidence")
		}
		return fmt.Sprintf("[E%d:%d](#e%d)", number[r.Run], r.Line, number[r.Run])
	}
	links := func(refs []Ref) string {
		out := []string{}
		for _, r := range refs {
			out = append(out, link(r))
		}
		return strings.Join(out, " ")
	}
	value := func(s string) string {
		if o.Shared {
			return "[IOC]"
		}
		return plain(s)
	}
	var b strings.Builder
	head := func(k string) { fmt.Fprintf(&b, "\n## %s\n\n", o.t(k)) }
	fmt.Fprintf(&b, "# %s\n\n", o.t("title"))
	if !o.Shared {
		fmt.Fprintf(&b, "%s — %s\n\n", plain(d.Question), plain(d.Target.Raw))
	}
	fmt.Fprintf(&b, "%s · %s\n", when(&d.Updated), o.Zone)

	head("conclusion")
	switch {
	case d.Conclusion == "" || o.Shared:
		b.WriteString(o.t("unwritten") + "\n")
	case !intact.all(d.ConcludeRefs) || len(d.ConcludeRefs) == 0:
		b.WriteString("⚠ " + o.t("missing_evidence") + "\n")
	default:
		fmt.Fprintf(&b, "%s %s\n\n%s\n", plain(d.Conclusion), links(d.ConcludeRefs), o.t("machine"))
		if d.ConcludedRound != d.Round {
			b.WriteString("\n⚠ " + o.t("old_round") + "\n")
		}
	}

	head("facts")
	n := 0
	item := func(format string, args ...any) {
		if n++; n <= reportLimit {
			fmt.Fprintf(&b, "- "+format+"\n", args...)
		}
	}
	for _, x := range d.Diffs {
		hits := []string{}
		for _, h := range x.Hits {
			hits = append(hits, fmt.Sprintf("%s %s %s", o.t(h.Source), when(h.Observed), link(Ref{h.Run, h.Line})))
		}
		item("%s %s/%d — %s: %s", value(x.IP), transportName(x.Transport), x.Port, o.t(x.State), strings.Join(hits, " / "))
	}
	for _, r := range latestRuns(d.Runs) {
		if !r.Valid {
			continue
		}
		for _, f := range r.Facts {
			if f.Relation == "service_ip" {
				continue
			}
			detail := ""
			if f.Detail != "" && !o.Shared {
				detail = " (" + plain(f.Detail) + ")"
			}
			item("%s · %s: %s%s — %s", o.t(r.Source), plain(f.Relation), value(f.Value), detail, link(Ref{r.ID, f.Line}))
		}
	}
	if n == 0 {
		b.WriteString(o.t("none") + "\n")
	} else if n > reportLimit {
		fmt.Fprintf(&b, "\n"+o.t("more")+"\n", n-reportLimit)
	}

	current := CurrentFindings(d.Findings)
	stateOf := func(f Finding) string {
		if !intact.all(f.Support) || !intact.all(f.Against) || f.State == "supported" && len(f.Support) == 0 || f.State == "refuted" && len(f.Against) == 0 {
			return "⚠ " + o.t("missing_evidence")
		}
		return o.t(f.State)
	}
	finding := func(f Finding) {
		state := stateOf(f)
		if o.Shared {
			fmt.Fprintf(&b, "- [H] — %s · %s %s / %s %s\n", state, o.t("support"), links(f.Support), o.t("against"), links(f.Against))
			return
		}
		fmt.Fprintf(&b, "- %s — %s", plain(f.Statement), state)
		if f.Confidence != "" {
			fmt.Fprintf(&b, " · %s: %s", o.t("confidence"), o.t(f.Confidence))
		}
		fmt.Fprintf(&b, "\n  - %s: %s\n  - %s: %s\n", o.t("support"), or(links(f.Support), o.t("none")), o.t("against"), or(links(f.Against), o.t("none")))
		for _, x := range [][2]string{{"rationale", f.Rationale}, {"alternative", f.Alternative}, {"author", o.t(f.Author)}} {
			if x[1] != "" {
				fmt.Fprintf(&b, "  - %s: %s\n", o.t(x[0]), plain(x[1]))
			}
		}
	}
	for _, japan := range []bool{false, true} {
		if japan {
			head("japan")
		} else {
			head("ideas")
		}
		found := false
		for _, f := range current {
			if f.Japan == japan {
				finding(f)
				found = true
			}
		}
		if !found {
			b.WriteString(map[bool]string{false: o.t("none"), true: o.t("japan_none")}[japan] + "\n")
		}
	}

	if leads := d.LeadsOf(0); len(leads) > 0 && !o.Shared {
		head("leads")
		for i, l := range leads {
			by := ""
			if l.Author == LeadPerson {
				by = " (" + o.t("asked_by_person") + ")"
			}
			fmt.Fprintf(&b, "- Q%d: %s%s — %s\n", i+1, plain(l.Question), by, o.t(l.Status))
			from := []string{}
			for j, x := range leads {
				if slices.Contains(l.From, x.ID) {
					from = append(from, fmt.Sprintf("Q%d", j+1))
				}
			}
			if len(from) > 0 {
				fmt.Fprintf(&b, "  - %s: %s\n", o.t("came_from"), strings.Join(from, ", "))
			}
			switch {
			case l.Status == LeadRejected:
				fmt.Fprintf(&b, "  - %s: %s\n", o.t("rationale"), plain(l.Note))
			case l.Answer == "":
			case !intact.all(l.Refs):
				b.WriteString("  - ⚠ " + o.t("missing_evidence") + "\n")
			default:
				fmt.Fprintf(&b, "  - %s %s\n", plain(l.Answer), links(l.Refs))
			}
		}
	}

	head("attack")
	mapped := false
	for _, f := range current {
		for _, id := range f.Techniques {
			t := d.Techniques[id]
			if !mapped {
				b.WriteString(o.t("attack_note") + "\n\n")
			}
			mapped = true
			fmt.Fprintf(&b, "- [%s](%s) %s (%s) — %s · %s\n", id, t.URL, plain(t.Name), strings.Join(t.Tactics, ", "), stateOf(f), links(f.Support))
		}
	}
	if !mapped {
		b.WriteString(o.t("none") + "\n")
	}

	head("open")
	open := []string{}
	for _, g := range d.Gaps {
		reason := ""
		for _, r := range d.Runs {
			if r.Source == g && r.Status != "success" {
				reason = ": " + o.t(r.Reason)
			}
		}
		open = append(open, o.t(g)+reason)
	}
	for _, x := range d.Diffs {
		if x.State == "incomplete" {
			open = append(open, value(x.IP)+" "+transportName(x.Transport)+fmt.Sprintf("/%d ", x.Port)+o.t("incomplete"))
		}
	}
	if !o.Shared {
		for _, f := range current {
			if s := strings.TrimSpace(f.Open); s != "" {
				open = append(open, plain(s))
			}
		}
	}
	for _, s := range open {
		b.WriteString("- " + s + "\n")
	}
	if len(open) == 0 {
		b.WriteString(o.t("none") + "\n")
	}

	head("evidence")
	for i, r := range d.Runs {
		mark := ""
		if !r.Valid {
			mark = " ⚠ " + o.t("missing_evidence")
		}
		query := ""
		if !o.Shared {
			query = " · " + plain(strings.TrimSpace(r.Query+" "+r.Name))
		}
		reason := ""
		if r.Reason != "" {
			reason = "（" + o.t(r.Reason) + "）"
		}
		fmt.Fprintf(&b, "- <a id=\"e%d\"></a>E%d · %s%s · %s%s · %s · SHA-256 `%s`%s\n", i+1, i+1, o.t(r.Source), query, o.t(r.Status), reason, when(&r.Collected), r.Hash, mark)
	}
	if len(d.Runs) == 0 {
		b.WriteString(o.t("none") + "\n")
	}

	head("stop")
	fmt.Fprintf(&b, "%s · %s %d/%d · %s %d\n", or(o.t(d.Reason), d.Status), o.t("calls"), d.Calls, d.Budget.Calls, o.t("tokens"), d.Tokens)
	return b.String()
}

func or(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// safeCell stops a spreadsheet from running a value as a formula. The JSON
// export keeps the exact value.
func safeCell(s string) string {
	t := strings.TrimLeft(s, " \t\r\n\uFEFF")
	if t != s && strings.ContainsAny(s[:len(s)-len(t)], "\t\r\n") || strings.ContainsRune("=+-@＝＋－＠", firstRune(t)) && t != "" {
		return "'" + s
	}
	return s
}

func firstRune(s string) rune {
	for _, r := range s {
		return r
	}
	return 0
}

// CSV lists the indicators with their first source reference.
func CSV(d Detail) []byte {
	var b bytes.Buffer
	b.WriteString("\uFEFF")
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	_ = w.Write([]string{"kind", "value", "relation", "source", "observed_at", "evidence", "line"})
	_ = w.Write([]string{d.Target.Kind, safeCell(d.Target.Value), "target", "", "", "", ""})
	seen := map[[2]string]bool{{d.Target.Kind, d.Target.Value}: true}
	for _, r := range d.Runs {
		for _, f := range r.Facts {
			k := [2]string{f.Kind, f.Value}
			if f.Kind == "attribute" || seen[k] {
				continue
			}
			seen[k] = true
			at := ""
			if f.Observed != nil {
				at = f.Observed.Format(time.RFC3339)
			}
			_ = w.Write([]string{f.Kind, safeCell(f.Value), safeCell(f.Relation), r.Source, at, r.ID, fmt.Sprint(f.Line)})
		}
	}
	w.Flush()
	return b.Bytes()
}

func transportName(s string) string {
	if s == "" {
		return "?"
	}
	return strings.ToUpper(s)
}
