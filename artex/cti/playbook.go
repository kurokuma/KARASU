package cti

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	PlaybookDraft    = "draft"
	PlaybookReviewed = "reviewed"
	PlaybookRetired  = "retired"
	playbookMost     = 16 << 10
)

// Playbook is one version of a procedure. A draft comes from a finished case;
// a person turns it into a reviewed one, and only that can guide another case.
type Playbook struct {
	ID       string    `json:"id"`
	Previous string    `json:"previous,omitempty"`
	Case     string    `json:"case"`
	Kind     string    `json:"kind"`
	Status   string    `json:"status"`
	Title    string    `json:"title"`
	Body     string    `json:"body"`
	Author   string    `json:"author"`
	Created  time.Time `json:"created"`
}

var playbookKinds = map[string]string{KindIP: "IPアドレス", KindDomain: "ドメイン", KindURL: "URL", KindSHA256: "検体（SHA-256）"}

// DraftPlaybook writes down how a case was worked on, not what it found: no
// indicator, no conclusion and nothing from private evidence is in it.
func DraftPlaybook(d Detail) (title, text string, err error) {
	if d.Status != StatusComplete || d.ConcludedRound != d.Round || len(d.ConcludeRefs) == 0 {
		return "", "", ErrLocked
	}
	cited := map[string]int{}
	count := func(refs []Ref) {
		for _, r := range refs {
			cited[r.Run]++
		}
	}
	count(d.ConcludeRefs)
	current := CurrentFindings(d.Findings)
	states := map[string]int{}
	for _, f := range current {
		count(f.Support)
		count(f.Against)
		states[f.State]++
	}
	type step struct {
		source, kind         string
		runs, answers, cited int
		first                time.Time
	}
	steps, private := []*step{}, false
	for _, r := range d.Runs {
		if r.Round != d.Round {
			continue
		}
		s := step{source: r.Source, kind: kindOf(r.Query), first: r.Created}
		if r.Private { // only that this kind of work was done
			private = true
			if r.Imported || !strings.HasPrefix(r.Source, "sample_") {
				continue
			}
			s.kind = KindSHA256
		}
		i := slices.IndexFunc(steps, func(x *step) bool { return x.source == s.source && x.kind == s.kind })
		if i < 0 {
			steps, i = append(steps, &s), len(steps)
		}
		steps[i].runs++
		if r.Status != "failed" && r.Reason != "no_record" {
			steps[i].answers++
		}
		steps[i].cited += cited[r.ID]
	}
	slices.SortStableFunc(steps, func(a, b *step) int { return a.first.Compare(b.first) })

	name := func(source string) string {
		switch source {
		case SourceStatic:
			return "検体の静的解析"
		case SourceGhidra:
			return "Ghidraでの逆コンパイル"
		case SourceYARA:
			return "登録済みYARAルールとの照合"
		case SourceCapa:
			return "capaでの機能の判定"
		case SourceDownload:
			return "MalwareBazaarからの検体の取得"
		case SourceFeeds:
			return "取込済みの公開フィードとの照合"
		case SourceAssets:
			return "登録済み資産との照合"
		}
		return cmp.Or(Source(source).Name, source)
	}
	kind := playbookKinds[d.Target.Kind]
	var b strings.Builder
	fmt.Fprintf(&b, "## 使う場面\n\n対象が%sの案件。\n\n## 手順\n\n", kind)
	n, useless := 0, []string{}
	for _, s := range steps {
		what := name(s.source)
		if k := playbookKinds[s.kind]; k != "" && KnownSource(s.source) {
			what += "に" + k + "を照会する"
		} else {
			what += "を行う"
		}
		if s.answers == 0 {
			useless = append(useless, what)
			continue
		}
		n++
		fmt.Fprintf(&b, "%d. %s（元の案件では%d回、仮説と結論の根拠に%d箇所）\n", n, what, s.runs, s.cited)
	}
	if len(useless) > 0 {
		b.WriteString("\n元の案件で該当記録がないか失敗したもの。別の対象では役立つ場合がある。\n\n")
		for _, x := range useless {
			fmt.Fprintf(&b, "- %s\n", x)
		}
	}
	b.WriteString("\n## 確認する観点\n\n- 観測事実と推定を分け、仮説ごとに別の説明を立てる\n- IPの再割当て、共有ホスティング、同じ情報の転載を疑う\n")
	fmt.Fprintf(&b, "- 元の案件の仮説は%d件（支持%d、反証%d、保留%d、未検証%d）\n", len(current), states["supported"], states["refuted"], states["held"], states["pending"])
	techniques := []string{}
	hidden := map[string]bool{}
	for _, r := range d.Runs {
		hidden[r.ID] = r.Private
	}
	for _, f := range current {
		if f.State != "supported" || slices.ContainsFunc(append(slices.Clone(f.Support), f.Against...), func(r Ref) bool { return hidden[r.Run] }) {
			continue
		}
		for _, id := range f.Techniques {
			if t, ok := d.Techniques[id]; ok && !slices.Contains(techniques, id+" "+t.Name) {
				techniques = append(techniques, id+" "+t.Name)
			}
		}
	}
	if len(techniques) > 0 {
		fmt.Fprintf(&b, "- 支持された仮説のATT&CK: %s\n", strings.Join(techniques, "、"))
	}
	if private {
		b.WriteString("- 元の案件には非公開の証拠があり、その内容は書いていない\n")
	}
	b.WriteString("\n## 終了の目安\n\n- 新しい証拠も仮説の変化も得られなくなったら終える\n")
	fmt.Fprintf(&b, "- 元の案件の実績: 外部照会%d回、%d分\n", d.Calls, max(1, d.SpentSeconds/60))
	b.WriteString("\n## 注意（レビュー時に追記）\n\n- \n")
	return kind + "の調査手順", b.String(), nil
}

func scanPlaybook(rows *sql.Rows, p *Playbook) error {
	return rows.Scan(&p.ID, &p.Previous, &p.Case, &p.Kind, &p.Status, &p.Title, &p.Body, &p.Author, &p.Created)
}

const playbookRows = `SELECT p.id::text,coalesce(p.previous::text,''),coalesce(p.case_id::text,''),p.kind,p.status,p.title,p.body,p.author,p.created_at FROM cti.playbooks p `

// Playbooks lists the newest version of each.
func (s Store) Playbooks(ctx context.Context) ([]Playbook, error) {
	return collect(ctx, s.DB, scanPlaybook, playbookRows+`WHERE NOT EXISTS(SELECT FROM cti.playbooks n WHERE n.previous=p.id) ORDER BY p.created_at DESC LIMIT 200`)
}

func (s Store) Playbook(ctx context.Context, id string) (Playbook, error) {
	if !ValidID(id) {
		return Playbook{}, ErrMissing
	}
	list, err := collect(ctx, s.DB, scanPlaybook, playbookRows+`WHERE p.id=$1`, id)
	if err == nil && len(list) == 0 {
		err = ErrMissing
	}
	if err != nil {
		return Playbook{}, err
	}
	return list[0], nil
}

// AddPlaybook stores a draft, or a new version when Previous is set.
func (s Store) AddPlaybook(ctx context.Context, p Playbook) (Playbook, error) {
	p.Title, p.Body, p.Author = strings.TrimSpace(clean(p.Title)), strings.TrimSpace(clean(p.Body)), strings.TrimSpace(clean(p.Author))
	if p.Title == "" || len(p.Title) > 512 || p.Body == "" || len(p.Body) > playbookMost || p.Author == "" || len(p.Author) > 256 {
		return p, ErrInvalid
	}
	if p.Previous != "" {
		old, err := s.Playbook(ctx, p.Previous)
		if err != nil {
			return p, err
		}
		p.Case, p.Kind = old.Case, old.Kind
	} else if p.Status != PlaybookDraft {
		return p, ErrInvalid
	}
	p.ID, p.Created = NewID(), time.Now().UTC()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO cti.playbooks(id,previous,case_id,kind,status,title,body,author) VALUES($1,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4,$5,$6,$7,$8)`,
			p.ID, p.Previous, p.Case, p.Kind, p.Status, p.Title, p.Body, p.Author)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" { // someone else changed it first
			return ErrLocked
		}
		if errors.As(err, &pg) && pg.Code == "23514" {
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		if p.Case == "" { // the case was deleted
			return nil
		}
		return audit(ctx, tx, p.Case, "playbook", p.Status+" "+p.ID)
	})
	return p, err
}

// UsablePlaybook is a reviewed version that has not been replaced.
func (s Store) UsablePlaybook(ctx context.Context, id string) error {
	p, err := s.Playbook(ctx, id)
	if err != nil {
		return err
	}
	var newer bool
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM cti.playbooks WHERE previous=$1)`, id).Scan(&newer); err != nil {
		return err
	}
	if p.Status != PlaybookReviewed || newer {
		return ErrLocked
	}
	return nil
}
