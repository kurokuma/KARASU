package server

// Deletion and retention of cases, comparison of samples, notifications about
// changes, observation requests and the numbers for judging the module.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cti"
	"github.com/Autumn-27/artex/ghidra"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/sidequestion"
)

func (r *ctiRunner) compareSamples(w http.ResponseWriter, req *http.Request) error {
	q := req.URL.Query()
	v, err := r.store.CompareSamples(req.Context(), strings.ToLower(strings.TrimSpace(q.Get("a"))), strings.ToLower(strings.TrimSpace(q.Get("b"))))
	if err == nil {
		writeJSON(w, 200, v)
	}
	return err
}

func (r *ctiRunner) getMetrics(w http.ResponseWriter, req *http.Request) error {
	v, err := r.store.Metrics(req.Context())
	if err == nil {
		writeJSON(w, 200, v)
	}
	return err
}

// remove deletes a case, its conversations and its Ghidra projects. left names
// what is still there although the case is gone.
func (r *ctiRunner) remove(ctx context.Context, id, trigger string, ok func(cti.Case) bool) (p cti.Purged, left []string, err error) {
	r.mu.Lock()
	_, busy := r.running[id]
	r.mu.Unlock()
	if busy {
		return p, nil, cti.ErrLocked
	}
	if p, err = r.store.DeleteCase(ctx, id, trigger, ok); err != nil {
		return p, nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	left = []string{}
	for _, conv := range p.Conversations {
		r.s.cancelConversation(conv)
		r.s.cancelSideWhere(func(x sidequestion.Parent) bool { return x.ConversationID == conv })
	}
	if _, err := r.s.m.pg.DeleteConversations(p.Conversations); err != nil {
		log.Printf("[cti] case %s: delete conversations %v: %v", id, p.Conversations, err)
		left = append(left, "conversations")
	} else {
		for _, conv := range p.Conversations {
			r.s.removeConversationSpill(conv)
		}
	}
	for _, job := range p.Jobs {
		if err := ghidra.FromEnv().Delete(ctx, job); err != nil {
			log.Printf("[cti] case %s: delete ghidra job %s: %v", id, job, err)
			left = append(left, "ghidra")
		}
	}
	return p, slices.Compact(left), nil
}

func (r *ctiRunner) deleteCase(w http.ResponseWriter, req *http.Request) error {
	p, left, err := r.remove(req.Context(), req.PathValue("id"), "manual", nil)
	if err == nil {
		writeJSON(w, 200, map[string]any{"deleted": p, "left": left})
	}
	return err
}

func (r *ctiRunner) retention() int {
	v, _, err := r.s.m.pg.GetSetting(cti.SettingRetention)
	if n, e := strconv.Atoi(v); err == nil && e == nil && slices.Contains(cti.RetentionDays, n) {
		return n
	}
	return 0
}

// expire deletes the cases whose time has passed, once an hour.
func (r *ctiRunner) expire(ctx context.Context, now time.Time) {
	days := r.retention()
	if days == 0 || now.Sub(r.expired) < time.Hour {
		return
	}
	r.expired = now
	list, err := r.store.ExpiredCases(ctx, days, now)
	if err != nil {
		log.Printf("[cti] retention: %v", err)
		return
	}
	for _, c := range list {
		// Checked again under the lock: someone may have just opened it anew.
		if _, _, err := r.remove(ctx, c.ID, "retention", func(c cti.Case) bool { return c.Expired(days, now) }); err != nil && !errors.Is(err, cti.ErrLocked) {
			log.Printf("[cti] retention: case %s: %v", c.ID, err)
		}
	}
}

// getRetention tells the period and what a period would delete right now.
func (r *ctiRunner) getRetention(w http.ResponseWriter, req *http.Request) error {
	days := r.retention()
	if v := req.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n != 0 && !slices.Contains(cti.RetentionDays, n) {
			return cti.ErrInvalid
		}
		days = n
	}
	list, err := r.store.ExpiredCases(req.Context(), days, time.Now())
	if err != nil {
		return err
	}
	type item struct {
		ID       string    `json:"id"`
		Question string    `json:"question"`
		Updated  time.Time `json:"updated"`
	}
	due := []item{}
	for _, c := range list {
		due = append(due, item{c.ID, c.Question, c.Updated})
	}
	writeJSON(w, 200, map[string]any{"days": r.retention(), "choices": cti.RetentionDays, "asked": days, "due": due})
	return nil
}

func (r *ctiRunner) putRetention(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Days int `json:"days"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if in.Days != 0 && !slices.Contains(cti.RetentionDays, in.Days) {
		return cti.ErrInvalid
	}
	if err := r.s.m.pg.SetSetting(cti.SettingRetention, strconv.Itoa(in.Days)); err != nil {
		return err
	}
	return r.getRetention(w, req)
}

const settingCTINotify = "cti_notify_channel" // id of one of ARTEX's channels, "" for none

type ctiChannel struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func (r *ctiRunner) getNotify(w http.ResponseWriter, req *http.Request) error {
	list, err := r.s.m.pg.ListNotificationChannels(req.Context())
	if err != nil {
		return err
	}
	out := []ctiChannel{}
	for _, c := range list {
		if c.IsEnabled() {
			out = append(out, ctiChannel{c.ID, c.Name, c.Kind})
		}
	}
	v, _, err := r.s.m.pg.GetSetting(settingCTINotify)
	if err != nil {
		return err
	}
	id, _ := strconv.ParseInt(v, 10, 64)
	writeJSON(w, 200, map[string]any{"channel": id, "channels": out, "enabled": r.s.m.pg.GetBool(settingNotifyEnabled, true), "link": r.s.notifierBaseURL(r.s.m.pg) != ""})
	return nil
}

func (r *ctiRunner) putNotify(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Channel int64 `json:"channel"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	v := ""
	if in.Channel != 0 {
		c, err := r.s.m.pg.NotificationChannelByID(req.Context(), in.Channel)
		if err != nil || c == nil || !c.IsEnabled() {
			return cti.ErrInvalid
		}
		v = strconv.FormatInt(c.ID, 10)
	}
	if err := r.s.m.pg.SetSetting(settingCTINotify, v); err != nil {
		return err
	}
	return r.getNotify(w, req)
}

// ctiNews is the message about a round, or false when there is nothing new.
// It names the case and the sources, never a value from the evidence.
func ctiNews(c cti.Case, runs []cti.Run, base string) (notify.Message, bool) {
	name := func(s string) string {
		if p := cti.Source(s); p.Name != "" {
			return p.Name
		}
		return map[string]string{cti.SourceFeeds: "公開フィードとの照合", cti.SourceAssets: "登録済み資産との照合", cti.SourceYARA: "YARA照合", cti.SourceStatic: "検体の静的解析", cti.SourceGhidra: "Ghidra解析", cti.SourceCapa: "capa"}[s]
	}
	names := func(list []string) string {
		out := []string{}
		for _, s := range list {
			if n := name(s); n != "" {
				out = append(out, n)
			}
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), "、")
	}
	refused := []string{}
	for _, x := range runs {
		if x.Round == c.Round && x.Reason == "auth" {
			refused = append(refused, x.Source)
		}
	}
	text := []string{}
	if s := names(c.Changed); s != "" {
		text = append(text, "前回と内容が違う情報源: "+s)
	}
	if s := names(refused); s != "" {
		text = append(text, "認証に失敗した情報源（APIキーを確認）: "+s)
	}
	if len(text) == 0 {
		return notify.Message{}, false
	}
	m := notify.Message{HomeURL: base, Items: []notify.Item{{Name: "脅威インテリジェンス: " + c.Question, VulnClass: "調査案件の変化", Severity: "info", Summary: strings.Join(text, "。")}}}
	if base != "" {
		m.Items[0].DetailURL = base + "/function/cti?id=" + url.QueryEscape(c.ID)
	}
	return m, true
}

// tell sends the news of a finished round to the chosen channel.
func (r *ctiRunner) tell(ctx context.Context, id string) {
	pg := r.s.m.pg
	v, _, err := pg.GetSetting(settingCTINotify)
	channel, _ := strconv.ParseInt(v, 10, 64)
	if err != nil || channel == 0 || !pg.GetBool(settingNotifyEnabled, true) {
		return
	}
	c, err := r.store.Case(ctx, id)
	if err != nil {
		return
	}
	runs, err := r.store.Runs(ctx, id, time.Time{})
	if err != nil {
		return
	}
	m, ok := ctiNews(c, runs, r.s.notifierBaseURL(pg))
	if !ok {
		return
	}
	outcome := "sent"
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(try) * 5 * time.Second):
			}
		}
		if err = r.send(ctx, channel, m); err == nil || notify.IsPermanent(err) || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		outcome = "failed"
		log.Printf("[cti] case %s: notification: %v", id, err)
	}
	_, _ = r.store.Update(ctx, id, "notify", outcome, func(*cti.Case) error { return nil })
}

func (r *ctiRunner) send(ctx context.Context, id int64, m notify.Message) error {
	ch, err := r.s.m.pg.NotificationChannelByID(ctx, id)
	if err != nil {
		return err
	}
	channel, ok := notify.Get(ch.Kind)
	if !ok || !ch.IsEnabled() {
		return notify.Permanent(errors.New("the chosen channel is off or unknown"))
	}
	cfg := map[string]any{}
	if len(ch.Config) > 0 {
		if err := json.Unmarshal(ch.Config, &cfg); err != nil {
			return notify.Permanent(err)
		}
	}
	if err := channel.Validate(cfg); err != nil {
		return notify.Permanent(err)
	}
	limits := notifyLimits(r.s.m.pg)
	m.Limits = &limits
	_, err = channel.Send(ctx, cfg, m)
	return err
}

// The operator's own observation platform. The address comes from the
// environment, so that nobody can point it elsewhere from the page.
const (
	envCTIObserver      = "ARTEX_CTI_OBSERVER_URL"
	envCTIObserverToken = "ARTEX_CTI_OBSERVER_TOKEN"
)

func ctiObserver() string {
	v := strings.TrimSpace(os.Getenv(envCTIObserver))
	if u, err := url.Parse(v); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	return v
}

func (r *ctiRunner) listApprovals(w http.ResponseWriter, req *http.Request) error {
	list, err := r.store.Approvals(req.Context())
	if err == nil {
		writeJSON(w, 200, map[string]any{"observer": ctiObserver() != "", "approvals": list})
	}
	return err
}

func (r *ctiRunner) addApproval(w http.ResponseWriter, req *http.Request) error {
	var a cti.Approval
	if err := ctiDecode(req, &a); err != nil {
		return err
	}
	a, err := cti.NewApproval(a, time.Now())
	if err != nil {
		return err
	}
	if err := r.store.AddApproval(req.Context(), a); err != nil {
		return err
	}
	writeJSON(w, 201, a)
	return nil
}

func (r *ctiRunner) revokeApproval(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		By string `json:"by"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	if err := r.store.RevokeApproval(req.Context(), req.PathValue("id"), in.By); err != nil {
		return err
	}
	return r.listApprovals(w, req)
}

// observe hands one approved asset to the platform. Only a person reaches
// this; the agent has no tool for it. KARASU itself contacts no asset.
func (r *ctiRunner) observe(w http.ResponseWriter, req *http.Request) error {
	var in struct {
		Approval  string `json:"approval"`
		Asset     string `json:"asset"`
		Ports     string `json:"ports"`
		Requester string `json:"requester"`
	}
	if err := ctiDecode(req, &in); err != nil {
		return err
	}
	address := ctiObserver()
	if address == "" {
		writeErr(w, 503, "no observation platform is configured")
		return nil
	}
	ctx, id := req.Context(), req.PathValue("id")
	v, a, t, err := r.store.Observe(ctx, id, cti.ObserveRequest{Approval: in.Approval, Asset: in.Asset, Ports: in.Ports, Requester: in.Requester}, time.Now())
	for _, refused := range []error{cti.ErrNotApproved, cti.ErrPorts, cti.ErrPeriod, cti.ErrRevoked, cti.ErrNotInCase} {
		if errors.Is(err, refused) {
			writeErr(w, 403, refused.Error())
			return nil
		}
	}
	if err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]any{"request_id": v.ID, "case_id": id, "asset": map[string]string{"kind": t.Kind, "value": t.Value}, "ports": v.Ports,
		"requested_by": v.Requester, "requested_at": v.Created,
		"approval": map[string]any{"id": a.ID, "name": a.Name, "approver": a.Approver, "from": a.From, "until": a.Until}})
	v.Status, v.Detail = "sent", ""
	send, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if v.Detail, err = r.order(send, address, b); err != nil {
		v.Status, v.Detail = "failed", err.Error()
	}
	if err := r.store.FinishObserve(send, v.ID, v.Status, v.Detail); err != nil {
		return err
	}
	writeJSON(w, 200, v)
	return nil
}

func (r *ctiRunner) order(ctx context.Context, address string, body []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", address, bytes.NewReader(body))
	if err != nil {
		return "", errors.New("the address of the platform cannot be used")
	}
	req.Header.Set("Content-Type", "application/json")
	if v := strings.TrimSpace(os.Getenv(envCTIObserverToken)); v != "" {
		req.Header.Set("Authorization", "Bearer "+v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New(notify.RedactTransportError(err))
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	line := fmt.Sprintf("HTTP %d %s", resp.StatusCode, strings.Join(strings.Fields(strings.ToValidUTF8(string(answer), "")), " "))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", errors.New(cti.Mask(line))
	}
	return cti.Mask(line), nil
}

// repeatAnalysis queues the agent's work once more on the same evidence.
func (r *ctiRunner) repeatAnalysis(w http.ResponseWriter, req *http.Request) error {
	at, err := r.store.ConcludedAt(req.Context(), req.PathValue("id"))
	if err != nil {
		return err
	}
	c, err := r.store.Update(req.Context(), req.PathValue("id"), "trial", "", func(c *cti.Case) error {
		if c.ConcludedAt == nil {
			c.ConcludedAt = at
		}
		return c.StartTrial(time.Now().UTC())
	})
	if err != nil {
		return err
	}
	r.kick()
	writeJSON(w, 200, c)
	return nil
}

// trial repeats analysis and verification. Nothing is looked up, and the case
// keeps its conclusion, findings and state.
func (r *ctiRunner) trial(ctx context.Context, c cti.Case) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.Budget.Minutes)*time.Minute)
	defer cancel()
	status := "complete"
	for _, step := range [][2]string{{"analyze", agent.CTIAnalyzeMessage}, {"verify", agent.CTIVerifyMessage}} {
		err := r.stage(ctx, c.ID, step[0])
		if err == nil {
			err = r.converse(ctx, c.ID, ctiTrialPhase+step[0], step[1], c.Budget.Turns)
		}
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, cti.ErrLocked) {
				log.Printf("[cti] case %s: repeated analysis: %v", c.ID, err)
			}
			status = "failed"
			break
		}
	}
	if r.s.ctx.Err() != nil {
		return // the next start repeats it
	}
	save, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	_, err := r.store.Update(save, c.ID, "trial_end", status, func(now *cti.Case) error {
		if now.Trial != c.Trial { // stopped meanwhile
			return cti.ErrLocked
		}
		if t := now.CurrentTrial(); t != nil && t.Conclusion == "" {
			status = "failed"
		}
		now.EndTrial(status)
		return nil
	})
	if err != nil && !errors.Is(err, cti.ErrLocked) {
		log.Printf("[cti] case %s: repeated analysis: %v", c.ID, err)
	}
}
