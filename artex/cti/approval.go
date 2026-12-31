package cti

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Approval is what a person allowed to be observed, by whom and until when.
type Approval struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Assets    []string   `json:"assets"` // IP, CIDR, name, or *.name for the names below it
	Ports     string     `json:"ports"`  // "22,80,8000-8100/tcp"
	From      time.Time  `json:"from"`
	Until     time.Time  `json:"until"`
	Approver  string     `json:"approver"`
	Note      string     `json:"note,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
	Created   time.Time  `json:"created"`
}

// Reasons why nothing is sent.
var (
	ErrNotApproved = errors.New("not_approved") // outside the assets of the approval
	ErrPorts       = errors.New("ports_not_approved")
	ErrPeriod      = errors.New("approval_not_valid_now")
	ErrRevoked     = errors.New("approval_revoked")
	ErrNotInCase   = errors.New("asset_not_in_case")
)

type portRange struct {
	proto    string
	from, to int
}

func parsePorts(s string) ([]portRange, error) {
	list, proto, ok := strings.Cut(strings.ToLower(strings.ReplaceAll(s, " ", "")), "/")
	if !ok || proto != "tcp" && proto != "udp" || len(list) > 1000 {
		return nil, ErrInvalid
	}
	out := []portRange{}
	for _, p := range strings.Split(list, ",") {
		a, b, isRange := strings.Cut(p, "-")
		if !isRange {
			b = a
		}
		from, err1 := strconv.Atoi(a)
		to, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil || from < 1 || to > 65535 || from > to {
			return nil, ErrInvalid
		}
		out = append(out, portRange{proto, from, to})
	}
	slices.SortFunc(out, func(a, b portRange) int { return a.from - b.from })
	merged := out[:1]
	for _, r := range out[1:] {
		if last := &merged[len(merged)-1]; r.from <= last.to+1 {
			last.to = max(last.to, r.to)
		} else {
			merged = append(merged, r)
		}
	}
	return merged, nil
}

// NewApproval checks the form. The assets are taken as written: an address
// that a name points to is not covered by the name.
func NewApproval(a Approval, now time.Time) (Approval, error) {
	a.Name, a.Approver, a.Note = strings.TrimSpace(clean(a.Name)), strings.TrimSpace(clean(a.Approver)), strings.TrimSpace(clean(a.Note))
	if a.Name == "" || len(a.Name) > 256 || a.Approver == "" || len(a.Approver) > 256 || len(a.Note) > 4096 || len(a.Assets) == 0 || len(a.Assets) > 1000 ||
		!a.From.Before(a.Until) || !a.Until.After(now) || a.Until.Sub(a.From) > 366*24*time.Hour {
		return a, ErrInvalid
	}
	if _, err := parsePorts(a.Ports); err != nil {
		return a, err
	}
	assets := []string{}
	for _, raw := range a.Assets {
		raw = strings.TrimSpace(raw)
		if p, err := netip.ParsePrefix(raw); err == nil {
			if p.Addr().Is4() && p.Bits() < 16 || p.Addr().Is6() && p.Bits() < 32 || p.Addr().Is4In6() {
				return a, ErrInvalid // nobody owns that much; it is a mistake
			}
			assets = append(assets, p.Masked().String())
			continue
		}
		name, wild := strings.CutPrefix(raw, "*.")
		t, err := Normalize(name)
		if err != nil || t.Kind != KindDomain && (t.Kind != KindIP || wild) || wild && !strings.Contains(t.Value, ".") || wild && isSuffix(t.Value) {
			return a, ErrInvalid
		}
		if wild {
			t.Value = "*." + t.Value
		}
		assets = append(assets, t.Value)
	}
	a.ID, a.Assets, a.From, a.Until, a.Created, a.RevokedAt, a.RevokedBy = NewID(), assets, a.From.UTC(), a.Until.UTC(), now.UTC(), nil, ""
	return a, nil
}

// Allows checks one asset and its ports at one moment.
func (a Approval) Allows(t Target, ports string, now time.Time) error {
	if a.RevokedAt != nil {
		return ErrRevoked
	}
	if now.Before(a.From) || !now.Before(a.Until) {
		return ErrPeriod
	}
	covered := slices.ContainsFunc(a.Assets, func(x string) bool {
		if t.Kind == KindDomain {
			below, wild := strings.CutPrefix(x, "*.")
			return wild && strings.HasSuffix(t.Value, "."+below) || x == t.Value
		}
		ip, err := netip.ParseAddr(t.Value)
		if err != nil || t.Kind != KindIP {
			return false
		}
		if p, err := netip.ParsePrefix(x); err == nil {
			return p.Contains(ip.Unmap())
		}
		return x == t.Value
	})
	if !covered {
		return ErrNotApproved
	}
	want, err := parsePorts(ports)
	if err != nil {
		return err
	}
	have, err := parsePorts(a.Ports)
	if err != nil {
		return err
	}
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h portRange) bool { return h.proto == w.proto && h.from <= w.from && w.to <= h.to }) {
			return ErrPorts
		}
	}
	return nil
}

func (s Store) AddApproval(ctx context.Context, a Approval) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO cti.approvals(id,body) VALUES($1,$2::jsonb)`, a.ID, toJSON(a))
	return err
}

func scanApproval(rows *sql.Rows, a *Approval) error {
	var at sql.NullTime
	var by string
	var b []byte
	if err := rows.Scan(&b, &at, &by); err != nil {
		return err
	}
	if err := json.Unmarshal(b, a); err != nil {
		return err
	}
	if at.Valid {
		t := at.Time.UTC()
		a.RevokedAt, a.RevokedBy = &t, by
	}
	return nil
}

func (s Store) Approvals(ctx context.Context) ([]Approval, error) {
	return collect(ctx, s.DB, scanApproval, `SELECT body,revoked_at,revoked_by FROM cti.approvals ORDER BY created_at DESC LIMIT 200`)
}

// RevokeApproval waits for a request that is being recorded, so that none
// starts after it returns.
func (s Store) RevokeApproval(ctx context.Context, id, by string) error {
	by = strings.TrimSpace(clean(by))
	if by == "" || len(by) > 256 {
		return ErrInvalid
	}
	if !ValidID(id) {
		return ErrMissing
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE cti.approvals SET revoked_at=now(),revoked_by=$2 WHERE id=$1 AND revoked_at IS NULL`, id, by)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrMissing)
	}
	return nil
}

// ObserveRequest asks the operator's own platform to look at one asset.
type ObserveRequest struct {
	ID        string    `json:"id"`
	Approval  string    `json:"approval"`
	Name      string    `json:"approval_name"`
	Asset     string    `json:"asset"`
	Ports     string    `json:"ports"`
	Requester string    `json:"requester"`
	Status    string    `json:"status"` // sending | sent | failed
	Detail    string    `json:"detail,omitempty"`
	Created   time.Time `json:"created"`
}

// Observe checks a request against the approval and the case and records it.
// A refusal is recorded too. Only a recorded request may be sent.
func (s Store) Observe(ctx context.Context, caseID string, r ObserveRequest, now time.Time) (ObserveRequest, Approval, Target, error) {
	var a Approval
	r.Requester = strings.TrimSpace(clean(r.Requester))
	t, err := Normalize(r.Asset)
	if err != nil || t.Kind != KindIP && t.Kind != KindDomain || r.Requester == "" || len(r.Requester) > 256 || !ValidID(r.Approval) {
		return r, a, t, ErrInvalid
	}
	if _, err := parsePorts(r.Ports); err != nil {
		return r, a, t, err
	}
	r.ID, r.Asset, r.Status, r.Created = NewID(), t.Value, "sending", now.UTC()
	var refused error
	err = s.tx(ctx, func(tx *sql.Tx) error {
		c, err := getCase(ctx, tx, caseID, true)
		if err != nil {
			return err
		}
		if c.Status == StatusCancelled {
			return ErrLocked
		}
		list, err := collect(ctx, tx, scanApproval, `SELECT body,revoked_at,revoked_by FROM cti.approvals WHERE id=$1 FOR SHARE`, r.Approval)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return ErrMissing
		}
		a = list[0]
		r.Name = a.Name
		var known bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM cti.facts x JOIN cti.runs r ON r.id=x.run_id WHERE r.case_id=$1 AND x.kind=$2 AND md5(x.value)=md5($3) AND x.value=$3)`, caseID, t.Kind, t.Value).Scan(&known); err != nil {
			return err
		}
		if kind, value := c.Target.Host(); !known && (kind != t.Kind || value != t.Value) {
			refused = ErrNotInCase
		} else {
			refused = a.Allows(t, r.Ports, now)
		}
		what := fmt.Sprintf("%s %s %s approval=%s", r.Requester, r.Asset, r.Ports, a.ID)
		if refused != nil {
			return audit(ctx, tx, caseID, "observe_refused", refused.Error()+" "+what)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cti.observe_requests(id,case_id,approval_id,asset,ports,requester,status) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			r.ID, caseID, a.ID, r.Asset, r.Ports, r.Requester, r.Status); err != nil {
			return err
		}
		return audit(ctx, tx, caseID, "observe", what)
	})
	if err == nil {
		err = refused
	}
	return r, a, t, err
}

func (s Store) FinishObserve(ctx context.Context, id, status, detail string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE cti.observe_requests SET status=$2,detail=$3 WHERE id=$1`, id, status, clean(detail))
	return err
}

func (s Store) ObserveRequests(ctx context.Context, caseID string) ([]ObserveRequest, error) {
	return collect(ctx, s.DB, func(rows *sql.Rows, r *ObserveRequest) error {
		return rows.Scan(&r.ID, &r.Approval, &r.Name, &r.Asset, &r.Ports, &r.Requester, &r.Status, &r.Detail, &r.Created)
	}, `SELECT q.id::text,q.approval_id::text,a.body->>'name',q.asset,q.ports,q.requester,q.status,q.detail,q.created_at
FROM cti.observe_requests q JOIN cti.approvals a ON a.id=q.approval_id WHERE q.case_id=$1 ORDER BY q.created_at DESC LIMIT 200`, caseID)
}
