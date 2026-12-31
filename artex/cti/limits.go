package cti

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

// ErrQuota means the free allowance of a source is used up for now.
var ErrQuota = errors.New("the free allowance of this source is used up")

const (
	PlanFree = "free"
	PlanPaid = "paid"
)

// Rate is the most requests a source takes in a moving window.
type Rate struct {
	N   int
	Per time.Duration
}

// Quota is the most requests a source takes in a UTC hour, day or month.
type Quota struct {
	Period string `json:"period"`
	N      int    `json:"limit"`
	Used   int    `json:"used"`
}

var periodLayout = map[string]string{"hour": "2006-01-02T15", "day": "2006-01-02", "month": "2006-01"}

// Limits returns what applies under a plan. A paid contract lifts only the
// limits of sources that sell one.
func (p Provider) Limits(plan string) (Rate, []Quota) {
	if p.Plans && plan == PlanPaid {
		return Rate{}, nil
	}
	return p.rate, p.quotas
}

// Pivots reports whether related addresses are looked up at this source
// without being asked. A small monthly allowance is kept for the target.
func (p Provider) Pivots(plan string) bool {
	return p.pivot && (!p.scarce || plan == PlanPaid)
}

// Spend counts one request in every quota period, or none if one is used up.
func (s Store) Spend(ctx context.Context, source string, quotas []Quota, now time.Time) error {
	if len(quotas) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range quotas {
			var n int
			if err := tx.QueryRowContext(ctx, `INSERT INTO cti.usage(source,period,n) VALUES($1,$2,1)
ON CONFLICT(source,period) DO UPDATE SET n=cti.usage.n+1 RETURNING n`, source, now.UTC().Format(periodLayout[q.Period])).Scan(&n); err != nil {
				return err
			}
			if n > q.N {
				return ErrQuota
			}
		}
		return nil
	})
}

// Usage fills in how much of each quota is used in the current period.
func (s Store) Usage(ctx context.Context, source string, quotas []Quota, now time.Time) ([]Quota, error) {
	out := []Quota{}
	for _, q := range quotas {
		err := s.DB.QueryRowContext(ctx, `SELECT n FROM cti.usage WHERE source=$1 AND period=$2`, source, now.UTC().Format(periodLayout[q.Period])).Scan(&q.Used)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out = append(out, q)
	}
	return out, nil
}

// Pacer spaces the requests of all cases to one source.
type Pacer struct {
	mu   sync.Mutex
	sent map[string][]time.Time
}

// Delay books the next free slot and returns how long to wait for it.
func (p *Pacer) Delay(source string, r Rate, now time.Time) time.Duration {
	if r.N <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sent == nil {
		p.sent = map[string][]time.Time{}
	}
	at, sent := now, p.sent[source]
	if len(sent) >= r.N {
		if free := sent[len(sent)-r.N].Add(r.Per); free.After(at) {
			at = free
		}
		sent = sent[len(sent)-r.N+1:]
	}
	p.sent[source] = append(sent, at)
	return at.Sub(now)
}
