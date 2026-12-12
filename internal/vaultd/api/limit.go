package api

import (
	"context"
	"sync"
	"time"
)

// Limits are how a Limiter spaces calls: a token bucket (Burst calls at once, then one per Every) and at most
// PerMinute calls in any 60 seconds. A zero Every or PerMinute leaves that part out.
type Limits struct {
	Every     time.Duration
	Burst     int
	PerMinute int
}

// DefaultLimits keep all of vaultd's public calls under the hub's limit for a module's public sub-path (30 a minute
// per address, burst 10) and under 20 in any minute: a burst of 8, then one every 3 s. A whole login (two keys, the
// polls between them, the report) fits in the burst.
var DefaultLimits = Limits{Every: 3 * time.Second, Burst: 8, PerMinute: 19}

// minPause is the shortest pause after a 429.
const minPause = 2 * time.Second

// Limiter spaces the calls of every client that shares it: a call waits until the limits allow it, and every call
// waits while a 429's Retry-After runs. Safe for concurrent use.
type Limiter struct {
	limits Limits

	mu     sync.Mutex
	tokens float64
	filled time.Time   // when tokens was last brought up to date
	sent   []time.Time // send times within the last minute, oldest first
	until  time.Time   // no call before this (a 429's Retry-After)
}

// NewLimiter is a limiter for limits.
func NewLimiter(limits Limits) *Limiter {
	return &Limiter{limits: limits, tokens: float64(limits.Burst), filled: time.Now()}
}

// Wait blocks until a call may go out and records it; it fails only when ctx ends first.
func (l *Limiter) Wait(ctx context.Context) error {
	for {
		wait := l.take(time.Now())
		if wait <= 0 {
			return nil
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// take records a call at now and gives 0, or gives how long to wait before trying again.
func (l *Limiter) take(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	wait := l.until.Sub(now)
	if lim := l.limits; lim.Every > 0 {
		l.tokens = min(float64(lim.Burst), l.tokens+float64(now.Sub(l.filled))/float64(lim.Every))
		l.filled = now
		if l.tokens < 1 {
			wait = max(wait, time.Duration((1-l.tokens)*float64(lim.Every)))
		}
	}
	i := 0
	for i < len(l.sent) && now.Sub(l.sent[i]) >= time.Minute {
		i++
	}
	l.sent = l.sent[i:]
	if n := l.limits.PerMinute; n > 0 && len(l.sent) >= n {
		wait = max(wait, l.sent[len(l.sent)-n].Add(time.Minute).Sub(now))
	}
	if wait > 0 {
		return wait
	}
	if l.limits.Every > 0 {
		l.tokens--
	}
	l.sent = append(l.sent, now)
	return 0
}

// Pause holds every call for d (at least minPause): the hub or vault answered 429.
func (l *Limiter) Pause(d time.Duration) {
	until := time.Now().Add(max(d, minPause))
	l.mu.Lock()
	if until.After(l.until) {
		l.until = until
	}
	l.mu.Unlock()
}
