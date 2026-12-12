package daemon_test

// C6: calm polling. The live run logged "poll failed error=rate_limited" three times right after a fill. The cause:
// vault hands out a request's envelope on every poll until its report arrives (PROTOCOL §8.5), a Paseo fill takes
// seconds, and vaultd polled again at once after every answer: each poll came back at once with the same envelope,
// so vaultd spent the hub's burst of 10 within a second and got 429s.

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// slowBackend fills like the Paseo backend: it takes a few seconds.
type slowBackend struct {
	recBackend
	took time.Duration
}

func (b *slowBackend) Fill(ctx context.Context, r backend.FillRequest) backend.FillResult {
	t := time.NewTimer(b.took)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return backend.FillResult{Outcome: backend.Timeout}
	case <-t.C:
	}
	return b.recBackend.Fill(ctx, r)
}

// calmEnv is a daemon with the default limits and gaps against a fake vault that holds polls 25 s, repeats
// envelopes until their report, and rate-limits like the hub (30 a minute, burst 10).
func calmEnv(t *testing.T, b backend.Backend) *env {
	t.Helper()
	e := newEnv(t, store.NewMemory(""), b)
	cfg := testConfig(e.st, e.logs, b)
	cfg.Limits, cfg.EventGap = nil, 0 // the defaults
	e.d = daemon.New(cfg)
	e.v.HoldMax = wire.MaxWait * time.Second
	e.v.SetRateLimit(30, 10)
	return e
}

func TestNoRateLimitAroundAFill(t *testing.T) {
	b := &slowBackend{took: 4 * time.Second}
	e := calmEnv(t, b)
	r := e.pair(t)
	e.start(t)
	req := "lr_TTTTTTTTTTTTTTTTTTTTTT"
	k := login(t, e, r.ID, req)
	polls := e.v.CallCount(wire.OpPoll)
	e.v.PushEnvelope(r.ID, req, e.v.Seal(e.dev, k, site, "a", "b", target, exp()))
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	during := e.v.CallCount(wire.OpPoll) - polls
	time.Sleep(1500 * time.Millisecond) // the poll after the report
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: "lr_UUUUUUUUUUUUUUUUUUUUUU", Round: 1, NotAfter: notAfter()})
	key(t, e.v)
	if n := limited(e); n != 0 {
		t.Fatalf("%d calls answered 429 (polls during the fill: %d)", n, during)
	}
	if during > 4 {
		t.Fatalf("%d polls during a 4 s fill", during)
	}
	if st := e.d.Status(); st.LastError != "" {
		t.Fatalf("last error %q", st.LastError)
	}
}

// After a 429, vaultd waits as long as Retry-After says, and at least 2 s, before any call.
func TestHonoursRetryAfter(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	e.d = daemon.New(testConfig(e.st, io.Discard, &recBackend{}))
	e.pair(t)
	e.v.HoldMax = 10 * time.Millisecond // polls come back at once
	e.v.SetRateLimit(6, 1)              // one call every 10 s
	e.start(t)
	deadline := time.Now().Add(5 * time.Second)
	for e.d.Status().LastError != "rate_limited" {
		if time.Now().After(deadline) {
			t.Fatalf("no 429: %+v", e.d.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	first := limited(e)
	time.Sleep(3 * time.Second)
	if n := limited(e) - first; n > 1 {
		t.Fatalf("%d more calls answered 429 within 3 s", n)
	}
}

func limited(e *env) int { return e.v.LimitedCount() }
