package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/api"
)

func TestLimiterBucket(t *testing.T) {
	l := api.NewLimiter(api.Limits{Every: 200 * time.Millisecond, Burst: 2})
	start := time.Now()
	var at []time.Duration
	for range 4 {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
		at = append(at, time.Since(start))
	}
	if at[1] > 100*time.Millisecond || at[2] < 180*time.Millisecond || at[3] < 380*time.Millisecond {
		t.Fatalf("calls at %v: want two at once, then one every 200 ms", at)
	}
}

func TestLimiterPerMinute(t *testing.T) {
	l := api.NewLimiter(api.Limits{PerMinute: 2})
	for range 2 {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("a third call within the minute went out")
	}
}

func TestLimiterPause(t *testing.T) {
	l := api.NewLimiter(api.Limits{})
	l.Pause(0) // at least 2 s
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("a call went out during the pause")
	}
}

// The default limits fit the hub's (30 a minute, burst 10) and stay under 20 in any minute.
func TestDefaultLimits(t *testing.T) {
	d := api.DefaultLimits
	if d.Burst > 10 || d.Every < 2*time.Second || d.PerMinute >= 20 || d.PerMinute <= 0 {
		t.Fatalf("%+v", d)
	}
}
