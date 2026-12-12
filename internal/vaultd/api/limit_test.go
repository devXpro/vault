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

// Only urgent calls take the reserve: an ordinary call waits until the bucket holds more than the reserve.
func TestLimiterReserve(t *testing.T) {
	l := api.NewLimiter(api.Limits{Every: time.Hour, Burst: 3, Reserve: 2})
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("an ordinary call took the reserve")
	}
	for range 2 {
		ctx, cancel := context.WithTimeout(api.Urgent(context.Background()), 100*time.Millisecond)
		err := l.Wait(ctx)
		cancel()
		if err != nil {
			t.Fatalf("an urgent call waited: %v", err)
		}
	}
	ctx, cancel = context.WithTimeout(api.Urgent(context.Background()), 100*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("an urgent call went out of an empty bucket")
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

// A 429's pause holds urgent calls too.
func TestLimiterPause(t *testing.T) {
	l := api.NewLimiter(api.Limits{})
	l.Pause(0) // at least 2 s
	for _, ctx := range []context.Context{context.Background(), api.Urgent(context.Background())} {
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		err := l.Wait(ctx)
		cancel()
		if err == nil {
			t.Fatal("a call went out during the pause")
		}
	}
}

// The default limits fit the hub's (30 a minute per address, burst 10) with a token and a tenth of the rate to spare,
// and keep a reserve.
func TestDefaultLimits(t *testing.T) {
	d := api.DefaultLimits
	if d.Burst > 9 || d.Every < 2200*time.Millisecond || d.Reserve < 1 || d.Reserve >= d.Burst {
		t.Fatalf("%+v", d)
	}
}
