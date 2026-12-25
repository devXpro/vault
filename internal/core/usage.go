package core

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/devXpro/vault/internal/store"
)

// UsageTTL is how long a usage scan answers: the hub asks at most every 10 minutes, and no request scans the
// database more often than this.
const UsageTTL = 5 * time.Minute

// usageCache holds the last scan. Its mutex is held through a scan, so that one runs at a time.
type usageCache struct {
	mu  sync.Mutex
	at  time.Time
	val store.Usage
	ok  bool
}

// Usage is the bytes the module keeps for each account and for no one (GET /hub/v1/usage), at most UsageTTL old.
// A failed scan is not kept.
func (s *Service) Usage(ctx context.Context) (store.Usage, error) {
	c := &s.usage
	c.mu.Lock()
	defer c.mu.Unlock()
	now := s.now()
	if !c.ok || now.Sub(c.at) >= UsageTTL || now.Before(c.at) {
		u, err := s.store.Usage(ctx)
		if err != nil {
			return store.Usage{}, err
		}
		c.at, c.val, c.ok = now, u, true
	}
	return store.Usage{Accounts: maps.Clone(c.val.Accounts), Shared: c.val.Shared}, nil
}
