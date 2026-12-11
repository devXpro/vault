package core

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/outbox"
)

// Outbox is the module's outbox.Store: the items live in the people's states, written with the change that causes
// them.
func (s *Service) Outbox() outbox.Store { return (*outboxStore)(s) }

type outboxStore Service

// Pending implements outbox.Store: the items of every person, oldest first.
func (o *outboxStore) Pending(ctx context.Context, limit int) ([]contract.OutboxItem, error) {
	s := (*Service)(o)
	docs, err := s.store.WithOutbox(ctx, contract.OutboxMaxItems)
	if err != nil {
		return nil, err
	}
	var items []contract.OutboxItem
	for _, d := range docs {
		_, st, err := s.load(ctx, d.Acc, d.Person, false)
		if err != nil {
			return nil, err
		}
		items = append(items, st.Outbox...)
	}
	slices.SortStableFunc(items, func(a, b contract.OutboxItem) int {
		return cmp.Or(cmp.Compare(a.CreatedAt, b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return items[:min(len(items), limit)], nil
}

// Ack implements outbox.Store.
func (o *outboxStore) Ack(ctx context.Context, ids []string) error {
	s := (*Service)(o)
	docs, err := s.store.ByOutIDs(ctx, ids)
	if err != nil {
		return err
	}
	for _, d := range docs {
		if err := s.update(ctx, d.Acc, d.Person, func(st *State, _ time.Time) error {
			st.dropOutbox(ids...)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// DeleteAccount erases everything of an account: its data key first.
func (s *Service) DeleteAccount(ctx context.Context, acc string) error {
	if err := s.store.DeleteAccount(ctx, acc); err != nil {
		return err
	}
	s.keysMu.Lock()
	if k, ok := s.keys[acc]; ok {
		clear(k)
		delete(s.keys, acc)
	}
	s.keysMu.Unlock()
	return nil
}

// DeletePerson erases everything of a person in an account: records, receivers, requests and envelopes.
func (s *Service) DeletePerson(ctx context.Context, acc, person string) error {
	mu := s.lock(acc, person)
	mu.Lock()
	defer mu.Unlock()
	_, st, err := s.load(ctx, acc, person, false)
	if err != nil {
		return err
	}
	if err := s.store.DeletePerson(ctx, acc, person); err != nil {
		return err
	}
	for _, rc := range st.Receivers {
		s.presence.kick(rc.ID)
	}
	s.wake(acc, person)
	return nil
}
