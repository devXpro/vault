package store

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// Memory is a Store in memory, for tests and local runs.
type Memory struct {
	mu       sync.Mutex
	keys     map[string][]byte
	docs     map[string]Doc // acc + "/" + person
	pairings map[string]Pairing
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty Memory.
func NewMemory() *Memory {
	return &Memory{keys: map[string][]byte{}, docs: map[string]Doc{}, pairings: map[string]Pairing{}}
}

func key(acc, person string) string { return acc + "/" + person }

func clone(d Doc) Doc {
	d.State = slices.Clone(d.State)
	d.Receivers = slices.Clone(d.Receivers)
	d.OutIDs = slices.Clone(d.OutIDs)
	return d
}

// Key implements Store.
func (m *Memory) Key(_ context.Context, acc string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[acc]
	if !ok {
		return nil, ErrNotFound
	}
	return slices.Clone(k), nil
}

// AddKey implements Store.
func (m *Memory) AddKey(_ context.Context, acc string, wrapped []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[acc]; ok {
		return slices.Clone(k), nil
	}
	m.keys[acc] = slices.Clone(wrapped)
	return slices.Clone(wrapped), nil
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, acc, person string) (Doc, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[key(acc, person)]
	if !ok {
		return Doc{}, ErrNotFound
	}
	return clone(d), nil
}

func (m *Memory) find(match func(Doc) bool) (Doc, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.docs {
		if match(d) {
			return clone(d), nil
		}
	}
	return Doc{}, ErrNotFound
}

func (m *Memory) filter(limit int, match func(Doc) bool) []Doc {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Doc
	for _, k := range slices.Sorted(maps.Keys(m.docs)) {
		if len(out) >= limit {
			break
		}
		if d := m.docs[k]; match(d) {
			out = append(out, clone(d))
		}
	}
	return out
}

// ByReceiver implements Store.
func (m *Memory) ByReceiver(_ context.Context, rcv string) (Doc, error) {
	return m.find(func(d Doc) bool { return slices.Contains(d.Receivers, rcv) })
}

// ByOutIDs implements Store.
func (m *Memory) ByOutIDs(_ context.Context, ids []string) ([]Doc, error) {
	return m.filter(len(m.docs)+1, func(d Doc) bool {
		for _, id := range ids {
			if slices.Contains(d.OutIDs, id) {
				return true
			}
		}
		return false
	}), nil
}

// WithOutbox implements Store.
func (m *Memory) WithOutbox(_ context.Context, limit int) ([]Doc, error) {
	return m.filter(limit, func(d Doc) bool { return len(d.OutIDs) > 0 }), nil
}

// DueBy implements Store.
func (m *Memory) DueBy(_ context.Context, now int64, limit int) ([]Doc, error) {
	return m.filter(limit, func(d Doc) bool { return d.Due > 0 && d.Due <= now }), nil
}

// Put implements Store.
func (m *Memory) Put(_ context.Context, d Doc) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(d.Acc, d.Person)
	cur, ok := m.docs[k]
	switch {
	case !ok && d.Ver != 0, ok && cur.Ver != d.Ver:
		return 0, ErrConflict
	}
	d = clone(d)
	d.Ver++
	m.docs[k] = d
	return d.Ver, nil
}

// DeletePerson implements Store.
func (m *Memory) DeletePerson(_ context.Context, acc, person string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.docs, key(acc, person))
	maps.DeleteFunc(m.pairings, func(_ string, p Pairing) bool { return p.Acc == acc && p.Person == person })
	return nil
}

// DeleteAccount implements Store.
func (m *Memory) DeleteAccount(_ context.Context, acc string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, acc)
	for k, d := range m.docs {
		if d.Acc == acc {
			delete(m.docs, k)
		}
	}
	maps.DeleteFunc(m.pairings, func(_ string, p Pairing) bool { return p.Acc == acc })
	return nil
}

// GetPairing implements Store.
func (m *Memory) GetPairing(_ context.Context, code string) (Pairing, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pairings[code]
	if !ok {
		return Pairing{}, ErrNotFound
	}
	p.Sealed = slices.Clone(p.Sealed)
	return p, nil
}

// PutPairing implements Store.
func (m *Memory) PutPairing(_ context.Context, p Pairing) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.pairings[p.Code]
	switch {
	case !ok && p.Ver != 0, ok && cur.Ver != p.Ver:
		return 0, ErrConflict
	}
	p.Sealed = slices.Clone(p.Sealed)
	p.Ver++
	m.pairings[p.Code] = p
	return p.Ver, nil
}

// DeletePairing implements Store.
func (m *Memory) DeletePairing(_ context.Context, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pairings, code)
	return nil
}

// CountPairings implements Store.
func (m *Memory) CountPairings(_ context.Context, now int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, p := range m.pairings {
		if p.Expires > now {
			n++
		}
	}
	return n, nil
}

// ExpireOldestPairing implements Store.
func (m *Memory) ExpireOldestPairing(_ context.Context, now int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var oldest *Pairing
	for _, p := range m.pairings {
		if p.Acc != "" || p.Expires <= now {
			continue
		}
		if oldest == nil || p.Created < oldest.Created || p.Created == oldest.Created && p.Code < oldest.Code {
			oldest = &p
		}
	}
	if oldest == nil {
		return "", ErrNotFound
	}
	oldest.Expires = now
	oldest.Ver++
	m.pairings[oldest.Code] = *oldest
	return oldest.Code, nil
}

// DropPairings implements Store.
func (m *Memory) DropPairings(_ context.Context, now int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.pairings, func(_ string, p Pairing) bool { return p.Expires <= now })
	return nil
}

// Ping implements Store.
func (m *Memory) Ping(context.Context) error { return nil }

// Usage implements Store: each record's size as the Mongo store keeps it (BSON), by its account.
func (m *Memory) Usage(context.Context) (Usage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := Usage{Accounts: map[string]int64{}}
	add := func(acc string, v any) error {
		b, err := bson.Marshal(v)
		if err != nil {
			return fmt.Errorf("store: usage: %w", err)
		}
		if acc == "" {
			u.Shared += int64(len(b))
		} else {
			u.Accounts[acc] += int64(len(b))
		}
		return nil
	}
	for acc, k := range m.keys {
		if err := add(acc, mkey{ID: acc, Wrapped: k}); err != nil {
			return Usage{}, err
		}
	}
	for _, d := range m.docs {
		if err := add(d.Acc, mdoc{ID: key(d.Acc, d.Person), Acc: d.Acc, Person: d.Person, Ver: d.Ver,
			State: d.State, Receivers: nonNil(d.Receivers), Due: d.Due, OutIDs: nonNil(d.OutIDs)}); err != nil {
			return Usage{}, err
		}
	}
	for _, p := range m.pairings {
		if err := add(p.Acc, mpairing(p)); err != nil {
			return Usage{}, err
		}
	}
	return u, nil
}
