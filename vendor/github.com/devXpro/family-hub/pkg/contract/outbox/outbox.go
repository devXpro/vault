// Package outbox serves the outbox endpoints of a module that declares notify (docs/CONTRACT.md, "Notifications"):
// GET /hub/v1/outbox, which may hold the request open while nothing is waiting, and POST /hub/v1/outbox/ack. The
// module keeps its items in a Store of its own (a table next to the state that causes them); Memory is a Store for
// examples and tests, which forgets everything when the process ends.
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
)

// Store is where a module keeps the items it asked the hub to deliver, until the hub acknowledges them.
type Store interface {
	// Pending returns the items not acknowledged yet, oldest first by created_at, at most limit.
	Pending(ctx context.Context, limit int) ([]contract.OutboxItem, error)
	// Ack forgets the items with these ids. An id the store does not hold is not an error.
	Ack(ctx context.Context, ids []string) error
}

// DefaultPoll is how often a request held open looks at the Store: about twice a second, so an item written by
// another process reaches the hub within a second.
const DefaultPoll = 500 * time.Millisecond

// maxAckBody caps the body of an acknowledgement: OutboxMaxAck ids of 128 characters.
const maxAckBody = 32 << 10

// Handler serves the two outbox endpoints over a Store.
type Handler struct {
	Store Store
	// Poll is how often GET /hub/v1/outbox?wait=N looks at the Store while it waits; 0 means DefaultPoll.
	Poll time.Duration
}

// Register serves the endpoints on mux, both behind v's check of the outbox scope: a request without the hub's
// identity for it gets an empty 401, as everywhere else in a module.
func (h *Handler) Register(mux *http.ServeMux, v *contract.Verifier) {
	guard := v.Middleware(contract.ScopeOutbox)
	mux.Handle("GET "+contract.PathOutbox, guard(http.HandlerFunc(h.serveGet)))
	mux.Handle("POST "+contract.PathOutboxAck, guard(http.HandlerFunc(h.serveAck)))
}

// serveGet answers contract.Outbox. wait is the number of seconds to hold the request open when nothing is
// waiting, at most contract.OutboxMaxWait (more is cut to it); a request whose context ends meanwhile (the hub
// went away) is dropped without an answer.
func (h *Handler) serveGet(w http.ResponseWriter, r *http.Request) {
	wait := 0
	if s := r.URL.Query().Get("wait"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, errorBody{"invalid", "wait is a number of seconds, 0 or more"})
			return
		}
		wait = min(n, contract.OutboxMaxWait)
	}
	poll := h.Poll
	if poll <= 0 {
		poll = DefaultPoll
	}
	deadline := time.NewTimer(time.Duration(wait) * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		items, err := h.Store.Pending(r.Context(), contract.OutboxMaxItems)
		if err != nil {
			if r.Context().Err() == nil {
				writeJSON(w, http.StatusInternalServerError, errorBody{"internal", "the outbox could not be read"})
			}
			return
		}
		if len(items) > 0 || wait == 0 {
			if items == nil {
				items = []contract.OutboxItem{}
			}
			writeJSON(w, http.StatusOK, contract.Outbox{Items: items})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			writeJSON(w, http.StatusOK, contract.Outbox{Items: []contract.OutboxItem{}})
			return
		case <-tick.C:
		}
	}
}

// serveAck forgets the items the hub has stored: 204, also for ids the Store does not hold.
func (h *Handler) serveAck(w http.ResponseWriter, r *http.Request) {
	var ack contract.OutboxAck
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAckBody)).Decode(&ack); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{"invalid", "the body is not an acknowledgement"})
		return
	}
	if len(ack.IDs) > contract.OutboxMaxAck {
		writeJSON(w, http.StatusBadRequest, errorBody{"invalid", "too many ids in one acknowledgement"})
		return
	}
	if err := h.Store.Ack(r.Context(), ack.IDs); err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody{"internal", "the outbox could not be updated"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Memory is a Store in memory, for examples and tests. It keeps the items in the order they were added, which is the
// order of their created_at when they are added as they are made.
type Memory struct {
	mu    sync.Mutex
	items []contract.OutboxItem
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty Memory.
func NewMemory() *Memory { return &Memory{} }

// ErrInvalid is returned by Add for an item without an id.
var ErrInvalid = errors.New("outbox: the item has no id")

// Add queues item. An item whose id is already queued is ignored, so a retry after a crash writes it once; an empty
// created_at becomes now.
func (m *Memory) Add(item contract.OutboxItem) error {
	if item.ID == "" {
		return ErrInvalid
	}
	if item.CreatedAt == "" {
		item.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range m.items {
		if it.ID == item.ID {
			return nil
		}
	}
	m.items = append(m.items, item)
	return nil
}

// Pending implements Store.
func (m *Memory) Pending(_ context.Context, limit int) ([]contract.OutboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := max(0, min(limit, len(m.items)))
	return append([]contract.OutboxItem(nil), m.items[:n]...), nil
}

// Ack implements Store.
func (m *Memory) Ack(_ context.Context, ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	gone := make(map[string]bool, len(ids))
	for _, id := range ids {
		gone[id] = true
	}
	kept := m.items[:0]
	for _, it := range m.items {
		if !gone[it.ID] {
			kept = append(kept, it)
		}
	}
	m.items = kept
	return nil
}

// RemoveAccount drops every queued item of an account: what a module does when the account is deleted.
func (m *Memory) RemoveAccount(account string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = slices.DeleteFunc(m.items, func(it contract.OutboxItem) bool { return it.Account == account })
}
