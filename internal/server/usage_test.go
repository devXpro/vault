package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/core"
	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/store"
)

// scanCounter counts the store's usage scans and fails them while fail is set.
type scanCounter struct {
	store.Store
	scans atomic.Int32
	fail  atomic.Bool
}

func (c *scanCounter) Usage(ctx context.Context) (store.Usage, error) {
	c.scans.Add(1)
	if c.fail.Load() {
		return store.Usage{}, errors.New("the database is gone")
	}
	return c.Store.Usage(ctx)
}

func TestUsage(t *testing.T) {
	ctx := context.Background()
	st := &scanCounter{Store: store.NewMemory()}
	for _, d := range []store.Doc{
		{Acc: "acc_b", Person: "per_1", State: make([]byte, 3000)},
		{Acc: "acc_a", Person: "per_1", State: make([]byte, 100)},
		{Acc: "acc_a", Person: "per_2", State: make([]byte, 100)},
	} {
		if _, err := st.Put(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.PutPairing(ctx, store.Pairing{Code: "AAAABBBBCCCCDDDD", Sealed: make([]byte, 50), Expires: 1e12}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	svc, err := core.New(core.Config{Store: st, KEK: crypt.NewDataKey(), Hub: issuer,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{svc: svc, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	get := func() (int, contract.Usage) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.usage(rec, httptest.NewRequest(http.MethodGet, contract.PathUsage, nil))
		var u contract.Usage
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, u
	}

	code, u := get()
	if code != http.StatusOK || len(u.Accounts) != 2 || u.Accounts[0].Account != "acc_a" || u.Accounts[1].Account != "acc_b" {
		t.Fatalf("the accounts, by id: %d %+v", code, u)
	}
	if a, b := u.Accounts[0].Bytes, u.Accounts[1].Bytes; a <= 200 || b <= 3000 || a >= b {
		t.Fatalf("bytes per account: acc_a %d, acc_b %d", a, b)
	}
	if u.Shared <= 50 {
		t.Fatalf("the unbound pairing is shared: %d", u.Shared)
	}

	// Within 5 minutes the answer is the cached one: no scan, the new account not yet in it.
	if _, err := st.Put(ctx, store.Doc{Acc: "acc_c", Person: "per_1", State: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5*time.Minute - time.Second)
	if _, again := get(); len(again.Accounts) != 2 || st.scans.Load() != 1 {
		t.Fatalf("not cached: %d scans, %+v", st.scans.Load(), again)
	}
	now = now.Add(time.Second)
	if _, fresh := get(); len(fresh.Accounts) != 3 || st.scans.Load() != 2 {
		t.Fatalf("not rescanned after 5 minutes: %d scans, %+v", st.scans.Load(), fresh)
	}

	// A failed scan answers 500 and is not cached: the next request scans again.
	now = now.Add(5 * time.Minute)
	st.fail.Store(true)
	if code, _ := get(); code != http.StatusInternalServerError {
		t.Fatalf("a failed scan: %d", code)
	}
	st.fail.Store(false)
	if code, u := get(); code != http.StatusOK || len(u.Accounts) != 3 || st.scans.Load() != 4 {
		t.Fatalf("after a failed scan: %d, %d scans, %+v", code, st.scans.Load(), u)
	}

	// No account stored: "accounts" is an empty list, never null.
	empty, err := core.New(core.Config{Store: store.NewMemory(), KEK: crypt.NewDataKey(), Hub: issuer})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	(&server{svc: empty, log: s.log}).usage(rec, httptest.NewRequest(http.MethodGet, contract.PathUsage, nil))
	if body := rec.Body.String(); body != `{"accounts":[],"shared":0}`+"\n" {
		t.Fatalf("an empty store: %q", body)
	}
}

func TestUsageNeedsTheHub(t *testing.T) {
	ts, _ := start(t)
	res, err := http.Get(ts.URL + contract.PathUsage)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unsigned GET %s: %d", contract.PathUsage, res.StatusCode)
	}
}
