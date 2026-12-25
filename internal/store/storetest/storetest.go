// Package storetest is the behaviour every store.Store must have, run against the memory store in the unit tests and
// against Mongo in the integration tests.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/devXpro/vault/internal/store"
)

// Run checks s, which must be empty.
func Run(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("keys", func(t *testing.T) {
		if _, err := s.Key(ctx, "acc_k"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Key of an unknown account: %v", err)
		}
		got, err := s.AddKey(ctx, "acc_k", []byte("one"))
		if err != nil || string(got) != "one" {
			t.Fatalf("AddKey: %q %v", got, err)
		}
		got, err = s.AddKey(ctx, "acc_k", []byte("two"))
		if err != nil || string(got) != "one" {
			t.Fatalf("a second AddKey replaced the key: %q %v", got, err)
		}
	})

	t.Run("documents", func(t *testing.T) {
		d := store.Doc{Acc: "acc_a", Person: "per_a", State: []byte("s1"), Receivers: []string{"rcv_1", "rcv_2"},
			Due: 100, OutIDs: []string{"vault:x"}}
		v, err := s.Put(ctx, d)
		if err != nil || v != 1 {
			t.Fatalf("Put new: %d %v", v, err)
		}
		if _, err := s.Put(ctx, d); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("a second new Put: %v", err)
		}
		got, err := s.Get(ctx, "acc_a", "per_a")
		if err != nil || got.Ver != 1 || !bytes.Equal(got.State, d.State) || got.Due != 100 {
			t.Fatalf("Get: %+v %v", got, err)
		}
		if got, err := s.ByReceiver(ctx, "rcv_2"); err != nil || got.Person != "per_a" {
			t.Fatalf("ByReceiver: %+v %v", got, err)
		}
		if _, err := s.ByReceiver(ctx, "rcv_none"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("ByReceiver of an unknown id: %v", err)
		}
		got.State, got.Due, got.OutIDs = []byte("s2"), 0, nil
		if v, err := s.Put(ctx, got); err != nil || v != 2 {
			t.Fatalf("Put over v1: %d %v", v, err)
		}
		if _, err := s.Put(ctx, got); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("Put over a stale version: %v", err)
		}
	})

	t.Run("pairings", func(t *testing.T) {
		if _, err := s.GetPairing(ctx, "AAAABBBBCCCCDDDD"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetPairing of an unknown code: %v", err)
		}
		p := store.Pairing{Code: "AAAABBBBCCCCDDDD", Sealed: []byte("x"), Expires: 100}
		if v, err := s.PutPairing(ctx, p); err != nil || v != 1 {
			t.Fatalf("PutPairing new: %d %v", v, err)
		}
		if _, err := s.PutPairing(ctx, p); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("a second new PutPairing: %v", err)
		}
		got, err := s.GetPairing(ctx, p.Code)
		if err != nil || got.Ver != 1 || string(got.Sealed) != "x" || got.Expires != 100 || got.Acc != "" {
			t.Fatalf("GetPairing: %+v %v", got, err)
		}
		got.Acc, got.Person, got.Rcv, got.Deadline, got.Status, got.Expires = "acc_p", "per_p", "rcv_p", 150, "denied", 200
		if v, err := s.PutPairing(ctx, got); err != nil || v != 2 {
			t.Fatalf("PutPairing over v1: %d %v", v, err)
		}
		if _, err := s.PutPairing(ctx, got); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("PutPairing over a stale version: %v", err)
		}
		got, err = s.GetPairing(ctx, p.Code)
		if err != nil || got.Acc != "acc_p" || got.Person != "per_p" || got.Rcv != "rcv_p" || got.Deadline != 150 ||
			got.Status != "denied" || got.Expires != 200 {
			t.Fatalf("GetPairing after a bind: %+v %v", got, err)
		}
		for i, exp := range []int64{50, 300} {
			c := []string{"EEEEFFFFGGGGHHHH", "IIIIJJJJKKKKLLLL"}[i]
			if _, err := s.PutPairing(ctx, store.Pairing{Code: c, Sealed: []byte("y"), Expires: exp}); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.CountPairings(ctx, 100); err != nil || n != 2 {
			t.Fatalf("CountPairings: %d %v", n, err)
		}
		if err := s.DropPairings(ctx, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetPairing(ctx, "EEEEFFFFGGGGHHHH"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("an expired pairing survived DropPairings")
		}
		if n, _ := s.CountPairings(ctx, 0); n != 2 {
			t.Fatalf("DropPairings dropped a live pairing: %d left", n)
		}
		if err := s.DeletePairing(ctx, "IIIIJJJJKKKKLLLL"); err != nil {
			t.Fatal(err)
		}
		if err := s.DeletePairing(ctx, "IIIIJJJJKKKKLLLL"); err != nil {
			t.Fatal("a second pairing delete failed")
		}
		if _, err := s.GetPairing(ctx, "IIIIJJJJKKKKLLLL"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("a deleted pairing is still there")
		}
		// A person's delete takes the pairings bound to the person; an account's delete those bound to the account.
		if err := s.DeletePerson(ctx, "acc_p", "per_other"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetPairing(ctx, p.Code); err != nil {
			t.Fatal("another person's delete took the pairing")
		}
		if err := s.DeletePerson(ctx, "acc_p", "per_p"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetPairing(ctx, p.Code); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("the person's delete left the pairing bound to the person")
		}
		if _, err := s.PutPairing(ctx, store.Pairing{Code: p.Code, Sealed: []byte("z"), Expires: 400, Acc: "acc_p",
			Person: "per_q", Rcv: "rcv_q"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteAccount(ctx, "acc_p"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetPairing(ctx, p.Code); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("the account's delete left a pairing bound to it")
		}
		// The oldest unbound pending pairing that has not expired makes room: bound and expired ones never do.
		for _, x := range []store.Pairing{
			{Code: "OLD0AAAABBBBCCCC", Created: 1, Expires: 500, Acc: "acc_e", Person: "per_e", Rcv: "rcv_e"},
			{Code: "OLD1AAAABBBBCCCC", Created: 2, Expires: 50},
			{Code: "OLD3AAAABBBBCCCC", Created: 4, Expires: 500},
			{Code: "OLD2AAAABBBBCCCC", Created: 3, Expires: 500},
		} {
			x.Sealed = []byte("e")
			if _, err := s.PutPairing(ctx, x); err != nil {
				t.Fatal(err)
			}
		}
		for _, want := range []string{"OLD2AAAABBBBCCCC", "OLD3AAAABBBBCCCC"} {
			if code, err := s.ExpireOldestPairing(ctx, 100); err != nil || code != want {
				t.Fatalf("ExpireOldestPairing: %q %v, want %q", code, err, want)
			}
			got, err := s.GetPairing(ctx, want)
			if err != nil || got.Expires != 100 || got.Ver != 2 || got.Created == 0 || string(got.Sealed) != "e" {
				t.Fatalf("an expired oldest pairing: %+v %v", got, err)
			}
		}
		if code, err := s.ExpireOldestPairing(ctx, 100); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("ExpireOldestPairing with only bound and expired ones: %q %v", code, err)
		}
		if n, _ := s.CountPairings(ctx, 100); n != 1 {
			t.Fatalf("CountPairings after making room: %d, want the bound one", n)
		}
		if err := s.DeleteAccount(ctx, "acc_e"); err != nil {
			t.Fatal(err)
		}
		if err := s.DropPairings(ctx, 100); err != nil {
			t.Fatal(err)
		}
		if n, _ := s.CountPairings(ctx, 0); n != 0 {
			t.Fatalf("%d pairings left", n)
		}
	})

	t.Run("queries", func(t *testing.T) {
		for i, p := range []string{"per_b", "per_c", "per_d"} {
			d := store.Doc{Acc: "acc_q", Person: p, State: []byte("x"), Due: int64(10 * (i + 1))}
			if i < 2 {
				d.OutIDs = []string{"vault:q" + p}
			}
			if _, err := s.Put(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		due, err := s.DueBy(ctx, 20, 10)
		if err != nil || len(due) != 2 {
			t.Fatalf("DueBy: %d %v", len(due), err)
		}
		out, err := s.WithOutbox(ctx, 10)
		if err != nil || !hasPeople(out, "per_b", "per_c") || hasPeople(out, "per_d") {
			t.Fatalf("WithOutbox: %v", err)
		}
		if out, _ := s.WithOutbox(ctx, 1); len(out) != 1 {
			t.Fatal("WithOutbox ignores its limit")
		}
		by, err := s.ByOutIDs(ctx, []string{"vault:qper_c", "vault:none"})
		if err != nil || len(by) != 1 || by[0].Person != "per_c" {
			t.Fatalf("ByOutIDs: %v", err)
		}
	})

	t.Run("usage", func(t *testing.T) {
		usage := func() store.Usage {
			t.Helper()
			u, err := s.Usage(ctx)
			if err != nil {
				t.Fatalf("Usage: %v", err)
			}
			return u
		}
		before := usage()
		if _, ok := before.Accounts["acc_u"]; ok {
			t.Fatal("an account with nothing stored has usage")
		}
		if _, err := s.Put(ctx, store.Doc{Acc: "acc_u", Person: "per_u", State: make([]byte, 1000)}); err != nil {
			t.Fatal(err)
		}
		doc := usage()
		if got := doc.Accounts["acc_u"]; got <= 1000 || got > 1200 {
			t.Fatalf("a document of a 1000-byte state counts %d bytes", got)
		}
		if doc.Shared != before.Shared {
			t.Fatalf("the shared bytes moved with an account's document: %d -> %d", before.Shared, doc.Shared)
		}
		for acc, n := range before.Accounts {
			if doc.Accounts[acc] != n {
				t.Fatalf("another account's usage moved: %s %d -> %d", acc, n, doc.Accounts[acc])
			}
		}
		if _, err := s.AddKey(ctx, "acc_u", make([]byte, 60)); err != nil {
			t.Fatal(err)
		}
		keyed := usage()
		if d := keyed.Accounts["acc_u"] - doc.Accounts["acc_u"]; d <= 60 || d > 120 {
			t.Fatalf("the account's key added %d bytes", d)
		}
		// An unbound pending pairing belongs to no account yet; once bound it is the account's.
		if _, err := s.PutPairing(ctx, store.Pairing{Code: "UUUUVVVVWWWWXXXX", Sealed: make([]byte, 500), Expires: 1e12}); err != nil {
			t.Fatal(err)
		}
		pending := usage()
		if d := pending.Shared - keyed.Shared; d <= 500 || d > 600 {
			t.Fatalf("an unbound pairing added %d shared bytes", d)
		}
		if pending.Accounts["acc_u"] != keyed.Accounts["acc_u"] {
			t.Fatal("an unbound pairing counted for an account")
		}
		if _, err := s.PutPairing(ctx, store.Pairing{Code: "UUUUVVVVWWWWXXXX", Ver: 1, Sealed: make([]byte, 500),
			Expires: 1e12, Acc: "acc_u", Person: "per_u", Rcv: "rcv_u"}); err != nil {
			t.Fatal(err)
		}
		bound := usage()
		if bound.Shared != keyed.Shared || bound.Accounts["acc_u"]-keyed.Accounts["acc_u"] <= 500 {
			t.Fatalf("a bound pairing: shared %d (was %d), account %d (was %d)", bound.Shared, keyed.Shared,
				bound.Accounts["acc_u"], keyed.Accounts["acc_u"])
		}
		if err := s.DeleteAccount(ctx, "acc_u"); err != nil {
			t.Fatal(err)
		}
		if _, ok := usage().Accounts["acc_u"]; ok {
			t.Fatal("a deleted account still has usage")
		}
	})

	t.Run("delete", func(t *testing.T) {
		if err := s.DeletePerson(ctx, "acc_q", "per_b"); err != nil {
			t.Fatal(err)
		}
		if err := s.DeletePerson(ctx, "acc_q", "per_b"); err != nil {
			t.Fatal("a second person delete failed")
		}
		if _, err := s.Get(ctx, "acc_q", "per_b"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("the person is still there")
		}
		if _, err := s.AddKey(ctx, "acc_q", []byte("k")); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteAccount(ctx, "acc_q"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, "acc_q", "per_c"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("an account document survived")
		}
		if _, err := s.Key(ctx, "acc_q"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("the account key survived")
		}
		if _, err := s.Get(ctx, "acc_a", "per_a"); err != nil {
			t.Fatal("another account's document went too")
		}
	})
}

func hasPeople(ds []store.Doc, people ...string) bool {
	for _, p := range people {
		if !slices.ContainsFunc(ds, func(d store.Doc) bool { return d.Person == p }) {
			return false
		}
	}
	return true
}
