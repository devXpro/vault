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
			PairHash: "h1", Due: 100, OutIDs: []string{"vault:x"}}
		v, err := s.Put(ctx, d)
		if err != nil || v != 1 {
			t.Fatalf("Put new: %d %v", v, err)
		}
		if _, err := s.Put(ctx, d); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("a second new Put: %v", err)
		}
		got, err := s.Get(ctx, "acc_a", "per_a")
		if err != nil || got.Ver != 1 || !bytes.Equal(got.State, d.State) || got.PairHash != "h1" || got.Due != 100 {
			t.Fatalf("Get: %+v %v", got, err)
		}
		for name, find := range map[string]func() (store.Doc, error){
			"ByReceiver": func() (store.Doc, error) { return s.ByReceiver(ctx, "rcv_2") },
			"ByPairHash": func() (store.Doc, error) { return s.ByPairHash(ctx, "h1") },
		} {
			if got, err := find(); err != nil || got.Person != "per_a" {
				t.Fatalf("%s: %+v %v", name, got, err)
			}
		}
		if _, err := s.ByReceiver(ctx, "rcv_none"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("ByReceiver of an unknown id: %v", err)
		}
		if _, err := s.ByPairHash(ctx, ""); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("ByPairHash of nothing: %v", err)
		}
		got.State, got.PairHash, got.Due, got.OutIDs = []byte("s2"), "", 0, nil
		if v, err := s.Put(ctx, got); err != nil || v != 2 {
			t.Fatalf("Put over v1: %d %v", v, err)
		}
		if _, err := s.Put(ctx, got); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("Put over a stale version: %v", err)
		}
		if _, err := s.ByPairHash(ctx, "h1"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a cleared pairing hash still finds: %v", err)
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
