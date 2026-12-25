// Package store keeps the module's data: one document per person, whose state is sealed under the account's data key
// (package crypt), plus the few plaintext index fields the module looks people up by, and the wrapped data key of
// every account. Every index field is a random id, a hash or a time: no alias, site, hint or name is ever plaintext.
//
// One document per person makes every change of a person atomic: a request, the receiver it touches and the outbox
// item it causes are one write (family-hub docs/CONTRACT.md, "Notifications": the item in the same write as the state
// that causes it).
package store

import (
	"context"
	"errors"
)

// Errors of a Store.
var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: the document changed meanwhile")
)

// Doc is a person's document.
type Doc struct {
	Acc    string
	Person string
	// Ver is the document's version: 0 for a document not stored yet. Put stores only over the same version.
	Ver int64
	// State is the person's state, sealed under the account's data key.
	State []byte
	// Receivers are the ids of every receiver the person has, revoked ones included: the receiver API finds the
	// person by them.
	Receivers []string
	// Due is the Unix second of the next timed change of the state (a timeout, an expiry, a cleanup), 0 when none.
	Due int64
	// OutIDs are the ids of the outbox items the hub has not acknowledged yet.
	OutIDs []string
}

// Store is where the module keeps its data.
type Store interface {
	// Key is the wrapped data key of an account, ErrNotFound when it has none.
	Key(ctx context.Context, acc string) ([]byte, error)
	// AddKey stores the wrapped data key of an account unless it has one already, and returns the one stored.
	AddKey(ctx context.Context, acc string, wrapped []byte) ([]byte, error)
	// Get is the document of a person, ErrNotFound when there is none.
	Get(ctx context.Context, acc, person string) (Doc, error)
	// ByReceiver is the document that holds a receiver id, ErrNotFound when none does.
	ByReceiver(ctx context.Context, rcv string) (Doc, error)
	// ByOutIDs are the documents that hold any of these outbox ids.
	ByOutIDs(ctx context.Context, ids []string) ([]Doc, error)
	// WithOutbox are documents that hold outbox items, at most limit.
	WithOutbox(ctx context.Context, limit int) ([]Doc, error)
	// DueBy are documents whose Due is set and at most now, at most limit.
	DueBy(ctx context.Context, now int64, limit int) ([]Doc, error)
	// Put stores a document over the version it was read at (0: a new one) and returns its new version;
	// ErrConflict when the stored one has another version.
	Put(ctx context.Context, d Doc) (int64, error)
	// DeletePerson removes a person's document and the pairings bound to the person; a missing one is fine.
	DeletePerson(ctx context.Context, acc, person string) error
	// DeleteAccount removes the account's key, every document of it and the pairings bound to it.
	DeleteAccount(ctx context.Context, acc string) error

	// GetPairing is the pending pairing under a code, ErrNotFound when there is none.
	GetPairing(ctx context.Context, code string) (Pairing, error)
	// PutPairing stores a pending pairing over the version it was read at (0: a new one) and returns its new version;
	// ErrConflict when the stored one has another version (or, for a new one, exists).
	PutPairing(ctx context.Context, p Pairing) (int64, error)
	// DeletePairing removes a pending pairing; a missing one is fine.
	DeletePairing(ctx context.Context, code string) error
	// CountPairings is how many pending pairings have not expired at now.
	CountPairings(ctx context.Context, now int64) (int, error)
	// ExpireOldestPairing makes the unbound pending pairing with the earliest Created that has not expired at now
	// expire at now, and returns its code; ErrNotFound when there is none.
	ExpireOldestPairing(ctx context.Context, now int64) (string, error)
	// DropPairings removes the pending pairings expired at now.
	DropPairings(ctx context.Context, now int64) error
	// Ping reports whether the store answers.
	Ping(ctx context.Context) error
	// Usage is the bytes the store keeps for each account and those it keeps for no one (the hub's GET /hub/v1/usage).
	Usage(ctx context.Context) (Usage, error)
}

// Usage is the size of the stored documents (as BSON): per account, and Shared for those of no account (the pending
// pairings not bound yet, and any collection the module does not know). Sizes only, never content.
type Usage struct {
	Accounts map[string]int64
	Shared   int64
}

// Pairing is a pending pairing (PROTOCOL §8.3): a receiver that called pair_start, kept under its pairing code until a
// person enters the code, and then until its pairing is decided and handed out. It belongs to no person until bound.
// Its index fields are the code (the fingerprint of the receiver's public identity key), times and random ids; the
// receiver's key, name, backends and mode are in Sealed.
type Pairing struct {
	Code string
	// Ver is the pairing's version: 0 for one not stored yet. PutPairing stores only over the same version.
	Ver int64
	// Sealed is the receiver's public key, suggested name, backends and mode, sealed by the module (package core).
	Sealed []byte
	// Expires is the Unix second it is dropped at: 10 minutes after the receiver's last pair_start while unbound
	// (sooner when the cap makes room, ExpireOldestPairing), later once bound (the confirmation, then the hand-over).
	Expires int64
	// Created is the Unix second of the pair_start that made it (a refresh keeps it): at the cap of pending pairings
	// the oldest unbound one makes room.
	Created int64
	// Acc, Person and Rcv are the person who entered the code and the receiver made for it; empty while unbound.
	Acc    string
	Person string
	Rcv    string
	// Deadline (bound) is when the person's answer is due at the latest: past it, a receiver that is gone expired.
	Deadline int64
	// Status (bound) is the end of a pairing that failed, "denied" or "expired"; empty otherwise.
	Status string
}
