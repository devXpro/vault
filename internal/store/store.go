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
	// PairHash is the hex SHA-256 of the person's open pairing code, "" when none.
	PairHash string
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
	// ByPairHash is the document whose open pairing code has this hash, ErrNotFound when none has.
	ByPairHash(ctx context.Context, hash string) (Doc, error)
	// ByOutIDs are the documents that hold any of these outbox ids.
	ByOutIDs(ctx context.Context, ids []string) ([]Doc, error)
	// WithOutbox are documents that hold outbox items, at most limit.
	WithOutbox(ctx context.Context, limit int) ([]Doc, error)
	// DueBy are documents whose Due is set and at most now, at most limit.
	DueBy(ctx context.Context, now int64, limit int) ([]Doc, error)
	// Put stores a document over the version it was read at (0: a new one) and returns its new version;
	// ErrConflict when the stored one has another version.
	Put(ctx context.Context, d Doc) (int64, error)
	// DeletePerson removes a person's document; a missing one is fine.
	DeletePerson(ctx context.Context, acc, person string) error
	// DeleteAccount removes the account's key and every document of it.
	DeleteAccount(ctx context.Context, acc string) error
	// Ping reports whether the store answers.
	Ping(ctx context.Context) error
}
