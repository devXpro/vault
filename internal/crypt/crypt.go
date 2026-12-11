// Package crypt is the envelope encryption of the module (family-hub docs/CONTRACT.md, "Isolation and data").
//
// Every account (family) has a random 256-bit data key, kept only wrapped by the module's key-encryption key: the 32
// bytes the hub mounts at $HUB_KEK_FILE. The data key seals, with AES-256-GCM, each person's state: record aliases,
// sites and hints, receiver names, requests and the outbox. (The bundles in it are sealed to the person's phone
// anyway; vault cannot open them.) A sealed value is a version byte, the 12-byte nonce, then the ciphertext with its
// tag. The associated data names the account and the place ("vault/<account>/<where>"), so a value cannot be moved to
// another person or family unnoticed. Deleting an account drops its wrapped key first.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// KeySize is the size of the KEK and of a data key.
const KeySize = 32

const (
	version   = 1
	nonceSize = 12
)

// ErrOpen is returned when a sealed value does not open: the wrong key, place or account, or tampering.
var ErrOpen = errors.New("crypt: a sealed value does not open")

// LoadKEK reads the key-encryption key: 32 random bytes in base64 in the file the hub mounts. The error never holds
// the file's content.
func LoadKEK(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the path is the deployer's $HUB_KEK_FILE
	if err != nil {
		return nil, fmt.Errorf("crypt: the KEK file cannot be read: %w", errors.Unwrap(err))
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != KeySize {
		return nil, errors.New("crypt: the KEK must be 32 bytes in base64")
	}
	return key, nil
}

// NewDataKey returns a fresh random data key.
func NewDataKey() []byte {
	k := make([]byte, KeySize)
	_, _ = rand.Read(k) // crypto/rand.Read never fails
	return k
}

// Wrap seals an account's data key with the KEK.
func Wrap(kek, dataKey []byte, account string) ([]byte, error) {
	return seal(kek, dataKey, keyAAD(account))
}

// Unwrap opens an account's data key; ErrOpen when the KEK is not the one that wrapped it.
func Unwrap(kek, wrapped []byte, account string) ([]byte, error) {
	k, err := open(kek, wrapped, keyAAD(account))
	if err != nil || len(k) != KeySize {
		return nil, ErrOpen
	}
	return k, nil
}

func keyAAD(account string) []byte { return []byte("vault/key/" + account) }

// Box seals and opens values under one account's data key.
type Box struct {
	key     []byte
	account string
}

// NewBox returns the box of an account's data key.
func NewBox(dataKey []byte, account string) (*Box, error) {
	if len(dataKey) != KeySize {
		return nil, errors.New("crypt: a data key is 32 bytes")
	}
	return &Box{key: dataKey, account: account}, nil
}

func (b *Box) aad(where string) []byte { return []byte("vault/" + b.account + "/" + where) }

// Seal seals plain for the place where (e.g. "person/<id>").
func (b *Box) Seal(plain []byte, where string) []byte {
	out, err := seal(b.key, plain, b.aad(where))
	if err != nil {
		panic(err) // unreachable: the key size is checked in NewBox
	}
	return out
}

// Open opens a value Seal made for the same place.
func (b *Box) Open(sealed []byte, where string) ([]byte, error) {
	return open(b.key, sealed, b.aad(where))
}

func seal(key, plain, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plain)+g.Overhead())
	out[0] = version
	_, _ = rand.Read(out[1:])
	return g.Seal(out, out[1:], plain, aad), nil
}

func open(key, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < 1+nonceSize || sealed[0] != version {
		return nil, ErrOpen
	}
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	p, err := g.Open(nil, sealed[1:1+nonceSize], sealed[1+nonceSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("crypt: a key is 32 bytes")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}
