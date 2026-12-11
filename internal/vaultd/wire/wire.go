// Package wire holds the receiver API's formats as vaultd speaks them (docs/PROTOCOL.md §8): the signed body, the
// payload of every op, the events of a poll and the answers. Keys and signatures follow the hub's C2 contract
// (github.com/devXpro/family-hub/pkg/contract/confirm): public keys are base64url of the 65-byte X9.63 point,
// signatures raw r||s, the fingerprint confirm.Fingerprint.
package wire

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/devXpro/family-hub/pkg/contract/confirm"
)

// Module is the hub module id of vault. The receiver key statement and the envelope are bound to it.
const Module = "vault"

// Label is the first line of every signed request.
const Label = "fh-vault/v1"

// Ops of the receiver API.
const (
	OpPair   = "pair"
	OpPoll   = "poll"
	OpKey    = "key"
	OpReport = "report"
	OpRepair = "repair"
	OpUnpair = "unpair"
)

// Modes of a receiver (§9.1).
const (
	ModeKeychain = "keychain"
	ModeMemory   = "memory"
)

// Event types of a poll answer (§8.5).
const (
	EventKeyNeeded = "key_needed"
	EventEnvelope  = "envelope"
	EventCancel    = "cancel"
	EventRevoked   = "revoked"
)

// Error codes of the receiver API's answers.
const (
	ErrDenied      = "denied"
	ErrRevoked     = "revoked"
	ErrInvalid     = "invalid"
	ErrRateLimited = "rate_limited"
	ErrNameTaken   = "name_taken"
)

// Limits.
const (
	MaxPayload = 4096 // bytes of a payload's JSON
	MaxWait    = 25   // seconds a poll or repair is held
)

// Syntax of ids and names.
var (
	ReceiverID   = regexp.MustCompile(`^rcv_[A-Za-z0-9_-]{22}$`)
	RequestID    = regexp.MustCompile(`^lr_[A-Za-z0-9_-]{22}$`)
	ReceiverName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	DetailCode   = regexp.MustCompile(`^[a-z_]{1,32}$`)
	Capability   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// Body is what every call POSTs: the payload's JSON bytes and the identity key's signature, both base64url.
type Body struct {
	P string `json:"p"`
	S string `json:"s"`
}

// Common are the fields every payload but pair and repair carries.
type Common struct {
	Rcv string `json:"rcv"`
	Cap string `json:"cap"`
	TS  int64  `json:"ts"`
	N   string `json:"n"`
}

// Pair is the payload of pair, signed by the key in Pub.
type Pair struct {
	Code     string   `json:"code"`
	Name     string   `json:"name"`
	Pub      string   `json:"pub"`
	Backends []string `json:"backends"`
	Mode     string   `json:"mode"`
	TS       int64    `json:"ts"`
	N        string   `json:"n"`
}

// PairAnswer is pair's answer.
type PairAnswer struct {
	Rcv         string `json:"rcv"`
	Cap         string `json:"cap"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Ticket      string `json:"ticket,omitempty"`
}

// Poll is the payload of poll.
type Poll struct {
	Common
	Wait int `json:"wait"`
}

// Event is one event of a poll answer.
type Event struct {
	Type     string `json:"type"`
	Req      string `json:"req,omitempty"`
	Round    int    `json:"round,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"`
	Envelope string `json:"envelope,omitempty"`
}

// PollAnswer is poll's answer.
type PollAnswer struct {
	Events []Event `json:"events"`
}

// Key is the payload of key: a short-lived key for a request and round. Kid is confirm.KID(Pub), Sig the identity
// key's signature over confirm.ReceiverKeyStatement(hub, Module, rcv, pub, NotAfter, Req).
type Key struct {
	Common
	Req      string `json:"req"`
	Round    int    `json:"round"`
	Kid      string `json:"kid"`
	Pub      string `json:"pub"`
	NotAfter int64  `json:"not_after"`
	Sig      string `json:"sig"`
}

// Report is the payload of report.
type Report struct {
	Common
	Req     string `json:"req"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// Repair is the payload of repair, signed by the new identity key in Pub.
type Repair struct {
	Old    string `json:"old"`
	Ticket string `json:"ticket"`
	Name   string `json:"name"`
	Pub    string `json:"pub"`
	Wait   int    `json:"wait"`
	TS     int64  `json:"ts"`
	N      string `json:"n"`
}

// Repair statuses.
const (
	RepairPending  = "pending"
	RepairApproved = "approved"
)

// RepairAnswer is repair's answer.
type RepairAnswer struct {
	Status      string `json:"status"`
	Rcv         string `json:"rcv,omitempty"`
	Cap         string `json:"cap,omitempty"`
	Ticket      string `json:"ticket,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ErrorAnswer is the body of a refusal.
type ErrorAnswer struct {
	Error string `json:"error"`
}

// Message is what the signature of a call covers: "fh-vault/v1\n<op>\n<p>".
func Message(op, p string) []byte {
	return []byte(Label + "\n" + op + "\n" + p)
}

// Sign encodes payload and signs it for op with the identity key.
func Sign(priv *ecdsa.PrivateKey, op string, payload any) (Body, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Body{}, err
	}
	if len(raw) > MaxPayload {
		return Body{}, errors.New("wire: payload too large")
	}
	p := base64.RawURLEncoding.EncodeToString(raw)
	sig, err := confirm.Sign(priv, Message(op, p))
	if err != nil {
		return Body{}, err
	}
	return Body{P: p, S: confirm.Encode(sig)}, nil
}

// Open decodes a body's payload without checking anything: the caller verifies it with the key the payload names.
func Open(b Body) (raw []byte, sig []byte, err error) {
	raw, err = base64.RawURLEncoding.Strict().DecodeString(b.P)
	if err != nil || len(raw) > MaxPayload {
		return nil, nil, errors.New("wire: bad payload")
	}
	sig, err = confirm.Decode(b.S)
	if err != nil {
		return nil, nil, errors.New("wire: bad signature")
	}
	return raw, sig, nil
}

// Verify checks a body's signature for op with a 65-byte public key.
func Verify(pub []byte, op string, b Body) error {
	_, sig, err := Open(b)
	if err != nil {
		return err
	}
	return confirm.Verify(pub, Message(op, b.P), sig)
}

// Nonce is 16 random bytes, base64url.
func Nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
