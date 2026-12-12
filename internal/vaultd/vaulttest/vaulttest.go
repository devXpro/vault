// Package vaulttest is a fake of vault's receiver API for vaultd's tests (docs/PROTOCOL.md §8): it checks signatures,
// capabilities, timestamps and nonces as vault does, queues events, records keys and reports, and can play the
// phone: seal an envelope to a published key with a device key (confirm.SealEnvelope).
package vaulttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

// Receiver is a paired receiver as the fake keeps it.
type Receiver struct {
	ID         string
	Name       string
	Identity   []byte
	CapHash    [32]byte
	Ticket     string
	Backends   []string
	Mode       string
	Revoked    bool
	Superseded [][]byte
}

// Key is a short-lived key vaultd published.
type Key struct {
	Rcv      string
	Req      string
	Round    int
	Pub      []byte
	NotAfter int64
	Label    string
}

// Report is an outcome vaultd reported.
type Report struct {
	Rcv     string
	Req     string
	Outcome string
	Detail  string
	Tab     string
}

// Vault is the fake. Hub is the address vaultd pairs with (the httptest server's URL). Issuer is what the hub calls
// itself ($HUB_ISSUER): the pair answer names it, and key statements and envelopes are bound to it (by default it is
// Hub; a test may set another loopback spelling to prove vaultd uses the answer, not the typed address).
type Vault struct {
	Hub    string
	Issuer string
	// OmitIssuer makes the pair answer leave `hub` out, like a vault from before the field existed.
	OmitIssuer bool
	Server     *httptest.Server
	// HoldMax bounds how long a poll or repair is held (tests keep it short).
	HoldMax time.Duration

	mu        sync.Mutex
	codes     map[string]bool
	receivers map[string]*Receiver
	events    map[string][]wire.Event
	nonces    map[string]bool
	wake      chan struct{}
	// RepairAnswer decides a re-pair: "approved", "denied" or "pending" (default "approved").
	RepairAnswer string

	Keys    chan Key
	Reports chan Report
	// Bodies records every raw request body (for leak checks).
	Bodies [][]byte
	// Calls counts calls by op.
	Calls map[string]int
}

// New starts a fake vault.
func New() *Vault {
	v := &Vault{
		HoldMax:      300 * time.Millisecond,
		codes:        map[string]bool{},
		receivers:    map[string]*Receiver{},
		events:       map[string][]wire.Event{},
		nonces:       map[string]bool{},
		wake:         make(chan struct{}),
		RepairAnswer: wire.RepairApproved,
		Keys:         make(chan Key, 64),
		Reports:      make(chan Report, 64),
		Calls:        map[string]int{},
	}
	v.Server = httptest.NewServer(http.HandlerFunc(v.serve))
	v.Hub = v.Server.URL
	v.Issuer = v.Hub
	return v
}

// issuer is the hub string statements and envelopes are bound to: Issuer, or Hub when a test left it empty (a test
// that builds Vault without New).
func (v *Vault) issuer() string {
	if v.Issuer != "" {
		return v.Issuer
	}
	return v.Hub
}

// Close stops the server.
func (v *Vault) Close() { v.Server.Close() }

// AddCode opens a pairing code (normalised form).
func (v *Vault) AddCode(code string) {
	v.mu.Lock()
	v.codes[code] = true
	v.mu.Unlock()
}

// Receiver gives a receiver by id.
func (v *Vault) Receiver(id string) *Receiver {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.receivers[id]
}

// Only is the single receiver (tests pair one).
func (v *Vault) Only() *Receiver {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, r := range v.receivers {
		if !r.Revoked {
			return r
		}
	}
	return nil
}

// Push queues an event for a receiver and wakes its poll.
func (v *Vault) Push(rcv string, ev wire.Event) {
	v.mu.Lock()
	v.events[rcv] = append(v.events[rcv], ev)
	close(v.wake)
	v.wake = make(chan struct{})
	v.mu.Unlock()
}

// Revoke revokes a receiver.
func (v *Vault) Revoke(rcv string) {
	v.mu.Lock()
	if r := v.receivers[rcv]; r != nil {
		r.Revoked = true
	}
	close(v.wake)
	v.wake = make(chan struct{})
	v.mu.Unlock()
}

// NewDevice is a phone's device signing key.
func NewDevice() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// Seal plays the phone: it seals values to a published key for request req with the context vault would write.
func (v *Vault) Seal(dev *ecdsa.PrivateKey, k Key, site, login, password, target string, exp int64) string {
	ctx, _ := json.Marshal(map[string]any{"v": 1, "req": k.Req, "rcv": k.Rcv, "alias": "bank.example", "target": target,
		"exp": exp})
	values := map[string]string{"password": password}
	if login != "" {
		values["login"] = login
	}
	env, err := confirm.SealEnvelope(dev, k.Pub, confirm.Envelope{
		V: confirm.EnvelopeVersion, Confirm: wire.Module + ":" + k.Req, Request: confirm.Encode(make([]byte, 32)),
		Context: string(ctx), Values: values, Bound: map[string]string{"site": site},
		ApprovedAt: time.Now().UnixMilli(),
	}, v.issuer(), wire.Module, k.Rcv)
	if err != nil {
		panic(err)
	}
	return env
}

func randID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func randCap() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	op, ok := strings.CutPrefix(r.URL.Path, "/api/vault/public/v1/")
	if r.Method != http.MethodPost || !ok {
		answer(w, http.StatusNotFound, wire.ErrorAnswer{Error: "not_found"})
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	v.mu.Lock()
	v.Bodies = append(v.Bodies, raw)
	v.Calls[op]++
	v.mu.Unlock()
	var body wire.Body
	if json.Unmarshal(raw, &body) != nil {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	payload, _, err := wire.Open(body)
	if err != nil {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	switch op {
	case wire.OpPair:
		v.pair(w, body, payload)
	case wire.OpRepair:
		v.repair(w, r, body, payload)
	default:
		v.authorized(w, r, op, body, payload)
	}
}

func (v *Vault) fresh(ts int64, n string) bool {
	if d := time.Since(time.Unix(ts, 0)); d > 2*time.Minute || d < -2*time.Minute {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.nonces[n] {
		return false
	}
	v.nonces[n] = true
	return true
}

func (v *Vault) pair(w http.ResponseWriter, body wire.Body, payload []byte) {
	var p wire.Pair
	if json.Unmarshal(payload, &p) != nil {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil || wire.VerifyBody(pub, wire.OpPair, body) != nil || !v.fresh(p.TS, p.N) {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.codes[p.Code] {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	for _, r := range v.receivers {
		if r.Name == p.Name && !r.Revoked {
			answer(w, http.StatusConflict, wire.ErrorAnswer{Error: wire.ErrNameTaken})
			return
		}
	}
	delete(v.codes, p.Code)
	c := randCap()
	rc := &Receiver{ID: randID("rcv_"), Name: p.Name, Identity: pub, CapHash: sha256.Sum256([]byte(c)),
		Backends: p.Backends, Mode: p.Mode}
	ans := wire.PairAnswer{Rcv: rc.ID, Cap: c, Name: p.Name, Fingerprint: confirm.Fingerprint(pub)}
	if !v.OmitIssuer {
		ans.Hub = v.issuer()
	}
	if p.Mode == wire.ModeMemory {
		rc.Ticket = randCap()
		ans.Ticket = rc.Ticket
	}
	v.receivers[rc.ID] = rc
	answer(w, http.StatusOK, ans)
}

func (v *Vault) repair(w http.ResponseWriter, r *http.Request, body wire.Body, payload []byte) {
	var p wire.Repair
	if json.Unmarshal(payload, &p) != nil {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil || wire.VerifyBody(pub, wire.OpRepair, body) != nil || !v.fresh(p.TS, p.N) {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	v.mu.Lock()
	old := v.receivers[p.Old]
	ok := old != nil && !old.Revoked && old.Ticket != "" && subtle.ConstantTimeCompare([]byte(old.Ticket), []byte(p.Ticket)) == 1
	decision := v.RepairAnswer
	v.mu.Unlock()
	if !ok {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	switch decision {
	case wire.RepairPending:
		hold(r, v.HoldMax)
		answer(w, http.StatusOK, wire.RepairAnswer{Status: wire.RepairPending})
	case "denied":
		v.mu.Lock()
		old.Revoked = true
		v.mu.Unlock()
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
	default:
		c, t := randCap(), randCap()
		v.mu.Lock()
		old.Revoked = true
		nr := &Receiver{ID: randID("rcv_"), Name: old.Name, Identity: pub, CapHash: sha256.Sum256([]byte(c)),
			Ticket: t, Backends: old.Backends, Mode: old.Mode, Superseded: append(old.Superseded, old.Identity)}
		v.receivers[nr.ID] = nr
		v.mu.Unlock()
		answer(w, http.StatusOK, wire.RepairAnswer{Status: wire.RepairApproved, Rcv: nr.ID, Cap: c, Ticket: t,
			Fingerprint: confirm.Fingerprint(pub)})
	}
}

func hold(r *http.Request, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-r.Context().Done():
	case <-t.C:
	}
}

func (v *Vault) authorized(w http.ResponseWriter, r *http.Request, op string, body wire.Body, payload []byte) {
	var c wire.Common
	if json.Unmarshal(payload, &c) != nil {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	v.mu.Lock()
	rc := v.receivers[c.Rcv]
	v.mu.Unlock()
	h := sha256.Sum256([]byte(c.Cap))
	if rc == nil || subtle.ConstantTimeCompare(h[:], rc.CapHash[:]) != 1 || wire.VerifyBody(rc.Identity, op, body) != nil ||
		!v.fresh(c.TS, c.N) {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	if rc.Revoked {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrRevoked})
		return
	}
	switch op {
	case wire.OpPoll:
		v.poll(w, r, rc.ID)
	case wire.OpKey:
		var k wire.Key
		if json.Unmarshal(payload, &k) != nil {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		pub, err := confirm.DecodeKey(k.Pub)
		if err != nil || k.Kid != confirm.KID(pub) {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		// As the phone does: the statement, with the request id as the nonce.
		if _, _, err := confirm.CheckReceiverKey(v.issuer(), wire.Module, receiverOf(rc, k), time.Now()); err != nil {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		v.Keys <- Key{Rcv: rc.ID, Req: k.Req, Round: k.Round, Pub: pub, NotAfter: k.NotAfter, Label: k.Label}
		answer(w, http.StatusOK, struct{}{})
	case wire.OpReport:
		var rep wire.Report
		if json.Unmarshal(payload, &rep) != nil {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		v.Reports <- Report{Rcv: rc.ID, Req: rep.Req, Outcome: rep.Outcome, Detail: rep.Detail, Tab: rep.Tab}
		answer(w, http.StatusOK, struct{}{})
	case wire.OpUnpair:
		v.mu.Lock()
		rc.Revoked = true
		v.mu.Unlock()
		answer(w, http.StatusOK, struct{}{})
	default:
		answer(w, http.StatusNotFound, wire.ErrorAnswer{Error: "not_found"})
	}
}

// receiverOf is the confirm receiver the phone would check for a published key.
func receiverOf(rc *Receiver, k wire.Key) contract.ConfirmReceiver {
	return contract.ConfirmReceiver{ID: rc.ID, Name: rc.Name, Identity: confirm.Encode(rc.Identity), Key: k.Pub,
		KeyExp: k.NotAfter, KeyNonce: k.Req, KeySig: k.Sig}
}

func (v *Vault) poll(w http.ResponseWriter, r *http.Request, rcv string) {
	deadline := time.Now().Add(v.HoldMax)
	for {
		v.mu.Lock()
		evs := v.events[rcv]
		revoked := v.receivers[rcv].Revoked
		wake := v.wake
		if len(evs) > 0 || revoked {
			delete(v.events, rcv)
			v.mu.Unlock()
			if revoked {
				evs = append(evs, wire.Event{Type: wire.EventRevoked})
			}
			answer(w, http.StatusOK, wire.PollAnswer{Events: evs})
			return
		}
		v.mu.Unlock()
		left := time.Until(deadline)
		if left <= 0 {
			answer(w, http.StatusOK, wire.PollAnswer{Events: []wire.Event{}})
			return
		}
		t := time.NewTimer(left)
		select {
		case <-r.Context().Done():
			t.Stop()
			return
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
}
