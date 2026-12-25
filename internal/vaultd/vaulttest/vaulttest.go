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
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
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
	// Mode and Rules (v1.4): a sign-up's key after its pre-check.
	Mode  string
	Rules *wire.Rules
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
// itself ($HUB_ISSUER): pair_start and pair_wait name it, and key statements and envelopes are bound to it (by default
// it is Hub; a test may set another loopback spelling to prove vaultd uses the answer, not the typed address).
type Vault struct {
	Hub    string
	Issuer string
	// OmitIssuer makes pair_start leave `hub` out (a broken vault: vaultd must refuse it).
	OmitIssuer bool
	Server     *httptest.Server
	// HoldMax bounds how long a poll, a pair_wait or a repair is held (tests keep it short).
	HoldMax time.Duration
	// tamper, when set (Tamper), changes a pair_wait answer with status paired before it goes out.
	tamper func(*wire.PairWaitAnswer)

	mu        sync.Mutex
	pending   map[string]*Pending // pairings v2 by code
	receivers map[string]*Receiver
	events    map[string][]wire.Event
	sticky    map[string]map[string]string // rcv → request → envelope, answered on every poll until its report
	nonces    map[string]bool
	wake      chan struct{}
	limit     *bucket
	repairDev string // the device key a re-pair answer names (SetRepairDevice)
	// RepairAnswer decides a re-pair: "approved", "denied" or "pending" (default "approved").
	RepairAnswer string
	// V110 makes the fake refuse, as invalid, a report whose outcome a v1.1.0 module does not know (the v1.1.1
	// outcomes not_accepted, login_rejected, login_sent), as that module does; refused records them.
	V110 bool
	// V13 makes the fake refuse, as invalid, a report whose outcome a v1.3 module does not know (v1.4's captcha), as
	// that module does; refused records them.
	V13     bool
	refused []Report

	Keys    chan Key
	Reports chan Report
	// Bodies records every raw request body (for leak checks).
	Bodies [][]byte
	// Calls counts calls by op.
	Calls map[string]int
	// Limited counts the calls answered 429 by the rate limit (SetRateLimit).
	Limited int
}

// New starts a fake vault.
func New() *Vault {
	v := &Vault{
		HoldMax:      300 * time.Millisecond,
		pending:      map[string]*Pending{},
		receivers:    map[string]*Receiver{},
		events:       map[string][]wire.Event{},
		sticky:       map[string]map[string]string{},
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

// Push queues events for a receiver and wakes its poll; events pushed together go out in one answer.
func (v *Vault) Push(rcv string, evs ...wire.Event) {
	v.mu.Lock()
	v.events[rcv] = append(v.events[rcv], evs...)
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

// SealSignup plays the phone for a sign-up (§9.5): the context carries the mode, the envelope the phone's mint mark,
// the values the login and the password the phone made, the bound texts the origin and the alias.
func (v *Vault) SealSignup(dev *ecdsa.PrivateKey, k Key, site, login, password, target string, exp int64) string {
	ctx, _ := json.Marshal(map[string]any{"v": 1, "req": k.Req, "rcv": k.Rcv, "alias": "example.com", "target": target,
		"exp": exp, "mode": wire.ModeSignup})
	env, err := confirm.SealEnvelope(dev, k.Pub, confirm.Envelope{
		V: confirm.EnvelopeVersion, Confirm: wire.Module + ":" + k.Req, Request: confirm.Encode(make([]byte, 32)),
		Context: string(ctx), Values: map[string]string{"login": login, "password": password},
		Bound: map[string]string{"site": site, "alias": "example.com"}, ApprovedAt: time.Now().UnixMilli(), Mint: true,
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
	retry, limited := v.limit.take(time.Now())
	if limited {
		v.Limited++
	}
	v.mu.Unlock()
	if limited {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		answer(w, http.StatusTooManyRequests, wire.ErrorAnswer{Error: wire.ErrRateLimited})
		return
	}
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
	case wire.OpPairStart:
		v.pairStart(w, body, payload)
	case wire.OpPairWait:
		v.pairWait(w, r, body, payload)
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
	decision, repairDev := v.RepairAnswer, v.repairDev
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
			Fingerprint: confirm.Fingerprint(pub), Device: repairDev})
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
		if k.Mode != "" && k.Mode != wire.ModeSignup || k.Rules != nil && !k.Rules.Valid() {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		v.Keys <- Key{Rcv: rc.ID, Req: k.Req, Round: k.Round, Pub: pub, NotAfter: k.NotAfter, Label: k.Label,
			Mode: k.Mode, Rules: k.Rules}
		answer(w, http.StatusOK, struct{}{})
	case wire.OpReport:
		var rep wire.Report
		if json.Unmarshal(payload, &rep) != nil {
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		got := Report{Rcv: rc.ID, Req: rep.Req, Outcome: rep.Outcome, Detail: rep.Detail, Tab: rep.Tab}
		v.mu.Lock()
		if v.V110 && !slices.Contains(v110Outcomes, rep.Outcome) || v.V13 && rep.Outcome == wire.OutcomeCaptcha {
			v.refused = append(v.refused, got)
			v.mu.Unlock()
			answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
			return
		}
		delete(v.sticky[rc.ID], rep.Req)
		v.mu.Unlock()
		v.Reports <- got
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

// v110Outcomes are the outcomes a v1.1.0 module accepts in a report.
var v110Outcomes = []string{wire.OutcomeDone, wire.OutcomeNeedsCode, wire.OutcomeRejected, wire.OutcomeWrongSite,
	wire.OutcomeNoLoginForm, wire.OutcomeTargetGone, wire.OutcomeBackendUnavailable, wire.OutcomeTimeout,
	wire.OutcomeEnvelopeInvalid}

// Refused are the reports the fake refused as a v1.1.0 or v1.3 module would (V110, V13), in order.
func (v *Vault) Refused() []Report {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.refused)
}

// receiverOf is the confirm receiver the phone would check for a published key.
func receiverOf(rc *Receiver, k wire.Key) contract.ConfirmReceiver {
	return contract.ConfirmReceiver{ID: rc.ID, Name: rc.Name, Identity: confirm.Encode(rc.Identity), Key: k.Pub,
		KeyExp: k.NotAfter, KeyNonce: k.Req, KeySig: k.Sig}
}

func (v *Vault) poll(w http.ResponseWriter, r *http.Request, rcv string) {
	deadline := time.Now().Add(v.HoldMax)
	v.mu.Lock()
	for code, p := range v.pending {
		if p.answer.Rcv == rcv { // the receiver's first poll ends its pairing record (B2)
			delete(v.pending, code)
		}
	}
	v.mu.Unlock()
	for {
		v.mu.Lock()
		evs := v.events[rcv]
		for req, env := range v.sticky[rcv] {
			evs = append(evs, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: env})
		}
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

// PushEnvelope hands out an envelope as vault does: on every poll of the receiver until its report arrives.
func (v *Vault) PushEnvelope(rcv, req, envelope string) {
	v.mu.Lock()
	if v.sticky[rcv] == nil {
		v.sticky[rcv] = map[string]string{}
	}
	v.sticky[rcv][req] = envelope
	v.wakeAll()
	v.mu.Unlock()
}

// wakeAll ends every held call's wait. v.mu is held.
func (v *Vault) wakeAll() {
	close(v.wake)
	v.wake = make(chan struct{})
}

// bucket is the hub's rate limit of a module's public sub-path per address: a token bucket.
type bucket struct {
	rate   float64 // tokens a second
	burst  float64
	tokens float64
	last   time.Time
}

// SetRateLimit makes the fake answer 429 with Retry-After, as the hub does, above perMinute calls a minute with a
// burst of burst (the hub: 30 and 10).
func (v *Vault) SetRateLimit(perMinute, burst int) {
	v.mu.Lock()
	v.limit = &bucket{rate: float64(perMinute) / 60, burst: float64(burst), tokens: float64(burst), last: time.Now()}
	v.mu.Unlock()
}

// take spends a token; without one it gives the seconds until the next.
func (b *bucket) take(now time.Time) (retry int, limited bool) {
	if b == nil {
		return 0, false
	}
	b.tokens = math.Min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return 0, false
	}
	return int(math.Ceil((1 - b.tokens) / b.rate)), true
}

// CallCount is how many calls of op came in.
func (v *Vault) CallCount(op string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.Calls[op]
}

// LimitedCount is how many calls the rate limit answered 429.
func (v *Vault) LimitedCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.Limited
}

// SetRepairDevice makes approved re-pairs name dev as the phone that approved them (nil: no device, as a vault from
// before the field).
func (v *Vault) SetRepairDevice(dev *ecdsa.PrivateKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.repairDev = ""
	if dev != nil {
		v.repairDev = confirm.Encode(confirm.PublicKey(dev))
	}
}
