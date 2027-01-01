package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

const hub = "https://hub.example.com"

// clock is a settable clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// syncBuf is a log sink the test reads.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t     *testing.T
	ctx   context.Context
	svc   *Service
	store *store.Memory
	clock *clock
	logs  *syncBuf
	alice Caller
	phone *phone
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := &clock{t: time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)}
	logs := &syncBuf{}
	st := store.NewMemory()
	svc, err := New(Config{Store: st, KEK: crypt.NewDataKey(), Hub: hub, Now: clk.now,
		Log: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, ctx: context.Background(), svc: svc, store: st, clock: clk, logs: logs,
		alice: Caller{Acc: "acc_family", Sub: "per_alice", Client: "claude"}, phone: newPhone(t)}
}

// state is the person's state as stored.
func (e *env) state(c Caller) *State {
	e.t.Helper()
	st, err := e.svc.view(e.ctx, c.Acc, c.Sub)
	if err != nil {
		e.t.Fatal(err)
	}
	return &st
}

// phone plays the person's iPhone: its device keys, the bundles it seals, its answers.
type phone struct {
	t     *testing.T
	agree *ecdh.PrivateKey
	sign  *ecdsa.PrivateKey // the device signing key: decisions and envelopes
	bkey  *ecdsa.PrivateKey // the bundle key: never registered, signs the bundles this phone seals (FX-M1)
}

func newPhone(t *testing.T) *phone {
	agree, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bkey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &phone{t: t, agree: agree, sign: sign, bkey: bkey}
}

// bundle seals a login and a password for a form, with the submission's text fields bound in, as the app does.
func (p *phone) bundle(c Caller, form string, values map[string]string, login, password string) string {
	p.t.Helper()
	bound := map[string]string{}
	for k, v := range values {
		if v != "" {
			bound[k] = v
		}
	}
	b, err := confirm.SealBundle(p.bkey, p.agree.PublicKey().Bytes(), confirm.Bundle{V: 1,
		Values: map[string]string{"login": login, "password": password}, Bound: bound}, hub, wire.Module, c.Acc, c.Sub, form)
	if err != nil {
		p.t.Fatal(err)
	}
	return b
}

// approve does what the phone does after Face ID for a confirmation with a receiver: it opens the bundle, checks
// expect and the receiver's key, seals the envelope and signs the decision.
func (p *phone) approve(item contract.OutboxItem, now time.Time) contract.NotifyResult {
	p.t.Helper()
	if err := confirm.CheckItem(item); err != nil {
		p.t.Fatalf("the item breaks the contract: %v", err)
	}
	b, err := confirm.OpenBundle(p.agree, confirm.PublicKey(p.bkey), item.Bundle.Value, hub, wire.Module, item.Account, item.Person, item.Bundle.Form)
	if err != nil {
		p.t.Fatalf("the bundle does not open: %v", err)
	}
	if !confirm.CheckExpect(b, item.Bundle.Expect) {
		p.t.Fatal("expect does not hold")
	}
	_, key, err := confirm.CheckReceiverKey(hub, wire.Module, *item.Bundle.Receiver, now)
	if err != nil {
		p.t.Fatalf("the receiver key does not check: %v", err)
	}
	req := confirm.RequestHash(hub, wire.Module, item)
	ms := now.UnixMilli()
	env, err := confirm.SealEnvelope(p.sign, key, confirm.Envelope{V: 1, Confirm: item.ID, Request: confirm.Encode(req),
		Context: item.Bundle.Context, Values: b.Values, Bound: b.Bound, ApprovedAt: ms}, hub, wire.Module,
		item.Bundle.Receiver.ID)
	if err != nil {
		p.t.Fatal(err)
	}
	return p.decide(item, contract.ResultApproved, "", env, now)
}

// decide signs a decision without an envelope (a denial, a failure, a re-pair approval).
func (p *phone) decide(item contract.OutboxItem, state, reason, env string, now time.Time) contract.NotifyResult {
	pub := confirm.PublicKey(p.sign)
	req := confirm.RequestHash(hub, wire.Module, item)
	d := confirm.Decision{Request: req, Decision: state, Reason: reason, DeviceKey: confirm.KID(pub),
		DecidedAt: now.UnixMilli(), Envelope: env}
	sig, err := confirm.Sign(p.sign, d.Statement())
	if err != nil {
		p.t.Fatal(err)
	}
	return contract.NotifyResult{ID: item.ID, State: state, Reason: reason, Device: "iPhone",
		At: now.UTC().Format(time.RFC3339), Confirm: &contract.ConfirmAnswer{Via: contract.ViaDevice,
			DecidedAt: d.DecidedAt, DeviceKey: d.DeviceKey, DevicePub: confirm.Encode(pub),
			Request: confirm.Encode(req), Sig: confirm.Encode(sig), Envelope: env}}
}

// receiver plays vaultd.
type receiver struct {
	e        *env
	identity *ecdsa.PrivateKey
	rcv, cap string
	ticket   string
	inst     string                      // the vaultd process id it calls with (wire.Common.Inst)
	label    string                      // the name it gives targets in its keys (wire.Key.Label)
	keys     map[string]*ecdh.PrivateKey // req/round -> short-lived key
	backends []string                    // the backends it declares at pairing; nil: paseo
}

func (e *env) newReceiver() *receiver {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	return &receiver{e: e, identity: k, inst: randomB64(16), keys: map[string]*ecdh.PrivateKey{}}
}

func (r *receiver) pub() string { return confirm.Encode(confirm.PublicKey(r.identity)) }

func (r *receiver) fingerprint() string { return confirm.Fingerprint(confirm.PublicKey(r.identity)) }

func (r *receiver) common() wire.Common {
	return wire.Common{Rcv: r.rcv, Cap: r.cap, TS: r.e.clock.now().Unix(), N: wire.Nonce(), Inst: r.inst}
}

// call signs payload for op with the receiver's identity key and sends it.
func (r *receiver) call(op string, payload any) (any, error) {
	r.e.t.Helper()
	return r.callAs(r.identity, op, payload)
}

func (r *receiver) callAs(k *ecdsa.PrivateKey, op string, payload any) (any, error) {
	r.e.t.Helper()
	b, err := wire.Sign(k, op, payload)
	if err != nil {
		r.e.t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	return r.e.svc.Receive(r.e.ctx, op, raw)
}

// pair pairs the receiver as pairing v2 goes (PROTOCOL §8.3): pair_start, the person enters its code in the form pair,
// the phone approves the trust confirmation (which the hub then acknowledges), and pair_wait hands the pairing out.
func (r *receiver) pair(c Caller, name, mode string) {
	r.e.t.Helper()
	code := r.start(name, mode)
	if _, err := r.e.submitPair(c, code); err != nil {
		r.e.t.Fatalf("the form pair: %v", err)
	}
	item := r.e.trustItem(c, code)
	if err := r.e.svc.Result(r.e.ctx, c, r.e.phone.decide(item, contract.ResultApproved, "", "", r.e.clock.now())); err != nil {
		r.e.t.Fatalf("the trust result: %v", err)
	}
	if err := r.e.svc.Outbox().Ack(r.e.ctx, []string{item.ID}); err != nil {
		r.e.t.Fatal(err)
	}
	a, err := r.waitPair(0)
	if err != nil || a.Status != wire.PairPaired {
		r.e.t.Fatalf("pair_wait: %+v %v", a, err)
	}
	if a.Fingerprint != r.fingerprint() || a.Hub != hub || !wire.ReceiverName.MatchString(a.Name) ||
		a.Device != confirm.Encode(confirm.PublicKey(r.e.phone.sign)) || (a.Ticket != "") != (mode == wire.ModeMemory) {
		r.e.t.Fatalf("the pairing handed out is not right: %+v", a)
	}
	r.rcv, r.cap, r.ticket = a.Rcv, a.Cap, a.Ticket
}

// start calls pair_start and returns the code.
func (r *receiver) start(name, mode string) string {
	r.e.t.Helper()
	backends := r.backends
	if backends == nil {
		backends = []string{"paseo"}
	}
	res, err := r.call(wire.OpPairStart, wire.PairStart{Pub: r.pub(), Name: name, Backends: backends,
		Mode: mode, TS: r.e.clock.now().Unix(), N: wire.Nonce(), Inst: r.inst})
	if err != nil {
		r.e.t.Fatalf("pair_start: %v", err)
	}
	a := res.(wire.PairStartAnswer)
	if a.Code != wire.PairCode(r.fingerprint()) || a.Hub != hub {
		r.e.t.Fatalf("pair_start answered %+v", a)
	}
	return a.Code
}

// waitPair calls pair_wait.
func (r *receiver) waitPair(wait int) (wire.PairWaitAnswer, error) {
	r.e.t.Helper()
	res, err := r.call(wire.OpPairWait, wire.PairWait{Pub: r.pub(), Wait: wait, TS: r.e.clock.now().Unix(),
		N: wire.Nonce(), Inst: r.inst})
	if err != nil {
		return wire.PairWaitAnswer{}, err
	}
	return res.(wire.PairWaitAnswer), nil
}

// poll polls once without waiting.
func (r *receiver) poll() []wire.Event {
	r.e.t.Helper()
	res, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()})
	if err != nil {
		r.e.t.Fatalf("poll: %v", err)
	}
	return res.(wire.PollAnswer).Events
}

// publish makes and publishes a short-lived key for a request and round.
func (r *receiver) publish(req string, round int, notAfter int64) error {
	r.e.t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		r.e.t.Fatal(err)
	}
	r.keys[req+"/"+strconv.Itoa(round)] = k
	return r.publishKey(req, round, k.PublicKey().Bytes(), notAfter)
}

func (r *receiver) publishKey(req string, round int, pub []byte, notAfter int64) error {
	sig, err := confirm.Sign(r.identity, confirm.ReceiverKeyStatement(hub, wire.Module, r.rcv, pub, notAfter, req))
	if err != nil {
		r.e.t.Fatal(err)
	}
	_, err = r.call(wire.OpKey, wire.Key{Common: r.common(), Req: req, Round: round, Kid: confirm.KID(pub),
		Pub: confirm.Encode(pub), NotAfter: notAfter, Sig: confirm.Encode(sig), Label: r.label})
	return err
}

// answer publishes a key for every key_needed event.
func (r *receiver) answer(events []wire.Event) {
	r.e.t.Helper()
	for _, ev := range events {
		if ev.Type == wire.EventKeyNeeded {
			if err := r.publish(ev.Req, ev.Round, ev.NotAfter); err != nil {
				r.e.t.Fatalf("key: %v", err)
			}
		}
	}
}

func (r *receiver) report(req, outcome string) {
	r.e.t.Helper()
	if _, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: req, Outcome: outcome}); err != nil {
		r.e.t.Fatalf("report: %v", err)
	}
}

// submitPair sends the form pair with a code, as the iPhone app does after a scan or typing.
func (e *env) submitPair(c Caller, code string) (contract.TabActionResult, error) {
	return e.svc.FormPost(e.ctx, c, formPair, contract.FormRequest{Values: map[string]string{"code": code},
		Action: actPair})
}

// trustItem is the trust confirmation of the person's receiver whose pairing has this code.
func (e *env) trustItem(c Caller, code string) contract.OutboxItem {
	e.t.Helper()
	for _, rc := range e.state(c).Receivers {
		if rc.Pair != nil && rc.Pair.Code == code {
			return e.item(trustID(rc.ID))
		}
	}
	e.t.Fatal("no receiver waits for its trust confirmation")
	return contract.OutboxItem{}
}

// addRecord adds a record through the add form, as the iPhone app sends it.
func (e *env) addRecord(c Caller, site, alias, login, password string) contract.TabActionResult {
	e.t.Helper()
	res, err := e.submitAdd(c, site, alias, login, password)
	if err != nil {
		e.t.Fatalf("add: %v", err)
	}
	return res
}

func (e *env) submitAdd(c Caller, site, alias, login, password string) (contract.TabActionResult, error) {
	values := map[string]string{"site": site, "alias": alias, "hint": ""}
	return e.svc.FormPost(e.ctx, c, formAdd, contract.FormRequest{Values: values, Action: formAdd,
		Bundle: e.phone.bundle(c, formAdd, values, login, password)})
}

// pick chooses a login for request id, or pickNone, in the form the attention card opens.
func (e *env) pick(c Caller, id, choice string) (contract.TabActionResult, error) {
	e.t.Helper()
	return e.svc.FormPost(e.ctx, c, formPick, contract.FormRequest{Action: actPickPrefix + id,
		Values: map[string]string{fieldLogin: choice}})
}

// outbox is the outbox as the hub reads it.
func (e *env) outbox() []contract.OutboxItem {
	e.t.Helper()
	items, err := e.svc.Outbox().Pending(e.ctx, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return items
}

func (e *env) item(id string) contract.OutboxItem {
	e.t.Helper()
	for _, it := range e.outbox() {
		if it.ID == id {
			return it
		}
	}
	e.t.Fatalf("no outbox item %s", id)
	return contract.OutboxItem{}
}

func (e *env) login(c Caller, in LoginIn) (string, string) {
	e.t.Helper()
	res, err := e.svc.Login(e.ctx, c, in)
	if err != nil {
		e.t.Fatalf("login: %v", err)
	}
	d := res.Data.(map[string]string)
	return d["request_id"], d["code"]
}

func (e *env) wait(c Caller, id string) map[string]string {
	e.t.Helper()
	zero := 0
	res, err := e.svc.Wait(e.ctx, c, id, &zero)
	if err != nil {
		e.t.Fatalf("wait: %v", err)
	}
	return res.Data.(map[string]string)
}

func toolCode(err error) string {
	var te *ToolError
	if errors.As(err, &te) {
		return te.Code
	}
	return ""
}

func apiCode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func refusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// mint does what the phone does after Face ID for a mint confirmation (family-hub §1.4): it makes every generate
// value, seals the new bundle to itself with the given values and the bound texts, seals the same values to the
// receiver's key with the mint mark and signs the v2 decision over both. It returns the result and the generated values.
func (p *phone) mint(item contract.OutboxItem, now time.Time) (contract.NotifyResult, map[string]string) {
	p.t.Helper()
	if err := confirm.CheckItem(item); err != nil {
		p.t.Fatalf("the item breaks the contract: %v", err)
	}
	m := item.Mint
	values := map[string]string{}
	for k, v := range m.Values {
		values[k] = v
	}
	made := map[string]string{}
	for k, rule := range m.Generate {
		v, err := confirm.Generate(rand.Reader, rule, nil)
		if err != nil {
			p.t.Fatalf("generate %s: %v", k, err)
		}
		values[k], made[k] = v, v
	}
	bundle, err := confirm.SealBundle(p.bkey, p.agree.PublicKey().Bytes(), confirm.Bundle{V: 1, Values: values,
		Bound: m.Bound}, hub, wire.Module, item.Account, item.Person, m.Form)
	if err != nil {
		p.t.Fatal(err)
	}
	env := ""
	if m.Receiver != nil {
		_, key, err := confirm.CheckReceiverKey(hub, wire.Module, *m.Receiver, now)
		if err != nil {
			p.t.Fatalf("the receiver key does not check: %v", err)
		}
		req := confirm.RequestHash(hub, wire.Module, item)
		if env, err = confirm.SealEnvelope(p.sign, key, confirm.Envelope{V: 1, Confirm: item.ID,
			Request: confirm.Encode(req), Context: m.Context, Values: values, Bound: m.Bound,
			ApprovedAt: now.UnixMilli(), Mint: true}, hub, wire.Module, m.Receiver.ID); err != nil {
			p.t.Fatal(err)
		}
	}
	return p.decideMint(item, contract.ResultApproved, "", env, bundle, now), made
}

// decideMint signs a v2 decision of a mint confirmation (a denial and a failure carry neither envelope nor bundle).
func (p *phone) decideMint(item contract.OutboxItem, state, reason, env, bundle string, now time.Time) contract.NotifyResult {
	pub := confirm.PublicKey(p.sign)
	req := confirm.RequestHash(hub, wire.Module, item)
	d := confirm.Decision{Request: req, Decision: state, Reason: reason, DeviceKey: confirm.KID(pub),
		DecidedAt: now.UnixMilli(), Envelope: env, Mint: true, Bundle: bundle}
	sig, err := confirm.Sign(p.sign, d.Statement())
	if err != nil {
		p.t.Fatal(err)
	}
	return contract.NotifyResult{ID: item.ID, State: state, Reason: reason, Device: "iPhone",
		At: now.UTC().Format(time.RFC3339), Confirm: &contract.ConfirmAnswer{Via: contract.ViaDevice,
			DecidedAt: d.DecidedAt, DeviceKey: d.DeviceKey, DevicePub: confirm.Encode(pub),
			Request: confirm.Encode(req), Sig: confirm.Encode(sig), Envelope: env, Bundle: bundle}}
}

// publishSignup publishes a sign-up's key as a receiver of v1.4 does after its pre-check: with the mode and the
// sign-up form's rules. mode "" plays a receiver that predates sign-ups.
func (r *receiver) publishSignup(req string, notAfter int64, mode string, rules *wire.Rules) error {
	r.e.t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		r.e.t.Fatal(err)
	}
	r.keys[req+"/2"] = k
	pub := k.PublicKey().Bytes()
	sig, err := confirm.Sign(r.identity, confirm.ReceiverKeyStatement(hub, wire.Module, r.rcv, pub, notAfter, req))
	if err != nil {
		r.e.t.Fatal(err)
	}
	_, err = r.call(wire.OpKey, wire.Key{Common: r.common(), Req: req, Round: 2, Kid: confirm.KID(pub),
		Pub: confirm.Encode(pub), NotAfter: notAfter, Sig: confirm.Encode(sig), Label: r.label, Mode: mode, Rules: rules})
	return err
}

func (r *receiver) reportDetail(req, outcome, detail string) {
	r.e.t.Helper()
	if _, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: req, Outcome: outcome,
		Detail: detail}); err != nil {
		r.e.t.Fatalf("report: %v", err)
	}
}

func (e *env) signup(c Caller, in SignupIn) (string, string) {
	e.t.Helper()
	res, err := e.svc.Signup(e.ctx, c, in)
	if err != nil {
		e.t.Fatalf("signup: %v", err)
	}
	d := res.Data.(map[string]string)
	return d["request_id"], d["code"]
}
