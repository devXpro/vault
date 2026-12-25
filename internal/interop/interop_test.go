// Package interop runs the two real halves against each other: the vaultd daemon and the vault module (its HTTP
// handler and its core, behind the hub's signed public header), with a simulated phone. Both sides share
// internal/wire and internal/origin, so this is where a disagreement about the pair answer's hub, the key statement,
// the envelope or the re-pair rules would show.
package interop

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/core"
	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/server"
	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	vstore "github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// issuer is the hub's public URL as the module knows it. vaultd is never told it: it reaches the module through a
// loopback address and has to learn the issuer from the pair answer.
const issuer = "https://hub.example.com"

const (
	site     = "https://bank.example"
	login    = "bella@example.com"
	password = "Marker-Password-5c1e"
	target   = "browser:s1/t1"
	// tab is the tab vaultd hands to the agent after a done fill (D4).
	tab = "bid_7"
	// host is the computer's name; vaultd suggests the receiver name made from it (D6).
	host = "Bellas-MacBook-Pro.local"
	name = "bellas-macbook-pro"
)

// fillBackend records what vaultd asked it to fill, and hands its own tab over after the login. A fill ends done, or
// with the outcome waiting in next.
type fillBackend struct {
	got  chan string
	next chan backend.Outcome
}

func (*fillBackend) Prefix() string { return "browser" }

func (*fillBackend) ValidTarget(t string) bool {
	return strings.HasPrefix(t, "browser:") && strings.Contains(t, "/")
}

func (b *fillBackend) Fill(_ context.Context, r backend.FillRequest) backend.FillResult {
	b.got <- string(r.Fields.Login) + "|" + string(r.Fields.Password) + "|" + strings.Join(r.Origins, ",")
	select {
	case o := <-b.next:
		return backend.FillResult{Outcome: o, Tab: tab}
	default:
		return backend.FillResult{Outcome: backend.Done, Tab: tab}
	}
}

// world is one vault module, the hub's gateway in front of its receiver API, and one person with an iPhone.
type world struct {
	t     *testing.T
	svc   *core.Service
	shim  *httptest.Server
	alice core.Caller
	phone *phone
	// held counts the pair_wait calls the gateway has in flight.
	held *atomic.Int32
}

func newWorld(t *testing.T) *world {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := contract.NewSigner(key)
	jwks := filepath.Join(t.TempDir(), "identity.jwks")
	if err := os.WriteFile(jwks, signer.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := contract.NewVerifier(contract.VerifierConfig{JWKSFile: jwks, Issuer: issuer, ModuleID: wire.Module})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	svc, err := core.New(core.Config{Store: store.NewMemory(), KEK: crypt.NewDataKey(), Hub: issuer, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	module := httptest.NewServer(server.New(server.Config{Service: svc, Verifier: verifier, Log: log, Version: "test"}))
	t.Cleanup(module.Close)
	// The gateway: vaultd calls <hub>/api/vault/public/v1/<op>; the hub signs the call and forwards it to the module
	// at /api/public/v1/<op>.
	held := &atomic.Int32{}
	shim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, ok := strings.CutPrefix(r.URL.Path, "/api/vault/public/v1/")
		if !ok || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if op == wire.OpPairWait {
			held.Add(1)
			defer held.Add(-1)
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		path := "/api/public/v1/" + op
		now := time.Now().Unix()
		tok, err := signer.Sign(contract.IdentityClaims{Issuer: issuer, Audience: wire.Module, Client: contract.ClientHub,
			Scope: contract.ScopePublic, IssuedAt: now, ExpiresAt: now + 60, ID: rand.Text(), Method: http.MethodPost,
			Target: path, BodyHash: contract.BodyHash(body)})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, module.URL+path, bytes.NewReader(body)) //nolint:gosec // G704: the test's own module server
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(contract.PublicHeader, tok)
		res, err := http.DefaultClient.Do(req) //nolint:gosec // G704: the test's own module server
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = res.Body.Close() }()
		if ra := res.Header.Get("Retry-After"); ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	t.Cleanup(shim.Close)
	return &world{t: t, svc: svc, shim: shim, alice: core.Caller{Acc: "acc_family", Sub: "per_alice", Client: "claude"},
		phone: newPhone(t), held: held}
}

// phone plays the person's iPhone: its device keys, the bundles it seals, its decisions.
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

// approve opens the bundle of a login confirmation, checks expect and the receiver's key statement against the hub's
// URL, seals the envelope to the receiver's key and signs the decision.
func (p *phone) approve(item contract.OutboxItem) contract.NotifyResult {
	p.t.Helper()
	if err := confirm.CheckItem(item); err != nil {
		p.t.Fatalf("the item breaks the contract: %v", err)
	}
	b, err := confirm.OpenBundle(p.agree, confirm.PublicKey(p.bkey), item.Bundle.Value, issuer, wire.Module, item.Account, item.Person, item.Bundle.Form)
	if err != nil {
		p.t.Fatalf("the bundle does not open: %v", err)
	}
	if !confirm.CheckExpect(b, item.Bundle.Expect) {
		p.t.Fatal("expect does not hold")
	}
	_, key, err := confirm.CheckReceiverKey(issuer, wire.Module, *item.Bundle.Receiver, time.Now())
	if err != nil {
		p.t.Fatalf("the receiver's key statement does not check against the hub's URL: %v", err)
	}
	env, err := confirm.SealEnvelope(p.sign, key, confirm.Envelope{V: 1, Confirm: item.ID,
		Request: confirm.Encode(confirm.RequestHash(issuer, wire.Module, item)), Context: item.Bundle.Context,
		Values: b.Values, Bound: b.Bound, ApprovedAt: time.Now().UnixMilli()}, issuer, wire.Module, item.Bundle.Receiver.ID)
	if err != nil {
		p.t.Fatal(err)
	}
	return p.decide(item, contract.ResultApproved, env)
}

// decide signs a decision, with or without an envelope.
func (p *phone) decide(item contract.OutboxItem, state, env string) contract.NotifyResult {
	pub := confirm.PublicKey(p.sign)
	req := confirm.RequestHash(issuer, wire.Module, item)
	now := time.Now()
	d := confirm.Decision{Request: req, Decision: state, DeviceKey: confirm.KID(pub), DecidedAt: now.UnixMilli(), Envelope: env}
	sig, err := confirm.Sign(p.sign, d.Statement())
	if err != nil {
		p.t.Fatal(err)
	}
	return contract.NotifyResult{ID: item.ID, State: state, Device: "iPhone", At: now.UTC().Format(time.RFC3339),
		Confirm: &contract.ConfirmAnswer{Via: contract.ViaDevice, DecidedAt: d.DecidedAt, DeviceKey: d.DeviceKey,
			DevicePub: confirm.Encode(pub), Request: confirm.Encode(req), Sig: confirm.Encode(sig), Envelope: env}}
}

// newSigningKey is the same iPhone (its bundle and agreement keys) after its device signing key changed, as after a
// Face ID reset: the decisions and envelopes it signs come from another key.
func (p *phone) newSigningKey() *phone {
	sign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	return &phone{t: p.t, agree: p.agree, sign: sign, bkey: p.bkey}
}

// pub is the phone's device signing key as the pairing hands it to vaultd.
func (p *phone) pub() string { return confirm.Encode(confirm.PublicKey(p.sign)) }

// trust does what the phone does with a pairing's trust confirmation: it checks the receiver's key against the code
// the person scanned or typed (no comparison by eye), then approves with Face ID: a signed decision, no envelope.
func (p *phone) trust(item contract.OutboxItem, entered string) contract.NotifyResult {
	p.t.Helper()
	if err := confirm.CheckItem(item); err != nil {
		p.t.Fatalf("the trust confirmation breaks the contract: %v", err)
	}
	if item.Kind != contract.NotifyConfirm || item.Requires != contract.RequiresDevice || item.Bundle != nil ||
		item.Trust == nil {
		p.t.Fatalf("not a trust confirmation: %+v", item)
	}
	key, err := confirm.DecodeKey(item.Trust.Identity)
	if err != nil {
		p.t.Fatal(err)
	}
	if got := wire.NormCode(confirm.Fingerprint(key)); got != wire.NormCode(entered) {
		p.t.Fatalf("the key to pin has the fingerprint %s, the person entered %s", got, entered)
	}
	if item.Trust.Name != name {
		p.t.Fatalf("the phone is asked to pair %q, want the computer's name %q", item.Trust.Name, name)
	}
	return p.decide(item, contract.ResultApproved, "")
}

// addRecord adds the test login through the add form, sealed by the phone as the app does.
func (w *world) addRecord() {
	w.t.Helper()
	values := map[string]string{"site": site, "alias": "bank.example", "hint": ""}
	bound := map[string]string{"site": site, "alias": "bank.example"} // the app leaves empty fields out
	b, err := confirm.SealBundle(w.phone.bkey, w.phone.agree.PublicKey().Bytes(), confirm.Bundle{V: 1,
		Values: map[string]string{"login": login, "password": password}, Bound: bound},
		issuer, wire.Module, w.alice.Acc, w.alice.Sub, "add")
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.svc.FormPost(context.Background(), w.alice, "add",
		contract.FormRequest{Values: values, Action: "add", Bundle: b}); err != nil {
		w.t.Fatalf("add: %v", err)
	}
}

// outbox finds an outbox item by id prefix.
func (w *world) outbox(prefix string) (contract.OutboxItem, bool) {
	w.t.Helper()
	items, err := w.svc.Outbox().Pending(context.Background(), 100)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, it := range items {
		if strings.HasPrefix(it.ID, prefix) {
			return it, true
		}
	}
	return contract.OutboxItem{}, false
}

// decided hands the phone's decision to the module, then acknowledges the item as the hub does once it delivered it.
func (w *world) decided(res contract.NotifyResult) {
	w.t.Helper()
	ctx := context.Background()
	if err := w.svc.Result(ctx, w.alice, res); err != nil {
		w.t.Fatal(err)
	}
	if err := w.svc.Outbox().Ack(ctx, []string{res.ID}); err != nil {
		w.t.Fatal(err)
	}
}

// eventually waits for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// runner is one vaultd process: a daemon running over a state directory.
type runner struct {
	d      *daemon.Daemon
	fill   *fillBackend
	ctx    context.Context // the process lifetime: the control socket passes it to pair
	cancel context.CancelFunc
	done   chan struct{}
}

func (w *world) start(dir string) *runner {
	w.t.Helper()
	fb := &fillBackend{got: make(chan string, 4), next: make(chan backend.Outcome, 1)}
	d := daemon.New(daemon.Config{Store: vstore.NewMemory(dir), Backends: []backend.Backend{fb}, Version: "test",
		Log: slog.New(slog.DiscardHandler), Hostname: func() (string, error) { return host, nil }})
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{d: d, fill: fb, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go func() { _ = d.Run(ctx); close(r.done) }()
	w.t.Cleanup(r.stop)
	return r
}

// stop ends the process; it is safe to call twice.
func (r *runner) stop() {
	r.cancel()
	<-r.done
}

func (r *runner) state() string { return r.d.Status().State }

// startPair starts a pairing as the plugin's Connect does, through the typed loopback address, and returns the code
// vaultd shows (the plugin's screen: a QR and the code in groups of four).
func (w *world) startPair(r *runner) string {
	w.t.Helper()
	if err := r.d.StartPair(r.ctx, w.shim.URL); err != nil {
		w.t.Fatalf("pair: %v", err)
	}
	st := r.d.Status()
	if st.State != daemon.StatePairing || st.Pairing == nil || st.Pairing.Phase != daemon.PhaseScan ||
		st.Pairing.QRPNG == "" || st.Pairing.Code != st.Fingerprint || st.Hub != w.shim.URL || st.Name != name ||
		!wire.PairCodeSyntax.MatchString(wire.NormCode(st.Pairing.Code)) {
		w.t.Fatalf("the status after pair: %+v", st)
	}
	return st.Pairing.Code
}

// enter is the person entering the code in the app's form pair; it returns the trust confirmation the phone gets.
// A person takes seconds to scan or type the code: vaultd's first pair_wait is held by then. (A code entered between
// two pair_wait calls shows as the confirm phase only when the next call's 25 s hold ends: vault holds a call until
// the status differs from the one it found when the call came in.)
func (w *world) enter(r *runner, code string) contract.OutboxItem {
	w.t.Helper()
	eventually(w.t, "vaultd waits for the code", func() bool { return w.held.Load() > 0 })
	if _, err := w.svc.FormPost(context.Background(), w.alice, "pair",
		contract.FormRequest{Values: map[string]string{"code": code}, Action: "pair"}); err != nil {
		w.t.Fatalf("the form pair: %v", err)
	}
	eventually(w.t, "vaultd shows the confirm phase", func() bool {
		st := r.d.Status()
		return st.Pairing != nil && st.Pairing.Phase == daemon.PhaseConfirm
	})
	var item contract.OutboxItem
	eventually(w.t, "the trust confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:pair:")
		return ok
	})
	return item
}

// pair pairs r by pairing v2: vaultd shows a code, the person types it into the app (with spaces, as the screen shows
// it), the phone checks the key against it and approves, vaultd pins that phone.
func (w *world) pair(r *runner) {
	w.t.Helper()
	code := w.startPair(r)
	w.decided(w.phone.trust(w.enter(r, code), code))
	eventually(w.t, "vaultd is paired", func() bool { return r.state() == daemon.StatePaired })
	if st := r.d.Status(); st.Pairing != nil || st.Name != name || st.Fingerprint != code || st.LastError != "" {
		w.t.Fatalf("the status once paired: %+v", st)
	}
	w.online()
}

// online waits until the module sees the receiver polling (vaultd's own status only turns online when a held poll
// ends, up to 25 s later).
func (w *world) online() {
	w.t.Helper()
	eventually(w.t, "the module sees the receiver online", func() bool {
		res, err := w.svc.Aliases(context.Background(), w.alice, name)
		return err == nil && res.Data.(map[string]any)["online"] == true
	})
}

// login asks for a login whose alias names one record: it goes straight to the phone (D8), with no pick, also the
// first time for this receiver. ph approves it; the request id is returned.
func (w *world) login(ph *phone) string {
	w.t.Helper()
	ctx := context.Background()
	res, err := w.svc.Login(ctx, w.alice, core.LoginIn{Alias: "bank.example", Receiver: name, Target: target})
	if err != nil {
		w.t.Fatalf("login: %v", err)
	}
	id := res.Data.(map[string]string)["request_id"]
	var item contract.OutboxItem
	eventually(w.t, "the confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:" + id)
		return ok
	})
	if _, picked := w.outbox("vault:pick:" + id); picked {
		w.t.Fatal("the person was asked to pick a login that only one record matches")
	}
	w.decided(ph.approve(item))
	return id
}

// filled waits for vaultd's fill and checks what it filled.
func (r *runner) filled(t *testing.T) {
	t.Helper()
	select {
	case got := <-r.fill.got:
		if want := login + "|" + password + "|" + site; got != want {
			t.Fatalf("vaultd filled %q, want %q", got, want)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("vaultd never filled")
	}
}

// ended waits until the request is over and gives vault_wait's answer.
func (w *world) ended(id string) map[string]string {
	w.t.Helper()
	var data map[string]string
	zero := 0
	eventually(w.t, "the request ends", func() bool {
		res, err := w.svc.Wait(context.Background(), w.alice, id, &zero)
		if err != nil {
			return false
		}
		data = res.Data.(map[string]string)
		return data["status"] != "waiting"
	})
	return data
}

// done runs one whole login approved by the paired phone: vaultd fills, hands its tab over and reports it, and
// vault_wait passes the tab to the assistant (D4).
func (w *world) done(r *runner) {
	w.t.Helper()
	id := w.login(w.phone)
	r.filled(w.t)
	data := w.ended(id)
	if data["status"] != "done" || data["tab"] != tab || !strings.Contains(data["message"], "new tab of yours: "+tab) {
		w.t.Fatalf("vault_wait after the fill: %+v", data)
	}
}

// TestPairAndLogin: pairing v2 end to end, then logins. vaultd is typed a loopback address, the module's hub URL is
// something else. The phone checks the key statement against the hub URL and opens an envelope bound to it, so a
// login works only if vaultd took the answer's hub, not what was typed. The phone that approved the pairing is the
// one vaultd pins.
func TestPairAndLogin(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	dir := t.TempDir()
	r := w.start(dir)
	if r.state() != daemon.StateUnpaired {
		t.Fatalf("a fresh vaultd is %s", r.state())
	}
	w.pair(r)
	st, _, err := vstore.NewMemory(dir).Previous()
	if err != nil || st.Hub != w.shim.URL || st.Issuer != issuer || st.Name != name {
		t.Fatalf("kept hub %q issuer %q name %q (%v), want the typed %q, the answer's %q and %q", st.Hub, st.Issuer,
			st.Name, err, w.shim.URL, issuer, name)
	}
	if len(st.Devices) != 1 || st.Devices[0] != w.phone.pub() {
		t.Fatalf("pinned devices %v, want only the phone that approved the pairing", st.Devices)
	}
	// A receiver that never used the record goes straight to the phone, and so does its next login.
	w.done(r)
	w.done(r)
	if rec := r.d.Status().Recent; len(rec) != 2 || rec[1].Outcome != "done" || rec[1].Alias != "bank.example" {
		t.Fatalf("recent %+v", rec)
	}
}

// TestBackToBackLogins (INT3v): three logins one right after the other, right after the pairing, with vaultd's
// default limits. The phone approves the moment the confirmation shows; each login still ends within 3 s of that.
func TestBackToBackLogins(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	r := w.start(t.TempDir())
	w.pair(r)
	for i := range 3 {
		id := w.login(w.phone)
		approved := time.Now()
		r.filled(t)
		if data := w.ended(id); data["status"] != "done" {
			t.Fatalf("login %d: vault_wait %+v", i+1, data)
		}
		if took := time.Since(approved); took > 3*time.Second {
			t.Fatalf("login %d ended %v after the approval", i+1, took)
		}
	}
	if st := r.d.Status(); st.LastError != "" || len(st.Recent) != 3 {
		t.Fatalf("the status: %+v", st)
	}
}

// TestPairEnds: a pairing the person denies, or whose confirmation expires, leaves vaultd unpaired with the reason,
// and the module keeps no receiver; the next pairing works.
func TestPairEnds(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		result    func(w *world, item contract.OutboxItem) contract.NotifyResult
	}{
		{"denied", "pair_denied", func(w *world, item contract.OutboxItem) contract.NotifyResult {
			return w.phone.decide(item, contract.ResultDenied, "")
		}},
		{"expired", "pair_expired", func(_ *world, item contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: item.ID, State: contract.ResultExpired, At: time.Now().UTC().Format(time.RFC3339)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := w.start(t.TempDir())
			code := w.startPair(r)
			w.decided(tc.result(w, w.enter(r, code)))
			eventually(t, "vaultd is unpaired", func() bool { return r.state() == daemon.StateUnpaired })
			if st := r.d.Status(); st.LastError != tc.why || st.Pairing != nil || st.Hub != w.shim.URL {
				t.Fatalf("the status: %+v", st)
			}
			res, err := w.svc.Aliases(context.Background(), w.alice, "")
			if err != nil {
				t.Fatal(err)
			}
			if rcvs := reflect.ValueOf(res.Data.(map[string]any)["receivers"]); rcvs.Len() != 0 {
				t.Fatalf("the module kept a receiver: %v", rcvs)
			}
			w.pair(r)
		})
	}
}

// TestRestartDuringPairing: vaultd stops while its code is shown. The pairing is gone with the process (its identity
// key lived only in memory): the new process is unpaired, and pairs again with a new code.
func TestRestartDuringPairing(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	dir := t.TempDir()
	a := w.start(dir)
	old := w.startPair(a)
	a.stop()

	b := w.start(dir)
	time.Sleep(200 * time.Millisecond) // the new process has looked for a pairing to load or re-pair
	if st := b.d.Status(); st.State != daemon.StateUnpaired || st.Pairing != nil {
		t.Fatalf("after a restart during a pairing: %+v", st)
	}
	if _, ok := w.outbox("vault:rp:"); ok {
		t.Fatal("a pairing never approved was re-paired")
	}
	w.pair(b)
	if b.d.Status().Fingerprint == old {
		t.Fatal("the new pairing reuses the lost key")
	}
	w.done(b)
}

// TestQuickRestart: the process dies and comes back at once over the same state files. It re-pairs without any wait,
// the person approves, nothing trips, and the new generation logs in with the issuer it kept. The re-pair is
// approved by the phone with a new signing key: the answer names it, vaultd pins it in place of the old one.
func TestQuickRestart(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	dir := t.TempDir()
	a := w.start(dir)
	w.pair(a)
	oldFingerprint := a.d.Status().Fingerprint
	a.stop()

	b := w.start(dir)
	var item contract.OutboxItem
	eventually(t, "the re-pair confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:rp:")
		return ok
	})
	renewed := w.phone.newSigningKey()
	w.decided(renewed.decide(item, contract.ResultApproved, ""))
	eventually(t, "the new generation is paired", func() bool { return b.state() == daemon.StatePaired })
	if b.d.Status().Fingerprint == oldFingerprint {
		t.Fatal("no new identity key")
	}
	if st, _, err := vstore.NewMemory(dir).Previous(); err != nil || len(st.Devices) != 1 || st.Devices[0] != renewed.pub() {
		t.Fatalf("pinned after the re-pair: %v (%v), want the phone that approved it", st.Devices, err)
	}
	if _, ok := w.outbox("vault:trip:"); ok {
		t.Fatal("a quick restart tripped the wire")
	}
	w.online()
	w.phone = renewed
	w.done(b)
	if _, ok := w.outbox("vault:trip:"); ok {
		t.Fatal("the wire tripped later")
	}
}

// TestEnvelopeFromAnotherPhone (D7): an envelope signed by any phone key but the pinned one is refused: nothing is
// filled, the report says envelope_invalid, the status says device_changed. The paired phone still works.
func TestEnvelopeFromAnotherPhone(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	r := w.start(t.TempDir())
	w.pair(r)

	id := w.login(w.phone.newSigningKey())
	data := w.ended(id)
	if data["status"] != "failed" || !strings.Contains(data["message"], "envelope_invalid") {
		t.Fatalf("vault_wait after an envelope from another phone: %+v", data)
	}
	select {
	case got := <-r.fill.got:
		t.Fatalf("vaultd filled %q from an envelope of another phone", got)
	default:
	}
	if st := r.d.Status(); st.LastError != "device_changed" || len(st.Recent) != 1 ||
		st.Recent[0].Outcome != "envelope_invalid" {
		t.Fatalf("the status: %+v", st)
	}
	w.done(r)
}

// TestCaptcha (v1.4): a fill that ends with a challenge waiting for a person is reported as captcha with vaultd's tab;
// the module takes it, and vault_wait hands the tab to the assistant with the captcha sentence. The next login is
// unaffected.
func TestCaptcha(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	r := w.start(t.TempDir())
	w.pair(r)

	r.fill.next <- backend.Captcha
	id := w.login(w.phone)
	r.filled(t)
	data := w.ended(id)
	if data["status"] != "captcha" || data["tab"] != tab ||
		!strings.Contains(data["message"], "'verify you are human' check and waits for a person, in your tab "+tab) {
		t.Fatalf("vault_wait after a challenge: %+v", data)
	}
	if st := r.d.Status(); len(st.Recent) != 1 || st.Recent[0].Outcome != "captcha" {
		t.Fatalf("the status: %+v", st)
	}
	w.done(r)
}

// TestClone: a copy of the state files is started while the original still runs. The clone's re-pair makes the
// original poll again while the re-pair is pending: both copies are alive, the wire trips, both are revoked and the
// person gets an alert.
func TestClone(t *testing.T) {
	w := newWorld(t)
	dir := t.TempDir()
	a := w.start(dir)
	w.pair(a)

	clone := t.TempDir()
	for _, f := range []string{"state.json", "ticket"} {
		data, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // G304: test temp dir
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clone, f), data, 0o600); err != nil { //nolint:gosec // G703: test temp dir
			t.Fatal(err)
		}
	}
	b := w.start(clone)
	eventually(t, "the wire trips", func() bool { _, ok := w.outbox("vault:trip:"); return ok })
	eventually(t, "the original is revoked", func() bool { return a.state() == daemon.StateRevoked })
	eventually(t, "the clone is revoked", func() bool { return b.state() == daemon.StateRevoked })
}
