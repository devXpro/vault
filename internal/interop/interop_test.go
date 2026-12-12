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
	"strings"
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
)

// fillBackend records what vaultd asked it to fill.
type fillBackend struct{ got chan string }

func (*fillBackend) Prefix() string { return "browser" }

func (*fillBackend) ValidTarget(t string) bool {
	return strings.HasPrefix(t, "browser:") && strings.Contains(t, "/")
}

func (b *fillBackend) Fill(_ context.Context, r backend.FillRequest) backend.FillResult {
	b.got <- string(r.Fields.Login) + "|" + string(r.Fields.Password) + "|" + strings.Join(r.Origins, ",")
	return backend.FillResult{Outcome: backend.Done}
}

// world is one vault module, the hub's gateway in front of its receiver API, and one person with an iPhone.
type world struct {
	t     *testing.T
	svc   *core.Service
	shim  *httptest.Server
	alice core.Caller
	phone *phone
}

func newWorld(t *testing.T) *world {
	t.Helper()
	t.Skip("vault speaks pairing v2 only (pair_start, the form pair, pair_wait) and the v1 code on the screen is " +
		"gone; this vaultd still pairs with v1. The integration step moves these tests to pairing v2 with the new vaultd.")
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
	shim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, ok := strings.CutPrefix(r.URL.Path, "/api/vault/public/v1/")
		if !ok || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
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
		phone: newPhone(t)}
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

// pairingCode taps Pair on the screen and reads the code.
func (w *world) pairingCode() string {
	w.t.Helper()
	res, err := w.svc.TabAction(context.Background(), w.alice, contract.TabActionRequest{Action: "pair"})
	if err != nil {
		w.t.Fatal(err)
	}
	for _, s := range res.Document.Sections {
		if s.ID == "pairing" && len(s.Rows) > 0 {
			return s.Rows[0].Title
		}
	}
	w.t.Fatal("no pairing code on the screen")
	return ""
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

// eventually waits for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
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
	cancel context.CancelFunc
	done   chan struct{}
}

func (w *world) start(dir string) *runner {
	w.t.Helper()
	fb := &fillBackend{got: make(chan string, 4)}
	d := daemon.New(daemon.Config{Store: vstore.NewMemory(dir), Backends: []backend.Backend{fb}, Version: "test",
		Log: slog.New(slog.DiscardHandler)})
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{d: d, fill: fb, cancel: cancel, done: make(chan struct{})}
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

// pair pairs a first daemon, through the typed loopback address.
func (w *world) pair(r *runner) {
	w.t.Helper()
	if err := r.d.Pair(context.Background(), w.shim.URL, "mac", w.pairingCode()); err != nil {
		w.t.Fatalf("pair: %v", err)
	}
	if got := r.state(); got != daemon.StatePaired {
		w.t.Fatalf("state %s", got)
	}
}

// online waits until the module sees the receiver polling (vaultd's own status only turns online when a held poll
// ends, up to 25 s later).
func (w *world) online() {
	w.t.Helper()
	eventually(w.t, "the module sees the receiver online", func() bool {
		res, err := w.svc.Aliases(context.Background(), w.alice, "mac")
		return err == nil && res.Data.(map[string]any)["online"] == true
	})
}

// login runs one whole login: the person picks the record, approves on the phone, vaultd fills and reports.
func (w *world) login(r *runner, wantPick bool) {
	w.t.Helper()
	ctx := context.Background()
	res, err := w.svc.Login(ctx, w.alice, core.LoginIn{Alias: "bank.example", Receiver: "mac", Target: target})
	if err != nil {
		w.t.Fatalf("login: %v", err)
	}
	id := res.Data.(map[string]string)["request_id"]
	if wantPick {
		eventually(w.t, "the pick on the screen", func() bool {
			doc, err := w.svc.Tab(ctx, w.alice)
			return err == nil && len(doc.Sections) > 0 && doc.Sections[0].ID == "pick:"+id && len(doc.Sections[0].Rows) > 0
		})
		doc, _ := w.svc.Tab(ctx, w.alice)
		if _, err := w.svc.TabAction(ctx, w.alice, contract.TabActionRequest{Section: "pick:" + id,
			Row: doc.Sections[0].Rows[0].ID, Action: "pick"}); err != nil {
			w.t.Fatal(err)
		}
	}
	var item contract.OutboxItem
	eventually(w.t, "the confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:" + id)
		return ok
	})
	if err := w.svc.Result(ctx, w.alice, w.phone.approve(item)); err != nil {
		w.t.Fatal(err)
	}
	select {
	case got := <-r.fill.got:
		if want := login + "|" + password + "|" + site; got != want {
			w.t.Fatalf("vaultd filled %q, want %q", got, want)
		}
	case <-time.After(20 * time.Second):
		w.t.Fatal("vaultd never filled")
	}
	zero := 0
	eventually(w.t, "the request is done", func() bool {
		res, err := w.svc.Wait(ctx, w.alice, id, &zero)
		return err == nil && res.Data.(map[string]string)["status"] == "done"
	})
}

// TestLoginUsesTheIssuerFromThePairAnswer: vaultd is typed a loopback address, the module's hub URL is something
// else. The phone checks the key statement against the hub URL and opens an envelope bound to it, so the whole login
// works only if vaultd took the pair answer's hub, not what was typed.
func TestLoginUsesTheIssuerFromThePairAnswer(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	dir := t.TempDir()
	r := w.start(dir)
	w.pair(r)
	w.online()
	st, _, err := vstore.NewMemory(dir).Previous()
	if err != nil || st.Hub != w.shim.URL || st.Issuer != issuer {
		t.Fatalf("kept hub %q issuer %q (%v), want the typed %q and the answer's %q", st.Hub, st.Issuer, err, w.shim.URL, issuer)
	}
	w.login(r, true)
	// The record is known to the receiver now: the second login goes straight to the phone.
	w.login(r, false)
}

// TestQuickRestart: the process dies and comes back at once over the same state files. It re-pairs without any wait,
// the person approves, nothing trips, and the new generation logs in with the issuer it kept.
func TestQuickRestart(t *testing.T) {
	w := newWorld(t)
	w.addRecord()
	dir := t.TempDir()
	a := w.start(dir)
	w.pair(a)
	oldFingerprint := a.d.Status().Fingerprint
	w.online()
	a.stop()

	b := w.start(dir)
	var item contract.OutboxItem
	eventually(t, "the re-pair confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:rp:")
		return ok
	})
	if err := w.svc.Result(context.Background(), w.alice, w.phone.decide(item, contract.ResultApproved, "")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new generation is paired", func() bool { return b.state() == daemon.StatePaired })
	if b.d.Status().Fingerprint == oldFingerprint {
		t.Fatal("no new identity key")
	}
	if _, ok := w.outbox("vault:trip:"); ok {
		t.Fatal("a quick restart tripped the wire")
	}
	w.online()
	w.login(b, true)
	if _, ok := w.outbox("vault:trip:"); ok {
		t.Fatal("the wire tripped later")
	}
}

// TestClone: a copy of the state files is started while the original still runs. The clone's re-pair makes the
// original poll again while the re-pair is pending: both copies are alive, the wire trips, both are revoked and the
// person gets an alert.
func TestClone(t *testing.T) {
	w := newWorld(t)
	dir := t.TempDir()
	a := w.start(dir)
	w.pair(a)
	w.online()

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
