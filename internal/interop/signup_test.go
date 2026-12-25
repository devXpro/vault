package interop

import (
	"context"
	"crypto/rand"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/core"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	vstore "github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

const (
	signupPage   = "https://shop.example/register"
	signupOrigin = "https://shop.example"
	signupLogin  = "bella-new@example.com"
)

// signupBackend pre-checks a sign-up's tab and fills it: it answers precheck, records what it was asked and what it
// filled (with the mode), and reports signed_up.
type signupBackend struct {
	mu       sync.Mutex
	precheck backend.PrecheckResult
	asked    []backend.PrecheckRequest
	got      chan string
}

func (*signupBackend) Prefix() string { return "browser" }

func (*signupBackend) ValidTarget(t string) bool {
	return strings.HasPrefix(t, "browser:") && strings.Contains(t, "/")
}

func (b *signupBackend) Precheck(_ context.Context, r backend.PrecheckRequest) backend.PrecheckResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.asked = append(b.asked, r)
	return b.precheck
}

func (b *signupBackend) Fill(_ context.Context, r backend.FillRequest) backend.FillResult {
	b.got <- r.Mode + "|" + string(r.Fields.Login) + "|" + string(r.Fields.Password) + "|" + strings.Join(r.Origins, ",")
	return backend.FillResult{Outcome: backend.SignedUp, Tab: "never_handed"}
}

// startSignup runs a vaultd whose backend pre-checks sign-ups.
func (w *world) startSignup(dir string, b *signupBackend) *runner {
	w.t.Helper()
	d := daemon.New(daemon.Config{Store: vstore.NewMemory(dir), Backends: []backend.Backend{b}, Version: "test",
		Log: slog.New(slog.DiscardHandler), Hostname: func() (string, error) { return host, nil }})
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{d: d, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go func() { _ = d.Run(ctx); close(r.done) }()
	w.t.Cleanup(r.stop)
	return r
}

// mint does what the phone does with a mint confirmation (family-hub §1.4, its Go reference): it checks the item and
// the receiver's key statement, makes the password with the phone's generator, seals the new bundle to itself and
// the same values to the receiver (with the mint mark), and signs the v2 decision over both. It returns the decision and the password.
func (p *phone) mint(item contract.OutboxItem) (contract.NotifyResult, string) {
	p.t.Helper()
	if err := confirm.CheckItem(item); err != nil {
		p.t.Fatalf("the item breaks the contract: %v", err)
	}
	m := item.Mint
	if m == nil || item.Bundle != nil || item.Requires != contract.RequiresDevice || m.Receiver == nil {
		p.t.Fatalf("not a mint for a receiver: %+v", item)
	}
	_, key, err := confirm.CheckReceiverKey(issuer, wire.Module, *m.Receiver, time.Now())
	if err != nil {
		p.t.Fatalf("the receiver's key statement does not check against the hub's URL: %v", err)
	}
	values := map[string]string{}
	for k, v := range m.Values {
		values[k] = v
	}
	var made string
	for k, rule := range m.Generate {
		if made, err = confirm.Generate(rand.Reader, rule, nil); err != nil {
			p.t.Fatalf("generate: %v", err)
		}
		values[k] = made
	}
	bundle, err := confirm.SealBundle(p.bkey, p.agree.PublicKey().Bytes(), confirm.Bundle{V: 1, Values: values,
		Bound: m.Bound}, issuer, wire.Module, item.Account, item.Person, m.Form)
	if err != nil {
		p.t.Fatal(err)
	}
	req := confirm.RequestHash(issuer, wire.Module, item)
	now := time.Now()
	env, err := confirm.SealEnvelope(p.sign, key, confirm.Envelope{V: 1, Confirm: item.ID, Request: confirm.Encode(req),
		Context: m.Context, Values: values, Bound: m.Bound, ApprovedAt: now.UnixMilli(), Mint: true}, issuer, wire.Module,
		m.Receiver.ID)
	if err != nil {
		p.t.Fatal(err)
	}
	pub := confirm.PublicKey(p.sign)
	d := confirm.Decision{Request: req, Decision: contract.ResultApproved, DeviceKey: confirm.KID(pub),
		DecidedAt: now.UnixMilli(), Envelope: env, Mint: true, Bundle: bundle}
	sig, err := confirm.Sign(p.sign, d.Statement())
	if err != nil {
		p.t.Fatal(err)
	}
	return contract.NotifyResult{ID: item.ID, State: contract.ResultApproved, Device: "iPhone",
		At: now.UTC().Format(time.RFC3339), Confirm: &contract.ConfirmAnswer{Via: contract.ViaDevice,
			DecidedAt: d.DecidedAt, DeviceKey: d.DeviceKey, DevicePub: confirm.Encode(pub), Request: confirm.Encode(req),
			Sig: confirm.Encode(sig), Envelope: env, Bundle: bundle}}, made
}

// TestSignup: a sign-up end to end with the real vaultd and the real module: vault_signup, vaultd's pre-check of the
// tab and its key with the form's rules, the mint confirmation, the phone's approval with the bundle it made, the
// record, the envelope, the fill in sign-up mode, the report. A pre-check that refuses ends the request before the
// phone rings.
func TestSignup(t *testing.T) {
	w := newWorld(t)
	sb := &signupBackend{got: make(chan string, 4),
		precheck: backend.PrecheckResult{Rules: backend.Rules{MinLength: 10, MaxLength: 32}}}
	r := w.startSignup(t.TempDir(), sb)
	w.pair(r)
	ctx := context.Background()

	res, err := w.svc.Signup(ctx, w.alice, core.SignupIn{Site: signupPage, Login: signupLogin, Receiver: name,
		Target: target})
	if err != nil {
		t.Fatalf("vault_signup: %v", err)
	}
	id := res.Data.(map[string]string)["request_id"]
	var item contract.OutboxItem
	eventually(t, "the mint confirmation", func() bool {
		var ok bool
		item, ok = w.outbox("vault:" + id)
		return ok
	})
	sb.mu.Lock()
	asked := slices.Clone(sb.asked)
	sb.mu.Unlock()
	if len(asked) != 1 || asked[0].Login != signupLogin || !slices.Equal(asked[0].Origins, []string{signupOrigin}) ||
		asked[0].Target != target {
		t.Fatalf("the pre-check %+v", asked)
	}
	if rule := item.Mint.Generate["password"]; rule.Min != 10 || rule.Max != 32 || rule.Symbols != contract.SymbolsBasic ||
		item.Mint.Values["login"] != signupLogin || item.Mint.Bound["site"] != signupOrigin {
		t.Fatalf("the mint %+v", item.Mint)
	}
	decision, made := w.phone.mint(item)
	w.decided(decision)

	select {
	case got := <-sb.got:
		if want := wire.ModeSignup + "|" + signupLogin + "|" + made + "|" + signupOrigin; got != want {
			t.Fatalf("vaultd filled %q", strings.Replace(got, made, "<password>", 1))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("vaultd never filled")
	}
	data := w.ended(id)
	if data["status"] != "signed_up" || data["alias"] != "shop.example" || data["tab"] != "" ||
		!strings.Contains(data["message"], "Registered") {
		t.Fatalf("vault_wait after the fill: %+v", data)
	}
	doc, err := w.svc.Tab(ctx, w.alice)
	if err != nil {
		t.Fatal(err)
	}
	var row *contract.TabRow
	for _, sec := range doc.Sections {
		for i := range sec.Rows {
			if sec.ID == "logins" && sec.Rows[i].Title == "shop.example" {
				row = &sec.Rows[i]
			}
		}
	}
	if row == nil || row.Badge == nil || row.Badge.Text != "new" {
		t.Fatalf("the new login on the screen: %+v", row)
	}
	// The record is the phone's own bundle: a later login opens it with the record's expect.
	page, err := w.svc.TabExport(ctx, w.alice, contract.TabExportRequest{Section: "logins", Row: row.ID,
		Action: "export", Export: "login", IDs: []string{row.ID}})
	if err != nil {
		t.Fatal(err)
	}
	it := page.(contract.TabExportBundles).Items[0]
	b, err := confirm.OpenBundle(w.phone.agree, confirm.PublicKey(w.phone.bkey), it.Bundle.Value, issuer, wire.Module,
		w.alice.Acc, w.alice.Sub, it.Bundle.Form)
	if err != nil || !confirm.CheckExpect(b, it.Expect) || b.Values["login"] != signupLogin || b.Values["password"] != made {
		t.Fatalf("the record's bundle: %v", err)
	}

	// The pre-check refuses: no confirmation, the request ends with the refusal.
	sb.mu.Lock()
	sb.precheck = backend.PrecheckResult{Outcome: backend.NoSignupForm, Detail: "current_password"}
	sb.mu.Unlock()
	res, err = w.svc.Signup(ctx, w.alice, core.SignupIn{Site: signupPage, Login: signupLogin, Receiver: name,
		Target: target})
	if err != nil {
		t.Fatalf("vault_signup: %v", err)
	}
	id = res.Data.(map[string]string)["request_id"]
	if data := w.ended(id); data["status"] != "no_signup_form" {
		t.Fatalf("vault_wait after the refusal: %+v", data)
	}
	if _, ok := w.outbox("vault:" + id); ok {
		t.Fatal("a refused sign-up asked the phone")
	}
}
