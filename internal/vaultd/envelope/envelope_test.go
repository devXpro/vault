package envelope_test

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/browsermodule"
	"github.com/devXpro/vault/internal/vaultd/envelope"
	"github.com/devXpro/vault/internal/wire"
)

const (
	hub = "https://hub.example.com"
	rcv = "rcv_AAAAAAAAAAAAAAAAAAAAAA"
	req = "lr_BBBBBBBBBBBBBBBBBBBBBB"
)

type fixture struct {
	key    *ecdh.PrivateKey
	device *ecdsa.PrivateKey
	ctx    map[string]any
	values map[string]string
	bound  map[string]string
	mint   bool // the phone's mint mark (confirm.Envelope.Mint)
	hub    string
	rcv    string
	req    string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		key: k, device: d, hub: hub, rcv: rcv, req: req,
		ctx: map[string]any{"v": 1, "req": req, "rcv": rcv, "alias": "bank.example",
			"target": "browser:s1/t1", "exp": time.Now().Add(time.Minute).Unix()},
		values: map[string]string{"login": "alice@example.com", "password": "pw-secret-1"},
		bound:  map[string]string{"site": "https://bank.example/login"},
	}
}

func (f *fixture) seal(t *testing.T) string {
	t.Helper()
	c, _ := json.Marshal(f.ctx)
	env, err := confirm.SealEnvelope(f.device, f.key.PublicKey().Bytes(), confirm.Envelope{
		V: 1, Confirm: "vault:" + f.req, Request: confirm.Encode(make([]byte, 32)), Context: string(c),
		Values: f.values, Bound: f.bound, ApprovedAt: time.Now().UnixMilli(), Mint: f.mint,
	}, f.hub, wire.Module, f.rcv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func params(devices ...string) envelope.Params {
	return envelope.Params{Hub: hub, Rcv: rcv, Req: req, Now: time.Now(), Devices: devices,
		Backend: func(p string) backend.Backend {
			if p == "browser" {
				return browsermodule.Stub{}
			}
			return nil
		}}
}

func pinnedOf(f *fixture) string { return confirm.Encode(confirm.PublicKey(f.device)) }

// signup makes f a mint's envelope: the context's mode and the phone's mark.
func (f *fixture) signup() {
	f.ctx["mode"], f.mint = wire.ModeSignup, true
}

// The phone pinned at pairing opens; the alias comes from the context, or the site's host without one.
func TestOpenPinnedDevice(t *testing.T) {
	f := newFixture(t)
	o, err := envelope.Open(f.key, f.seal(t), params(pinnedOf(f)))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Fields.Wipe()
	if o.Target != "browser:s1/t1" || !slices.Equal(o.Origins, []string{"https://bank.example"}) ||
		string(o.Fields.Login) != "alice@example.com" || string(o.Fields.Password) != "pw-secret-1" ||
		o.Alias != "bank.example" {
		t.Fatalf("opened wrong: %+v %q", o.Origins, o.Alias)
	}
	delete(f.ctx, "alias")
	f.bound = map[string]string{"site": "https://login.bank.example/start"}
	o2, err := envelope.Open(f.key, f.seal(t), params(pinnedOf(f)))
	if err != nil || o2.Alias != "login.bank.example" {
		t.Fatalf("without an alias: %v %+v", err, o2)
	}
}

// No first-use pinning: with no device pinned, nothing opens.
func TestOpenNothingPinned(t *testing.T) {
	f := newFixture(t)
	if _, err := envelope.Open(f.key, f.seal(t), params()); envelope.RefusalCode(err) != envelope.DeviceChanged {
		t.Fatalf("got %v", err)
	}
}

func TestOpenRefusals(t *testing.T) {
	pinned := func(f *fixture) []string { return []string{confirm.Encode(confirm.PublicKey(f.device))} }
	cases := []struct {
		name    string
		change  func(f *fixture)
		devices func(f *fixture) []string
		code    string
	}{
		{"another hub", func(f *fixture) { f.hub = "https://other.example.com" }, nil, "open"},
		{"another receiver", func(f *fixture) { f.rcv = "rcv_CCCCCCCCCCCCCCCCCCCCCC" }, nil, "open"},
		{"another request", func(f *fixture) { f.req = "lr_DDDDDDDDDDDDDDDDDDDDDD" }, nil, "open"},
		{"unpinned device", nil, func(*fixture) []string {
			return []string{confirm.Encode(confirm.PublicKey(newFixture(t).device))}
		}, envelope.DeviceChanged},
		{"context for another request", func(f *fixture) { f.ctx["req"] = "lr_DDDDDDDDDDDDDDDDDDDDDD" }, pinned, "context"},
		{"context for another receiver", func(f *fixture) { f.ctx["rcv"] = "rcv_CCCCCCCCCCCCCCCCCCCCCC" }, pinned, "context"},
		{"context expired", func(f *fixture) { f.ctx["exp"] = time.Now().Add(-time.Second).Unix() }, pinned, "context"},
		{"context version", func(f *fixture) { f.ctx["v"] = 2 }, pinned, "context"},
		{"backend not run", func(f *fixture) { f.ctx["target"] = "paseo:a/b" }, pinned, "target"},
		{"bad target", func(f *fixture) { f.ctx["target"] = "browser:nope" }, pinned, "target"},
		{"no site", func(f *fixture) { f.bound = nil }, pinned, "values"},
		{"bad site", func(f *fixture) { f.bound = map[string]string{"site": "http://bank.example"} }, pinned, "values"},
		{"no password", func(f *fixture) { delete(f.values, "password") }, pinned, "values"},
		// A mode the receiver does not know; a sign-up without a login, with a long one or with a NUL in it.
		{"unknown mode", func(f *fixture) { f.ctx["mode"] = "login" }, pinned, "context"},
		{"sign-up without a login", func(f *fixture) { f.signup(); delete(f.values, "login") }, pinned, "values"},
		{"sign-up with an empty login", func(f *fixture) { f.signup(); f.values["login"] = "" }, pinned, "values"},
		{"sign-up with a long login", func(f *fixture) { f.signup(); f.values["login"] = strings.Repeat("a", 257) },
			pinned, "values"},
		{"sign-up with a NUL", func(f *fixture) { f.signup(); f.values["login"] = "a\x00b" }, pinned, "values"},
		{"sign-up without a password", func(f *fixture) { f.signup(); f.values["password"] = "" }, pinned, "values"},
		{"sign-up without a site", func(f *fixture) { f.signup(); f.bound = nil }, pinned, "values"},
		// SR-A M1: the module's context and the phone's mint mark must agree. Stored values in a sign-up's context (the
		// phone opened a bundle for a login and marked nothing), and a mint's values in a login's context.
		{"a sign-up's context without the mint mark", func(f *fixture) { f.ctx["mode"] = wire.ModeSignup }, pinned, "mode"},
		{"a login's context with the mint mark", func(f *fixture) { f.mint = true }, pinned, "mode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if c.change != nil {
				c.change(f)
			}
			var devs []string
			if c.devices != nil {
				devs = c.devices(f)
			}
			_, err := envelope.Open(f.key, f.seal(t), params(devs...))
			if got := envelope.RefusalCode(err); got != c.code {
				t.Fatalf("got %q, want %q", got, c.code)
			}
			if strings.Contains(err.Error(), "pw-secret-1") || strings.Contains(err.Error(), "alice") {
				t.Fatal("a value in an error")
			}
		})
	}
}

func TestOpenWrongKey(t *testing.T) {
	f := newFixture(t)
	env := f.seal(t)
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := envelope.Open(other, env, params()); envelope.RefusalCode(err) != "no_key" {
		t.Fatalf("got %v", err)
	}
}

// A sign-up's envelope opens with its mode, from the phone-signed context and the phone's mint mark only; a login's
// has none.
func TestOpenSignup(t *testing.T) {
	f := newFixture(t)
	f.signup()
	f.values["login"] = strings.Repeat("a", 256)
	f.bound = map[string]string{"site": "https://shop.example.com", "alias": "example.com"}
	o, err := envelope.Open(f.key, f.seal(t), params(pinnedOf(f)))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Fields.Wipe()
	if o.Mode != wire.ModeSignup || !slices.Equal(o.Origins, []string{"https://shop.example.com"}) ||
		len(o.Fields.Login) != 256 || string(o.Fields.Password) != "pw-secret-1" {
		t.Fatalf("opened %+v", o)
	}
	g := newFixture(t)
	if o, err := envelope.Open(g.key, g.seal(t), params(pinnedOf(g))); err != nil || o.Mode != "" {
		t.Fatalf("a login: %v %+v", err, o)
	}
}

func TestPasswordOnly(t *testing.T) {
	f := newFixture(t)
	delete(f.values, "login")
	o, err := envelope.Open(f.key, f.seal(t), params(pinnedOf(f)))
	if err != nil || len(o.Fields.Login) != 0 {
		t.Fatalf("password-only refused: %v", err)
	}
}

// A forged envelope (sealed by someone without a pinned device key) is refused, and the refusal names the device.
func TestForgedEnvelopeNamesDevice(t *testing.T) {
	genuine := newFixture(t)
	forger := newFixture(t)
	forger.key = genuine.key
	_, err := envelope.Open(genuine.key, forger.seal(t), params(confirm.Encode(confirm.PublicKey(genuine.device))))
	var r *envelope.Refusal
	if !errors.As(err, &r) || r.Code != envelope.DeviceChanged ||
		!slices.Equal(r.Device, confirm.PublicKey(forger.device)) {
		t.Fatalf("got %v", err)
	}
}
