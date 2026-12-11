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
	"github.com/devXpro/vault/internal/vaultd/wire"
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
		Values: f.values, Bound: f.bound, ApprovedAt: time.Now().UnixMilli(),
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

func TestOpenFirstEnvelopePins(t *testing.T) {
	f := newFixture(t)
	o, err := envelope.Open(f.key, f.seal(t), params())
	if err != nil {
		t.Fatal(err)
	}
	defer o.Fields.Wipe()
	if !o.Pin || o.Target != "browser:s1/t1" || !slices.Equal(o.Origins, []string{"https://bank.example"}) ||
		string(o.Fields.Login) != "alice@example.com" || string(o.Fields.Password) != "pw-secret-1" {
		t.Fatalf("opened wrong: %+v", o.Origins)
	}
	// Once pinned, the same device opens without a new pin.
	o2, err := envelope.Open(f.key, f.seal(t), params(confirm.Encode(confirm.PublicKey(f.device))))
	if err != nil || o2.Pin {
		t.Fatalf("pinned device refused: %v", err)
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
		}, "device_unpinned"},
		{"context for another request", func(f *fixture) { f.ctx["req"] = "lr_DDDDDDDDDDDDDDDDDDDDDD" }, pinned, "context"},
		{"context for another receiver", func(f *fixture) { f.ctx["rcv"] = "rcv_CCCCCCCCCCCCCCCCCCCCCC" }, pinned, "context"},
		{"context expired", func(f *fixture) { f.ctx["exp"] = time.Now().Add(-time.Second).Unix() }, pinned, "context"},
		{"context version", func(f *fixture) { f.ctx["v"] = 2 }, pinned, "context"},
		{"backend not run", func(f *fixture) { f.ctx["target"] = "paseo:a/b" }, pinned, "target"},
		{"bad target", func(f *fixture) { f.ctx["target"] = "browser:nope" }, pinned, "target"},
		{"no site", func(f *fixture) { f.bound = nil }, pinned, "values"},
		{"bad site", func(f *fixture) { f.bound = map[string]string{"site": "http://bank.example"} }, pinned, "values"},
		{"no password", func(f *fixture) { delete(f.values, "password") }, pinned, "values"},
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

func TestPasswordOnly(t *testing.T) {
	f := newFixture(t)
	delete(f.values, "login")
	o, err := envelope.Open(f.key, f.seal(t), params())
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
	if !errors.As(err, &r) || r.Code != "device_unpinned" ||
		!slices.Equal(r.Device, confirm.PublicKey(forger.device)) {
		t.Fatalf("got %v", err)
	}
}
