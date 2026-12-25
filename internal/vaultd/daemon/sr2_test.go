package daemon_test

// SR2's findings on vaultd's side (L3 device pins, now D7; L6 targets), as regression tests.

import (
	"errors"
	"testing"

	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// L6: a Paseo target is filled only when the agent made it with vault_target, and the agent's title reaches the key
// statement vault puts on the confirmation.
func TestPaseoTargetMustBeBound(t *testing.T) {
	b := &recBackend{prefix: "paseo"}
	e := newEnv(t, store.NewMemory(t.TempDir()), b)
	r := e.pair(t)
	e.start(t)
	dev := e.dev
	const tgt = "paseo:agent-1/1765480000000-abc"

	req := "lr_MMMMMMMMMMMMMMMMMMMMMM"
	k := login(t, e, r.ID, req, tgt)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: e.v.Seal(dev, k, site, "a", "b", tgt, exp())})
	if rep := report(t, e.v); rep.Outcome != "target_gone" || rep.Detail != "unbound" {
		t.Fatalf("an unbound target: %+v", rep)
	}
	if len(b.got) != 0 {
		t.Fatal("an unbound target was filled")
	}

	if err := e.d.BindTarget(tgt, "bad"+string(rune(0x202e))+"label"); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("a label with a bidi override: %v", err)
	}
	if err := e.d.BindTarget("browser:x/y", ""); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("a target of a backend vaultd does not run: %v", err)
	}
	if err := e.d.BindTarget(tgt, "Fix the build"); err != nil {
		t.Fatal(err)
	}
	req2 := "lr_NNNNNNNNNNNNNNNNNNNNNN"
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req2, Round: 2, NotAfter: notAfter(), Target: tgt})
	k2 := key(t, e.v)
	if k2.Label != "Fix the build" {
		t.Fatalf("label %q", k2.Label)
	}
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req2, Envelope: e.v.Seal(dev, k2, site, "a", "b", tgt, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("a bound target: %+v", rep)
	}
}

// L3, D7: nothing is pinned on first use any more. A pairing that holds no device key (one made by vaultd v1.0 that
// never logged in) refuses every envelope with device_changed: pair again.
func TestNoFirstUsePin(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(t.TempDir()), b)
	r := e.pair(t)
	p, err := e.st.Load()
	if err != nil {
		t.Fatal(err)
	}
	p.Devices = nil
	e.start(t)
	req := "lr_OOOOOOOOOOOOOOOOOOOOOO"
	k := login(t, e, r.ID, req, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: e.v.Seal(e.dev, k, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "device_changed" {
		t.Fatalf("an envelope with nothing pinned: %+v", rep)
	}
	if len(b.got) != 0 {
		t.Fatal("filled")
	}
	if p2, _ := e.st.Load(); len(p2.Devices) != 0 {
		t.Fatal("a device was pinned on first use")
	}
}
