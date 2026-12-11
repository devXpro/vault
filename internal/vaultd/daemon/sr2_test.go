package daemon_test

// SR2's findings on vaultd's side (L3 device pins, L6 targets), as regression tests.

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/vaultd/vaulttest"
	"github.com/devXpro/vault/internal/wire"
)

// L6: a Paseo target is filled only when the agent made it with vault_target, and the agent's title reaches the key
// statement vault puts on the confirmation.
func TestPaseoTargetMustBeBound(t *testing.T) {
	b := &recBackend{prefix: "paseo"}
	e := newEnv(t, store.NewMemory(t.TempDir()), b)
	r := e.pair(t)
	e.start(t)
	dev := vaulttest.NewDevice()
	const tgt = "paseo:agent-1/1765480000000-abc"

	req := "lr_MMMMMMMMMMMMMMMMMMMMMM"
	k := login(t, e, r.ID, req)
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

// L3: with a phone named at pairing, an envelope of another device is never pinned on first use.
func TestExpectedDeviceAtPairing(t *testing.T) {
	e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
	phone, forged := vaulttest.NewDevice(), vaulttest.NewDevice()
	e.v.AddCode(code)
	if err := e.d.PairExpecting(context.Background(), e.v.Hub, "mac", code, []string{"not a fingerprint"}); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("a bad fingerprint: %v", err)
	}
	fp := confirm.Fingerprint(confirm.PublicKey(phone))
	if err := e.d.PairExpecting(context.Background(), e.v.Hub, "mac", code, []string{fp}); err != nil {
		t.Fatal(err)
	}
	r := e.v.Only()
	e.start(t)
	if st := e.d.Status(); len(st.ExpectedDevices) != 1 {
		t.Fatalf("status %+v", st)
	}
	req := "lr_OOOOOOOOOOOOOOOOOOOOOO"
	k := login(t, e, r.ID, req)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: e.v.Seal(forged, k, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "device_unpinned" {
		t.Fatalf("a forged first envelope: %+v", rep)
	}
	req2 := "lr_PPPPPPPPPPPPPPPPPPPPPP"
	k2 := login(t, e, r.ID, req2)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req2, Envelope: e.v.Seal(phone, k2, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("the named phone: %+v", rep)
	}
	st := e.d.Status()
	if len(st.DeviceFingerprints) != 1 || st.DeviceFingerprints[0] != fp || len(st.UnconfirmedDevices) != 0 ||
		len(st.ExpectedDevices) != 0 {
		t.Fatalf("status %+v", st)
	}
}

// L3: a device pinned on first use shows as unconfirmed until the person confirms it; a refused device marks the pins
// suspect and can replace them; a pin can be forgotten.
func TestDevicePinLifecycle(t *testing.T) {
	e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
	r := e.pair(t)
	e.start(t)
	first, second := vaulttest.NewDevice(), vaulttest.NewDevice()
	fp1, fp2 := confirm.Fingerprint(confirm.PublicKey(first)), confirm.Fingerprint(confirm.PublicKey(second))
	run := func(dev *ecdsa.PrivateKey, req string) vaulttest.Report {
		t.Helper()
		k := login(t, e, r.ID, req)
		e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: e.v.Seal(dev, k, site, "a", "b", target, exp())})
		return report(t, e.v)
	}
	if rep := run(first, "lr_QQQQQQQQQQQQQQQQQQQQQQ"); rep.Outcome != "done" {
		t.Fatalf("first use: %+v", rep)
	}
	if st := e.d.Status(); len(st.UnconfirmedDevices) != 1 || st.UnconfirmedDevices[0] != fp1 {
		t.Fatalf("not unconfirmed: %+v", st)
	}
	if err := e.d.TrustDevice(fp1, false); err != nil {
		t.Fatal(err)
	}
	if st := e.d.Status(); len(st.UnconfirmedDevices) != 0 || len(st.DeviceFingerprints) != 1 {
		t.Fatalf("not confirmed: %+v", st)
	}
	if rep := run(second, "lr_RRRRRRRRRRRRRRRRRRRRRR"); rep.Detail != "device_unpinned" {
		t.Fatalf("a second device: %+v", rep)
	}
	if st := e.d.Status(); !st.PinsSuspect || st.RefusedDevice != fp2 {
		t.Fatalf("pins not suspect: %+v", st)
	}
	if err := e.d.TrustDevice(fp2, true); err != nil {
		t.Fatal(err)
	}
	if st := e.d.Status(); len(st.DeviceFingerprints) != 1 || st.DeviceFingerprints[0] != fp2 || st.PinsSuspect {
		t.Fatalf("not replaced: %+v", st)
	}
	if rep := run(first, "lr_SSSSSSSSSSSSSSSSSSSSSS"); rep.Detail != "device_unpinned" {
		t.Fatalf("the replaced device still works: %+v", rep)
	}
	if err := e.d.ForgetDevice(fp1); !errors.Is(err, daemon.ErrUnknownDevice) {
		t.Fatalf("forgot an unpinned device: %v", err)
	}
	if err := e.d.ForgetDevice(fp2); err != nil {
		t.Fatal(err)
	}
	if st := e.d.Status(); len(st.DeviceFingerprints) != 0 {
		t.Fatalf("not forgotten: %+v", st)
	}
}
