package control_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/control"
	"github.com/devXpro/vault/internal/vaultd/daemon"
)

type fakeHandler struct {
	paired  bool
	gotCode string
	target  string
	label   string
}

func (h *fakeHandler) Status() daemon.Status {
	s := daemon.Status{State: daemon.StateUnpaired, Mode: "keychain", Version: "test"}
	if h.paired {
		s.State, s.Name, s.Fingerprint = daemon.StatePaired, "mac", "AAAA BBBB CCCC DDDD"
	}
	return s
}

func (h *fakeHandler) PairExpecting(_ context.Context, _, name, code string, _ []string) error {
	if name == "taken" {
		return errors.New("x")
	}
	h.gotCode, h.paired = code, true
	return nil
}

func (h *fakeHandler) TrustDevice(string, bool) error { return daemon.ErrUnknownDevice }

func (h *fakeHandler) ForgetDevice(string) error { return daemon.ErrUnknownDevice }

func (h *fakeHandler) BindTarget(target, label string) error {
	h.target, h.label = target, label
	return nil
}

func (h *fakeHandler) Unpair(context.Context) error { h.paired = false; return nil }

func (h *fakeHandler) Forget() error { h.paired = false; return nil }

func TestSocket(t *testing.T) {
	// Unix socket paths are short: keep the directory under /tmp.
	base, err := os.MkdirTemp("/tmp", "vd")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	path := filepath.Join(base, "d", "control.sock")
	l, err := control.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	di, _ := os.Stat(filepath.Dir(path))
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
	}
	if _, err := control.Listen(path); err == nil {
		t.Fatal("a second daemon could listen")
	}
	h := &fakeHandler{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go control.Serve(ctx, l, h, nil)
	call := func(r control.Request) control.Answer {
		cctx, ccancel := context.WithTimeout(ctx, 5*time.Second)
		defer ccancel()
		a, err := control.Call(cctx, path, r)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := call(control.Request{Op: "status"}); a.Status == nil || a.State != daemon.StateUnpaired {
		t.Fatalf("status %+v", a)
	}
	a := call(control.Request{Op: "pair", Hub: "https://hub.example.com", Name: "mac", Code: "ABCDE-12345"})
	if a.Error != "" || a.State != daemon.StatePaired || h.gotCode != "ABCDE-12345" {
		t.Fatalf("pair %+v", a)
	}
	if a := call(control.Request{Op: "trust_device", Fingerprint: "x"}); a.Error != "unknown_device" {
		t.Fatalf("trust %+v", a)
	}
	if a := call(control.Request{Op: "forget_device", Fingerprint: "x"}); a.Error != "unknown_device" {
		t.Fatalf("forget device %+v", a)
	}
	a = call(control.Request{Op: "target", Target: "paseo:agent-1/1765480000000-abc", Label: "Fix the build"})
	if a.Error != "" || h.target != "paseo:agent-1/1765480000000-abc" || h.label != "Fix the build" {
		t.Fatalf("target %+v", a)
	}
	if a := call(control.Request{Op: "nope"}); a.Error != "unknown_op" {
		t.Fatalf("unknown op %+v", a)
	}
	if a := call(control.Request{Op: "unpair"}); a.State != daemon.StateUnpaired {
		t.Fatalf("unpair %+v", a)
	}
}

func TestListenRefusesAFile(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "vd")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	p := filepath.Join(base, "control.sock")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Listen(p); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("got %v", err)
	}
}
