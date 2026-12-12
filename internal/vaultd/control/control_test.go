package control_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/control"
	"github.com/devXpro/vault/internal/vaultd/daemon"
)

type fakeHandler struct {
	paired    bool
	pairing   bool
	gotHub    string
	cancelled bool
	target    string
	label     string
}

func (h *fakeHandler) Status() daemon.Status {
	s := daemon.Status{State: daemon.StateUnpaired, Mode: "keychain", Version: "test", Recent: []daemon.Fill{}}
	switch {
	case h.paired:
		s.State, s.Name, s.Fingerprint = daemon.StatePaired, "mac", "AAAA BBBB CCCC DDDD"
	case h.pairing:
		s.State = daemon.StatePairing
		s.Pairing = &daemon.PairingStatus{Code: "AAAA BBBB CCCC DDDD", QRPNG: "iVBO", ExpiresAt: 1, Phase: daemon.PhaseScan}
	}
	return s
}

func (h *fakeHandler) StartPair(_ context.Context, hub string) error {
	switch {
	case hub == "bad":
		return daemon.ErrInvalid
	case h.paired:
		return daemon.ErrAlreadyPaired
	}
	h.gotHub, h.pairing = hub, true
	return nil
}

func (h *fakeHandler) CancelPair() { h.cancelled, h.pairing = true, false }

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
	if got := raw(t, path, `{"op":"pair","hub":"https://hub.example.com"}`); got != "{}" || h.gotHub != "https://hub.example.com" {
		t.Fatalf("pair answered %s", got)
	}
	a := call(control.Request{Op: "status"})
	if a.State != daemon.StatePairing || a.Pairing == nil || a.Pairing.Code == "" || a.Pairing.Phase != "scan" {
		t.Fatalf("status while pairing %+v", a)
	}
	if a := call(control.Request{Op: "pair", Hub: "bad"}); a.Error != "invalid" {
		t.Fatalf("a bad hub %+v", a)
	}
	if got := raw(t, path, `{"op":"pair_cancel"}`); got != "{}" || !h.cancelled {
		t.Fatalf("pair_cancel answered %s", got)
	}
	h.paired = true
	if a := call(control.Request{Op: "pair", Hub: "https://hub.example.com"}); a.Error != "already_paired" {
		t.Fatalf("pair when paired %+v", a)
	}
	for _, op := range []string{"trust_device", "forget_device"} {
		if a := call(control.Request{Op: op}); a.Error != "unknown_op" {
			t.Fatalf("%s %+v", op, a)
		}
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
	cancel() // the server stops: its socket file goes
	deadline := time.Now().Add(5 * time.Second)
	for exists(path) {
		if time.Now().After(deadline) {
			t.Fatal("socket left behind")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// SR3 L5: a vaultd that stops after its successor started listening leaves the successor's socket alone, whether its
// own file was already gone (its listener closed first) or replaced while it still listened.
func TestSocketOfASuccessorStays(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "vd")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	path := filepath.Join(base, "control.sock")
	for _, replaced := range []bool{false, true} {
		old, err := control.Listen(path)
		if err != nil {
			t.Fatal(err)
		}
		if replaced {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		} else if err := old.Close(); err != nil || exists(path) {
			t.Fatalf("close %v, socket left behind %v", err, exists(path))
		}
		next, err := control.Listen(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = old.Close() // the old process exits
		c, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatalf("replaced %v: the successor's socket is gone: %v", replaced, err)
		}
		_ = c.Close()
		if err := next.Close(); err != nil || exists(path) {
			t.Fatalf("replaced %v: close %v, socket left behind %v", replaced, err, exists(path))
		}
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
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

// raw sends one line and gives the answer line as sent.
func raw(t *testing.T, path, line string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(got)
}
