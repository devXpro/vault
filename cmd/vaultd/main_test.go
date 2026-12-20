package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/vaulttest"
)

func TestUsageAndVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), nil, nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "Usage") {
		t.Fatalf("no args: %d", code)
	}
	out.Reset()
	if code := run(context.Background(), []string{"version"}, nil, &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "vaultd ") {
		t.Fatalf("version: %d %q", code, out.String())
	}
}

func TestStatusWithoutDaemon(t *testing.T) {
	dir := shortDir(t)
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"status", "--dir", dir}, nil, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "not running") {
		t.Fatalf("status: %d %q", code, errb.String())
	}
}

func TestPairMemoryNeedsTheDaemon(t *testing.T) {
	dir := shortDir(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"pair", "--dir", dir, "--mode", "memory", "--hub", "https://hub.example.com"},
		nil, &out, &errb)
	if code != 1 || !strings.Contains(errb.String(), "VAULTD_HUB") {
		t.Fatalf("pair: %d %q", code, errb.String())
	}
	errb.Reset()
	if code := run(context.Background(), []string{"pair", "--dir", dir, "--hub", "https://hub.example.com", "ABCDE12345"},
		nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "takes no code") {
		t.Fatalf("pair with a code: %d %q", code, errb.String())
	}
}

// approveWhenAsked plays the person: it waits for vaultd's pairing code at the fake vault and approves it.
func approveWhenAsked(t *testing.T, v *vaulttest.Vault) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(v.Codes()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no pairing started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	code := v.Codes()[0]
	if _, err := v.Approve(code, vaulttest.NewDevice()); err != nil {
		t.Fatal(err)
	}
	return code
}

// A memory-mode daemon pairs with VAULTD_HUB at its first start (the code in its log and status), answers status,
// and refuses a second pairing over the socket.
func TestRunMemoryMode(t *testing.T) {
	v := vaulttest.New()
	defer v.Close()
	dir := shortDir(t)
	t.Setenv("VAULTD_HUB", v.Hub)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	var logs syncBuf
	go func() {
		done <- run(ctx, []string{"run", "--dir", dir, "--mode", "memory", "--backend", "browser"}, nil, &logs, &logs)
	}()
	pairCode := approveWhenAsked(t, v)
	var out, errb bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for {
		out.Reset()
		errb.Reset()
		if run(ctx, []string{"status", "--dir", dir}, nil, &out, &errb) == 0 && strings.Contains(out.String(), "state:       paired") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not paired: %q %q", out.String(), errb.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "hub:         "+v.Hub) || !strings.Contains(out.String(), "\nphone:       ") {
		t.Fatalf("status: %q", out.String())
	}
	if !strings.Contains(strings.ReplaceAll(logs.String(), " ", ""), pairCode) {
		t.Fatal("the pairing code is not in the log")
	}
	// A second pairing over the socket is refused.
	out.Reset()
	errb.Reset()
	if code := run(ctx, []string{"pair", "--dir", dir, "--hub", v.Hub}, nil, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "already paired") {
		t.Fatalf("second pair: %d %q", code, errb.String())
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("run exit %d: %s", code, logs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "control.sock")); err == nil {
		t.Fatal("socket left behind")
	}
}

// vaultd pair --hub through a running daemon shows the code and the QR code, and ends when the phone approves.
func TestPairThroughTheDaemon(t *testing.T) {
	v := vaulttest.New()
	defer v.Close()
	dir := shortDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int)
	var logs syncBuf
	go func() {
		done <- run(ctx, []string{"run", "--dir", dir, "--mode", "memory", "--backend", "browser"}, nil, &logs, &logs)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for run(ctx, []string{"status", "--dir", dir}, nil, io.Discard, io.Discard) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the daemon did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var out, errb syncBuf
	paired := make(chan int)
	go func() { paired <- run(ctx, []string{"pair", "--dir", dir, "--hub", v.Hub}, nil, &out, &errb) }()
	_ = approveWhenAsked(t, v)
	select {
	case code := <-paired:
		if code != 0 || !strings.Contains(out.String(), "Paired as") || !strings.Contains(out.String(), "▀") ||
			!strings.Contains(out.String(), "Vault, Pair") {
			t.Fatalf("pair: %d %q %q", code, out.String(), errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("pair did not end: %q", out.String())
	}
	cancel()
	<-done
}

// run --parent-watch exits cleanly when its stdin reaches its end.
func TestParentWatch(t *testing.T) {
	dir := shortDir(t)
	pr, pw := io.Pipe()
	done := make(chan int)
	var logs syncBuf
	go func() {
		done <- run(context.Background(), []string{"run", "--parent-watch", "--dir", dir, "--mode", "memory",
			"--backend", "browser"}, pr, &logs, &logs)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for run(context.Background(), []string{"status", "--dir", dir}, nil, io.Discard, io.Discard) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the daemon did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = pw.Close()
	select {
	case code := <-done:
		if code != 0 || !strings.Contains(logs.String(), "parent is gone") {
			t.Fatalf("exit %d: %s", code, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("vaultd did not exit when its stdin closed")
	}
	if _, err := os.Stat(filepath.Join(dir, "control.sock")); err == nil {
		t.Fatal("socket left behind")
	}
}

// --paseo-home: an absolute path, cleaned; by default $PASEO_HOME when it is absolute, else $HOME/.paseo; the Paseo
// backend reaches Paseo through the owner socket that home names.
func TestPaseoHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	env := filepath.Join(t.TempDir(), "paseo-home")
	for _, c := range []struct {
		name, env, flag, want string
	}{
		{"PASEO_HOME", env, "", env},
		{"PASEO_HOME not clean", env + "/sub/..", "", env},
		{"PASEO_HOME relative", "paseo-home", "", filepath.Join(home, ".paseo")},
		{"no PASEO_HOME", "", "", filepath.Join(home, ".paseo")},
		{"the flag", env, home + "/other/../flagged", filepath.Join(home, "flagged")},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("PASEO_HOME", c.env)
			o := opts{mode: "keychain", paseoHome: c.flag, backends: "paseo"}
			if err := o.resolve(); err != nil || o.paseoHome != c.want {
				t.Fatalf("paseo home %q (%v), want %q", o.paseoHome, err, c.want)
			}
			bs, err := newBackends(&o, nil)
			if err != nil {
				t.Fatal(err)
			}
			if b, ok := bs[0].(*paseo.Backend); !ok || b.Socket() != paseo.OwnerSocket(c.want) {
				t.Fatalf("the backend's socket: %+v", bs[0])
			}
		})
	}
	var errb bytes.Buffer
	if code := run(context.Background(), []string{"status", "--dir", shortDir(t), "--paseo-home", "relative/paseo"}, nil,
		io.Discard, &errb); code != 2 || !strings.Contains(errb.String(), "--paseo-home must be an absolute path") {
		t.Fatalf("a relative --paseo-home: %d %q", code, errb.String())
	}
}

// shortDir is a temp dir short enough for a Unix socket path.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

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
