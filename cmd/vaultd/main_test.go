package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	code := run(context.Background(), []string{"pair", "--dir", dir, "--mode", "memory", "--hub", "https://hub.example.com",
		"--name", "srv", "ABCDE12345"}, nil, &out, &errb)
	if code != 1 || !strings.Contains(errb.String(), "VAULTD_PAIR_CODE") {
		t.Fatalf("pair: %d %q", code, errb.String())
	}
}

// A memory-mode daemon pairs from the environment at its first start, answers status and pairs over the socket.
func TestRunMemoryMode(t *testing.T) {
	v := vaulttest.New()
	defer v.Close()
	v.AddCode("ABCDE12345")
	dir := shortDir(t)
	t.Setenv("VAULTD_HUB", v.Hub)
	t.Setenv("VAULTD_NAME", "srv")
	t.Setenv("VAULTD_PAIR_CODE", "abcde-12345")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int)
	var logs syncBuf
	go func() {
		done <- run(ctx, []string{"run", "--dir", dir, "--mode", "memory", "--backend", "browser"}, nil, &logs, &logs)
	}()
	var out, errb bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for {
		out.Reset()
		errb.Reset()
		if run(ctx, []string{"status", "--dir", dir}, nil, &out, &errb) == 0 && strings.Contains(out.String(), "paired") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not paired: %q %q", out.String(), errb.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if os.Getenv("VAULTD_PAIR_CODE") != "" {
		t.Fatal("the pairing code stayed in the environment")
	}
	if !strings.Contains(out.String(), "srv") {
		t.Fatalf("status: %q", out.String())
	}
	// A second pairing over the socket is refused.
	out.Reset()
	errb.Reset()
	if code := run(ctx, []string{"pair", "ABCDE12345", "--dir", dir, "--hub", v.Hub, "--name", "x"}, nil, &out,
		&errb); code != 1 || !strings.Contains(errb.String(), "already paired") {
		t.Fatalf("second pair: %d %q", code, errb.String())
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("run exit %d: %s", code, logs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "control.sock")); err == nil {
		t.Fatal("socket left behind")
	}
	if strings.Contains(logs.String(), "ABCDE") {
		t.Fatal("the pairing code is in the logs")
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
