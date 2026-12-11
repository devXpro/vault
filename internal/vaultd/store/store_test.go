package store_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/vaultd/wire"
)

// fakeItems is an in-memory Items.
type fakeItems struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (f *fakeItems) Get(s, a string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[s+"|"+a]
	if !ok {
		return nil, store.ErrNoItem
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeItems) Set(s, a string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[s+"|"+a] = append([]byte(nil), data...)
	return nil
}

func (f *fakeItems) Delete(s, a string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.m[s+"|"+a]; !ok {
		return store.ErrNoItem
	}
	delete(f.m, s+"|"+a)
	return nil
}

func pairing(t *testing.T, persist bool) *store.Pairing {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &store.Pairing{V: 1, Hub: "https://hub.example.com", Name: "mac", Rcv: "rcv_AAAAAAAAAAAAAAAAAAAAAA",
		Cap: "cap-secret-value", Backends: []string{"paseo"}, Ticket: "ticket-secret-value"}
	if err := p.SetKey(k, persist); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeychainStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vaultd")
	items := &fakeItems{m: map[string][]byte{}}
	ks := &store.Keychain{Dir: dir, Items: items}
	if _, err := ks.Load(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatalf("empty store: %v", err)
	}
	p := pairing(t, true)
	p.Mode = wire.ModeKeychain
	if err := ks.Save(p); err != nil {
		t.Fatal(err)
	}
	if _, ok := items.m[store.Service+"|hub.example.com/mac"]; !ok {
		t.Fatal("item not under service vaultd, account <hub host>/<name>")
	}
	// The config on disk holds nothing secret.
	cfg, err := os.ReadFile(filepath.Join(dir, "config.json")) //nolint:gosec // G304: test temp dir
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"cap-secret", "ticket-secret", p.Identity} {
		if strings.Contains(string(cfg), s) {
			t.Fatal("a secret in config.json")
		}
	}
	fi, _ := os.Stat(filepath.Join(dir, "config.json"))
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", fi.Mode(), di.Mode())
	}
	// A new process loads the same pairing and key.
	ks2 := &store.Keychain{Dir: dir, Items: items}
	got, err := ks2.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Rcv != p.Rcv || got.Cap != p.Cap || got.Fingerprint() != p.Fingerprint() {
		t.Fatal("loaded another pairing")
	}
	// Pins survive.
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	got.Pin(confirm.PublicKey(dev))
	if err := ks2.Save(got); err != nil {
		t.Fatal(err)
	}
	again, _ := (&store.Keychain{Dir: dir, Items: items}).Load()
	if !again.Pinned(confirm.PublicKey(dev)) || len(again.DeviceFingerprints()) != 1 {
		t.Fatal("pin lost")
	}
	if err := ks2.Delete(); err != nil {
		t.Fatal(err)
	}
	if len(items.m) != 0 {
		t.Fatal("item left")
	}
	if _, err := (&store.Keychain{Dir: dir, Items: items}).Load(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestKeychainNeedsIdentity(t *testing.T) {
	ks := &store.Keychain{Dir: t.TempDir(), Items: &fakeItems{m: map[string][]byte{}}}
	if err := ks.Save(pairing(t, false)); err == nil {
		t.Fatal("saved a pairing without its key")
	}
}

func TestMemoryStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	m := store.NewMemory(dir)
	if _, _, err := m.Previous(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatal("previous state out of nothing")
	}
	p := pairing(t, false)
	p.Mode = wire.ModeMemory
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	// On disk: the state without secrets, and the ticket. Never the capability or the key.
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, _ := d.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", d.Name(), fi.Mode())
		}
		data, _ := os.ReadFile(path) //nolint:gosec // G304: test temp dir
		if strings.Contains(string(data), "cap-secret") || p.Identity != "" {
			t.Errorf("%s holds a secret", d.Name())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st, ticket, err := store.NewMemory(dir).Previous()
	if err != nil || st.Rcv != p.Rcv || st.Hub != p.Hub || st.Name != "mac" || ticket != "ticket-secret-value" {
		t.Fatalf("previous: %+v %v", st, err)
	}
	if _, err := store.NewMemory(dir).Load(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatal("a new process must not have the pairing")
	}
	if err := m.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Previous(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatal("files left after delete")
	}
}
