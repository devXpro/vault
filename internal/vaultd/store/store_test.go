package store_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// fakeItems is an in-memory Items. An item in foreign has an access list that lets any program read it (planted).
type fakeItems struct {
	mu      sync.Mutex
	m       map[string][]byte
	foreign map[string]bool
	creates int
	updates int
}

func newItems() *fakeItems { return &fakeItems{m: map[string][]byte{}, foreign: map[string]bool{}} }

func (f *fakeItems) Get(s, a string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[s+"|"+a]
	if !ok {
		return nil, store.ErrNoItem
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeItems) Create(s, a string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	f.m[s+"|"+a] = append([]byte(nil), data...)
	delete(f.foreign, s+"|"+a)
	return nil
}

func (f *fakeItems) Update(s, a string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates++
	if _, ok := f.m[s+"|"+a]; !ok {
		return store.ErrNoItem
	}
	if f.foreign[s+"|"+a] {
		return store.ErrForeignItem
	}
	f.m[s+"|"+a] = append([]byte(nil), data...)
	return nil
}

func (f *fakeItems) Check(s, a string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.foreign[s+"|"+a] {
		return store.ErrForeignItem
	}
	return nil
}

func (f *fakeItems) Delete(s, a string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.m[s+"|"+a]; !ok {
		return store.ErrNoItem
	}
	delete(f.m, s+"|"+a)
	delete(f.foreign, s+"|"+a)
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
	items := newItems()
	ks := &store.Keychain{Dir: dir, Items: items}
	if _, err := ks.Load(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatalf("empty store: %v", err)
	}
	p := pairing(t, true)
	p.Mode = wire.ModeKeychain
	if err := ks.Save(p); err != nil {
		t.Fatal(err)
	}
	if _, ok := items.m[store.Service+"|hub.example.com/mac/"+p.Rcv]; !ok {
		t.Fatal("item not under service vaultd, account <hub host>/<name>/<receiver id>")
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
	// The pinned phone survives.
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	got.Devices = []string{confirm.Encode(confirm.PublicKey(dev))}
	if err := ks2.Save(got); err != nil {
		t.Fatal(err)
	}
	again, _ := (&store.Keychain{Dir: dir, Items: items}).Load()
	if !again.Pinned(confirm.PublicKey(dev)) || len(again.Devices) != 1 {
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
	// config.json keeps the hub for the next pairing, and nothing else.
	ks3 := &store.Keychain{Dir: dir, Items: items}
	if got := ks3.LastHub(); got != p.Hub {
		t.Fatalf("last hub %q", got)
	}
	if err := ks3.Delete(); err != nil {
		t.Fatalf("a second delete: %v", err)
	}
	if err := ks3.KeepHub("https://other.example.com"); err != nil || ks3.LastHub() != "https://other.example.com" {
		t.Fatalf("keep hub: %v", err)
	}
	// KeepHub never touches a pairing's config.
	if err := ks3.Save(pairing(t, true)); err != nil {
		t.Fatal(err)
	}
	if err := ks3.KeepHub("https://third.example.com"); err != nil || ks3.LastHub() != p.Hub {
		t.Fatalf("keep hub over a pairing: %v %q", err, ks3.LastHub())
	}
	if _, err := (&store.Keychain{Dir: dir, Items: items}).Load(); err != nil {
		t.Fatalf("the pairing after KeepHub: %v", err)
	}
}

func TestKeychainNeedsIdentity(t *testing.T) {
	ks := &store.Keychain{Dir: t.TempDir(), Items: newItems()}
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
	if m.LastHub() != p.Hub {
		t.Fatalf("last hub after delete: %q", m.LastHub())
	}
}

// SR2 M3: a new pairing gets a new item under an account nobody can know before vault's answer, created afresh over
// anything planted; an item another program may read is never loaded nor written.
func TestKeychainNeverAdoptsAnItem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vaultd")
	items := newItems()
	p := pairing(t, true)
	p.Mode = wire.ModeKeychain
	acct := store.Service + "|" + store.AccountFor(p.Hub, p.Name, p.Rcv)
	items.m[acct], items.foreign[acct] = []byte("planted"), true
	items.m[store.Service+"|"+store.Account(p.Hub, p.Name)] = []byte("planted-old-name")
	ks := &store.Keychain{Dir: dir, Items: items}
	if err := ks.Save(p); err != nil {
		t.Fatal(err)
	}
	if items.creates != 1 || items.updates != 0 || items.foreign[acct] {
		t.Fatalf("creates %d updates %d foreign %t", items.creates, items.updates, items.foreign[acct])
	}
	// Later saves of the same pairing update its item.
	if err := ks.Save(p); err != nil || items.updates != 1 {
		t.Fatalf("update: %v %d", err, items.updates)
	}
	// An item whose access list changed to "any program" is refused on load and on write.
	items.foreign[acct] = true
	if err := ks.Save(p); !errors.Is(err, store.ErrForeignItem) {
		t.Fatalf("wrote into a foreign item: %v", err)
	}
	if _, err := (&store.Keychain{Dir: dir, Items: items}).Load(); !errors.Is(err, store.ErrForeignItem) {
		t.Fatalf("loaded a foreign item: %v", err)
	}
}

// A config written before the account was kept names the item by hub and name; it still loads and updates in place.
func TestKeychainLegacyAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vaultd")
	items := newItems()
	p := pairing(t, true)
	p.Mode = wire.ModeKeychain
	data, _ := json.Marshal(p)
	legacy := store.Service + "|" + store.Account(p.Hub, p.Name)
	items.m[legacy] = data
	if err := store.EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(store.State{V: 1, Hub: p.Hub, Name: p.Name, Rcv: p.Rcv, Backends: p.Backends})
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ks := &store.Keychain{Dir: dir, Items: items}
	got, err := ks.Load()
	if err != nil || got.Rcv != p.Rcv {
		t.Fatalf("legacy load: %v", err)
	}
	if err := ks.Save(got); err != nil || items.updates != 1 || items.creates != 0 {
		t.Fatalf("legacy save: %v %d %d", err, items.updates, items.creates)
	}
}
