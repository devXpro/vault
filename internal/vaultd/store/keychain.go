package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"github.com/devXpro/vault/internal/wire"
)

// Service is the Keychain item's service; its account is "<hub host>/<name>".
const Service = "vaultd"

// configFile names which item holds the pairing. It is not secret: the hub, the name and the receiver id.
const configFile = "config.json"

// ErrNoItem is an Items answer for a missing item.
var ErrNoItem = errors.New("store: no such item")

// Items is a store of secret items keyed by service and account: the macOS Keychain (NewKeychainItems), or a fake
// in tests.
type Items interface {
	Get(service, account string) ([]byte, error)
	// Set creates or replaces the item. A new item is readable only by this program without the system's prompt.
	Set(service, account string, data []byte) error
	Delete(service, account string) error
}

// Keychain keeps the pairing as one Keychain item (§9.1) and its name in Dir/config.json.
type Keychain struct {
	Dir   string
	Items Items

	mu sync.Mutex
	p  *Pairing
}

// Mode is wire.ModeKeychain.
func (k *Keychain) Mode() string { return wire.ModeKeychain }

// Account is the Keychain account of a pairing: the hub's host and the receiver name.
func Account(hub, name string) string {
	host := hub
	if u, err := url.Parse(hub); err == nil && u.Host != "" {
		host = u.Host
	}
	return host + "/" + name
}

// Load reads the pairing from the Keychain item the config names.
func (k *Keychain) Load() (*Pairing, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p != nil {
		return k.p, nil
	}
	var st State
	if err := readJSON(filepath.Join(k.Dir, configFile), &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotPaired
		}
		return nil, err
	}
	data, err := k.Items.Get(Service, Account(st.Hub, st.Name))
	if err != nil {
		if errors.Is(err, ErrNoItem) {
			return nil, ErrNotPaired
		}
		return nil, err
	}
	var p Pairing
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, errors.New("store: the Keychain item is not a pairing")
	}
	clear(data)
	if p.Hub != st.Hub || p.Issuer != st.Issuer || p.Name != st.Name {
		return nil, errors.New("store: the Keychain item belongs to another pairing")
	}
	if _, err := p.Key(); err != nil {
		return nil, err
	}
	k.p = &p
	return k.p, nil
}

// Save writes the pairing into its Keychain item, then the config.
func (k *Keychain) Save(p *Pairing) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p.Identity == "" {
		return errors.New("store: keychain mode needs the identity key")
	}
	if err := EnsureDir(k.Dir); err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	defer clear(data)
	if err := k.Items.Set(Service, Account(p.Hub, p.Name), data); err != nil {
		return err
	}
	st, err := json.Marshal(State{V: 1, Hub: p.Hub, Issuer: p.Issuer, Name: p.Name, Rcv: p.Rcv, Backends: p.Backends})
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(k.Dir, configFile), st); err != nil {
		return err
	}
	k.p = p
	return nil
}

// Delete removes the Keychain item and the config.
func (k *Keychain) Delete() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.p = nil
	var st State
	if err := readJSON(filepath.Join(k.Dir, configFile), &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	if err := k.Items.Delete(Service, Account(st.Hub, st.Name)); err != nil && !errors.Is(err, ErrNoItem) {
		errs = append(errs, err)
	}
	if err := os.Remove(filepath.Join(k.Dir, configFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
