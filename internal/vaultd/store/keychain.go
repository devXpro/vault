package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"sync"

	"github.com/devXpro/vault/internal/wire"
)

// Service is the Keychain item's service; its account is "<hub host>/<name>/<receiver id>" (AccountFor).
const Service = "vaultd"

// configFile names which item holds the pairing. It is not secret: the hub, the name and the receiver id.
const configFile = "config.json"

// ErrNoItem is an Items answer for a missing item.
var ErrNoItem = errors.New("store: no such item")

// ErrForeignItem is an Items answer for an item whose access list lets another program read it without the system's
// prompt (SR2 M3): vaultd never writes its secrets into such an item and never loads them from one.
var ErrForeignItem = errors.New("store: the Keychain item is readable by other programs")

// ErrKeychainDenied is an Items answer when macOS refused vaultd the Keychain: the person chose Deny on the system's
// prompt, or nobody could answer it (no user session).
var ErrKeychainDenied = errors.New("store: the Keychain access was denied")

// Items is a store of secret items keyed by service and account: the macOS Keychain (NewKeychainItems), or a fake
// in tests.
type Items interface {
	Get(service, account string) ([]byte, error)
	// Create deletes any item of that service and account (one planted before included) and adds a new one whose
	// access list trusts this program only, then checks that list; ErrForeignItem when it does not hold.
	Create(service, account string, data []byte) error
	// Update replaces the data of an existing item after checking that no program but the trusted ones may read it
	// (Check); ErrNoItem when there is none.
	Update(service, account string, data []byte) error
	// Check reports ErrForeignItem when the item's access list lets any program read it without a prompt.
	Check(service, account string) error
	Delete(service, account string) error
}

// Keychain keeps the pairing as one Keychain item (§9.1) and its name in Dir/config.json.
type Keychain struct {
	Dir   string
	Items Items

	mu      sync.Mutex
	p       *Pairing
	account string // the account of p's item
}

// Mode is wire.ModeKeychain.
func (k *Keychain) Mode() string { return wire.ModeKeychain }

// Account is the Keychain account of a pairing made before the receiver id was part of it: the hub's host and the
// receiver name.
func Account(hub, name string) string {
	host := hub
	if u, err := url.Parse(hub); err == nil && u.Host != "" {
		host = u.Host
	}
	return host + "/" + name
}

// AccountFor is the Keychain account of a pairing: the hub's host, the receiver name and the receiver id, which
// nobody knows before vault's pair answer, so no item can be planted under it in advance.
func AccountFor(hub, name, rcv string) string { return Account(hub, name) + "/" + rcv }

// Load reads the pairing from the Keychain item the config names. An item another program may read is refused.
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
	if st.Rcv == "" {
		return nil, ErrNotPaired // only the last hub is kept
	}
	account := st.Account
	if account == "" {
		account = Account(st.Hub, st.Name)
	}
	data, err := k.Items.Get(Service, account)
	if err != nil {
		if errors.Is(err, ErrNoItem) {
			return nil, ErrNotPaired
		}
		return nil, err
	}
	defer clear(data)
	if err := k.Items.Check(Service, account); err != nil {
		return nil, err
	}
	var p Pairing
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, errors.New("store: the Keychain item is not a pairing")
	}
	if p.Hub != st.Hub || p.Issuer != st.Issuer || p.Name != st.Name {
		return nil, errors.New("store: the Keychain item belongs to another pairing")
	}
	if _, err := p.Key(); err != nil {
		return nil, err
	}
	k.p, k.account = &p, account
	return k.p, nil
}

// Save writes the pairing into its Keychain item, then the config. A new pairing (another receiver id than the one
// loaded or saved last) gets a new item, created afresh with vaultd's own access list; a known one updates its item.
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
	account := k.account
	if k.p == nil || k.p.Rcv != p.Rcv || account == "" {
		account = AccountFor(p.Hub, p.Name, p.Rcv)
		err = k.Items.Create(Service, account, data)
	} else {
		err = k.Items.Update(Service, account, data)
	}
	if err != nil {
		return err
	}
	st, err := json.Marshal(State{V: 1, Hub: p.Hub, Issuer: p.Issuer, Name: p.Name, Rcv: p.Rcv, Backends: p.Backends,
		Account: account})
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(k.Dir, configFile), st); err != nil {
		return err
	}
	k.p, k.account = p, account
	return nil
}

// Delete removes the Keychain item; the config keeps only the hub (LastHub).
func (k *Keychain) Delete() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.p, k.account = nil, ""
	var st State
	if err := readJSON(filepath.Join(k.Dir, configFile), &st); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.Rcv == "" {
		return nil // no pairing, only the last hub
	}
	account := st.Account
	if account == "" {
		account = Account(st.Hub, st.Name)
	}
	var errs []error
	if err := k.Items.Delete(Service, account); err != nil && !errors.Is(err, ErrNoItem) {
		errs = append(errs, err)
	}
	if err := k.writeHub(st.Hub); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// LastHub is the hub config.json names: the pairing's, or the last one used.
func (k *Keychain) LastHub() string {
	var st State
	if err := readJSON(filepath.Join(k.Dir, configFile), &st); err != nil {
		return ""
	}
	return st.Hub
}

// KeepHub writes a config that names only hub, unless the config names a pairing.
func (k *Keychain) KeepHub(hub string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	var st State
	if err := readJSON(filepath.Join(k.Dir, configFile), &st); err == nil && st.Rcv != "" {
		return nil
	}
	return k.writeHub(hub)
}

// writeHub replaces the config with one that names only hub.
func (k *Keychain) writeHub(hub string) error {
	if err := EnsureDir(k.Dir); err != nil {
		return err
	}
	data, err := json.Marshal(State{V: 1, Hub: hub})
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(k.Dir, configFile), data)
}
