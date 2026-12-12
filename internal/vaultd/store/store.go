// Package store keeps vaultd's pairing (docs/PROTOCOL.md §9.1): in a macOS Keychain item that only vaultd may read
// (keychain mode), or in memory with only the hub, the name, the receiver id and the re-pair ticket on disk (memory
// mode).
package store

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/devXpro/family-hub/pkg/contract/confirm"
)

// ErrNotPaired is Load's answer when there is no pairing.
var ErrNotPaired = errors.New("store: not paired")

// Pairing is everything vaultd keeps about its pairing. Identity, Cap and Ticket are secret.
type Pairing struct {
	V int `json:"v"`
	// Hub is the address typed at pairing: it only reaches the hub.
	Hub string `json:"hub"`
	// Issuer is the hub's public URL as vault's pair answer named it ($HUB_ISSUER). Key statements and envelopes
	// are bound to it. Empty in a pairing made before the answer carried it: Hub stands in.
	Issuer   string   `json:"issuer,omitempty"`
	Name     string   `json:"name"`
	Rcv      string   `json:"rcv"`
	Cap      string   `json:"cap"`
	Mode     string   `json:"mode"`
	Backends []string `json:"backends"`
	// Identity is the identity key, PKCS#8 DER in base64 (keychain mode; memory mode keeps the key in Key only).
	Identity string `json:"identity,omitempty"`
	// Devices are the pinned device signing keys (base64url of the 65-byte point): the one phone that approved the
	// pairing (pairing v2, D7). A pairing made by vaultd v1.0 may hold more, each pinned by a first login; they keep
	// working. Envelopes signed by any other key are refused (device_changed).
	Devices []string `json:"devices,omitempty"`
	// Ticket is the re-pair ticket (memory mode).
	Ticket string `json:"ticket,omitempty"`

	key *ecdsa.PrivateKey
}

// HubIssuer is the hub string everything vaultd signs or checks is bound to: the issuer vault named at pairing, or
// the typed address when it named none.
func (p *Pairing) HubIssuer() string {
	if p.Issuer != "" {
		return p.Issuer
	}
	return p.Hub
}

// Key is the identity key.
func (p *Pairing) Key() (*ecdsa.PrivateKey, error) {
	if p.key != nil {
		return p.key, nil
	}
	der, err := base64.StdEncoding.DecodeString(p.Identity)
	if err != nil {
		return nil, errors.New("store: bad identity key")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("store: bad identity key")
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("store: identity key is not ECDSA")
	}
	p.key = ek
	return ek, nil
}

// SetKey sets the identity key; with persist it is also encoded into Identity (keychain mode).
func (p *Pairing) SetKey(k *ecdsa.PrivateKey, persist bool) error {
	p.key = k
	p.Identity = ""
	if persist {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		p.Identity = base64.StdEncoding.EncodeToString(der)
	}
	return nil
}

// Fingerprint is the identity key's fingerprint (confirm.Fingerprint), "" without a key.
func (p *Pairing) Fingerprint() string {
	k, err := p.Key()
	if err != nil {
		return ""
	}
	return confirm.Fingerprint(confirm.PublicKey(k))
}

// Pinned reports whether a device signing key (65 bytes) is pinned.
func (p *Pairing) Pinned(dev []byte) bool {
	return slices.Contains(p.Devices, confirm.Encode(dev))
}

// Store keeps one pairing.
type Store interface {
	// Mode is wire.ModeKeychain or wire.ModeMemory.
	Mode() string
	// Load gives the pairing, ErrNotPaired when there is none.
	Load() (*Pairing, error)
	// Save keeps p, replacing what was there.
	Save(p *Pairing) error
	// Delete forgets the pairing; the hub it used stays known (LastHub).
	Delete() error
	// LastHub is the hub of the current pairing, or of the last one made, started or forgotten; "" when never set.
	LastHub() string
	// KeepHub records hub as the last one used (a pairing was started with it), without touching a pairing.
	KeepHub(hub string) error
}

// writeFile writes data to path atomically with mode 0600: a new file in the same directory, synced, renamed over.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EnsureDir creates dir with mode 0700, or checks that an existing one is a directory (not a link) that only its
// owner can use.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("store: %s is not a directory", filepath.Base(dir))
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return os.Chmod(dir, 0o700) //nolint:gosec // G302: a directory, owner only
	}
	return nil
}

// readJSON reads a small JSON file into v.
func readJSON(path string, v any) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is vaultd's own state directory
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}
