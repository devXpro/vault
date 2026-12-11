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
	"strings"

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
	// Devices are the pinned device signing keys (base64url of the 65-byte point).
	Devices []string `json:"devices,omitempty"`
	// Unconfirmed are the pinned device keys the first envelope pinned on its own (TOFU) and the person has not
	// confirmed against the app yet (vaultd trust-device with their fingerprint).
	Unconfirmed []string `json:"unconfirmed,omitempty"`
	// Expect are the normalised fingerprints of the phones the person named at pairing: the first envelope pins its
	// device only when it is one of them (no TOFU of an unknown device, SR2 L3).
	Expect []string `json:"expect,omitempty"`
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

// Pin adds a device signing key.
func (p *Pairing) Pin(dev []byte) {
	if !p.Pinned(dev) {
		p.Devices = append(p.Devices, confirm.Encode(dev))
	}
}

// DeviceFingerprints are the fingerprints of the pinned device keys.
func (p *Pairing) DeviceFingerprints() []string {
	out := make([]string, 0, len(p.Devices))
	for _, d := range p.Devices {
		if b, err := confirm.DecodeKey(d); err == nil {
			out = append(out, confirm.Fingerprint(b))
		}
	}
	return out
}

// Store keeps one pairing.
type Store interface {
	// Mode is wire.ModeKeychain or wire.ModeMemory.
	Mode() string
	// Load gives the pairing, ErrNotPaired when there is none.
	Load() (*Pairing, error)
	// Save keeps p, replacing what was there.
	Save(p *Pairing) error
	// Delete forgets the pairing.
	Delete() error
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

// Unpin removes a pinned device key by its fingerprint (as NormFP compares); false when none has it.
func (p *Pairing) Unpin(fp string) bool {
	n := len(p.Devices)
	match := func(d string) bool {
		b, err := confirm.DecodeKey(d)
		return err == nil && NormFP(confirm.Fingerprint(b)) == NormFP(fp)
	}
	p.Devices = slices.DeleteFunc(p.Devices, match)
	p.Unconfirmed = slices.DeleteFunc(p.Unconfirmed, match)
	return len(p.Devices) != n
}

// UnconfirmedFingerprints are the fingerprints of the device keys pinned on first use and not confirmed yet.
func (p *Pairing) UnconfirmedFingerprints() []string {
	out := []string{}
	for _, d := range p.Unconfirmed {
		if b, err := confirm.DecodeKey(d); err == nil {
			out = append(out, confirm.Fingerprint(b))
		}
	}
	return out
}

// NormFP is a fingerprint as compared: upper case, without spaces and dashes.
func NormFP(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
}
