// Package sealed implements sealed setup fields (contract.FieldSealed): a value the person's browser encrypts to a
// public key the module publishes, so that the hub, the tunnel and every log only ever carry ciphertext.
//
// The module keeps a KeyPair in memory only and publishes KeyPair.Public in SetupState.Key while the current setup
// step has a sealed field. The browser encrypts the UTF-8 value with RSA-OAEP (SHA-256) and the label
// Label(module, account, person, field, kid), and sends Prefix + kid + "." + base64url (no padding) of the
// ciphertext. The hub accepts nothing else for a sealed field (Valid), and the module opens it with Open. The label
// binds the ciphertext to one module, account, person, field and key: replayed anywhere else, it fails to open.
//
// A sealed field of a module form (contract.Form) has the same key, form and checks, under its own label,
// FormLabel(module, account, person, form, field, kid), which no setup label equals: SealForm and OpenForm. A value
// sealed for a setup field does not open as a form field, nor for another form, and the reverse.
package sealed

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/devXpro/family-hub/pkg/contract"
)

// Parameters of the sealed form.
const (
	Alg         = "RSA-OAEP-256" // SealKey.Alg
	Bits        = 3072           // the RSA key size
	Prefix      = "sealed.v1."   // every sealed value starts with it
	MaxValueLen = 4096           // the longest value the hub passes on
)

// Errors of ParseValue, Open and Seal.
var (
	ErrFormat     = errors.New("sealed: not a sealed value")
	ErrUnknownKey = errors.New("sealed: sealed to another key") // the module answers key_expired
	ErrOpen       = errors.New("sealed: does not open with this key and label")
	ErrKey        = errors.New("sealed: not a usable public key")
)

var reKID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// KeyPair is a module's sealing key. Keep it in memory only and replace it regularly.
type KeyPair struct {
	kid  string
	priv *rsa.PrivateKey
}

// NewKeyPair makes a fresh RSA 3072 key with a random key id.
func NewKeyPair() (*KeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, Bits)
	if err != nil {
		return nil, fmt.Errorf("sealed: generate key: %w", err)
	}
	return &KeyPair{kid: rand.Text(), priv: priv}, nil
}

// KID is the key id, as SealKey.KID and every value sealed to the key carry it.
func (k *KeyPair) KID() string { return k.kid }

// Public is the key as the module publishes it in SetupState.Key.
func (k *KeyPair) Public() contract.SealKey {
	der, err := x509.MarshalPKIXPublicKey(&k.priv.PublicKey)
	if err != nil {
		panic("sealed: marshal an RSA public key: " + err.Error()) // cannot happen for an RSA key
	}
	return contract.SealKey{KID: k.kid, Alg: Alg, SPKI: base64.StdEncoding.EncodeToString(der)}
}

// Label is the RSA-OAEP label a value of setup field is sealed with, for person of account at module, to key kid.
func Label(module, account, person, field, kid string) []byte {
	return []byte("fh-sealed/v1|" + module + "|" + account + "|" + person + "|" + field + "|" + kid)
}

// FormLabel is the RSA-OAEP label a value of field of form is sealed with, for person of account at module, to key
// kid. Its first part differs from Label's, and no part holds a "|" (module, form and field ids, the hub's account
// and person ids and key ids cannot), so no form label is ever a setup label or the label of another form or field.
func FormLabel(module, account, person, form, field, kid string) []byte {
	return []byte("fh-sealed-form/v1|" + module + "|" + account + "|" + person + "|" + form + "|" + field + "|" + kid)
}

// ParseValue splits a sealed value into its key id and ciphertext. It checks the form only, not the key.
func ParseValue(value string) (kid string, ciphertext []byte, err error) {
	rest, ok := strings.CutPrefix(value, Prefix)
	if !ok || len(value) > MaxValueLen {
		return "", nil, ErrFormat
	}
	kid, b64, ok := strings.Cut(rest, ".")
	if !ok || !reKID.MatchString(kid) {
		return "", nil, ErrFormat
	}
	ciphertext, err = base64.RawURLEncoding.DecodeString(b64)
	if err != nil || len(ciphertext) != Bits/8 {
		return "", nil, ErrFormat
	}
	return kid, ciphertext, nil
}

// Valid reports whether value may be sent for a sealed field: "" (clears the field, as for every field) or a value
// of the sealed form. Anything else, a plaintext above all, is refused.
func Valid(value string) bool {
	if value == "" {
		return true
	}
	_, _, err := ParseValue(value)
	return err == nil
}

// Open decrypts value with k for field of person in account at module. A value sealed to another key gives
// ErrUnknownKey. The caller owns the plaintext and should overwrite it as soon as it is used.
func Open(k *KeyPair, value, module, account, person, field string) ([]byte, error) {
	return open(k, value, func(kid string) []byte { return Label(module, account, person, field, kid) })
}

// OpenForm is Open for a value of field of form (FormLabel). A value sealed for a setup field, another form or
// another field gives ErrOpen.
func OpenForm(k *KeyPair, value, module, account, person, form, field string) ([]byte, error) {
	return open(k, value, func(kid string) []byte { return FormLabel(module, account, person, form, field, kid) })
}

func open(k *KeyPair, value string, label func(kid string) []byte) ([]byte, error) {
	kid, ciphertext, err := ParseValue(value)
	if err != nil {
		return nil, err
	}
	if kid != k.kid {
		return nil, ErrUnknownKey
	}
	plain, err := rsa.DecryptOAEP(sha256.New(), nil, k.priv, ciphertext, label(kid))
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// Seal does what the browser does: it encrypts plain to key for field of person in account at module. For tests and
// for clients written in Go.
func Seal(key contract.SealKey, plain []byte, module, account, person, field string) (string, error) {
	return seal(key, plain, Label(module, account, person, field, key.KID))
}

// SealForm is Seal for a value of field of form (FormLabel).
func SealForm(key contract.SealKey, plain []byte, module, account, person, form, field string) (string, error) {
	return seal(key, plain, FormLabel(module, account, person, form, field, key.KID))
}

func seal(key contract.SealKey, plain, label []byte) (string, error) {
	pub, err := parseKey(key)
	if err != nil {
		return "", err
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plain, label)
	if err != nil {
		return "", fmt.Errorf("sealed: encrypt: %w", err)
	}
	return Prefix + key.KID + "." + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// parseKey checks a published key the way the browser must: the algorithm, the key id, RSA 3072 and e = 65537.
func parseKey(key contract.SealKey) (*rsa.PublicKey, error) {
	if key.Alg != Alg || !reKID.MatchString(key.KID) {
		return nil, ErrKey
	}
	der, err := base64.StdEncoding.DecodeString(key.SPKI)
	if err != nil {
		return nil, ErrKey
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrKey
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != Bits || pub.E != 65537 {
		return nil, ErrKey
	}
	return pub, nil
}

// CheckKey reports whether key is one the browser may seal to: the algorithm, the key id, an SPKI of RSA 3072 with
// e = 65537. It returns ErrKey otherwise. The hub and the conformance suite check a module's published key with it.
func CheckKey(key contract.SealKey) error {
	_, err := parseKey(key)
	return err
}
