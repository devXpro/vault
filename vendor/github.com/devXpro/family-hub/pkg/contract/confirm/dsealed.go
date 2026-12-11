package confirm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"fmt"
	"regexp"
	"unicode/utf8"
)

// Bundles (contract.SealDevice): a module form whose fields are sealed to the device is filled in the iPhone app
// only. For one submission the app seals every such field that has a value, together with every text field of the
// submission (bound in), as one Bundle to its own key agreement key, never to a key it got from the network, and sends
// DevicePrefix + KID(agree key) + "." + base64url(enc || ciphertext). The HPKE info (DeviceInfo) binds the bundle to
// the hub, the module, the account, the person, the form and the key, so the values of two submissions, two forms,
// two people or two modules cannot be mixed. The hub passes nothing else for such a form (ValidBundle, and the key id
// must be the agree key of a device of that person); the module stores the bundle and cannot open it; the phone opens
// it again only for a confirmation of the same module (docs/CONTRACT.md, "Confirmations").
const (
	DevicePrefix      = "dsealed.v1."
	BundleVersion     = 1
	BundleMaxPlain    = 2048 // bytes of the bundle's JSON before padding
	BundlePad         = 256  // the JSON is padded with zero bytes to a multiple of it, hiding the values' lengths
	DeviceMaxValueLen = 3072 // the longest bundle string: prefix, key id, and a padded BundleMaxPlain
)

// The ids of the HPKE suite, as RFC 9180 numbers them.
const (
	KEMID  = 0x0010 // DHKEM(P-256, HKDF-SHA256)
	KDFID  = 0x0001 // HKDF-SHA256
	AEADID = 0x0002 // AES-256-GCM
)

// encLen is the size of the encapsulated key of DHKEM(P-256), tagLen of the AES-GCM tag.
const (
	encLen = 65
	tagLen = 16
)

// reKey is a form or form field id (the manifest's ^[a-z][a-z0-9_]{0,31}$).
var reKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Bundle is the plaintext of a bundle: UTF-8 JSON, then zero bytes up to the next multiple of BundlePad.
type Bundle struct {
	V int `json:"v"` // BundleVersion
	// Values are the fields sealed to the device that the person filled in, form field key -> value; at least one.
	Values map[string]string `json:"values"`
	// Bound are the submission's text fields as they were sent to the module, key -> value (empty ones left out).
	Bound map[string]string `json:"bound,omitempty"`
}

// check reports whether b may be sealed: the version, at least one value, keys of the form of a field key, valid
// UTF-8 without NUL.
func (b Bundle) check() error {
	if b.V != BundleVersion || len(b.Values) == 0 {
		return ErrFormat
	}
	for _, m := range []map[string]string{b.Values, b.Bound} {
		for k, v := range m {
			if !reKey.MatchString(k) || !utf8.ValidString(v) || bytes.IndexByte([]byte(v), 0) >= 0 {
				return ErrFormat
			}
		}
	}
	return nil
}

// DeviceInfo is the HPKE info of a bundle sealed to the device key kid for form of person in account, at module on
// hub (the hub's public URL, as the identity's iss).
func DeviceInfo(hub, module, account, person, form, kid string) []byte {
	return strs(LabelDeviceSeal, hub, module, account, person, form, kid)
}

// ParseBundle splits a bundle string into the key id and the ciphertext (enc || AEAD output). It checks the form and
// the sizes only.
func ParseBundle(value string) (kid string, ciphertext []byte, err error) {
	kid, ciphertext, err = cut(value, DevicePrefix, DeviceMaxValueLen)
	if err != nil {
		return "", nil, err
	}
	body := len(ciphertext) - encLen - tagLen
	if body < BundlePad || body%BundlePad != 0 || body > BundleMaxPlain {
		return "", nil, ErrFormat
	}
	return kid, ciphertext, nil
}

// ValidBundle reports whether value is a bundle string. Nothing else may stand for a form's fields sealed to the
// device: a plaintext, a value sealed to the module, an empty string.
func ValidBundle(value string) bool {
	_, _, err := ParseBundle(value)
	return err == nil
}

// BundleKID is the key id of the device key a bundle is sealed to, "" for no bundle: the hub pushes a confirmation of
// the bundle only to the device that holds that key, and a module may keep it to show which phone holds a record.
func BundleKID(value string) string {
	kid, _, err := ParseBundle(value)
	if err != nil {
		return ""
	}
	return kid
}

// suite is the HPKE suite of the package.
func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.AES256GCM() }

// sealTo seals plain to the P-256 key agreement key key with info.
func sealTo(key, info, plain []byte) ([]byte, error) {
	pub, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(key)
	if err != nil {
		return nil, ErrKey
	}
	kdf, aead := suite()
	ct, err := hpke.Seal(pub, kdf, aead, info, plain)
	if err != nil {
		return nil, fmt.Errorf("confirm: seal: %w", err)
	}
	return ct, nil
}

// openWith opens ciphertext with priv and info.
func openWith(priv *ecdh.PrivateKey, info, ciphertext []byte) ([]byte, error) {
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, ErrKey
	}
	kdf, aead := suite()
	plain, err := hpke.Open(k, kdf, aead, info, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// SealBundle does what the iPhone app does for one submission of a form with fields sealed to the device: it seals b
// to the device's key agreement key agree (65 bytes) for form of person in account, at module on hub. For tests and
// for clients written in Go.
func SealBundle(agree []byte, b Bundle, hub, module, account, person, form string) (string, error) {
	if err := b.check(); err != nil || !reKey.MatchString(form) {
		return "", ErrFormat
	}
	plain, err := json.Marshal(b)
	if err != nil || len(plain) > BundleMaxPlain {
		return "", ErrFormat
	}
	kid := KID(agree)
	ct, err := sealTo(agree, DeviceInfo(hub, module, account, person, form, kid), pad(plain, BundlePad))
	if err != nil {
		return "", err
	}
	return DevicePrefix + kid + "." + Encode(ct), nil
}

// OpenBundle does what the phone does with the bundle of a confirmation: it opens value with the device's key
// agreement key priv for form of person in account, at module on hub. A bundle sealed to another key gives
// ErrUnknownKey, one bound to anything else ErrOpen. The caller owns the values and overwrites them after use.
func OpenBundle(priv *ecdh.PrivateKey, value, hub, module, account, person, form string) (Bundle, error) {
	kid, ct, err := ParseBundle(value)
	if err != nil {
		return Bundle{}, err
	}
	if kid != KID(priv.PublicKey().Bytes()) {
		return Bundle{}, ErrUnknownKey
	}
	plain, err := openWith(priv, DeviceInfo(hub, module, account, person, form, kid), ct)
	if err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := json.Unmarshal(unpad(plain), &b); err != nil || b.check() != nil {
		return Bundle{}, ErrOpen
	}
	return b, nil
}

// CheckExpect does what the phone does before it opens anything further: every expected value is the bundle's bound
// value of that key, exactly. A mismatch is contract.ReasonMismatch.
func CheckExpect(b Bundle, expect map[string]string) bool {
	for k, v := range expect {
		got, ok := b.Bound[k]
		if !ok || got != v {
			return false
		}
	}
	return true
}
