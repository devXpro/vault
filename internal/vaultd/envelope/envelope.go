// Package envelope opens an envelope the phone sealed to one of vaultd's short-lived keys and checks everything in it
// (docs/PROTOCOL.md §9.5) before a backend may see the values. The format is the hub's C2 envelope
// (confirm.OpenEnvelope): HPKE to the short-lived key, a device signature inside.
package envelope

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/wire"
)

// Value keys: the device-sealed values and the bound text field of vault's "add" form.
const (
	KeyLogin    = "login"
	KeyPassword = "password"
	KeySite     = "site"
)

// ConfirmID is vault's item id of the confirmation of a request: "vault:<request id>".
func ConfirmID(req string) string { return wire.Module + ":" + req }

// Context is the context vault puts into the confirmation (§7.2); the phone carries it unchanged and signs it.
type Context struct {
	V      int    `json:"v"`
	Req    string `json:"req"`
	Rcv    string `json:"rcv"`
	Alias  string `json:"alias,omitempty"`
	Target string `json:"target"`
	Exp    int64  `json:"exp"`
}

// Refusal is why an envelope was refused: a short code for the log and the report detail. Device is the device key
// that signed an envelope vaultd does not trust yet (Code "device_unpinned"), so the person can compare and trust it.
type Refusal struct {
	Code   string
	Device []byte
}

func (r *Refusal) Error() string { return "envelope refused: " + r.Code }

func refuse(code string) error { return &Refusal{Code: code} }

// RefusalCode is the code of an Open error ("" for nil).
func RefusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return "open"
	}
	return ""
}

// Params is what an envelope must match.
type Params struct {
	Hub string // the hub's public URL
	Rcv string // our receiver id
	Req string // the request the key was made for
	Now time.Time
	// Devices are the pinned device signing keys (base64url). Empty: the first envelope pins its device (TOFU).
	Devices []string
	// Expect are the normalised fingerprints of the phones named at pairing (store.NormFP): with no device pinned yet,
	// only one of them may be pinned. Empty: the first envelope pins whatever device signed it (TOFU).
	Expect []string
	// Backend gives the backend for a target's prefix, nil when vaultd runs none for it.
	Backend func(prefix string) backend.Backend
}

// Opened is an envelope that passed every check. Fields are vaultd's to wipe.
type Opened struct {
	Target  string
	Origins []string
	URL     string // the record's login page (origin.LoginURL of the bound site), "" when it names none
	Fields  backend.Fields
	Device  []byte // the device signing key (65 bytes)
	Pin     bool   // the first envelope after pairing: Device is to be pinned
}

// Open opens value with priv and checks it: the HPKE binding (hub, module, receiver, key, confirmation), the device
// signature and its pin, the context, and the values. It never returns a value in an error.
func Open(priv *ecdh.PrivateKey, value string, p Params) (*Opened, error) {
	env, err := confirm.OpenEnvelope(priv, value, p.Hub, wire.Module, p.Rcv, ConfirmID(p.Req))
	if err != nil {
		switch {
		case errors.Is(err, confirm.ErrUnknownKey):
			return nil, refuse("no_key")
		case errors.Is(err, confirm.ErrSignature), errors.Is(err, confirm.ErrKey):
			return nil, refuse("signature")
		default:
			return nil, refuse("open")
		}
	}
	defer wipeEnvelope(&env)
	dev, err := confirm.DecodeKey(env.DevicePub)
	if err != nil {
		return nil, refuse("signature")
	}
	pin := len(p.Devices) == 0
	if pin && len(p.Expect) > 0 && !slices.Contains(p.Expect, normFP(confirm.Fingerprint(dev))) {
		return nil, &Refusal{Code: "device_unpinned", Device: dev}
	}
	if !pin && !slices.Contains(p.Devices, confirm.Encode(dev)) {
		return nil, &Refusal{Code: "device_unpinned", Device: dev}
	}
	var c Context
	if err := json.Unmarshal([]byte(env.Context), &c); err != nil {
		return nil, refuse("context")
	}
	if c.V != 1 || c.Req != p.Req || c.Rcv != p.Rcv || c.Exp <= p.Now.Unix() {
		return nil, refuse("context")
	}
	b := p.Backend(backend.Prefix(c.Target))
	if b == nil || !b.ValidTarget(c.Target) {
		return nil, refuse("target")
	}
	site, ok := env.Bound[KeySite]
	if !ok {
		return nil, refuse("values")
	}
	origins, err := origin.Parse(site)
	if err != nil {
		return nil, refuse("values")
	}
	login := env.Values[KeyLogin] // absent for a password-only login: the bundle leaves empty fields out
	password, okP := env.Values[KeyPassword]
	if !okP || password == "" || strings.IndexByte(login, 0) >= 0 || strings.IndexByte(password, 0) >= 0 {
		return nil, refuse("values")
	}
	return &Opened{
		Target:  c.Target,
		Origins: origins,
		URL:     origin.LoginURL(site),
		Fields:  backend.Fields{Login: []byte(login), Password: []byte(password)},
		Device:  dev,
		Pin:     pin,
	}, nil
}

// wipeEnvelope drops the opened strings. Go strings cannot be overwritten; dropping the map entries lets the
// collector take them (best effort, THREATS.md 4.16).
func wipeEnvelope(e *confirm.Envelope) {
	clear(e.Values)
	clear(e.Bound)
	e.Values, e.Bound = nil, nil
}

// normFP is how fingerprints compare, as store.NormFP: upper case, without spaces and dashes.
func normFP(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
}
