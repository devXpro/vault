// Package envelope opens an envelope the phone sealed to one of vaultd's short-lived keys and checks everything in it
// (docs/PROTOCOL.md §9.5) before a backend may see the values. The format is the hub's C2 envelope
// (confirm.OpenEnvelope): HPKE to the short-lived key, a device signature inside.
package envelope

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"net/url"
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
	// Mode (v1.4) is wire.ModeSignup for a sign-up, absent for a login. The receiver takes the mode only from here (the
	// phone signed it, as module text) and only when the phone's own mint mark agrees (confirm.Envelope.Mint).
	Mode string `json:"mode,omitempty"`
}

// maxSignupLogin is the longest login a sign-up envelope may carry (PROTOCOL §9.5).
const maxSignupLogin = 256

// DeviceChanged is the refusal of an envelope signed by another device than the one pinned at pairing (D7): a new
// phone, a reset of its keys, or a key the hub slipped in. The person pairs again.
const DeviceChanged = "device_changed"

// Refusal is why an envelope was refused: a short code for the log and the report detail. Device is the device key
// that signed an envelope refused with DeviceChanged, for the log.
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
	// Devices are the pinned device signing keys (base64url): the phone that approved the pairing. An envelope signed
	// by any other key is refused; with none pinned, every envelope is.
	Devices []string
	// Backend gives the backend for a target's prefix, nil when vaultd runs none for it.
	Backend func(prefix string) backend.Backend
}

// Opened is an envelope that passed every check. Fields are vaultd's to wipe.
type Opened struct {
	Target  string
	Origins []string
	URL     string // the record's login page (origin.LoginURL of the bound site), "" when it names none
	Fields  backend.Fields
	// Alias is the record's alias from the context, or the host of the bound site when it names none: for the
	// status's recent logins only.
	Alias string
	// Mode is the context's mode: "" for a login, wire.ModeSignup for a sign-up (backend.FillRequest.Mode).
	Mode string
}

// Open opens value with priv and checks it: the HPKE binding (hub, module, receiver, key, confirmation), the device
// signature and its pin, the context and the phone's mint mark, and the values. It never returns a value in an error.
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
	if !slices.Contains(p.Devices, confirm.Encode(dev)) {
		return nil, &Refusal{Code: DeviceChanged, Device: dev}
	}
	var c Context
	if err := json.Unmarshal([]byte(env.Context), &c); err != nil {
		return nil, refuse("context")
	}
	if c.V != 1 || c.Req != p.Req || c.Rcv != p.Rcv || c.Exp <= p.Now.Unix() ||
		c.Mode != "" && c.Mode != wire.ModeSignup {
		return nil, refuse("context")
	}
	if (c.Mode == wire.ModeSignup) != env.Mint {
		// The context is the module's text; the mint mark is the phone's, under its signature, and set only on the
		// envelope of a mint (hub CONTRACT, "Receivers and the envelope"). A sign-up of stored values (a lying vault
		// or hub asking for a login with a sign-up's context, SR-A M1), or a mint's values taken for a login, is
		// refused.
		return nil, refuse("mode")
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
	if c.Mode == wire.ModeSignup && (login == "" || len(login) > maxSignupLogin) {
		// A sign-up registers a login: it is never a password-only one (§9.5).
		return nil, refuse("values")
	}
	alias := c.Alias
	if alias == "" && len(origins) > 0 {
		if u, err := url.Parse(origins[0]); err == nil {
			alias = u.Hostname()
		}
	}
	return &Opened{
		Target:  c.Target,
		Origins: origins,
		URL:     origin.LoginURL(site),
		Fields:  backend.Fields{Login: []byte(login), Password: []byte(password)},
		Alias:   alias,
		Mode:    c.Mode,
	}, nil
}

// wipeEnvelope drops the opened strings. Go strings cannot be overwritten; dropping the map entries lets the
// collector take them (best effort, THREATS.md 4.16).
func wipeEnvelope(e *confirm.Envelope) {
	clear(e.Values)
	clear(e.Bound)
	e.Values, e.Bound = nil, nil
}
