// Package backend is the interface between vaultd and the thing that fills a login form (docs/PROTOCOL.md §9.6): a
// Paseo browser tab on the Mac, later a browser module's fill API on the server.
package backend

import (
	"context"
	"strings"
	"time"
)

// Outcome is a fill's result as vaultd reports it (§9.7).
type Outcome string

// Outcomes of a fill, and of an envelope that never reached a backend.
const (
	Done               Outcome = "done"
	NeedsCode          Outcome = "needs_code"
	Rejected           Outcome = "rejected"
	WrongSite          Outcome = "wrong_site"
	NoLoginForm        Outcome = "no_login_form"
	TargetGone         Outcome = "target_gone"
	BackendUnavailable Outcome = "backend_unavailable"
	Timeout            Outcome = "timeout"
	EnvelopeInvalid    Outcome = "envelope_invalid"
	// NotAccepted: the form did not take the values (a filled field was empty again right after the fill, or the
	// submit control stayed disabled), so nothing was sent.
	NotAccepted Outcome = "not_accepted"
	// LoginRejected: a login-only step was sent and the site did not go on to a password step.
	LoginRejected Outcome = "login_rejected"
	// LoginSent: a login-only step was sent and the site moved on without asking for a password or a code.
	LoginSent Outcome = "login_sent"

	// Outcomes of a sign-up (Mode ModeSignup, PROTOCOL.md §9.6 "Sign-up mode").

	// SignedUp: the sign-up form was sent and its password fields are gone.
	SignedUp Outcome = "signed_up"
	// SignupUnclear: the sign-up form was sent (or may have been) and the page still shows it, or the watch could not
	// tell: an error, a captcha, "e-mail taken". The site may hold the password.
	SignupUnclear Outcome = "signup_unclear"
	// NoSignupForm: the tab shows no sign-up form a fill may take (no evidence of a sign-up, a current-password field,
	// three or more password fields, a password field already filled, a login form...); nothing was sent.
	NoSignupForm Outcome = "no_signup_form"
	// LoginMismatch: the sign-up form's login field holds another login than the request's; nothing was sent.
	LoginMismatch Outcome = "login_mismatch"
	// PasswordRules: the password does not fit the field's minlength, maxlength or pattern; nothing was filled.
	PasswordRules Outcome = "password_rules"
)

// Fill modes (FillRequest.Mode).
const (
	ModeLogin  = ""       // a login, as before v1.4
	ModeSignup = "signup" // a sign-up: the new password goes into the sign-up form of the agent's own tab
)

// MaxFill is the longest a fill may take (vault waits 60 s for a report after it hands out the envelope).
const MaxFill = 45 * time.Second

// MaxPrecheck is the longest a sign-up pre-check may take: it runs before the receiver publishes its key, and vault
// waits 10 s for that key.
const MaxPrecheck = 5 * time.Second

// Fields are the values of one login. The caller owns them and wipes them after Fill returns.
type Fields struct {
	Login    []byte // may be empty for a password-only form
	Password []byte
}

// Wipe overwrites the values.
func (f *Fields) Wipe() {
	clear(f.Login)
	clear(f.Password)
	f.Login, f.Password = nil, nil
}

// FillRequest is one fill.
type FillRequest struct {
	Target  string   // the full target string, e.g. "paseo:ag_123/tab_456"
	Origins []string // allowed origins, from the opened bundle (never from vault's text)
	// URL is the record's login page when its site text names one with a path (origin.LoginURL), else "": the
	// backend then loads the target's own page, which must be on Origins.
	URL      string
	Fields   Fields    // owned by the caller, wiped by the caller after Fill returns
	Deadline time.Time // at most MaxFill ahead
	// Mode is ModeLogin ("") or ModeSignup, from the envelope's context. A login never fills a sign-up form and a
	// sign-up never fills a login form. A sign-up fills in the target's own tab and never hands a tab over (URL is
	// not used).
	Mode string
}

// FillResult is what a fill gives back: never a value, a URL or page text.
type FillResult struct {
	Outcome Outcome
	Detail  string // a short code (^[a-z_]{1,32}$) for logs and the report
	// Tab (done, needs_code and login_sent only) is the backend's own tab where the site's session now continues,
	// handed to the agent after its login tab was closed (a Paseo browserId, wire.TabSyntax); "" when there is none.
	Tab string
}

// Backend fills a login form. It MUST NOT log, store or return a value, and MUST fill only a document whose origin,
// and whose top-level page's origin, are in Origins, checked inside the page at the moment of filling.
type Backend interface {
	Prefix() string                 // "paseo", "browser"
	ValidTarget(target string) bool // syntax only, no I/O
	Fill(ctx context.Context, req FillRequest) FillResult
}

// PrecheckRequest is a sign-up's look at the target tab before the receiver publishes its key: no value exists yet.
type PrecheckRequest struct {
	Target  string
	Origins []string // allowed origins of the request's site
	// Login is the login the request will register (vault's text: the assistant's own, not a value of a bundle); the
	// sign-up form's login field must be empty or hold it. "" skips that check.
	Login string
}

// Rules are the constraints the sign-up form's password fields set, for the password's generator. Zero values mean
// none. Pattern and PasswordRules are page text: at most MaxRuleText bytes, without control characters, else "".
type Rules struct {
	MinLength     int    `json:"min_length,omitempty"`
	MaxLength     int    `json:"max_length,omitempty"`
	Pattern       string `json:"pattern,omitempty"`        // the HTML pattern attribute, as the page has it
	PasswordRules string `json:"password_rules,omitempty"` // the passwordrules attribute (Apple's syntax)
}

// MaxRuleText is the longest Pattern or PasswordRules a pre-check passes on.
const MaxRuleText = 256

// PrecheckResult is a pre-check's answer: Outcome "" when the tab may go on to the phone, else the refusal that ends
// the request (wrong_site, no_signup_form, login_mismatch, target_gone, backend_unavailable, timeout...). Never a
// value, a URL or page text but the rules.
type PrecheckResult struct {
	Outcome Outcome
	Detail  string // a short code (^[a-z_]{1,32}$)
	Rules   Rules  // only when Outcome is ""
}

// OK tells whether the tab passed.
func (r PrecheckResult) OK() bool { return r.Outcome == "" }

// Prechecker is a Backend that can look at a sign-up's tab before the phone is asked (the Paseo backend).
type Prechecker interface {
	Precheck(ctx context.Context, req PrecheckRequest) PrecheckResult
}

// Prefix is the backend prefix of a target ("paseo" of "paseo:ag_1/tab_2"), "" when it has none.
func Prefix(target string) string {
	p, _, ok := strings.Cut(target, ":")
	if !ok {
		return ""
	}
	return p
}
