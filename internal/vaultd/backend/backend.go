// Package backend is the interface between vaultd and the thing that fills a login form (docs/PROTOCOL.md §9.6): a
// Paseo browser tab on the Mac, later a browser module's fill API on the server. The outcomes and the value types are
// the fill engine's (package fill), named here as vaultd has always named them.
package backend

import (
	"context"
	"strings"
	"time"

	"github.com/devXpro/vault/fill"
)

// Outcome is a fill's result as vaultd reports it (§9.7).
type Outcome = fill.Outcome

// Outcomes of a fill, and of an envelope that never reached a backend (fill's, which documents each).
const (
	Done               = fill.Done
	NeedsCode          = fill.NeedsCode
	Rejected           = fill.Rejected
	WrongSite          = fill.WrongSite
	NoLoginForm        = fill.NoLoginForm
	TargetGone         = fill.TargetGone
	BackendUnavailable = fill.BackendUnavailable
	Timeout            = fill.Timeout
	EnvelopeInvalid    = fill.EnvelopeInvalid
	NotAccepted        = fill.NotAccepted
	LoginRejected      = fill.LoginRejected
	LoginSent          = fill.LoginSent
	Captcha            = fill.Captcha

	// Outcomes of a sign-up (Mode ModeSignup, PROTOCOL.md §9.6 "Sign-up mode").

	SignedUp      = fill.SignedUp
	SignupUnclear = fill.SignupUnclear
	NoSignupForm  = fill.NoSignupForm
	LoginMismatch = fill.LoginMismatch
	PasswordRules = fill.PasswordRules
)

// Fill modes (FillRequest.Mode).
const (
	ModeLogin  = fill.ModeLogin  // a login, as before v1.4
	ModeSignup = fill.ModeSignup // a sign-up: the new password goes into the sign-up form of the agent's own tab
)

// MaxFill is the longest a fill may take (vault waits 60 s for a report after it hands out the envelope).
const MaxFill = fill.MaxFill

// MaxPrecheck is the longest a sign-up pre-check may take: it runs before the receiver publishes its key, and vault
// waits 10 s for that key.
const MaxPrecheck = fill.MaxPrecheck

// Fields are the values of one login. The caller owns them and wipes them after Fill returns.
type Fields = fill.Fields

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

// FillResult is what a fill gives back: never a value, a URL or page text. Tab (done, needs_code, login_sent and
// captcha only) is the backend's own tab where the site's session now continues, handed to the agent after its login
// tab was closed (a Paseo browserId, wire.TabSyntax); "" when there is none.
type FillResult = fill.Result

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

// Rules are the constraints the sign-up form's password fields set, for the password's generator (fill.Rules).
type Rules = fill.Rules

// MaxRuleText is the longest Pattern or PasswordRules a pre-check passes on.
const MaxRuleText = fill.MaxRuleText

// PrecheckResult is a pre-check's answer: Outcome "" when the tab may go on to the phone, else the refusal that ends
// the request (fill.PrecheckResult).
type PrecheckResult = fill.PrecheckResult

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
