package core

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/devXpro/vault/internal/wire"
)

// The sentences of the MCP tools (PROTOCOL §6). They never depend on whether an alias or a site that the receiver does
// not know exists among the person's records.
const (
	txtNoReceivers = "No receiver is paired. The owner pairs one with the Family Hub app on the iPhone: a Mac from the " +
		"Vault plugin of Paseo (or vaultd pair), the browser module from its Browser tab in the Family Hub app (Connect " +
		"to Vault)."
	txtRevealSent = "If a login named “%s” exists, the owner's phone asks to show it there. You will not see it."
	// txtConfirmLimit: the hub sends a person at most contract.ConfirmMaxPer10Min approvals of one module in 10 minutes.
	txtConfirmLimit = "The owner's phone already got the most approval requests the Family Hub sends in 10 minutes."
	// txtConfirmFailed is vault_wait's sentence for a request that failed with failConfirmLimit.
	txtConfirmFailed = txtConfirmLimit + " Nothing was sent to the phone. Wait a few minutes and try again."
	// txtNeedsName is what an assistant reads about a login that cannot be used until it has a short name: another login
	// exists for the same site and this one's bundle carries no alias to tell them apart (needsName).
	txtNeedsName = "Give this login a short name: another login exists for this site. Ask the owner to edit it on the " +
		"Vault screen of the Family Hub and save it with a short name. Until then it cannot be used."
)

var waitText = map[string]string{
	statusWaiting:         "Waiting for the owner to approve on the phone (code %s). Call vault_wait again.",
	statusDone:            "Logged in: the receiver filled and sent the form in the browser. Check the page. Log out of the site when you are done.",
	statusNeedsCode:       "The form was sent and the site now asks for a one-time code, but the receiver could not hand you that page safely and closed it. Open the site in your tab again and see whether you are logged in; if not, ask the owner whether to try vault_login again. Log out of the site when you are done.",
	statusLoginSent:       "The login was sent and the site moved on without asking for a password, but the receiver could not hand you that page safely and closed it. Open the site in your tab again: it may wait for an e-mail link or a confirmation in an app. Ask the owner. Log out of the site when you are done.",
	statusRejected:        "The password was sent, but the site still asks for it. Nothing more was tried, so retries cannot lock the account. Tell the owner.",
	statusLoginRejected:   "The login was sent, but the site did not go on to the password step. The password was not sent. Nothing more was tried. Tell the owner.",
	statusNotAccepted:     "The site's form did not take the login, so nothing was sent. Nothing more was tried. Tell the owner.",
	statusCaptcha:         "The site showed a 'verify you are human' check that waits for a person, but the receiver could not hand you that page safely and closed it. Nothing more was tried. Ask the owner to open the site in your tab and finish the login there. Do not log in again. Log out of the site when you are done.",
	statusDenied:          "The owner declined. Do not ask again unless the owner tells you to.",
	statusExpired:         "Nobody approved in time. Ask the owner whether to try again.",
	statusWrongSite:       "The tab was not on the login's website, so nothing was filled. Open the site's login page in that tab and try again.",
	statusNoLoginForm:     "No login form was found, so nothing was filled. Open the site's login page itself (not a pop-up) in that tab and try again.",
	statusTargetGone:      "The tab is gone, or its target was not made in the last 30 minutes (for Paseo with vault_target, for the browser module with browser_login), so nothing was filled. Get the target again the same way and call vault_login with it.",
	statusReceiverOffline: "The receiver did not answer, so nothing was filled. Ask the owner to check that it is running.",
	statusNoDevice:        "No phone of the owner can approve logins. The owner needs the current Family Hub app on an iPhone with approvals on.",
	statusFailed:          "The login could not be completed (%s). Nothing more was tried. Tell the owner.",
}

// waitTabText replaces waitText for a done, needs_code, login_sent or captcha request whose receiver handed its own tab
// to the agent (wire.Report.Tab); %s is that tab.
var waitTabText = map[string]string{
	statusCaptcha: "The site shows a 'verify you are human' check and waits for a person, in your tab %s (your login " +
		"tab was closed). Nothing more was tried. Ask the owner to solve the check in that tab. Do not log in again. " +
		"Log out of the site when you are done.",
	statusDone: "The password was sent and the site no longer asks for it, in a new tab of yours: %s. Your login tab " +
		"was closed; continue in the new one. Check the page: some sites (banks) still wait for a confirmation in " +
		"their app. Log out of the site when you are done.",
	statusLoginSent: "The login was sent and the site moved on without asking for a password, in your tab %s (your " +
		"login tab was closed). It may wait for an e-mail link or a confirmation in an app: check the tab and ask " +
		"the owner. Log out of the site when you are done.",
	statusNeedsCode: "The site asks for a one-time code, in your tab %s (your login tab was closed). Ask the owner " +
		"for the code and type it there. Log out of the site when you are done.",
}

// waitBrowserText replaces waitText for a request whose target is the browser module's (browser:<session>/<tab>): a
// needs_code, login_sent or captcha without a tab (the module fills in the agent's own tab of the person's browser
// session, so the page stays open there and nothing was closed), and a receiver_offline (the module publishes no key
// for a session that no longer runs). Paseo targets keep waitText (PROTOCOL §6.3, §8.10).
var waitBrowserText = map[string]string{
	statusCaptcha: "The site shows a 'verify you are human' check and waits for a person. Nothing more was tried. The " +
		"page stays open in the owner's browser session: call browser_handoff so the owner solves it there. Do not " +
		"log in again. Log out of the site when you are done.",
	statusReceiverOffline: "The browser's receiver stopped answering, so nothing was filled. Check browser_status: if " +
		"the browser session ended, start it again (browser_start) and repeat the login (browser_login, then " +
		"vault_login).",
	statusNeedsCode: "The form was sent and the site now asks for a one-time code. The page stays open in the owner's " +
		"browser session: continue in that tab. Ask the owner for the code and type it there, or call browser_handoff " +
		"so the owner types it themselves. Do not open the site again. Log out of the site when you are done.",
	statusLoginSent: "The login was sent and the site moved on without asking for a password. The page stays open in " +
		"the owner's browser session: continue in that tab. It may wait for an e-mail link or a confirmation in an " +
		"app: check the page and ask the owner, or call browser_handoff so the owner finishes it themselves. Do not " +
		"open the site again. Log out of the site when you are done.",
}

// waitSignupText replaces waitText for a sign-up (PROTOCOL §6.7); %s is the alias of the login where a status names
// it, the failure code in signupFailed and signupKept. waiting, denied, expired and too_many_confirmations read as
// for a login.
var waitSignupText = map[string]string{
	statusSignedUp: "Registered: the receiver filled the new password and sent the form. Saved in the owner's vault " +
		"as %s. Check the page: the site may send a confirmation e-mail.",
	statusSignupUnclear: "The receiver filled the new password and sent the form, but the sign-up form is still on " +
		"the page: the site may show an error (the e-mail is taken, a field is missing, a captcha). The password " +
		"fields were emptied. Check the page and tell the owner. The login is saved in the owner's vault as %s, " +
		"marked unconfirmed. If the account was not created, fix the form and call vault_signup again with the same " +
		"site and login; never type a password yourself.",
	statusWrongSite: "The tab was not on that site, so nothing was filled and no login was saved. Open the site's " +
		"sign-up page in that tab and try again.",
	statusNoSignupForm: "No sign-up form asking for a new password was found in the tab, so nothing was filled and no " +
		"login was saved. Go to the step of the sign-up that asks for the new password, then try again. For an " +
		"account that exists already use vault_login.",
	statusLoginMismatch: "The sign-up form holds another e-mail or username than the login you gave, so nothing was " +
		"filled and no login was saved. Clear that field and type the login you meant, then try again; never take a " +
		"login from the page.",
	statusPasswordRules: "The site's password rules cannot be met by the password the iPhone makes (its length or its " +
		"characters), so nothing was filled and no login was saved. Tell the owner.",
	statusTargetGone: "The tab is gone, or its target was not made in the last 30 minutes (for Paseo with " +
		"vault_target, for the browser module with browser_login), so nothing was filled and no login was saved. " +
		"Get the target again the same way and call vault_signup with it.",
	statusNotAccepted: "The sign-up form did not take the values, so nothing was sent and no login was saved. Nothing " +
		"more was tried. Tell the owner.",
	statusReceiverOffline: "The receiver did not answer, so nothing was filled and no login was saved. Ask the owner " +
		"to check that it is running.",
	statusNoDevice: "No phone of the owner can create logins. The owner needs the current Family Hub app on an iPhone " +
		"with approvals on.",
}

// waitSignupDetail replaces waitSignupText's signup_unclear sentence for the receiver's details on which the assistant
// does something else (PROTOCOL §6.7, v1.4 EF6); %s is the alias.
var waitSignupDetail = map[string]string{
	// The form came back with every field empty and no message: sites that made the account do that.
	"form_reset": "The receiver filled the new password and sent the form, and the site showed the sign-up form " +
		"again with every field empty and no message: it may have created the account. The login is saved in the " +
		"owner's vault as %s, marked unconfirmed. Look for a confirmation e-mail, or try vault_login with it; only if " +
		"the account was not created, call vault_signup again with the same site and login. Never type a password " +
		"yourself.",
	// Nothing answered the send: no new page, no request the receiver could see, no message.
	"no_effect": "The receiver filled the new password and sent the form, but the page did not answer: no new page, " +
		"no request the receiver could see, no message, so the site may not have received it. The password fields " +
		"were emptied. The login is saved in the owner's vault as %s, marked unconfirmed. Check the page (a field " +
		"the site still wants, another button) and tell the owner; to try again, call vault_signup with the same site " +
		"and login. Never type a password yourself.",
	// EF8 (SR-D I3): the send led to an error page (an HTTP error status: a rate limit, a block, a server error).
	"error_status": "The receiver filled the new password and sent the form, and the site answered with an error page " +
		"(a rate limit, a block or a server error): it may or may not have taken the sign-up. The login is saved in " +
		"the owner's vault as %s, marked unconfirmed. Look for a confirmation e-mail, or try vault_login with it, and " +
		"tell the owner. Never type a password yourself.",
	// EF7 (bench F36): the send led to a bare answer document (JSON or text), not a page; the tab was closed.
	"raw_answer": "The receiver filled the new password and sent the form, and the site answered with a bare document " +
		"(JSON or text, no page, no form), not a page that says the account was made. Your tab was closed, as such a " +
		"document may show what was sent. The login is saved in the owner's vault as %s, marked unconfirmed. The " +
		"site may have refused the sign-up (a block, a bot check): tell the owner. Never type a password yourself.",
}

// waitLoginDetail replaces waitText's sentence of a login's status for the receiver's details whose meaning differs from
// it (PROTOCOL §6.3, v1.4 EF6, SR-D I1), keyed "<status>/<detail>".
var waitLoginDetail = map[string]string{
	// The site showed its login step again, empty (after the login step, or after the password step with no request the
	// receiver could see).
	statusLoginRejected + "/login_step": "The site showed its login step again, empty, and the receiver saw no sign " +
		"that it took the password. Nothing more was tried, so retries cannot lock the account. Tell the owner.",
	// Nothing answered the send.
	statusNotAccepted + "/no_effect": "The receiver filled the form and sent it, but the page did not answer: no new " +
		"page, no request the receiver could see, no message, so the site may not have received the login. Nothing " +
		"more was tried. Tell the owner.",
	// EF7 (bench F34): a challenge came up after the send beside the login form still shown, no error message of the
	// site (no tab handed over).
	statusCaptcha + "/password_form": "The receiver sent the form, and the site answered with a 'verify you are human' " +
		"check beside its login form: it may not have taken the password. The receiver could not hand you that page " +
		"safely and closed it. Nothing more was tried. Tell the owner, who should first check that the stored password " +
		"is right; do not call vault_login again before the owner has checked it.",
}

// waitTabDetail and waitBrowserDetail are waitLoginDetail's sentences with a handed-over tab (%s) and on a browser:
// target (EF7).
var waitTabDetail = map[string]string{
	statusCaptcha + "/password_form": "The receiver sent the form, and the site answered with a 'verify you are " +
		"human' check beside its login form, in your tab %s (your login tab was closed): it may not have taken the " +
		"password, and the form was emptied. Nothing more was tried. Ask the owner to solve the check in that tab and " +
		"first to check that the stored password is right; do not call vault_login again before the owner has checked " +
		"it.",
}

var waitBrowserDetail = map[string]string{
	statusCaptcha + "/password_form": "The receiver sent the form, and the site answered with a 'verify you are " +
		"human' check beside its login form: it may not have taken the password, and the form was emptied. Nothing " +
		"more was tried. The page stays open in the owner's browser session: call browser_handoff so the owner " +
		"solves it there, and ask the owner first to check that the stored password is right; do not call " +
		"vault_login again before the owner has checked it.",
}

// The sign-up texts of a failed request (PROTOCOL §6.7).
const (
	txtSignupFailed = "The sign-up could not be completed (%s). Nothing more was tried and no login was saved. Tell " +
		"the owner."
	txtSignupKept = "The sign-up could not be completed (%s). The form may have been sent: the login is saved in the " +
		"owner's vault as %s, marked unconfirmed. Check the page and tell the owner."
	txtSignupOutdated = "The receiver is too old for sign-ups, so nothing was filled. Ask the owner to update it (the " +
		"Vault plugin of Paseo, or the browser module)."
	txtSignupDeviceChanged = "The owner approved on another iPhone than the one this receiver was paired with, so " +
		"nothing was filled and no login was saved. Ask the owner to approve on the iPhone the receiver was paired " +
		"with, then call vault_signup again."
	txtSignupBrowserOffline = "The browser's receiver stopped answering, so nothing was filled. Check browser_status: " +
		"if the browser session ended, start it again (browser_start) and repeat the sign-up (browser_login, then " +
		"vault_signup)."
)

// Tool errors (PROTOCOL §6.6).
const (
	errInvalid         = "invalid"
	errReceiverUnknown = "receiver_unknown"
	errReceiverOffline = "receiver_offline"
	errTargetInvalid   = "target_invalid"
	errBusy            = "busy"
	errRateLimited     = "rate_limited"
	errRequestUnknown  = "request_unknown"
	errNeedsName       = "needs_name"
	errTooManyRecords  = "too_many_records"
)

// ToolError is a refusal of a tool, in the fixed words an assistant passes on.
type ToolError struct {
	Code string
	Text string
}

func (e *ToolError) Error() string { return e.Text }

func toolErr(code string, args ...any) *ToolError {
	var t string
	switch code {
	case errInvalid:
		t = fmt.Sprintf("The arguments are not valid: %s.", args...)
	case errReceiverUnknown:
		t = fmt.Sprintf("No receiver named “%s”. Call vault_aliases to see the receivers.", args...)
	case errReceiverOffline:
		t = fmt.Sprintf("Receiver “%s” is offline. Ask the owner to start it, then try again.", args[0])
		if len(args) > 1 && args[1] == wire.BackendBrowser {
			// The browser module's receiver is offline while it restarts, or, if older, while no session runs (§8.10).
			t = fmt.Sprintf("Receiver “%s” is starting, or its browser session is not running. Start the browser "+
				"session (browser_start) or try again in a few seconds.", args[0])
		}
	case errTargetInvalid:
		t = fmt.Sprintf("That target is not one receiver “%s” can use. For Paseo, get the target from the Paseo tool "+
			"vault_target; for the browser module, pass the receiver and the target that browser_login returns.", args...)
	case errBusy:
		t = "Another login is already waiting on this tab or receiver. Wait for it with vault_wait first."
	case errRateLimited:
		t = "Too many login requests. Wait a few minutes and try again."
		switch {
		case len(args) > 0 && args[0] == "wait":
			t = "Too many vault_wait calls at once. Wait for the ones already running."
		case len(args) > 1 && args[0] == "confirms":
			t = fmt.Sprintf("%s Try again in %d min.", txtConfirmLimit, args[1])
		}
	case errRequestUnknown:
		t = "No such login request."
	case errNeedsName:
		t = txtNeedsName
	case errTooManyRecords:
		t = "The owner's Vault already holds 500 logins, the most it keeps. Ask the owner to delete one first."
	}
	return &ToolError{Code: code, Text: t}
}

// Refusal is a 4xx answer to a tab action or a form, with a sentence the hub shows the person.
type Refusal struct {
	Status  int
	Code    string
	Message string
	Field   string
	key     string // the sentence's key in the catalogs
}

func (r *Refusal) Error() string { return r.Code }

// Form and screen refusals (PROTOCOL §4.2). The sentence of each is in the catalogs under "ref."+code; the English one
// is here, the others are put in by localize.
var (
	refAliasTaken     = newRefusal(422, "alias_taken", "alias")
	refAliasInvalid   = newRefusal(422, "alias_invalid", "alias")
	refSiteInvalid    = newRefusal(422, "site_invalid", "site")
	refTooManySites   = newRefusal(422, "too_many_sites", "site")
	refHintInvalid    = newRefusal(422, "hint_invalid", "hint")
	refSiteRequired   = newRefusal(422, "required", "site")
	refPassRequired   = newRefusal(422, "required", "password")
	refAliasNeeded    = newRefusal(422, "alias_needed", "alias")
	refNeedsName      = newRefusal(422, "login_needs_name", "")
	refSiteNeedsLogin = newRefusal(422, "site_needs_login", "login") // a new site without a new bundle
	refNameNeedsLogin = newRefusal(422, "name_needs_login", "login") // a name for a needs-name login without a bundle
	refTooMany        = newRefusal(422, "too_many_records", "")
	refGone           = newRefusal(404, "gone", "")
	refUpdateApp      = newRefusal(400, "update_app", "")
	refExportApp      = newRefusalKey(400, "update_app", "", "ref.export_app")
	refShowLimit      = newRefusal(429, "rate_limited", "")
)

func newRefusal(status int, code, field string) *Refusal {
	return newRefusalKey(status, code, field, "ref."+code)
}

// newRefusalKey is a refusal whose sentence has a key of its own: two refusals of one code may say different things.
func newRefusalKey(status int, code, field, key string) *Refusal {
	return &Refusal{Status: status, Code: code, Message: textsEN[key], Field: field, key: key}
}

// localize puts the sentence of a refusal in lang; anything else is returned as it is.
func localize(err error, lang string) error {
	var ref *Refusal
	if errors.As(err, &ref) {
		c := *ref
		c.Message = tr(lang, ref.key)
		return &c
	}
	return err
}

// clientName is who asked, from the identity's clt.
func clientName(clt, lang string) string {
	switch clt {
	case "chatgpt":
		return "ChatGPT"
	case "claude":
		return "Claude"
	case "app":
		return tr(lang, "client.app")
	}
	return tr(lang, "client.assistant")
}

// ago is a short relative time of t before now: "just now", "5 min ago", "3 h ago", "yesterday", "4 days ago".
func ago(now time.Time, t int64, lang string) string {
	d := now.Sub(time.Unix(t, 0))
	switch {
	case d < time.Minute:
		return tr(lang, "time.now")
	case d < time.Hour:
		return tr(lang, "time.min", int(d/time.Minute))
	case d < 24*time.Hour:
		return tr(lang, "time.hour", int(d/time.Hour))
	case d < 48*time.Hour:
		return tr(lang, "time.yesterday")
	}
	return tr(lang, "time.days", int(d/(24*time.Hour)))
}

// in is a short time until t: "in 4 min", "in less than a minute".
func in(now time.Time, t int64, lang string) string {
	d := time.Unix(t, 0).Sub(now)
	if d < time.Minute {
		return tr(lang, "time.in_less_min")
	}
	return tr(lang, "time.in_min", int((d+time.Minute-1)/time.Minute))
}

// cut shortens s to at most n characters, ending it with "…".
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
