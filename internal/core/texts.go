package core

import (
	"fmt"
	"time"
	"unicode/utf8"
)

// The sentences of the MCP tools (PROTOCOL §6). They never depend on whether an alias or a site that the receiver does
// not know exists among the person's records.
const (
	txtNoReceivers = "No receiver is paired. The owner pairs one on the Vault screen of the Family Hub."
	txtRevealSent  = "If a login named “%s” exists, the owner's phone asks to show it there. You will not see it."
)

var waitText = map[string]string{
	statusWaiting:         "Waiting for the owner to approve on the phone (code %s). Call vault_wait again.",
	statusFilling:         "Approved. The receiver is filling the login form. Call vault_wait again.",
	statusDone:            "Logged in: the form was filled and sent. Check the page. Log out of the site when you are done.",
	statusNeedsCode:       "The form was sent and the site now asks for a one-time code. Ask the owner for it. Log out of the site when you are done.",
	statusRejected:        "The form was sent but the site still asks for the password. Nothing more was tried. Tell the owner.",
	statusDenied:          "The owner declined. Do not ask again unless the owner tells you to.",
	statusExpired:         "Nobody approved in time. Ask the owner whether to try again.",
	statusWrongSite:       "The tab was not on the login's website, so nothing was filled. Open the site's login page in that tab and try again.",
	statusNoLoginForm:     "No login form was found, so nothing was filled. Open the site's login page itself (not a pop-up) in that tab and try again.",
	statusTargetGone:      "The tab is gone, so nothing was filled. Open the login page again and call vault_login with the new target.",
	statusReceiverOffline: "The receiver did not answer, so nothing was filled. Ask the owner to check that it is running.",
	statusNoDevice:        "No phone of the owner can approve logins. The owner needs the current Family Hub app on an iPhone with approvals on.",
	statusFailed:          "The login could not be completed (%s). Nothing more was tried. Tell the owner.",
}

// Tool errors (PROTOCOL §6.6).
const (
	errInvalid         = "invalid"
	errReceiverUnknown = "receiver_unknown"
	errReceiverOffline = "receiver_offline"
	errTargetInvalid   = "target_invalid"
	errBusy            = "busy"
	errRateLimited     = "rate_limited"
	errRequestUnknown  = "request_unknown"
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
		t = fmt.Sprintf("Receiver “%s” is offline. Ask the owner to start it, then try again.", args...)
	case errTargetInvalid:
		t = fmt.Sprintf("That target is not one receiver “%s” can use. Get the target from the Paseo tool vault_target.", args...)
	case errBusy:
		t = "Another login is already waiting on this tab or receiver. Wait for it with vault_wait first."
	case errRateLimited:
		t = "Too many login requests. Wait a few minutes and try again."
	case errRequestUnknown:
		t = "No such login request."
	}
	return &ToolError{Code: code, Text: t}
}

// Refusal is a 4xx answer to a tab action or a form, with a sentence the hub shows the person.
type Refusal struct {
	Status  int
	Code    string
	Message string
	Field   string
}

func (r *Refusal) Error() string { return r.Code }

// Form and screen refusals (PROTOCOL §4.2).
var (
	refAliasTaken   = &Refusal{422, "alias_taken", "Another login already has this name. Choose another.", "alias"}
	refAliasInvalid = &Refusal{422, "alias_invalid", "Use lowercase letters, digits, dots and dashes.", "alias"}
	refSiteInvalid  = &Refusal{422, "site_invalid", "Enter the website's address, e.g. https://example.com.", "site"}
	refTooManySites = &Refusal{422, "too_many_sites", "At most five addresses.", "site"}
	refHintInvalid  = &Refusal{422, "hint_invalid", "At most 40 characters, on one line.", "hint"}
	refSiteRequired = &Refusal{422, "required", "Required.", "site"}
	refPassRequired = &Refusal{422, "required", "Required.", "password"}
	refTooMany      = &Refusal{422, "too_many_records", "You have 500 logins, the most a person can keep.", ""}
	refGone         = &Refusal{404, "gone", "This is no longer there. Pull to refresh.", ""}
	refUpdateApp    = &Refusal{400, "update_app", "Update the Family Hub app to do this.", ""}
)

// The screen's texts.
const (
	tabTitle          = "Vault"
	tabEmptyTitle     = "No logins yet"
	tabEmptyText      = "Add one from your iPhone with Add. Assistants can then log in to that site after you approve on your phone."
	tabWaiting        = "Waiting for you"
	tabPairing        = "Pairing"
	tabLogins         = "Logins"
	tabReceivers      = "Receivers"
	tabRecent         = "Recent requests"
	tabPairFooter     = "Type the code into vaultd pair or the Paseo plugin. It works once."
	tabPairPaused     = "Pairing is paused for 15 minutes after many wrong codes."
	tabTripwire       = "Two copies used it. Pair again if this was you."
	tabNoneOfThese    = "None of these"
	tabRevokeQuestion = "Revoke %s? It stops working until you pair it again."
	tabForgetQuestion = "Forget the logins %s may use? It asks you to pick each login again."
	tabDeleteQuestion = "Delete this login? Assistants can no longer use it."
)

// statusWord is the outcome word of a request on the screen.
var statusWord = map[string]string{
	statusWaiting:         "waiting",
	statusFilling:         "filling",
	statusDone:            "logged in",
	statusNeedsCode:       "asked for a code",
	statusRejected:        "password refused",
	statusDenied:          "declined",
	statusExpired:         "expired",
	statusWrongSite:       "wrong site",
	statusNoLoginForm:     "no login form",
	statusTargetGone:      "tab gone",
	statusReceiverOffline: "receiver offline",
	statusNoDevice:        "no phone",
	statusFailed:          "failed",
}

// clientName is who asked, from the identity's clt.
func clientName(clt string) string {
	switch clt {
	case "chatgpt":
		return "ChatGPT"
	case "claude":
		return "Claude"
	case "app":
		return "an app"
	}
	return "an assistant"
}

// ago is a short relative time of t before now: "just now", "5 min ago", "3 h ago", "yesterday", "4 days ago".
func ago(now time.Time, t int64) string {
	d := now.Sub(time.Unix(t, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	case d < 48*time.Hour:
		return "yesterday"
	}
	return fmt.Sprintf("%d days ago", int(d/(24*time.Hour)))
}

// in is a short time until t: "in 4 min", "in less than a minute".
func in(now time.Time, t int64) string {
	d := time.Unix(t, 0).Sub(now)
	if d < time.Minute {
		return "in less than a minute"
	}
	return fmt.Sprintf("in %d min", int((d+time.Minute-1)/time.Minute))
}

// cut shortens s to at most n characters, ending it with "…".
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
