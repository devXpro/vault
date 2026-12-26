package paseo_test

import (
	"bytes"
	"context"
	"hash/fnv"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
	"github.com/devXpro/vault/internal/wire"
)

// newSignup is a fake whose agent tab is a one-step sign-up page (a login field and a password field).
func newSignup(t *testing.T) *paseotest.Fake {
	t.Helper()
	f := paseotest.New(t.TempDir())
	f.Signup = true
	f.URL = "https://bank.example/register"
	return f
}

func signup(t *testing.T, b *paseo.Backend, target string) backend.FillResult {
	t.Helper()
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	defer fields.Wipe()
	return b.Fill(context.Background(), backend.FillRequest{Target: target, Origins: origins, Fields: fields,
		Deadline: time.Now().Add(10 * time.Second), Mode: backend.ModeSignup})
}

// stayed checks that a sign-up worked in the agent's own tab only: no tab opened, the agent's tab neither closed nor
// reloaded, nothing handed over, nothing of the login opener.
func stayed(t *testing.T, f *paseotest.Fake, res backend.FillResult) {
	t.Helper()
	if res.Tab != "" || len(f.Opened) != 0 || f.AgentCloses != 0 || f.AgentReloads != 0 || !f.AgentTabOpen() {
		t.Fatalf("tab %q, opened %v, agent closes %d, reloads %d", res.Tab, f.Opened, f.AgentCloses, f.AgentReloads)
	}
	if f.OpenChecks != 0 || f.OpenClicks != 0 {
		t.Fatalf("the login opener ran: %d %d", f.OpenChecks, f.OpenClicks)
	}
}

// The outcome codes are the receiver API's report codes.
func TestSignupOutcomeCodes(t *testing.T) {
	for o, w := range map[backend.Outcome]string{backend.SignedUp: wire.OutcomeSignedUp,
		backend.SignupUnclear: wire.OutcomeSignupUnclear, backend.NoSignupForm: wire.OutcomeNoSignupForm,
		backend.LoginMismatch: wire.OutcomeLoginMismatch, backend.PasswordRules: wire.OutcomePasswordRules} {
		if string(o) != w {
			t.Errorf("%s != %s", o, w)
		}
	}
}

// A sign-up fills the agent's own tab in sign-up mode (arm.js without a ref, with v "signup"), sends at once, judges by
// the password fields, empties the tab and leaves it to the agent.
func TestSignupFill(t *testing.T) {
	f := newSignup(t)
	defer f.Close()
	res := signup(t, newBackend(t, f), f.Target())
	check(t, res, backend.SignedUp, "")
	stayed(t, f, res)
	if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
		t.Fatalf("the page did not get the values: %d", len(f.Got))
	}
	if len(f.ArmCfgs) != 1 || f.ArmCfgs[0]["v"] != "signup" || f.ArmCfgs[0]["x"] != nil || f.ArmRefs[0] != "" {
		t.Fatalf("arm: %v %v", f.ArmCfgs, f.ArmRefs)
	}
	if f.Cleared != 1 || f.ClearMarks[0] != f.ArmCfgs[0]["m"] {
		t.Fatalf("cleared %d %v", f.Cleared, f.ClearMarks)
	}
	if f.ProbesBefore == 0 {
		t.Fatal("no readiness wait")
	}
	noLeak(t, f)
}

// A login (Mode "") passes no mode to arm.js and never fills in the agent's tab; an unknown mode fills nothing.
func TestLoginModeUnchanged(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
	for _, c := range f.ArmCfgs {
		if _, ok := c["v"]; ok {
			t.Fatalf("a login's arm.js got a mode: %v", c["v"])
		}
	}
	f2 := newSignup(t)
	defer f2.Close()
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	res := newBackend(t, f2).Fill(context.Background(), backend.FillRequest{Target: f2.Target(), Origins: origins,
		Fields: fields, Deadline: time.Now().Add(5 * time.Second), Mode: "register"})
	check(t, res, backend.EnvelopeInvalid, "mode")
	if len(f2.Calls) != 0 {
		t.Fatalf("calls: %d", len(f2.Calls))
	}
}

// The watch after a sign-up's round: readings → outcome. Once the form went out, the outcome is signed_up or
// signup_unclear, never a "nothing sent" one.
func TestSignupWatch(t *testing.T) {
	cases := []struct {
		name   string
		script []paseotest.Reading
		after  paseotest.After
		want   backend.Outcome
		detail string
	}{
		{"form gone, page moved", []paseotest.Reading{r("mv")}, paseotest.After{}, backend.SignedUp, ""},
		{"form gone, same document", []paseotest.Reading{r()}, paseotest.After{}, backend.SignedUp, ""},
		{"code step", []paseotest.Reading{r("otp", "mv")}, paseotest.After{}, backend.SignedUp, "code"},
		{"another origin", []paseotest.Reading{r("away")}, paseotest.After{}, backend.SignedUp, "left_origin"},
		{"form stays", []paseotest.Reading{r("pw", "kept")}, paseotest.After{}, backend.SignupUnclear, "form_stays"},
		{"field marked invalid", []paseotest.Reading{r("pw", "kept"), r("pw", "kept", "err")}, paseotest.After{},
			backend.SignupUnclear, "field_error"},
		{"a new page asks for a password", []paseotest.Reading{r("pw", "mv")}, paseotest.After{},
			backend.SignupUnclear, "asked_again"},
		{"spinner, then the form again", append(times(3, r()), r("pw", "kept")), paseotest.After{},
			backend.SignupUnclear, "form_stays"},
		{"never settled", []paseotest.Reading{r("loading")}, paseotest.After{}, backend.SignupUnclear, "watch"},
		{"no reading at all", []paseotest.Reading{{Fail: true}}, paseotest.After{}, backend.SignupUnclear, "watch"},
		{"the fake's page: the filled password still shown", nil, paseotest.After{Password: true}, backend.SignupUnclear,
			"form_stays"},
		{"the fake's page: a code", nil, paseotest.After{OTP: true}, backend.SignedUp, "code"},
		// v1.4 (the bench's F2, F3): a challenge is never signed_up.
		{"verifying, never done", []paseotest.Reading{r("cap", "mv")}, paseotest.After{}, backend.SignupUnclear,
			"captcha"},
		{"verifying in the same document", []paseotest.Reading{r("cap")}, paseotest.After{}, backend.SignupUnclear,
			"captcha"},
		{"verifying, then a code", append(times(4, r("cap")), r("otp")), paseotest.After{}, backend.SignedUp, "code"},
		{"verifying, then the form gone", append(times(4, r("cap")), r("mv")), paseotest.After{}, backend.SignedUp, ""},
		{"a new page asks again behind a challenge", []paseotest.Reading{r("pw", "mv", "cap")}, paseotest.After{},
			backend.SignupUnclear, "captcha"},
		{"the form stays, a challenge pops up", []paseotest.Reading{r("pw", "kept"), r("pw", "kept", "cap")},
			paseotest.After{}, backend.SignupUnclear, "captcha"},
		{"a field marked invalid beside a challenge", []paseotest.Reading{r("pw", "kept", "err", "cap")},
			paseotest.After{}, backend.SignupUnclear, "field_error"},
		// EF2 (the bench's F10, F11): the site's login page after the sign-up, and a further sign-up step, are never
		// signed_up.
		{"the site's login page", []paseotest.Reading{r("pw", "mv", "li")}, paseotest.After{}, backend.SignupUnclear,
			"login_page"},
		{"the login view in the same document", []paseotest.Reading{r("pw", "kept", "li")}, paseotest.After{},
			backend.SignupUnclear, "login_page"},
		{"the login page behind a challenge", []paseotest.Reading{r("pw", "mv", "li", "cap")}, paseotest.After{},
			backend.SignupUnclear, "captcha"},
		{"a field marked invalid beside a login form", []paseotest.Reading{r("pw", "kept", "err", "li")},
			paseotest.After{}, backend.SignupUnclear, "field_error"},
		{"a further sign-up step", []paseotest.Reading{r("nx", "mv")}, paseotest.After{}, backend.SignupUnclear,
			"next_step"},
		{"a further step in the same document", []paseotest.Reading{r("nx")}, paseotest.After{}, backend.SignupUnclear,
			"next_step"},
		{"a further step behind a challenge", []paseotest.Reading{r("nx", "cap")}, paseotest.After{},
			backend.SignupUnclear, "captcha"},
		{"a code step beside more fields", []paseotest.Reading{r("otp", "nx", "mv")}, paseotest.After{},
			backend.SignedUp, "code"},
		{"loading, then a further step", append(times(3, r()), r("nx")), paseotest.After{}, backend.SignupUnclear,
			"next_step"},
		// EF3 (the bench's F14): the new account's page (a password change form beside a log-out control) is signed_up;
		// behind a challenge it is not.
		{"the account page with a password change form", []paseotest.Reading{r("pw", "mv", "ac")}, paseotest.After{},
			backend.SignedUp, "account"},
		{"the account page behind a challenge", []paseotest.Reading{r("pw", "mv", "ac", "cap")}, paseotest.After{},
			backend.SignupUnclear, "captcha"},
		// EF3 (F15): the same document still shows the form, its marks dropped by a re-render, while a navigation is
		// pending: no decision until the next page (a code step) or the end of the watch.
		{"the form re-rendered, then the code step", append(times(6, r("pw")), r("otp", "mv")), paseotest.After{},
			backend.SignedUp, "code"},
		{"the form re-rendered, and it stays", []paseotest.Reading{r("pw")}, paseotest.After{}, backend.SignupUnclear,
			"form_stays"},
		// EF3 (F17): a field of the agent's part marked invalid beside the form is field_error, beside a challenge too.
		{"a field of the agent's marked invalid", []paseotest.Reading{r("pw", "kept", "fe")}, paseotest.After{},
			backend.SignupUnclear, "field_error"},
		{"a field of the agent's marked invalid beside a challenge", []paseotest.Reading{r("pw", "kept", "fe", "cap")},
			paseotest.After{}, backend.SignupUnclear, "field_error"},
		{"a new page, a field marked invalid, a challenge", []paseotest.Reading{r("pw", "mv", "fe", "cap")},
			paseotest.After{}, backend.SignupUnclear, "field_error"},
		// EF6 (the bench's F28): the form shown again with every field empty, the agent's e-mail too, and no error is
		// form_reset (still unclear: the record stays).
		{"the form reset in place", []paseotest.Reading{r("pw", "kept", "rz")}, paseotest.After{},
			backend.SignupUnclear, "form_reset"},
		{"a new page with the form reset", []paseotest.Reading{r("pw", "mv", "rz")}, paseotest.After{},
			backend.SignupUnclear, "form_reset"},
		// EF6 (the bench's F27): the form as the fill left it, nothing answering the send, is no_effect at the end (the
		// record stays); a request or a change keeps form_stays.
		{"nothing answered the sign-up", []paseotest.Reading{r("pw", "kept", "nq", "st")}, paseotest.After{},
			backend.SignupUnclear, "no_effect"},
		{"a request answered the sign-up", []paseotest.Reading{r("pw", "kept", "st")}, paseotest.After{},
			backend.SignupUnclear, "form_stays"},
		{"nothing answered, then the next page", append(times(4, r("pw", "kept", "nq", "st")), r("mv")),
			paseotest.After{}, backend.SignedUp, ""},
		// EF7 (the bench's F36): the send led to a bare answer, a JSON or text document, not a page: never signed_up.
		{"a bare answer after the send", []paseotest.Reading{r("bd", "mv")}, paseotest.After{},
			backend.SignupUnclear, "raw_answer"},
		// EF8 (the bench's F33): an HTTP error status after the send is never signed_up: the watch goes on, and the
		// site's answer after it decides; still there at the end it is signup_unclear/error_status.
		{"an interim error status, then the next page", append(times(6, r("mv", "es")), r("mv")), paseotest.After{},
			backend.SignedUp, ""},
		{"an error status to the end", []paseotest.Reading{r("mv", "es")}, paseotest.After{}, backend.SignupUnclear,
			"error_status"},
		{"an error status on another origin", []paseotest.Reading{r("away", "es")}, paseotest.After{},
			backend.SignupUnclear, "error_status"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSignup(t)
			defer f.Close()
			if c.script != nil {
				f.Script = [][]paseotest.Reading{c.script}
			}
			f.After = c.after
			res := signup(t, newBackend(t, f), f.Target())
			check(t, res, c.want, c.detail)
			if c.detail == "raw_answer" {
				// EF7 (SR-D I3): a bare answer document may echo the posted fields: the agent's tab is closed.
				if f.AgentCloses != 1 || f.AgentTabOpen() || res.Tab != "" {
					t.Fatalf("raw_answer: agent closes %d, open %v", f.AgentCloses, f.AgentTabOpen())
				}
			} else {
				stayed(t, f, res)
			}
			if len(f.Got) != 1 || f.Cleared != 1 {
				t.Fatalf("rounds %d, cleared %d", len(f.Got), f.Cleared)
			}
			for i, w := range f.ProbeWords {
				if !w || f.ProbeLogin[i] {
					t.Fatal("a sign-up's probe without the word lists (li, nx), or with a login's CFG.l")
				}
			}
			noLeak(t, f)
		})
	}
}

// Refusals before anything reached the page (the arm's answer) and the page function's own (its slot): their
// outcomes; nothing uploaded for the first, the tab emptied for both, the agent's tab left as it is.
func TestSignupRefusals(t *testing.T) {
	cases := []struct {
		name     string
		arm      map[string]any
		refuse   string
		code     string
		want     backend.Outcome
		detail   string
		uploaded int
	}{
		{"current password", map[string]any{"a": "no_signup_form", "d": "current_password"}, "", "",
			backend.NoSignupForm, "current_password", 0},
		{"login form", map[string]any{"a": "no_signup_form", "d": "login_form"}, "", "",
			backend.NoSignupForm, "login_form", 0},
		{"a detail that is no code", map[string]any{"a": "no_signup_form", "d": "Not A Code"}, "", "",
			backend.NoSignupForm, "no_evidence", 0},
		{"wrong site", map[string]any{"a": "wrong_site", "d": ""}, "", "", backend.WrongSite, "arm", 0},
		{"tampered", map[string]any{"a": "tampered", "d": ""}, "", "", backend.BackendUnavailable, "page_builtins", 0},
		{"an unknown answer", map[string]any{"a": "armed_password"}, "", "", backend.NoSignupForm, "no_fields", 0},
		{"login mismatch", nil, "login_mismatch", "", backend.LoginMismatch, "", 1},
		{"password rules", nil, "password_rules", "max_length", backend.PasswordRules, "max_length", 1},
		{"the page changed", nil, "no_signup_form", "password_filled", backend.NoSignupForm, "password_filled", 1},
		{"form invalid", nil, "not_accepted", "form_invalid", backend.NotAccepted, "form_invalid", 1},
		{"GET form", nil, "no_submit", "form_method", backend.NoSignupForm, "form_method", 1},
		{"form moved off the origin", nil, "wrong_site", "form_action", backend.WrongSite, "form_action", 1},
		// SR-D L3: after the click the page's own handlers ran: the page function stopped a GET or off-site submission,
		// or the click turned the password field into text, and says submitted with the detail; the form may have gone
		// out, so signup_unclear (the record kept), never a "nothing sent" outcome, and nothing to watch.
		{"GET stopped after the click", nil, "submitted", "form_method", backend.SignupUnclear, "form_method", 1},
		{"off-site stopped after the click", nil, "submitted", "form_action", backend.SignupUnclear, "form_action", 1},
		{"the field's type changed after the click", nil, "submitted", "wrong_control", backend.SignupUnclear,
			"wrong_control", 1},
		{"page builtins at the fill", nil, "error", "page_builtins", backend.BackendUnavailable, "page_builtins", 1},
		{"a page error before the click", nil, "error", "", backend.NoSignupForm, "page_error", 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSignup(t)
			defer f.Close()
			f.SignupArm, f.Refuse, f.RefuseCode = c.arm, c.refuse, c.code
			res := signup(t, newBackend(t, f), f.Target())
			check(t, res, c.want, c.detail)
			stayed(t, f, res)
			if len(f.Uploaded) != c.uploaded || len(f.ProbesAfter) != 0 {
				t.Fatalf("uploaded %d, watched %d", len(f.Uploaded), len(f.ProbesAfter))
			}
			if c.uploaded > 0 && f.Cleared != 1 || c.uploaded == 0 && f.Cleared != 0 {
				t.Fatalf("cleared %d", f.Cleared)
			}
			noLeak(t, f)
		})
	}
}

// Step 1 holds for a sign-up: the agent's tab on an allowed origin, Paseo's own failures.
func TestSignupResolve(t *testing.T) {
	f := newSignup(t)
	defer f.Close()
	f.URL = "https://evil.example/register"
	check(t, signup(t, newBackend(t, f), f.Target()), backend.WrongSite, "tab_origin")
	if len(f.ArmCfgs) != 0 {
		t.Fatal("armed a tab off the origins")
	}

	f2 := newSignup(t)
	defer f2.Close()
	check(t, signup(t, newBackend(t, f2), "paseo:agent-1/no-such-tab"), backend.TargetGone, "no_tab")

	f3 := newSignup(t)
	defer f3.Close()
	f3.Forbid = true
	check(t, signup(t, newBackend(t, f3), f3.Target()), backend.BackendUnavailable, paseo.DetailAuth)
}

// The page never read the drop file: nothing was filled (timeout). It read it and never said what came of it: the
// form may have gone out (signup_unclear). It said it stopped before sending (late, EF4): timeout. After the upload,
// Paseo's failures and a deadline are signup_unclear too.
func TestSignupUnknownEnd(t *testing.T) {
	f := newSignup(t)
	defer f.Close()
	f.NoRead = true
	check(t, signup(t, newBackend(t, f), f.Target()), backend.Timeout, "drop_unread")
	// SR-C I3: drop_unread only after a read that first set the cancel mark (the fill's own) still said "armed".
	if len(f.CancelReads) != 1 || f.CancelReads[0] != f.ClearMarks[0] {
		t.Fatalf("cancel reads %v, the fill's mark %v", f.CancelReads, f.ClearMarks)
	}
	// The page function read the drop file right before the mark: what it says decides, never drop_unread.
	for _, c := range []struct {
		slot   map[string]any
		want   backend.Outcome
		detail string
	}{
		{map[string]any{"s": "received"}, backend.SignupUnclear, "page_result"},
		{map[string]any{"s": "late", "d": "cancelled"}, backend.Timeout, "page_late"},
		{map[string]any{"s": "not_accepted", "d": "value_reset"}, backend.NotAccepted, "value_reset"},
	} {
		f7 := newSignup(t)
		f7.NoRead = true
		f7.AfterCancel = c.slot
		check(t, signup(t, newBackend(t, f7), f7.Target()), c.want, c.detail)
		f7.Close()
	}

	f2 := newSignup(t)
	defer f2.Close()
	f2.Refuse = "received" // the slot stays "received"
	check(t, signup(t, newBackend(t, f2), f2.Target()), backend.SignupUnclear, "page_result")

	// EF4: the page function stopped itself before sending (its deadline passed, or the clear's cancel mark): nothing
	// went out, so the record goes (timeout), never signup_unclear.
	f6 := newSignup(t)
	defer f6.Close()
	f6.Refuse, f6.RefuseCode = "late", "deadline"
	check(t, signup(t, newBackend(t, f6), f6.Target()), backend.Timeout, "page_late")
	if f6.Cleared != 1 || f6.ArmCfgs[0]["t"] != float64(400) {
		t.Fatalf("cleared %d, CFG.t %v", f6.Cleared, f6.ArmCfgs[0]["t"])
	}

	// The upload call failed (it may still have gone through).
	f4 := newSignup(t)
	defer f4.Close()
	f4.ToolErr["browser_upload"] = "browser_timeout"
	check(t, signup(t, newBackend(t, f4), f4.Target()), backend.SignupUnclear, "upload")
	if f4.Cleared != 1 {
		t.Fatalf("cleared %d", f4.Cleared)
	}

	// Paseo refused a call after the upload.
	f5 := newSignup(t)
	defer f5.Close()
	f5.RefuseAfter = 6 // list, probe (readiness), arm, snapshot, upload, read: the second read is refused
	f5.Refuse = "received"
	check(t, signup(t, newBackend(t, f5), f5.Target()), backend.SignupUnclear, "*")

	// The deadline passes while vaultd waits for the page: whatever the slot said last, the page may have the values.
	f3 := newSignup(t)
	defer f3.Close()
	f3.NoRead = true
	b := newBackend(t, f3)
	b.UploadWait, b.ResultWait = 5*time.Second, 5*time.Second
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	res := b.Fill(ctx, backend.FillRequest{Target: f3.Target(), Origins: origins, Fields: fields,
		Deadline: time.Now().Add(10 * time.Second), Mode: backend.ModeSignup})
	check(t, res, backend.SignupUnclear, "*")
	if f3.Cleared != 1 {
		t.Fatalf("cleared %d", f3.Cleared)
	}
}

// After a sign-up the agent's tab stays, emptied. It is closed when it cannot be emptied, or when its URL carries the
// password (a page's script sent the form by GET; signup_unclear/form_method).
func TestSignupTabBackstops(t *testing.T) {
	f := newSignup(t)
	defer f.Close()
	f.ClearFails = true
	res := signup(t, newBackend(t, f), f.Target())
	check(t, res, backend.SignedUp, "")
	if f.AgentCloses != 1 || f.AgentTabOpen() {
		t.Fatal("an agent tab that could not be emptied stayed open")
	}

	f2 := newSignup(t)
	defer f2.Close()
	f2.ClearFailOnce = true
	check(t, signup(t, newBackend(t, f2), f2.Target()), backend.SignedUp, "")
	if f2.Cleared != 1 || f2.AgentCloses != 0 {
		t.Fatalf("cleared %d, agent closes %d", f2.Cleared, f2.AgentCloses)
	}

	f3 := newSignup(t)
	defer f3.Close()
	f3.URLAfter = "https://bank.example/welcome?pw=" + url.QueryEscape(markerPassword)
	res = signup(t, newBackend(t, f3), f3.Target())
	check(t, res, backend.SignupUnclear, "form_method")
	if f3.AgentCloses != 1 {
		t.Fatal("an agent tab whose URL carries the password stayed open")
	}

	f4 := newSignup(t)
	defer f4.Close()
	f4.URLAfter = "https://bank.example/welcome?email=" + url.QueryEscape(markerLogin)
	check(t, signup(t, newBackend(t, f4), f4.Target()), backend.SignedUp, "")
	if f4.AgentCloses != 0 {
		t.Fatal("a URL with the login only closed the agent's tab")
	}
}

func precheck(t *testing.T, b *paseo.Backend, target, login string) backend.PrecheckResult {
	t.Helper()
	return b.Precheck(context.Background(), backend.PrecheckRequest{Target: target, Origins: origins, Login: login})
}

// The pre-check lists the tabs and runs arm.js in check mode (x) once, with a hash of the login, never the login; it
// opens, uploads and empties nothing.
func TestPrecheck(t *testing.T) {
	f := newSignup(t)
	defer f.Close()
	f.Rules = map[string]any{"min": 12, "max": 64, "pattern": "[A-Za-z0-9-]+", "rules": "minlength: 12;"}
	var logs bytes.Buffer
	b, err := paseo.New(f.Socket, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	res := precheck(t, b, f.Target(), markerLogin)
	want := backend.Rules{MinLength: 12, MaxLength: 64, Pattern: "[A-Za-z0-9-]+"}
	want.PasswordRules = "minlength: 12;"
	if !res.OK() || res.Rules != want {
		t.Fatalf("%+v", res)
	}
	tools := []string{}
	for _, c := range f.Calls {
		tools = append(tools, c.Tool)
		if strings.Contains(c.Raw, markerLogin) {
			t.Fatalf("the login travelled in a %s argument", c.Tool)
		}
	}
	if strings.Join(tools, ",") != "browser_list_tabs,browser_evaluate" {
		t.Fatalf("calls: %v", tools)
	}
	cfg := f.ArmCfgs[0]
	if cfg["v"] != "signup" || cfg["x"] != true || cfg["e"] != true || f.ArmRefs[0] != "" || cfg["k"] != nil ||
		cfg["h"] != float64(loginHash(markerLogin)) {
		t.Fatalf("cfg: %v", cfg)
	}
	if len(f.Uploaded) != 0 || len(f.Opened) != 0 || f.Cleared != 0 || f.AgentCloses != 0 {
		t.Fatal("the pre-check touched the page")
	}
	if strings.Contains(logs.String(), markerLogin) || strings.Contains(logs.String(), f.URL) {
		t.Fatal("the log names the login or the page")
	}

	// No login: no hash, no "@" flag.
	f2 := newSignup(t)
	defer f2.Close()
	if res := precheck(t, newBackend(t, f2), f2.Target(), ""); !res.OK() {
		t.Fatalf("%+v", res)
	}
	if _, ok := f2.ArmCfgs[0]["h"]; ok {
		t.Fatal("a hash of no login")
	}
}

func TestPrecheckRefusals(t *testing.T) {
	cases := []struct {
		name   string
		answer map[string]any
		want   backend.Outcome
		detail string
	}{
		{"no sign-up form", map[string]any{"a": "no_signup_form", "d": "no_password"}, backend.NoSignupForm,
			"no_password"},
		{"a detail that is no code", map[string]any{"a": "no_signup_form", "d": "x y"}, backend.NoSignupForm,
			"no_evidence"},
		{"login mismatch", map[string]any{"a": "login_mismatch", "d": ""}, backend.LoginMismatch, ""},
		{"wrong site", map[string]any{"a": "wrong_site", "d": ""}, backend.WrongSite, "arm"},
		{"tampered", map[string]any{"a": "tampered", "d": ""}, backend.BackendUnavailable, "page_builtins"},
		{"an unknown answer", map[string]any{"a": "armed"}, backend.NoSignupForm, "no_fields"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSignup(t)
			defer f.Close()
			f.PrecheckAnswer = c.answer
			res := precheck(t, newBackend(t, f), f.Target(), markerLogin)
			if res.Outcome != c.want || res.Detail != c.detail || res.Rules != (backend.Rules{}) {
				t.Fatalf("got %+v, want %s/%s", res, c.want, c.detail)
			}
		})
	}

	f := newSignup(t)
	defer f.Close()
	if res := precheck(t, newBackend(t, f), "browser:a/b", markerLogin); res.Outcome != backend.TargetGone ||
		res.Detail != "bad_target" {
		t.Fatalf("%+v", res)
	}
	f.URL = "https://evil.example/register"
	if res := precheck(t, newBackend(t, f), f.Target(), markerLogin); res.Outcome != backend.WrongSite ||
		res.Detail != "tab_origin" || len(f.ArmCfgs) != 0 {
		t.Fatalf("%+v", res)
	}

	f2 := newSignup(t)
	defer f2.Close()
	f2.Forbid = true
	if res := precheck(t, newBackend(t, f2), f2.Target(), markerLogin); res.Outcome != backend.BackendUnavailable ||
		res.Detail != paseo.DetailAuth {
		t.Fatalf("%+v", res)
	}

	f3 := newSignup(t)
	f3.Close() // no socket
	if res := precheck(t, newBackend(t, f3), f3.Target(), markerLogin); res.Outcome != backend.BackendUnavailable ||
		res.Detail != paseo.DetailSocket {
		t.Fatalf("%+v", res)
	}
}

// The pre-check ends within backend.MaxPrecheck however slow Paseo is.
func TestPrecheckBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("waits backend.MaxPrecheck")
	}
	f := newSignup(t)
	defer f.Close()
	f.Delay = backend.MaxPrecheck + time.Second
	start := time.Now()
	res := precheck(t, newBackend(t, f), f.Target(), markerLogin)
	if res.OK() || time.Since(start) > backend.MaxPrecheck+time.Second {
		t.Fatalf("%+v after %v", res, time.Since(start))
	}
}

// The rules are page text: lengths in range, texts short, valid and free of control characters, else dropped.
func TestPrecheckRulesSanitized(t *testing.T) {
	for _, c := range []struct {
		in   map[string]any
		want backend.Rules
	}{
		{map[string]any{"min": -1, "max": 0, "pattern": "", "rules": ""}, backend.Rules{}},
		{map[string]any{"min": 1e9, "max": 2.5, "pattern": "a\nb", "rules": strings.Repeat("x", backend.MaxRuleText+1)},
			backend.Rules{}},
		{map[string]any{"min": 8, "max": 4096, "pattern": "[\\p{L}]+", "rules": "required: upper;"},
			backend.Rules{MinLength: 8, MaxLength: 4096, Pattern: "[\\p{L}]+", PasswordRules: "required: upper;"}},
	} {
		f := newSignup(t)
		f.Rules = c.in
		res := precheck(t, newBackend(t, f), f.Target(), "")
		f.Close()
		if !res.OK() || res.Rules != c.want {
			t.Fatalf("%v: got %+v, want %+v", c.in, res.Rules, c.want)
		}
	}
}

// loginHash is arm.js's hash of a login (fill's TestLoginHash pins it) for a login of lower-case ASCII, as
// markerLogin is: its UTF-16 code units are then its bytes, and the hash is plain 32-bit FNV-1a.
func loginHash(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}
