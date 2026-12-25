package paseo

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/wire"
)

// The sign-up mode (docs/PROTOCOL.md §9.6 "Sign-up mode"). A sign-up fills the sign-up form in the agent's own tab: a
// sign-up is often multi-step and half filled by the agent, and a tab of vaultd's own would lose that. arm.js runs
// there in sign-up mode (CFG.v "signup", without an element), the drop file and the paste imitation are the login's,
// the form is sent at once, and the watch judges: password fields gone → signed_up, still there → signup_unclear.
// Once the form may have gone out the outcome is one of the two, never a "nothing sent" one (the record must stay
// whenever the site may hold the password). The agent's tab is emptied and stays; nothing is handed over.

// signupAnswer is arm.js's answer in sign-up mode: a word, a detail code and, from the pre-check, the rules.
type signupAnswer struct {
	A string     `json:"a"`
	D string     `json:"d"`
	R *pageRules `json:"r"`
}

// pageRules are the password fields' constraints as arm.js reads them.
type pageRules struct {
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Pattern string  `json:"pattern"`
	Rules   string  `json:"rules"`
}

// detail is the answer's detail code when it has the form of one, else def.
func (a signupAnswer) detail(def string) string {
	if wire.DetailCode.MatchString(a.D) {
		return a.D
	}
	return def
}

// evalSignup runs arm.js in sign-up mode, without an element (it finds the document itself), with cfg.
func (f *fill) evalSignup(ctx context.Context, cfg map[string]any) (signupAnswer, error) {
	raw, err := f.eval(ctx, armJS, cfg, "")
	if err != nil {
		return signupAnswer{}, err
	}
	var a signupAnswer
	if json.Unmarshal(raw, &a) != nil {
		return signupAnswer{}, nil // no answer arm.js gives: no form
	}
	return a, nil
}

// failSignup is fail for a sign-up.
func failSignup(err error, step string) backend.FillResult { return forSignup(fail(err, step)) }

// forSignup turns no_login_form (a stale ref) into no_signup_form: a sign-up never ends no_login_form.
func forSignup(r backend.FillResult) backend.FillResult {
	if r.Outcome == backend.NoLoginForm {
		r.Outcome = backend.NoSignupForm
	}
	return r
}

// nothingSent tells a sign-up's outcomes that say the form did not go out although the values may have reached the
// page: the page function or vaultd refused before sending, or the page never read the drop file. After the upload
// every other end (Paseo stopped answering, refused a call, the tab went away, a deadline) may follow a sent form.
func nothingSent(r backend.FillResult) bool {
	switch r.Outcome {
	case backend.NotAccepted, backend.PasswordRules, backend.LoginMismatch, backend.NoSignupForm, backend.WrongSite:
		return true
	case backend.BackendUnavailable:
		return r.Detail == "page_builtins"
	case backend.Timeout:
		return r.Detail == "drop_unread"
	}
	return false
}

// fatal tells the errors of a call that end a fill whatever the page does.
func fatal(err error) bool {
	k := kindOf(err)
	return k == "gone" || k == "unavailable" || k == "deadline" || k == "auth" || k == "socket"
}

// runSignup is a sign-up: the agent's tab (step 1), its readiness, one round, one watch.
func (f *fill) runSignup(ctx context.Context) backend.FillResult {
	if _, _, r, ok := f.resolve(ctx); !ok {
		return r
	}
	f.tab = f.agentTab
	f.waitReady(ctx)
	if r, ok := f.signupRound(ctx); !ok {
		return r
	}
	res, _ := f.watch(ctx, true)
	return res
}

// signupRound arms the agent's tab in sign-up mode, hands the encrypted values over and reads what the page did; ok
// when the form went out (or may have: the page left the slot's session).
func (f *fill) signupRound(ctx context.Context) (backend.FillResult, bool) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return result(backend.BackendUnavailable, "rand"), false
	}
	defer clear(key)
	cfg := map[string]any{
		"o": f.origins,
		"k": base64.StdEncoding.EncodeToString(key),
		"r": 1,
		"s": "__vd" + randHex(8),
		"l": "vault-drop-" + randHex(6),
		"m": f.mark,
		"w": words,
		"v": backend.ModeSignup,
	}
	ans, err := f.evalSignup(ctx, cfg)
	if err != nil {
		if fatal(err) {
			return failSignup(err, "arm"), false
		}
		return result(backend.NoSignupForm, "no_fields"), false
	}
	switch ans.A {
	case "armed_signup":
		f.armed = true
	case "wrong_site":
		return result(backend.WrongSite, "arm"), false
	case "tampered":
		return result(backend.BackendUnavailable, "page_builtins"), false
	case "no_signup_form":
		return result(backend.NoSignupForm, ans.detail("no_evidence")), false
	default:
		return result(backend.NoSignupForm, "no_fields"), false
	}
	s, err := f.snapshot(ctx)
	if err != nil {
		return failSignup(err, "snapshot"), false
	}
	drop := labelRef(s.Snapshot, cfg["l"].(string))
	if drop == "" {
		return result(backend.NoSignupForm, "no_drop"), false
	}
	if r, ok := f.handOver(ctx, key, drop, cfg, true); !ok {
		return forSignup(r), false
	}
	until := time.Now().Add(f.b.ResultWait)
	for {
		st := f.read(ctx, cfg, false)
		switch st.S {
		case "submitted", "none":
			return backend.FillResult{}, true
		case "not_accepted":
			return result(backend.NotAccepted, st.detail("")), false
		case "wrong_site":
			return result(backend.WrongSite, st.detail("page")), false
		case "no_fields":
			return result(backend.NoSignupForm, "no_fields"), false
		case "no_submit":
			return result(backend.NoSignupForm, st.detail("no_submit")), false
		case "no_signup_form":
			return result(backend.NoSignupForm, st.detail("no_evidence")), false
		case "login_mismatch":
			return result(backend.LoginMismatch, ""), false
		case "password_rules":
			return result(backend.PasswordRules, st.detail("")), false
		case "error":
			if st.D == "page_builtins" {
				return result(backend.BackendUnavailable, "page_builtins"), false
			}
			return result(backend.NoSignupForm, st.detail("page_error")), false
		}
		if time.Now().After(until) || !sleep(ctx, f.b.Step) {
			if st.S == "armed" {
				// The page never read the file: nothing was filled.
				return result(backend.Timeout, "drop_unread"), false
			}
			// The page took the values and never said what came of them: the form may have gone out.
			return result(backend.SignupUnclear, "page_result"), false
		}
	}
}

// decideSignup maps a reading after a sign-up's round to its end (as decide does for a password round); ok false:
// keep watching. The password fields gone (another origin, a code step, nothing asked) is signed_up; a field the fill
// touched marked invalid, a password field still shown, or a page that never settled is signup_unclear.
func decideSignup(r reading, same int, early bool) (backend.FillResult, bool) {
	switch {
	case !r.O:
		return result(backend.SignedUp, "left_origin"), true
	case r.Err:
		return result(backend.SignupUnclear, "field_error"), true
	case r.Pw && !r.Kept && early:
		// A new page asks for a password: the form again with an error, or the site's login page. It cannot tell.
		return result(backend.SignupUnclear, "asked_again"), true
	case r.Pw && early:
		return backend.FillResult{}, false // the filled form is still shown: the site may be at work
	case r.Pw:
		return result(backend.SignupUnclear, "form_stays"), true
	case r.Otp:
		return result(backend.SignedUp, "code"), true
	case early && (r.Mv || same >= sameDocDone):
		return result(backend.SignedUp, ""), true
	case early:
		return backend.FillResult{}, false
	case r.Rs || r.Mv:
		return result(backend.SignedUp, ""), true
	default:
		return result(backend.SignupUnclear, "watch"), true
	}
}

// finishSignup runs after every sign-up once a value may have reached the agent's tab (or arm.js armed it): it empties
// every field the fill touched and every password field there (clear.js, once more when the first run fails). The
// agent's tab stays, unless the clear could not run (it may still hold the password) or its URL carries the password
// (a page's script sent the form by GET; the outcome then is signup_unclear/form_method): then it is closed.
func (f *fill) finishSignup(ctx context.Context, res *backend.FillResult) {
	if f.tab == "" || !f.touched && !f.armed {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	cleared := f.clear(cctx)
	if !cleared {
		cleared = f.clear(cctx) // once more: a Paseo hiccup should not cost the agent its tab
	}
	closeTab := !cleared
	if cleared && f.touched {
		if carries, ok := f.urlCarriesValue(cctx); ok && carries {
			f.b.log.Warn("paseo: the URL of the agent's sign-up tab carries a value; closed", "detail", "form_method")
			*res = result(backend.SignupUnclear, "form_method")
			closeTab = true
		}
	}
	if !closeTab {
		return
	}
	if !cleared {
		f.b.log.Warn("paseo: the agent's sign-up tab not cleared; closed", "detail", "clear_failed")
	}
	if _, err := f.c.call(cctx, "browser_close_tab", map[string]any{"browserId": f.agentTab}); err != nil &&
		!alreadyClosed(err) {
		f.b.log.Warn("paseo: the agent's sign-up tab not closed", "kind", kindOf(err))
	}
}

// Precheck looks at a sign-up's tab before the phone is asked (§9.6 "Sign-up mode", the pre-check), within
// backend.MaxPrecheck: the tab is the agent's, on an allowed origin, in its workspace; it shows a sign-up form arm.js
// would fill (the same rule, run with no value in the page: nothing is added to it); the form's login field is empty
// or holds req.Login (compared by loginHash, so the login travels in no tool argument); and it reads the password
// fields' rules. The answer's Outcome is "" when the tab passed.
func (b *Backend) Precheck(ctx context.Context, req backend.PrecheckRequest) backend.PrecheckResult {
	m := targetRe.FindStringSubmatch(req.Target)
	if m == nil {
		return precheckEnd(backend.TargetGone, "bad_target")
	}
	ctx, cancel := context.WithTimeout(ctx, backend.MaxPrecheck)
	defer cancel()
	if err := checkOwnerSocket(b.socket); err != nil {
		b.log.Warn("paseo: the owner socket failed its check", "check", err.Error())
		return precheckEnd(backend.BackendUnavailable, DetailSocket)
	}
	c := &mcpClient{http: b.http, agent: m[1], seq: &b.seq}
	dl, _ := ctx.Deadline()
	f := &fill{b: b, c: c, agentTab: m[2], origins: req.Origins, mark: "data-vd-" + randHex(6), signup: true, deadline: dl}
	res := f.precheck(ctx, req.Login)
	if c.refused && !res.OK() {
		res = precheckEnd(backend.BackendUnavailable, DetailAuth)
	}
	b.log.Debug("paseo sign-up pre-check ended", "outcome", string(res.Outcome), "detail", res.Detail)
	return res
}

func (f *fill) precheck(ctx context.Context, login string) backend.PrecheckResult {
	if _, _, r, ok := f.resolve(ctx); !ok {
		return precheckEnd(r.Outcome, r.Detail)
	}
	f.tab = f.agentTab
	cfg := map[string]any{"o": f.origins, "m": f.mark, "w": words, "v": backend.ModeSignup, "x": true}
	if login != "" {
		cfg["h"] = loginHash(login)
		cfg["e"] = strings.Contains(login, "@")
	}
	ans, err := f.evalSignup(ctx, cfg)
	if err != nil {
		r := failSignup(err, "precheck")
		return precheckEnd(r.Outcome, r.Detail)
	}
	switch ans.A {
	case "ok":
		var r backend.Rules
		if ans.R != nil {
			r = sanitizeRules(*ans.R)
		}
		return backend.PrecheckResult{Rules: r}
	case "wrong_site":
		return precheckEnd(backend.WrongSite, "arm")
	case "tampered":
		return precheckEnd(backend.BackendUnavailable, "page_builtins")
	case "login_mismatch":
		return precheckEnd(backend.LoginMismatch, "")
	case "no_signup_form":
		return precheckEnd(backend.NoSignupForm, ans.detail("no_evidence"))
	default:
		return precheckEnd(backend.NoSignupForm, "no_fields")
	}
}

func precheckEnd(o backend.Outcome, detail string) backend.PrecheckResult {
	return backend.PrecheckResult{Outcome: o, Detail: detail}
}

// maxRuleLength bounds MinLength and MaxLength (an HTML attribute may say anything).
const maxRuleLength = 4096

// sanitizeRules keeps lengths in 0..maxRuleLength and page texts that are valid UTF-8, at most backend.MaxRuleText
// bytes and free of control characters (else "").
func sanitizeRules(p pageRules) backend.Rules {
	n := func(v float64) int {
		if v < 1 || v > maxRuleLength || v != float64(int(v)) {
			return 0
		}
		return int(v)
	}
	text := func(s string) string {
		if len(s) > backend.MaxRuleText || !utf8.ValidString(s) {
			return ""
		}
		for _, r := range s {
			if unicode.IsControl(r) || r == utf8.RuneError {
				return ""
			}
		}
		return s
	}
	return backend.Rules{MinLength: n(p.Min), MaxLength: n(p.Max), Pattern: text(p.Pattern), PasswordRules: text(p.Rules)}
}

// loginHash is arm.js's loginHash: 32-bit FNV-1a over the UTF-16 code units of the login with surrounding whitespace
// (space, tab, LF, FF, CR, NBSP) cut and ASCII letters in lower case.
func loginHash(s string) uint32 {
	s = strings.Trim(s, " \t\n\f\r ")
	h := uint32(2166136261)
	for _, c := range utf16.Encode([]rune(s)) {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint32(c)
		h *= 16777619
	}
	return h
}
