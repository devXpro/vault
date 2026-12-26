package core

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	vault "github.com/devXpro/vault"
	"github.com/devXpro/vault/internal/wire"
)

const (
	signupSite  = "https://shop.example.com/register"
	signupLogin = "alice-signup@example.com"
	target2     = "paseo:ag_1/tab_2"
)

// signupEnv is a person with a paired, online receiver "mac" and an empty confirmation budget.
func signupEnv(t *testing.T) (*env, *receiver) {
	t.Helper()
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll() // online
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.Confirms = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e, r
}

func signupIn(tgt string) SignupIn {
	return SignupIn{Site: signupSite, Login: signupLogin, Receiver: "mac", Target: tgt}
}

// keyed asks for a sign-up and has the receiver publish its key with rules after its pre-check; it returns the request
// and the mint confirmation.
func (e *env) keyed(r *receiver, in SignupIn) (string, contract.OutboxItem) {
	e.t.Helper()
	id, _ := e.signup(e.alice, in)
	ev := r.poll()
	var kn *wire.Event
	for i := range ev {
		if ev[i].Type == wire.EventKeyNeeded && ev[i].Req == id {
			kn = &ev[i]
		}
	}
	if kn == nil {
		e.t.Fatalf("no key_needed for the sign-up: %+v", ev)
	}
	if err := r.publishSignup(id, kn.NotAfter, wire.ModeSignup, nil); err != nil {
		e.t.Fatalf("key: %v", err)
	}
	return id, e.item(confirmID(id))
}

// approved runs a sign-up up to the phone's approval and returns the request and the record id.
func (e *env) approved(r *receiver, in SignupIn) (string, string) {
	e.t.Helper()
	id, item := e.keyed(r, in)
	res, _ := e.phone.mint(item, e.clock.now())
	if err := e.svc.Result(e.ctx, e.alice, res); err != nil {
		e.t.Fatal(err)
	}
	req := e.state(e.alice).request(id)
	if req.State != stApproved || req.Record == "" {
		e.t.Fatalf("after the approval: %s, record %q", req.State, req.Record)
	}
	return id, req.Record
}

// filling hands the envelope of an approved sign-up to the receiver.
func (e *env) filling(r *receiver, id string) string {
	e.t.Helper()
	for _, ev := range r.poll() {
		if ev.Type == wire.EventEnvelope && ev.Req == id {
			return ev.Envelope
		}
	}
	e.t.Fatal("no envelope")
	return ""
}

// TestSignupEndToEnd: vault_signup, the pre-check's key with the form's rules, the mint confirmation, the phone's
// approval that writes the record, the envelope, the fill's report.
func TestSignupEndToEnd(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	r.label = "Shop helper"
	e.addRecord(a, "https://mail.example.org", "mail", "u", "p")
	before := e.state(a).Recent

	id, code := e.signup(a, signupIn(target))
	if w := e.wait(a, id); w["status"] != statusWaiting || !strings.Contains(w["message"], code) {
		t.Fatalf("wait %+v", w)
	}
	// No probe: the request asks for round 2 at once, with the sign-up's mode, origin and login.
	ev := r.poll()
	if len(ev) != 1 || ev[0].Type != wire.EventKeyNeeded || ev[0].Round != 2 || ev[0].Mode != wire.ModeSignup ||
		ev[0].Site != "https://shop.example.com" || ev[0].Login != signupLogin || ev[0].Target != target {
		t.Fatalf("events %+v", ev)
	}
	rules := &wire.Rules{MinLength: 10, MaxLength: 32, Pattern: "[A-Za-z0-9-]+"}
	if err := r.publishSignup(id, ev[0].NotAfter, wire.ModeSignup, rules); err != nil {
		t.Fatal(err)
	}
	item := e.item(confirmID(id))
	if err := confirm.CheckItem(item); err != nil {
		t.Fatalf("the item breaks the contract: %v", err)
	}
	m := item.Mint
	if item.Bundle != nil || item.Title != "Create a login on shop.example.com?" || item.Code != code ||
		item.Requires != contract.RequiresDevice ||
		!slices.Equal(item.Lines, []string{"Through: mac", "Agent: Shop helper", "Asked by: Claude"}) ||
		m.Form != formAdd || !sameMap(m.Values, map[string]string{"login": signupLogin}) ||
		!sameMap(m.Bound, map[string]string{"site": "https://shop.example.com", "alias": "example.com"}) ||
		m.Generate["password"] != (contract.GenerateRule{Length: 20, Symbols: contract.SymbolsBasic, Min: 10, Max: 32}) ||
		len(m.Generate) != 1 || m.Receiver == nil || m.Receiver.ID != r.rcv ||
		m.Receiver.KeyNonce != id {
		t.Fatalf("the mint confirmation %+v %+v", item, m)
	}
	var cx loginContext
	if err := json.Unmarshal([]byte(m.Context), &cx); err != nil || cx.Req != id || cx.Rcv != r.rcv ||
		cx.Alias != "example.com" || cx.Target != target || cx.Mode != wire.ModeSignup {
		t.Fatalf("context %s", m.Context)
	}
	if st := e.state(a).request(id); st.State != stConfirming || st.NewAlias != "example.com" || st.Rules == nil ||
		*st.Rules != *rules {
		t.Fatalf("request %+v", st)
	}

	// The phone mints: vault keeps the bundle as a new record in the same write that hands the envelope out.
	res, made := e.phone.mint(item, e.clock.now())
	if err := e.svc.Result(e.ctx, a, res); err != nil {
		t.Fatal(err)
	}
	st := e.state(a)
	req := st.request(id)
	rec := st.record(req.Record)
	if req.State != stApproved || rec == nil || rec.Alias != "example.com" || rec.Site != "https://shop.example.com" ||
		!slices.Equal(rec.Origins, []string{"https://shop.example.com"}) || rec.Form != formAdd ||
		rec.Bundle != res.Confirm.Bundle || rec.Bound != "example.com" || rec.Device != confirm.BundleKID(rec.Bundle) ||
		rec.Signup == nil || rec.Signup.State != signupPending || rec.Signup.Client != "claude" ||
		rec.Signup.Receiver != r.rcv || rec.Signup.Name != "mac" || rec.Signup.Key != signKey(rec.Site, signupLogin) {
		t.Fatalf("after the approval: %+v %+v", req, rec)
	}
	if st.Recent != before || !st.receiver(r.rcv).Trusted || st.needsName(rec) {
		t.Fatal("recent moved, the receiver is not trusted, or the record needs a name")
	}
	// The phone's bundle opens with the record's expect, as every later login of it asks.
	b, err := confirm.OpenBundle(e.phone.agree, confirm.PublicKey(e.phone.bkey), rec.Bundle, hub, wire.Module, a.Acc,
		a.Sub, rec.Form)
	if err != nil || !confirm.CheckExpect(b, rec.expect()) || b.Values["login"] != signupLogin ||
		b.Values["password"] != made["password"] {
		t.Fatalf("the record's bundle: %v", err)
	}
	if w := e.wait(a, id); w["status"] != statusWaiting || w["alias"] != "" {
		t.Fatalf("wait before the report %+v", w)
	}

	envelope := e.filling(r, id)
	opened, err := confirm.OpenEnvelope(r.keys[id+"/2"], envelope, hub, wire.Module, r.rcv, confirmID(id))
	if err != nil || opened.Values["login"] != signupLogin || opened.Values["password"] != made["password"] ||
		opened.Bound["site"] != "https://shop.example.com" || opened.Context != m.Context {
		t.Fatalf("the envelope: %v", err)
	}
	r.report(id, wire.OutcomeSignedUp)
	w := e.wait(a, id)
	if w["status"] != statusSignedUp || w["alias"] != "example.com" ||
		w["message"] != fmt.Sprintf(waitSignupText[statusSignedUp], "example.com") {
		t.Fatalf("wait %+v", w)
	}
	st = e.state(a)
	rec = st.record(req.Record)
	if rec.Signup.State != signupNew || !slices.Contains(st.receiver(r.rcv).Known, rec.ID) ||
		st.request(id).Login != "" || st.Recent != before {
		t.Fatalf("after signed_up %+v", rec.Signup)
	}
	for _, l := range strings.Split(e.logs.String(), "\n") {
		if strings.Contains(l, signupLogin) || strings.Contains(l, made["password"]) {
			t.Fatal("a log line carries the login or the password")
		}
	}

	login := func(outcome string) {
		t.Helper()
		e.clock.add(time.Minute)
		r.poll()
		lid, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
		r.answer(r.poll())
		r.answer(r.poll())
		if err := e.svc.Result(e.ctx, a, e.phone.approve(e.item(confirmID(lid)), e.clock.now())); err != nil {
			t.Fatal(err)
		}
		e.filling(r, lid)
		r.report(lid, outcome)
	}
	// A challenge after the password step (v1.4, EF1b): the site did not show that it took the password, the mark stays
	// and the login is not marked used.
	login(wire.OutcomeCaptcha)
	if got := e.state(a).record(rec.ID); got.Signup == nil || got.Used != 0 {
		t.Fatalf("captcha changed the record: %+v", got)
	}
	// needs_code may follow a login-only step: it proves nothing of the password, the mark stays (SR-A L9).
	login(wire.OutcomeNeedsCode)
	if e.state(a).record(rec.ID).Signup == nil {
		t.Fatal("needs_code cleared the sign-up's mark")
	}
	// The first login with it that goes through makes it a login like any other.
	login(wire.OutcomeDone)
	if e.state(a).record(rec.ID).Signup != nil {
		t.Fatal("a login that went through kept the sign-up's mark")
	}
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestSignupChecks: vault_signup's checks, in order, and the same answer whatever the records hold.
func TestSignupChecks(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	n := func(i int) *int { return &i }
	for _, c := range []struct {
		in   SignupIn
		what string
	}{
		{SignupIn{Login: "a", Receiver: "mac", Target: target}, "site is required"},
		{SignupIn{Site: "https://example.com/" + strings.Repeat("a", maxSiteArg), Login: "a", Receiver: "mac", Target: target}, "site is too long"},
		{SignupIn{Site: signupSite, Receiver: "mac", Target: target}, "login"},
		{SignupIn{Site: signupSite, Login: strings.Repeat("a", 257), Receiver: "mac", Target: target}, "login"},
		{SignupIn{Site: signupSite, Login: "a\nb", Receiver: "mac", Target: target}, "login"},
		{SignupIn{Site: signupSite, Login: "a\u202eb", Receiver: "mac", Target: target}, "login"},
		{SignupIn{Site: signupSite, Login: "   ", Receiver: "mac", Target: target}, "login"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "Mac", Target: target}, "receiver"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: "nope"}, "target"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Alias: "recent"}, "alias"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Alias: "Shop"}, "alias"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Length: n(7)}, "rules.length"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Length: n(65)}, "rules.length"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Length: n(0)}, "rules.length"},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Symbols: "all"}, "rules.symbols"},
		{SignupIn{Site: "http://shop.example.com", Login: "a", Receiver: "mac", Target: target}, "site is not"},
		{SignupIn{Site: "ftp://shop.example.com", Login: "a", Receiver: "mac", Target: target}, "site is not"},
	} {
		_, err := e.svc.Signup(e.ctx, a, c.in)
		if toolCode(err) != errInvalid || !strings.Contains(err.Error(), c.what) {
			t.Errorf("%+v: %v", c.in, err)
		}
	}
	// A login of 256 bytes, http on a loopback host, the bounds of the length and every symbol set are fine.
	for _, c := range []struct {
		in   SignupIn
		site string
		want SignupWant
	}{
		{SignupIn{Site: signupSite, Login: strings.Repeat("ł", 128), Receiver: "mac", Target: target, Length: n(8)},
			"https://shop.example.com", SignupWant{Length: 8, Symbols: "basic"}},
		{SignupIn{Site: "http://127.0.0.1:8080/join", Login: "a", Receiver: "mac", Target: target, Length: n(64),
			Symbols: "extended"}, "http://127.0.0.1:8080", SignupWant{Length: 64, Symbols: "extended"}},
		{SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Symbols: "none", Alias: "shop"},
			"https://shop.example.com", SignupWant{Alias: "shop", Length: 20, Symbols: "none"}},
	} {
		id, _ := e.signup(a, c.in)
		if req := e.state(a).request(id); req.Site != c.site || *req.Want != c.want || req.Login != c.in.Login ||
			req.Kind != kindSignup || req.State != stKeying || req.Round != 2 {
			t.Fatalf("%+v: %+v", c.in, req)
		}
		if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
			st.Requests, st.Logins = nil, nil
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// The order: receiver_unknown, receiver_offline, target_invalid, busy (one per target, 3 per person, 2 per
	// receiver), rate_limited, the confirmation budget, too_many_records.
	e2, r2 := signupEnv(t)
	b := e2.alice
	try := func(in SignupIn) string {
		_, err := e2.svc.Signup(e2.ctx, b, in)
		return toolCode(err)
	}
	if c := try(SignupIn{Site: signupSite, Login: "a", Receiver: "other", Target: target}); c != errReceiverUnknown {
		t.Fatalf("unknown receiver: %s", c)
	}
	if c := try(SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: "browser:s/t"}); c != errTargetInvalid {
		t.Fatalf("a backend the receiver does not run: %s", c)
	}
	e2.signup(b, signupIn(target))
	if c := try(signupIn(target)); c != errBusy {
		t.Fatalf("a second request on the target: %s", c)
	}
	e2.signup(b, signupIn(target2))
	if c := try(signupIn("paseo:ag_1/tab_3")); c != errBusy {
		t.Fatalf("a third request on one receiver: %s", c)
	}
	e2.clock.add(time.Minute) // the receiver's poll is over: offline
	if c := try(signupIn("paseo:ag_1/tab_3")); c != errReceiverOffline {
		t.Fatalf("offline: %s", c)
	}
	r2.poll()
	if err := e2.svc.update(e2.ctx, b.Acc, b.Sub, func(st *State, _ time.Time) error {
		st.Requests = nil
		for range maxLogins {
			st.Logins = append(st.Logins, e2.clock.now().Unix())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if c := try(signupIn(target)); c != errRateLimited {
		t.Fatalf("calls: %s", c)
	}
	if err := e2.svc.update(e2.ctx, b.Acc, b.Sub, func(st *State, _ time.Time) error {
		st.Logins = nil
		for range maxConfirms {
			st.Confirms = append(st.Confirms, e2.clock.now().Unix())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.svc.Signup(e2.ctx, b, signupIn(target)); toolCode(err) != errRateLimited ||
		!strings.Contains(err.Error(), "min") {
		t.Fatalf("the budget: %v", err)
	}
	// 499 records and one open sign-up are 500: a new sign-up is refused, with a count and nothing else.
	if err := e2.svc.update(e2.ctx, b.Acc, b.Sub, func(st *State, _ time.Time) error {
		st.Confirms = nil
		for i := range maxRecords - 1 {
			st.Records = append(st.Records, Record{ID: newID("rec_"), Alias: fmt.Sprintf("r%03d", i),
				Origins: []string{"https://x.example"}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e2.signup(b, signupIn(target))
	if _, err := e2.svc.Signup(e2.ctx, b, signupIn(target2)); toolCode(err) != errTooManyRecords ||
		!strings.Contains(err.Error(), "500 logins") {
		t.Fatalf("records: %v", err)
	}

	// The answer is the same whether the site, the login or the alias exist among the records.
	e3, _ := signupEnv(t)
	c := e3.alice
	res1, err1 := e3.svc.Signup(e3.ctx, c, SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target, Alias: "shop"})
	e3.addRecord(c, signupSite, "shop", "a", "p")
	res2, err2 := e3.svc.Signup(e3.ctx, c, SignupIn{Site: signupSite, Login: "a", Receiver: "mac", Target: target2, Alias: "shop"})
	if err1 != nil || err2 != nil || len(res1.Data.(map[string]string)) != len(res2.Data.(map[string]string)) ||
		res1.Data.(map[string]string)["status"] != res2.Data.(map[string]string)["status"] {
		t.Fatalf("answers %+v %+v", res1, res2)
	}
	_ = r
}

// TestSignupOutdatedReceiver: a receiver that publishes a sign-up's key without the mode predates sign-ups: the
// request fails before the phone rings, and the key goes. A sign-up's key for a login fails it.
func TestSignupOutdatedReceiver(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	id, _ := e.signup(a, signupIn(target))
	ev := r.poll()
	if err := r.publishSignup(id, ev[0].NotAfter, "", nil); err != nil {
		t.Fatal(err)
	}
	req := e.state(a).request(id)
	if req.State != statusFailed || req.Fail != failReceiverOutdated || req.Item != nil {
		t.Fatalf("request %+v", req)
	}
	if slices.ContainsFunc(e.outbox(), func(it contract.OutboxItem) bool { return it.ID == confirmID(id) }) {
		t.Fatal("a confirmation was written")
	}
	if ev := r.poll(); len(ev) != 1 || ev[0].Type != wire.EventCancel || ev[0].Round != 0 {
		t.Fatalf("no cancel of the key: %+v", ev)
	}
	if w := e.wait(a, id); w["status"] != statusFailed || w["message"] != txtSignupOutdated {
		t.Fatalf("wait %+v", w)
	}

	// A login's key with a mode.
	e.addRecord(a, "https://login.example.com", "example.com", "u", "p")
	e.clock.add(time.Second)
	lid, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target2})
	ev = r.poll()
	if err := r.publishSignup(lid, ev[0].NotAfter, wire.ModeSignup, nil); err != nil {
		t.Fatal(err)
	}
	if req := e.state(a).request(lid); req.State != statusFailed || req.Fail != failInternal {
		t.Fatalf("a login with a sign-up key: %+v", req)
	}

	// The key op refuses a mode it does not know and rules beyond the limits.
	e.clock.add(time.Second)
	id2, _ := e.signup(a, signupIn(target))
	na := r.poll()
	var notAfter int64
	for _, x := range na {
		if x.Type == wire.EventKeyNeeded {
			notAfter = x.NotAfter
		}
	}
	for _, c := range []struct {
		mode  string
		rules *wire.Rules
	}{{"login", nil}, {wire.ModeSignup, &wire.Rules{MaxLength: wire.MaxRuleLength + 1}},
		{wire.ModeSignup, &wire.Rules{Pattern: strings.Repeat("a", wire.MaxRuleText+1)}}} {
		if err := r.publishSignup(id2, notAfter, c.mode, c.rules); apiCode(err) != wire.ErrInvalid {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}

// TestSignupPrecheckReports: a receiver whose pre-check refuses the tab reports in keying: the request ends with that
// outcome before the phone rings, and its keys go. Other outcomes in keying are ignored.
func TestSignupPrecheckReports(t *testing.T) {
	for _, c := range []struct{ outcome, state, fail, text string }{
		{wire.OutcomeWrongSite, statusWrongSite, "", waitSignupText[statusWrongSite]},
		{wire.OutcomeTargetGone, statusTargetGone, "", waitSignupText[statusTargetGone]},
		{wire.OutcomeNoSignupForm, statusNoSignupForm, "", waitSignupText[statusNoSignupForm]},
		{wire.OutcomeLoginMismatch, statusLoginMismatch, "", waitSignupText[statusLoginMismatch]},
		{wire.OutcomePasswordRules, statusPasswordRules, "", waitSignupText[statusPasswordRules]},
		{wire.OutcomeBackendUnavailable, statusFailed, failBackend, fmt.Sprintf(txtSignupFailed, failBackend)},
	} {
		e, r := signupEnv(t)
		a := e.alice
		id, _ := e.signup(a, signupIn(target))
		r.poll()
		r.reportDetail(id, wire.OutcomeSignedUp, "") // not a pre-check's outcome: ignored
		if e.state(a).request(id).State != stKeying {
			t.Fatal("a fill's outcome ended a sign-up in keying")
		}
		r.reportDetail(id, c.outcome, "current_password")
		req := e.state(a).request(id)
		if req.State != c.state || req.Fail != c.fail || req.Record != "" || len(e.state(a).Records) != 0 {
			t.Fatalf("%s: %+v", c.outcome, req)
		}
		if ev := r.poll(); len(ev) != 1 || ev[0].Type != wire.EventCancel || ev[0].Round != 0 {
			t.Fatalf("%s: no cancel: %+v", c.outcome, ev)
		}
		if w := e.wait(a, id); w["status"] != c.state || w["message"] != c.text || w["alias"] != "" {
			t.Fatalf("%s: wait %+v", c.outcome, w)
		}
	}
}

// TestSignupTimeouts: keying waits 20 s for the pre-check and the key, the confirmation its life, the envelope 60 s,
// the report 75 s.
func TestSignupTimeouts(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	id, _ := e.signup(a, signupIn(target))
	e.clock.add(signupKeyTimeout - time.Second)
	if e.state(a).request(id).State != stKeying {
		t.Fatal("keying ended early")
	}
	e.clock.add(time.Second)
	if got := e.state(a).request(id).State; got != statusReceiverOffline {
		t.Fatalf("keying: %s", got)
	}
	if w := e.wait(a, id); w["message"] != waitSignupText[statusReceiverOffline] {
		t.Fatalf("wait %+v", w)
	}
	r.poll()
	e.clock.add(time.Second)
	id, _ = e.keyed(r, signupIn(target))
	e.clock.add(confirmLife + confirmSlack)
	if got := e.state(a).request(id).State; got != statusExpired {
		t.Fatalf("confirming: %s", got)
	}

	// A browser target's receiver_offline names the browser module's tools.
	rb := e.newReceiver()
	rb.backends = []string{wire.BackendBrowser}
	rb.pair(a, "browser", wire.ModeSealed)
	rb.poll()
	bid, _ := e.signup(a, SignupIn{Site: signupSite, Login: signupLogin, Receiver: "browser", Target: "browser:s1/t1"})
	e.clock.add(signupKeyTimeout)
	if w := e.wait(a, bid); w["status"] != statusReceiverOffline || w["message"] != txtSignupBrowserOffline {
		t.Fatalf("browser wait %+v", w)
	}
}

// TestSignupUnclearDetails (EF6): vault_wait tells the assistant two of the receiver's signup_unclear details apart
// (form_reset: check the mail or log in; no_effect: the site may not have the form); any other detail keeps the
// signup_unclear sentence. The record stays unclear either way.
func TestSignupUnclearDetails(t *testing.T) {
	for _, c := range []struct{ detail, text string }{
		{"form_reset", waitSignupDetail["form_reset"]},
		{"no_effect", waitSignupDetail["no_effect"]},
		{"raw_answer", waitSignupDetail["raw_answer"]},
		{"error_status", waitSignupDetail["error_status"]},
		{"form_stays", waitSignupText[statusSignupUnclear]},
		{"", waitSignupText[statusSignupUnclear]},
	} {
		e, r := signupEnv(t)
		a := e.alice
		id, recID := e.approved(r, signupIn(target))
		e.filling(r, id)
		r.reportDetail(id, wire.OutcomeSignupUnclear, c.detail)
		st := e.state(a)
		if req := st.request(id); req.State != statusSignupUnclear || st.record(recID).Signup.State != signupUnclear {
			t.Fatalf("%s: %+v", c.detail, req)
		}
		if w := e.wait(a, id); w["message"] != fmt.Sprintf(c.text, "example.com") || w["alias"] != "example.com" {
			t.Fatalf("%s: wait %+v", c.detail, w)
		}
	}
}

// TestSignupRecordTable: what becomes of the record the approval wrote, for every way the request ends (PROTOCOL
// §7.4).
func TestSignupRecordTable(t *testing.T) {
	type outcome struct {
		name   string
		end    func(e *env, r *receiver, id string)
		state  string
		fail   string
		record string // "" deleted, else the Signup state
	}
	report := func(o string) func(e *env, r *receiver, id string) {
		return func(e *env, r *receiver, id string) { e.filling(r, id); r.report(id, o) }
	}
	for _, c := range []outcome{
		{"signed_up", report(wire.OutcomeSignedUp), statusSignedUp, "", signupNew},
		{"signup_unclear", report(wire.OutcomeSignupUnclear), statusSignupUnclear, "", signupUnclear},
		{"wrong_site", report(wire.OutcomeWrongSite), statusWrongSite, "", ""},
		{"no_signup_form", report(wire.OutcomeNoSignupForm), statusNoSignupForm, "", ""},
		{"login_mismatch", report(wire.OutcomeLoginMismatch), statusLoginMismatch, "", ""},
		{"password_rules", report(wire.OutcomePasswordRules), statusPasswordRules, "", ""},
		{"target_gone", report(wire.OutcomeTargetGone), statusTargetGone, "", ""},
		{"not_accepted", report(wire.OutcomeNotAccepted), statusNotAccepted, "", ""},
		{"envelope_invalid", report(wire.OutcomeEnvelopeInvalid), statusFailed, failEnvelopeInvalid, ""},
		{"backend_unavailable", report(wire.OutcomeBackendUnavailable), statusFailed, failBackend, ""},
		{"timeout", report(wire.OutcomeTimeout), statusFailed, failTimeout, ""}, // a sign-up's timeout: nothing filled
		{"a login's outcome", report(wire.OutcomeDone), statusFailed, failInternal, signupUnclear},
		{"a login's captcha", report(wire.OutcomeCaptcha), statusFailed, failInternal, signupUnclear},
		{"envelope never taken", func(e *env, _ *receiver, _ string) { e.clock.add(envelopeLife) },
			statusReceiverOffline, "", ""},
		{"no report", func(e *env, r *receiver, id string) { e.filling(r, id); e.clock.add(fillTimeout) },
			statusFailed, failNoReport, signupUnclear},
		{"revoked before the fill", func(e *env, r *receiver, _ string) { e.revokeMac(r) },
			statusFailed, failReceiverRevoked, ""},
		{"revoked while filling", func(e *env, r *receiver, id string) { e.filling(r, id); e.revokeMac(r) },
			statusFailed, failReceiverRevoked, signupUnclear},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, r := signupEnv(t)
			a := e.alice
			id, recID := e.approved(r, signupIn(target))
			c.end(e, r, id)
			st := e.state(a)
			req := st.request(id)
			if req.State != c.state || req.Fail != c.fail || req.Login != "" || req.Item != nil {
				t.Fatalf("request %s/%s, want %s/%s; the login kept: %v", req.State, req.Fail, c.state, c.fail,
					req.Login != "" || req.Item != nil)
			}
			rec := st.record(recID)
			switch {
			case c.record == "" && rec != nil:
				t.Fatalf("the record was kept: %+v", rec.Signup)
			case c.record != "" && (rec == nil || rec.Signup.State != c.record):
				t.Fatalf("the record: %+v, want %s", rec, c.record)
			}
			known := slices.Contains(st.receiver(r.rcv).Known, recID)
			if known != (c.state == statusSignedUp || c.state == statusSignupUnclear) && c.fail != failReceiverRevoked {
				t.Fatalf("known %v", known)
			}
			w := e.wait(a, id)
			switch {
			case c.record != "" && w["alias"] != "example.com":
				t.Fatalf("wait names no alias: %+v", w)
			case c.record == "" && w["alias"] != "":
				t.Fatalf("wait names a deleted login: %+v", w)
			case c.state == statusFailed && c.record != "" &&
				w["message"] != fmt.Sprintf(txtSignupKept, c.fail, "example.com"):
				t.Fatalf("wait %+v", w)
			case c.state == statusFailed && c.record == "" && w["message"] != fmt.Sprintf(txtSignupFailed, c.fail):
				t.Fatalf("wait %+v", w)
			}
		})
	}

	// The person deleted the login while the receiver fills: the request ends as reported, nothing comes back.
	e, r := signupEnv(t)
	a := e.alice
	id, recID := e.approved(r, signupIn(target))
	e.filling(r, id)
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: recID,
		Action: actDelete}); err != nil {
		t.Fatal(err)
	}
	r.report(id, wire.OutcomeSignedUp)
	if st := e.state(a); st.request(id).State != statusSignedUp || len(st.Records) != 0 {
		t.Fatalf("after a deleted login: %+v", st.request(id))
	}
	if w := e.wait(a, id); w["alias"] != "" || !strings.Contains(w["message"], "example.com") {
		t.Fatalf("wait %+v", w)
	}
	// Deleted before the receiver took the envelope: the request ends and its key goes, so nothing is filled with a
	// password nobody keeps.
	e.clock.add(time.Second)
	id, recID = e.approved(r, signupIn(target))
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: recID,
		Action: actDelete}); err != nil {
		t.Fatal(err)
	}
	if req := e.state(a).request(id); req.State != statusFailed || req.Fail != failRecordGone {
		t.Fatalf("deleted before the fill: %+v", req)
	}
	if ev := r.poll(); slices.ContainsFunc(ev, func(x wire.Event) bool { return x.Type == wire.EventEnvelope }) ||
		!slices.ContainsFunc(ev, func(x wire.Event) bool { return x.Type == wire.EventCancel && x.Req == id }) {
		t.Fatalf("events %+v", ev)
	}
}

func (e *env) revokeMac(r *receiver) {
	e.t.Helper()
	if _, err := e.svc.TabAction(e.ctx, e.alice, contract.TabActionRequest{Section: secReceivers, Row: r.rcv,
		Action: actRevoke}); err != nil {
		e.t.Fatal(err)
	}
}

// TestSignupReplace: a sign-up whose record's first login goes through replaces an earlier unconfirmed one of the same
// site and login; one that stays unclear keeps both, and so does one that reads signed_up until its first done login
// (SR-C L2: a site that took the earlier attempt may answer a later one with a page that reads signed_up); another
// login is never touched.
func TestSignupReplace(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	id1, rec1 := e.approved(r, signupIn(target))
	e.filling(r, id1)
	r.report(id1, wire.OutcomeSignupUnclear)
	// Another login of the same site, unconfirmed too.
	other := signupIn(target)
	other.Login = "bella@example.com"
	e.clock.add(time.Second)
	idB, recB := e.approved(r, other)
	e.filling(r, idB)
	r.report(idB, wire.OutcomeSignupUnclear)

	e.clock.add(time.Second)
	id2, rec2 := e.approved(r, signupIn(target))
	if st := e.state(a); st.record(rec2).Alias != "example.com-3" || st.record(rec1) == nil {
		t.Fatalf("the second attempt: %+v; the first must stay until the site takes one", st.record(rec2))
	}
	e.filling(r, id2)
	r.report(id2, wire.OutcomeSignupUnclear)
	if st := e.state(a); st.record(rec1) == nil || st.record(rec2) == nil {
		t.Fatal("an unclear attempt replaced another")
	}

	e.clock.add(time.Second)
	id3, rec3 := e.approved(r, signupIn(target))
	e.filling(r, id3)
	r.report(id3, wire.OutcomeSignedUp)
	st := e.state(a)
	if st.record(rec1) == nil || st.record(rec2) == nil || st.record(rec3) == nil || st.record(recB) == nil {
		t.Fatalf("after signed_up: %d records; the unconfirmed ones must stay until a login proves the new one",
			len(st.Records))
	}
	alias3 := st.record(rec3).Alias
	login := func(outcome string) {
		t.Helper()
		e.clock.add(time.Minute)
		r.poll()
		lid, _ := e.login(a, LoginIn{Alias: alias3, Receiver: "mac", Target: target})
		r.answer(r.poll())
		r.answer(r.poll())
		if err := e.svc.Result(e.ctx, a, e.phone.approve(e.item(confirmID(lid)), e.clock.now())); err != nil {
			t.Fatal(err)
		}
		e.filling(r, lid)
		r.report(lid, outcome)
	}
	// A login that proves nothing of the password keeps them.
	login(wire.OutcomeCaptcha)
	if st := e.state(a); st.record(rec1) == nil || st.record(rec2) == nil {
		t.Fatal("captcha deleted an unconfirmed record")
	}
	// The new record's first login that goes through deletes the unconfirmed records of its site and login.
	login(wire.OutcomeDone)
	st = e.state(a)
	if st.record(rec1) != nil || st.record(rec2) != nil || st.record(rec3) == nil || st.record(recB) == nil ||
		st.record(rec3).Signup != nil {
		t.Fatalf("after the first done login: %d records", len(st.Records))
	}
	if slices.Contains(st.receiver(r.rcv).Known, rec1) {
		t.Fatal("the receiver still knows a replaced login")
	}
}

// TestSignupFirstDoneDeletesStale (SR-D L1): the right record's first done login deletes every other sign-up record of
// its site and login that is unclear or new: an attempt the site took that read signup_unclear, then a refused one that
// read signed_up (an enumeration-safe "check your inbox"); a login with the first proves the second holds no password
// the site took, so it goes, not to linger as a working-looking login. A sign-up still open (pending) stays.
func TestSignupFirstDoneDeletesStale(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	id1, rec1 := e.approved(r, signupIn(target))
	e.filling(r, id1)
	r.report(id1, wire.OutcomeSignupUnclear)
	e.clock.add(time.Second)
	id2, rec2 := e.approved(r, signupIn(target))
	e.filling(r, id2)
	r.report(id2, wire.OutcomeSignedUp)
	e.clock.add(time.Minute)
	r.poll()
	_, rec3 := e.approved(r, signupIn(target2)) // the same site and login, still open
	st := e.state(a)
	if st.record(rec2).Signup.State != signupNew || st.record(rec3).Signup.State != signupPending {
		t.Fatalf("before the login: %+v, %+v", st.record(rec2).Signup, st.record(rec3).Signup)
	}
	alias1 := st.record(rec1).Alias
	lid, _ := e.login(a, LoginIn{Alias: alias1, Receiver: "mac", Target: target})
	r.answer(r.poll())
	r.answer(r.poll())
	if err := e.svc.Result(e.ctx, a, e.phone.approve(e.item(confirmID(lid)), e.clock.now())); err != nil {
		t.Fatal(err)
	}
	e.filling(r, lid)
	r.report(lid, wire.OutcomeDone)
	st = e.state(a)
	if st.record(rec1) == nil || st.record(rec1).Signup != nil {
		t.Fatalf("the proven record: %+v", st.record(rec1))
	}
	if st.record(rec2) != nil {
		t.Fatal("the signed_up record whose password the site never set lingers after the right one's done")
	}
	if st.record(rec3) == nil || st.record(rec3).Signup.State != signupPending {
		t.Fatalf("an open sign-up was touched: %+v", st.record(rec3))
	}
	if slices.Contains(st.receiver(r.rcv).Known, rec2) {
		t.Fatal("the receiver still knows the deleted login")
	}
}

// TestSignupAlias: the domain, or the typed alias, with a suffix when taken (by a record, a bound alias, or an open
// sign-up), and the forms keep an open sign-up's alias free for it.
func TestSignupAlias(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	_, item := e.keyed(r, signupIn(target))
	if got := item.Mint.Bound["alias"]; got != "example.com-2" {
		t.Fatalf("alias %s", got)
	}
	// A second open sign-up of the site gets the next one.
	in := signupIn(target2)
	_, item2 := e.keyed(r, in)
	if got := item2.Mint.Bound["alias"]; got != "example.com-3" {
		t.Fatalf("alias %s", got)
	}
	// The add form keeps them free: typed, taken; by default, a name is needed.
	if _, err := e.submitAdd(a, "https://example.com/x", "example.com-2", "u", "p"); refusalCode(err) != "alias_taken" {
		t.Fatalf("add with a reserved alias: %v", err)
	}
	// A typed alias, long: the suffix keeps 63 characters.
	long := strings.Repeat("a", 63)
	e.addRecord(a, "https://other.example", long, "u", "p")
	st := e.state(a)
	req := Request{Kind: kindSignup, Site: "https://other.example", Want: &SignupWant{Alias: long}}
	if got, ok := st.pickSignupAlias(&req); !ok || got != strings.Repeat("a", 61)+"-2" || !reAlias.MatchString(got) {
		t.Fatalf("long alias %q", got)
	}
	// Free: the typed one, trimmed.
	req.Want.Alias = "shop"
	if got, _ := st.pickSignupAlias(&req); got != "shop" {
		t.Fatalf("typed %q", got)
	}
	// None free.
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.Records = append(st.Records, Record{ID: "rec_full", Alias: "full", Origins: []string{"https://full.example"}})
		for i := 2; i <= maxAliasSuffix; i++ {
			st.Records = append(st.Records, Record{ID: fmt.Sprintf("rec_full%d", i), Alias: fmt.Sprintf("full-%d", i),
				Origins: []string{"https://full.example"}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req.Want.Alias = "full"
	if _, ok := e.state(a).pickSignupAlias(&req); ok {
		t.Fatal("an alias past -99")
	}
}

// TestSignupSwapGap: a sign-up for a site whose older login has no alias of its own makes that login need a name,
// as a second login added with the form does; the sign-up's own record never needs one.
func TestSignupSwapGap(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	e.addRecord(a, "https://shop.example.com", "", "u", "p")
	old := e.state(a).Records[0]
	if e.state(a).needsName(&old) {
		t.Fatal("a single login needs a name")
	}
	_, recID := e.approved(r, signupIn(target))
	st := e.state(a)
	if !st.needsName(st.record(old.ID)) || st.needsName(st.record(recID)) || st.record(recID).Alias != "example.com-2" {
		t.Fatalf("swap gap: old %v, new %v %q", st.needsName(st.record(old.ID)), st.needsName(st.record(recID)),
			st.record(recID).Alias)
	}

	// An older login saved with another site text (a path, no scheme): the minted bundle binds the bare origin, which
	// never passes that login's expect, so an unclear sign-up leaves it working (SR-A L5).
	for _, site := range []string{"https://shop.example.com/login", "shop.example.com"} {
		e, r := signupEnv(t)
		a := e.alice
		e.addRecord(a, site, "", "u", "p")
		old := e.state(a).Records[0]
		id, recID := e.approved(r, signupIn(target))
		e.filling(r, id)
		r.report(id, wire.OutcomeSignupUnclear)
		st := e.state(a)
		if st.record(recID) == nil || st.needsName(st.record(old.ID)) {
			t.Fatalf("%s: an unclear sign-up made the older login need a name", site)
		}
		// Once the new login went through it is a login like any other, and the older one needs a name again.
		st.record(recID).Signup = nil
		if !st.needsName(st.record(old.ID)) {
			t.Fatalf("%s: two ordinary logins of a site, the alias-less one needs no name", site)
		}
	}
}

// TestSignupResults: the phone's other answers end the request without a record.
func TestSignupResults(t *testing.T) {
	for _, c := range []struct {
		name  string
		res   func(e *env, it contract.OutboxItem) contract.NotifyResult
		state string
		fail  string
	}{
		{"denied", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			return e.phone.decideMint(it, contract.ResultDenied, "", "", "", e.clock.now())
		}, statusDenied, ""},
		{"expired", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultExpired}
		}, statusExpired, ""},
		{"rules", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			return e.phone.decideMint(it, contract.ResultFailed, contract.ReasonRules, "", "", e.clock.now())
		}, statusPasswordRules, ""},
		{"receiver_key", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			return e.phone.decideMint(it, contract.ResultFailed, contract.ReasonReceiverKey, "", "", e.clock.now())
		}, statusFailed, contract.ReasonReceiverKey},
		{"no devices", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultNoDevices, Reason: contract.ReasonNoKeys}
		}, statusNoDevice, ""},
		{"refused", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultRefused, Reason: contract.RefusedRateLimited}
		}, statusFailed, failConfirmLimit},
		{"a v1 signature", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			res, _ := e.phone.mint(it, e.clock.now())
			v1 := e.phone.decide(it, contract.ResultApproved, "", res.Confirm.Envelope, e.clock.now())
			v1.Confirm.Bundle = res.Confirm.Bundle
			return v1
		}, statusFailed, failInternal},
		{"no bundle", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			res, _ := e.phone.mint(it, e.clock.now())
			res.Confirm.Bundle = ""
			return res
		}, statusFailed, failInternal},
		// Another phone of the person, not the one that paired the receiver (SR-A L2): nothing written or handed out.
		{"another phone", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			res, _ := newPhone(e.t).mint(it, e.clock.now())
			return res
		}, statusFailed, failDeviceChanged},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, r := signupEnv(t)
			a := e.alice
			id, item := e.keyed(r, signupIn(target))
			if err := e.svc.Result(e.ctx, a, c.res(e, item)); err != nil {
				t.Fatal(err)
			}
			st := e.state(a)
			if req := st.request(id); req.State != c.state || req.Fail != c.fail || len(st.Records) != 0 {
				t.Fatalf("request %s/%s, %d records", req.State, req.Fail, len(st.Records))
			}
			alert := slices.ContainsFunc(e.outbox(), func(it contract.OutboxItem) bool {
				return it.ID == "vault:nodev:"+id && it.Kind == contract.NotifyAlert &&
					it.Body == textsEN["alert.no_device_signup"]
			})
			if alert != (c.state == statusNoDevice) {
				t.Fatalf("the no-device alert: %v", alert)
			}
			w := e.wait(a, id)
			switch c.state {
			case statusNoDevice:
				if w["message"] != waitSignupText[statusNoDevice] {
					t.Fatalf("wait %+v", w)
				}
			case statusDenied, statusExpired:
				if w["message"] != waitText[c.state] {
					t.Fatalf("wait %+v", w)
				}
			}
			if c.fail == failConfirmLimit && w["message"] != txtConfirmFailed ||
				c.fail == failDeviceChanged && w["message"] != txtSignupDeviceChanged {
				t.Fatalf("wait %+v", w)
			}
			if ev := r.poll(); slices.ContainsFunc(ev, func(x wire.Event) bool { return x.Type == wire.EventEnvelope }) {
				t.Fatalf("an envelope went out: %+v", ev)
			}
		})
	}
}

// TestGenRule: what vault asks the phone for, from the assistant's rules and the sign-up form's.
func TestGenRule(t *testing.T) {
	basic := SignupWant{Length: 20, Symbols: contract.SymbolsBasic}
	ext := SignupWant{Length: 20, Symbols: contract.SymbolsExtended}
	none := SignupWant{Length: 20, Symbols: contract.SymbolsNone}
	rule := func(symbols string, minL, maxL, consec int) contract.GenerateRule {
		return contract.GenerateRule{Length: 20, Symbols: symbols, Min: minL, Max: maxL, MaxConsecutive: consec}
	}
	b, x, n := contract.SymbolsBasic, contract.SymbolsExtended, contract.SymbolsNone
	for _, c := range []struct {
		want  SignupWant
		field *wire.Rules
		rule  contract.GenerateRule
		ok    bool
	}{
		{basic, nil, rule(b, 0, 0, 0), true},
		{SignupWant{Length: 9, Symbols: b}, nil, contract.GenerateRule{Length: 9, Symbols: b}, true},
		{basic, &wire.Rules{MinLength: 8, MaxLength: 32}, rule(b, 8, 32, 0), true},
		{basic, &wire.Rules{MaxLength: 100}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{MaxLength: 64}, rule(b, 0, 64, 0), true},
		{basic, &wire.Rules{MaxLength: 8}, rule(b, 0, 8, 0), true},
		{basic, &wire.Rules{MaxLength: 7}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{MinLength: 65}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{MinLength: 64}, rule(b, 64, 0, 0), true},
		{basic, &wire.Rules{MinLength: 20, MaxLength: 16}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{PasswordRules: "minlength: 10; maxlength: 30;"}, rule(b, 10, 30, 0), true}, //nolint:gosec // G101: a form's passwordrules, no credential
		{basic, &wire.Rules{MaxLength: 20, PasswordRules: "maxlength: 30"}, rule(b, 0, 20, 0), true},   //nolint:gosec // G101: a form's passwordrules, no credential
		{basic, &wire.Rules{MinLength: 12, PasswordRules: "minlength: 8"}, rule(b, 12, 0, 0), true},    //nolint:gosec // G101: a form's passwordrules, no credential
		{basic, &wire.Rules{PasswordRules: "maxlength: 6"}, contract.GenerateRule{}, false},
		// Classes: letters and digits only allow no dash.
		{basic, &wire.Rules{PasswordRules: "required: lower; required: upper; required: digit;"}, rule(n, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: lower, upper; required: digit; required: [-];"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: lower; required: upper; required: digit; required: special;"}, rule(b, 0, 0, 0), true},
		{ext, &wire.Rules{PasswordRules: "required: lower; required: upper; required: digit; required: special;"}, rule(x, 0, 0, 0), true},
		{none, &wire.Rules{PasswordRules: "required: lower; required: upper; required: digit; required: special;"}, contract.GenerateRule{}, false},
		{ext, &wire.Rules{PasswordRules: "allowed: lower, upper, digit, [-]"}, rule(b, 0, 0, 0), true},
		{ext, &wire.Rules{PasswordRules: "allowed: ascii-printable"}, rule(x, 0, 0, 0), true},
		{ext, &wire.Rules{PasswordRules: "allowed: unicode"}, rule(x, 0, 0, 0), true},
		{ext, &wire.Rules{PasswordRules: "allowed: lower, upper, digit, [!#$%&*+-=?@^_]"}, rule(x, 0, 0, 0), true},
		{ext, &wire.Rules{PasswordRules: "allowed: lower, upper, digit, [!#$%&*+=?@^_]"}, rule(n, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: special"}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{PasswordRules: "allowed: lower, upper"}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{PasswordRules: "allowed: lower, upper, digit; required: [!]"}, contract.GenerateRule{}, false},
		{ext, &wire.Rules{PasswordRules: "allowed: lower, upper, digit, [!-]; required: [!]"}, contract.GenerateRule{}, false},
		{basic, &wire.Rules{PasswordRules: "allowed: ascii-printable; required: [abcdefghijklmnopqrstuvwxyz]"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: [ABCDEFGHIJKLMNOPQRSTUVWXYZ], digit; allowed: lower, [-.]"}, rule(b, 0, 0, 0), true},
		// max-consecutive is clamped to 1..9.
		{basic, &wire.Rules{PasswordRules: "max-consecutive: 2"}, rule(b, 0, 0, 2), true},
		{basic, &wire.Rules{PasswordRules: "max-consecutive: 20"}, rule(b, 0, 0, 9), true},
		{basic, &wire.Rules{PasswordRules: "max-consecutive: 0"}, rule(b, 0, 0, 1), true},
		// An attribute with a part that does not parse is ignored as a whole; unknown properties are ignored.
		{basic, &wire.Rules{PasswordRules: "minlength 10; maxlength: 6"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: emoji; maxlength: 6"}, rule(b, 0, 0, 0), true}, //nolint:gosec // G101: a form's passwordrules, no credential
		{basic, &wire.Rules{PasswordRules: "minlength: ten; maxlength: 6"}, rule(b, 0, 0, 0), true},  //nolint:gosec // G101: a form's passwordrules, no credential
		{basic, &wire.Rules{PasswordRules: "required: [abc; maxlength: 6"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "required: lower,; maxlength: 6"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{PasswordRules: "foo: bar; MaxLength: 30"}, rule(b, 0, 30, 0), true}, //nolint:gosec // G101: a form's passwordrules, no credential
		// The pattern never goes to the phone, whatever it is (SR-A L3): the receiver checks it at the fill.
		{basic, &wire.Rules{Pattern: "[A-Za-z0-9-]{8,}"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{Pattern: "(a+)+b"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{Pattern: "[ą-ż]+"}, rule(b, 0, 0, 0), true},
		{basic, &wire.Rules{MaxLength: 30, Pattern: strings.Repeat("a", 512)}, rule(b, 0, 30, 0), true},
	} {
		got, ok := genRule(c.want, c.field)
		if ok != c.ok || ok && got != c.rule {
			t.Errorf("%+v %+v: %+v %v, want %+v %v", c.want, c.field, got, ok, c.rule, c.ok)
			continue
		}
		if !ok {
			continue
		}
		// Whatever vault asks, the phone can make it.
		if _, err := confirm.GenerateLength(got); err != nil {
			t.Errorf("%+v: the phone cannot make it: %v", got, err)
		}
	}
}

// TestSignupScreen: badges, the Created fact, the unconfirmed text, the activity's words, the export actions; the
// document and the pages keep the tab rules with vault's own manifest.
func TestSignupScreen(t *testing.T) {
	e, r := signupEnv(t)
	a := e.alice
	man, err := contract.Parse(vault.Manifest)
	if err != nil {
		t.Fatalf("the manifest: %v", err)
	}
	id1, rec1 := e.approved(r, signupIn(target))
	other := signupIn(target2)
	other.Login = "bella@example.com"
	id2, rec2 := e.approved(r, other)
	e.filling(r, id1)
	e.filling(r, id2)
	r.report(id1, wire.OutcomeSignedUp)
	e.clock.add(fillTimeout) // no report from the second: failed (no_report), the login kept as unconfirmed

	now := e.clock.now()
	st := e.state(a)
	row := st.loginRow(st.record(rec1), now, "en")
	if row.Badge == nil || row.Badge.Text != "new" || row.Badge.Tone != contract.ToneSuccess {
		t.Fatalf("new %+v", row.Badge)
	}
	if b := st.loginRow(st.record(rec1), now.Add(signupNewFor), "en").Badge; b != nil {
		t.Fatalf("new after a day %+v", b)
	}
	if b := st.loginRow(st.record(rec2), now, "ru").Badge; b == nil || b.Text != textsRU["badge.unconfirmed"] ||
		b.Tone != contract.ToneWarning {
		t.Fatalf("unconfirmed %+v", b)
	}
	p := st.loginPage(st.record(rec2), now, "en")
	want := contract.TabFact{Label: "Created", Value: "Claude through mac · " + date(now, now.Unix(), "en")}
	if !slices.Contains(p.Blocks[len(p.Blocks)-1].Facts, want) || p.Blocks[0].Type != contract.BlockText ||
		p.Blocks[0].Text != fmt.Sprintf(textsEN["page.signup_unclear"], "shop.example.com") {
		t.Fatalf("page %+v", p.Blocks)
	}
	if p := st.loginPage(st.record(rec1), now, "en"); p.Blocks[0].Type != contract.BlockFacts {
		t.Fatalf("a signed-up login shows the unconfirmed text: %+v", p.Blocks)
	}
	// The receiver gone: the fact names it as it was.
	e.revokeMac(r)
	st = e.state(a)
	if p := st.loginPage(st.record(rec1), now, "en"); !slices.ContainsFunc(p.Blocks[0].Facts, func(f contract.TabFact) bool {
		return f.Label == "Created" && strings.Contains(f.Value, "through mac")
	}) {
		t.Fatalf("revoked receiver's fact %+v", p.Blocks)
	}

	// The activity: signed up in green, the failure that kept a login reads not confirmed; the sign-ups never merge
	// with logins.
	words := map[string]string{}
	for _, sec := range e.document(a).Sections {
		if sec.ID == secRequests {
			for _, row := range sec.Rows {
				words[row.ID] = row.Subtitle + "|" + row.Lead.Tone + "|" + row.Title
			}
		}
	}
	if !strings.HasPrefix(words[id1], "signed up · Claude|"+contract.ToneSuccess+"|example.com") ||
		!strings.HasPrefix(words[id2], "sign-up not confirmed · Claude|"+contract.ToneWarning+"|example.com-2") {
		t.Fatalf("activity %v", words)
	}
	for _, w := range []string{statusNoSignupForm, statusLoginMismatch, statusPasswordRules} {
		if l := statusLeads["status."+w]; l.Tone != contract.ToneWarning {
			t.Fatalf("%s lead %+v", w, l)
		}
	}

	// The document and every login page keep the contract with the manifest's forms and exports.
	doc := e.document(a)
	if _, err := contract.ParseTabDocument(mustBytes(doc)); err != nil {
		t.Fatalf("the screen breaks the tab rules: %v", err)
	}
	if err := contract.CheckTabForms(doc, man.Forms); err != nil {
		t.Fatal(err)
	}
	if err := contract.CheckTabExports(doc, man.Exports); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(doc.Actions, func(x contract.TabAction) bool {
		return x.ID == actExport && x.Export == exportLogin && x.Title == textsEN["act.export_all"]
	}) {
		t.Fatalf("document actions %+v", doc.Actions)
	}
	for _, id := range []string{rec1, rec2} {
		p, err := e.svc.TabPage(e.ctx, a, secLogins, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := contract.ParseTabPage(mustBytes(p)); err != nil {
			t.Fatalf("a page breaks the tab rules: %v", err)
		}
		if err := contract.CheckTabPageForms(p, man.Forms); err != nil {
			t.Fatal(err)
		}
		if err := contract.CheckTabPageExports(p, man.Exports); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *env) document(c Caller) contract.TabDocument {
	e.t.Helper()
	doc, err := e.svc.Tab(e.ctx, c)
	if err != nil {
		e.t.Fatal(err)
	}
	return doc
}

// TestExport: the export call answers the list and the bundles for the action on the screen, and nothing else; a
// plain post of the action is refused with the message that names the app.
func TestExport(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	doc := contract.TabExportRequest{Action: actExport, Export: exportLogin}
	if _, err := e.svc.TabExport(e.ctx, a, doc); refusalCode(err) != "gone" {
		t.Fatalf("no logins: %v", err)
	}
	e.addRecord(a, "https://mail.example.org", "mail", "u", "p")
	e.clock.add(time.Second)
	e.addRecord(a, "https://www.shop.example.com https://shop.example.net", "shop", "u2", "p2")
	st := e.state(a)
	mail, shop := st.recordByAlias("mail"), st.recordByAlias("shop")

	res, err := e.svc.TabExport(e.ctx, a, doc)
	list, ok := res.(contract.TabExportList)
	if err != nil || !ok || len(list.Items) != 2 || list.Items[0] != (contract.TabExportEntry{ID: shop.ID,
		Title: "shop", Subtitle: "www.shop.example.com"}) || list.Items[1].ID != mail.ID {
		t.Fatalf("list %+v %v", res, err)
	}
	if _, err := contract.ParseTabExportList(mustBytes(list)); err != nil {
		t.Fatalf("the list breaks the contract: %v", err)
	}
	doc.IDs = []string{mail.ID, "rec_unknown", shop.ID}
	res, err = e.svc.TabExport(WithLanguage(e.ctx, "pl"), a, doc)
	bundles, ok := res.(contract.TabExportBundles)
	if err != nil || !ok || len(bundles.Items) != 2 {
		t.Fatalf("bundles %+v %v", res, err)
	}
	if _, err := contract.ParseTabExportBundles(mustBytes(bundles)); err != nil {
		t.Fatalf("the bundles break the contract: %v", err)
	}
	for _, it := range bundles.Items {
		rec := st.record(it.ID)
		if it.Title != rec.Alias || it.Note != textsPL["export.note"] || it.Bundle.Form != rec.Form ||
			it.Bundle.Value != rec.Bundle || !sameMap(it.Expect, rec.expect()) {
			t.Fatalf("item %+v", it)
		}
	}
	// A page's action exports its own login only.
	page := contract.TabExportRequest{Section: secLogins, Row: mail.ID, Action: actExport, Export: exportLogin}
	if res, err := e.svc.TabExport(e.ctx, a, page); err != nil || len(res.(contract.TabExportList).Items) != 1 {
		t.Fatalf("page list %+v %v", res, err)
	}
	page.IDs = []string{mail.ID, shop.ID}
	if res, err := e.svc.TabExport(e.ctx, a, page); err != nil || len(res.(contract.TabExportBundles).Items) != 1 ||
		res.(contract.TabExportBundles).Items[0].ID != mail.ID {
		t.Fatalf("page bundles %+v %v", res, err)
	}
	// Anything not on the screen is gone.
	for _, q := range []contract.TabExportRequest{
		{Action: actExport, Export: "other"},
		{Action: actShow, Export: exportLogin},
		{Section: secLogins, Row: "rec_unknown", Action: actExport, Export: exportLogin},
		{Section: secReceivers, Row: mail.ID, Action: actExport, Export: exportLogin},
		{Section: secLogins, Action: actExport, Export: exportLogin},
	} {
		if _, err := e.svc.TabExport(e.ctx, a, q); refusalCode(err) != "gone" {
			t.Fatalf("%+v: %v", q, err)
		}
	}
	// Another person sees none of these.
	if _, err := e.svc.TabExport(e.ctx, Caller{Acc: a.Acc, Sub: "per_bella"}, contract.TabExportRequest{
		Section: secLogins, Row: mail.ID, Action: actExport, Export: exportLogin}); refusalCode(err) != "gone" {
		t.Fatalf("another person: %v", err)
	}
	// An app or a page that runs no exports posts the action: it is refused with the message.
	for _, q := range []contract.TabActionRequest{{Action: actExport}, {Section: secLogins, Row: mail.ID, Action: actExport}} {
		_, err := e.svc.TabAction(WithLanguage(context.Background(), "ru"), a, q)
		var ref *Refusal
		if !asRefusal(err, &ref) || ref.Status != 400 || ref.Code != "update_app" || ref.Message != textsRU["ref.export_app"] {
			t.Fatalf("%+v: %v", q, err)
		}
	}
}
