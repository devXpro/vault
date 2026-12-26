package core

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/wire"
)

// TestDirectOrPick (D8): a login goes straight to the confirmation when exactly one record matches, whether or not
// the receiver used it before; for none or several matches the person picks. What the receiver knows does not matter.
func TestDirectOrPick(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://bank.example", "bank", "u", "p")
	e.addRecord(a, "https://mail.example", "mail", "u", "p")
	e.addRecord(a, "https://shop.example", "shop", "u", "p")
	e.addRecord(a, "https://shop.example", "shop2", "u", "p")
	r.poll()
	if k := e.state(a).receiver(r.rcv).Known; len(k) != 0 {
		t.Fatalf("the receiver already knows %v", k)
	}

	for _, tc := range []struct {
		name   string
		in     LoginIn
		direct bool
	}{
		{"alias", LoginIn{Alias: "bank"}, true},
		{"recent", LoginIn{Alias: aliasRecent}, true},
		{"one exact site", LoginIn{Site: "https://mail.example/login"}, true},
		{"unknown alias", LoginIn{Alias: "nothing"}, false},
		{"unknown site", LoginIn{Site: "https://nowhere.example"}, false},
		{"two records on the site", LoginIn{Site: "https://shop.example"}, false},
	} {
		in := tc.in
		in.Receiver, in.Target = "mac", target
		id, _ := e.login(a, in)
		r.answer(r.poll())
		state := e.state(a).request(id).State
		want := stPicking
		if tc.direct {
			want = stKeying
		}
		if state != want {
			t.Errorf("%s: state %s, want %s", tc.name, state, want)
		}
		// The assistant's view is the same either way.
		if w := e.wait(a, id); w["status"] != statusWaiting {
			t.Errorf("%s: %v", tc.name, w)
		}
		if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
			e.svc.end(st, st.request(id), statusDenied, "", now.Unix())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		r.poll()
	}
	// known feeds only vault_aliases.
	res, err := e.svc.Aliases(e.ctx, a, "mac")
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Data.(map[string]any)["aliases"].([]string); len(got) != 0 {
		t.Fatalf("aliases %v", got)
	}
}

// fillAndReport drives a direct request to the receiver's report, which carries tab.
func fillAndReport(e *env, r *receiver, in LoginIn, outcome, tab string) (string, error) {
	e.t.Helper()
	return fillAndReportDetail(e, r, in, outcome, "", tab)
}

// fillAndReportDetail is fillAndReport with the report's detail.
func fillAndReportDetail(e *env, r *receiver, in LoginIn, outcome, detail, tab string) (string, error) {
	e.t.Helper()
	a := e.alice
	in.Receiver, in.Target = "mac", target
	e.clock.add(confirmWindow + time.Second) // a fresh budget of confirmations and of the receiver's calls
	r.poll()
	id, _ := e.login(a, in)
	it := confirmed(e, r, id)
	if err := e.svc.Result(e.ctx, a, e.phone.approve(it, e.clock.now())); err != nil {
		e.t.Fatal(err)
	}
	r.poll() // the envelope
	_, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: id, Outcome: outcome, Detail: detail, Tab: tab})
	return id, err
}

// TestHandOverTab (D4): a done or needs_code report may name the tab the session continues in; vault_wait passes it on
// with its own sentence. Anything else drops it, a malformed one is refused.
func TestHandOverTab(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice

	id, err := fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeDone, "bid_42")
	if err != nil {
		t.Fatal(err)
	}
	w := e.wait(a, id)
	want := "The password was sent and the site no longer asks for it, in a new tab of yours: bid_42. Your login tab " +
		"was closed; continue in the new one. Check the page: some sites (banks) still wait for a confirmation in " +
		"their app. Log out of the site when you are done."
	if w["status"] != statusDone || w["tab"] != "bid_42" || w["message"] != want || w["alias"] != "example.com" {
		t.Fatalf("done: %+v", w)
	}

	id, err = fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeNeedsCode, "bid_43")
	if err != nil {
		t.Fatal(err)
	}
	w = e.wait(a, id)
	want = "The site asks for a one-time code, in your tab bid_43 (your login tab was closed). Ask the owner for the " +
		"code and type it there. Log out of the site when you are done."
	if w["status"] != statusNeedsCode || w["tab"] != "bid_43" || w["message"] != want {
		t.Fatalf("needs_code: %+v", w)
	}

	// Without a tab: the sentences for a report without one, and no "tab" key.
	id, err = fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeDone, "")
	if err != nil {
		t.Fatal(err)
	}
	w = e.wait(a, id)
	if _, has := w["tab"]; has || w["message"] != waitText[statusDone] {
		t.Fatalf("done without a tab: %+v", w)
	}

	// A tab with any other outcome is dropped; the report still counts.
	id, err = fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeRejected, "bid_44")
	if err != nil {
		t.Fatal(err)
	}
	w = e.wait(a, id)
	if _, has := w["tab"]; has || w["status"] != statusRejected || e.state(a).request(id).Tab != "" {
		t.Fatalf("rejected: %+v", w)
	}

	// A malformed tab is refused as invalid and the request stays open.
	for _, bad := range []string{"has space", strings.Repeat("a", 97), "a/b", "tab\n1", "ü"} {
		id, err = fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeDone, bad)
		if apiCode(err) != "invalid" {
			t.Fatalf("tab %q: %v", bad, err)
		}
		if !e.state(a).request(id).open() {
			t.Fatalf("a refused report ended the request (%q)", bad)
		}
		if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
			e.svc.end(st, st.request(id), statusDenied, "", now.Unix())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestThreeOutcomes (v1.1.1): not_accepted, login_rejected and login_sent are known outcomes with a status, a sentence
// and a screen word of their own. login_sent keeps the tab like needs_code; the other two drop it. None of them marks
// the record as used or known: only a sent password does (done, needs_code).
func TestThreeOutcomes(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	known := len(e.state(a).receiver(mac.rcv).Known)

	notAccepted := "The site's form did not take the login, so nothing was sent. Nothing more was tried. Tell the owner."
	loginRejected := "The login was sent, but the site did not go on to the password step. The password was not sent. " +
		"Nothing more was tried. Tell the owner."
	sentTab := "The login was sent and the site moved on without asking for a password, in your tab bid_50 (your login " +
		"tab was closed). It may wait for an e-mail link or a confirmation in an app: check the tab and ask the owner. " +
		"Log out of the site when you are done."
	sentNoTab := "The login was sent and the site moved on without asking for a password, but the receiver could not " +
		"hand you that page safely and closed it. Open the site in your tab again: it may wait for an e-mail link or a " +
		"confirmation in an app. Ask the owner. Log out of the site when you are done."

	for _, tc := range []struct {
		name    string
		outcome string
		tab     string
		status  string
		message string
		wantTab string
	}{
		{"not_accepted", wire.OutcomeNotAccepted, "", statusNotAccepted, notAccepted, ""},
		{"not_accepted drops a tab", wire.OutcomeNotAccepted, "bid_50", statusNotAccepted, notAccepted, ""},
		{"login_rejected", wire.OutcomeLoginRejected, "", statusLoginRejected, loginRejected, ""},
		{"login_rejected drops a tab", wire.OutcomeLoginRejected, "bid_50", statusLoginRejected, loginRejected, ""},
		{"login_sent with a tab", wire.OutcomeLoginSent, "bid_50", statusLoginSent, sentTab, "bid_50"},
		{"login_sent without a tab", wire.OutcomeLoginSent, "", statusLoginSent, sentNoTab, ""},
		{"rejected", wire.OutcomeRejected, "", statusRejected, "The password was sent, but the site still asks for " +
			"it. Nothing more was tried, so retries cannot lock the account. Tell the owner.", ""},
	} {
		id, err := fillAndReport(e, mac, LoginIn{Alias: "example.com"}, tc.outcome, tc.tab)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		w := e.wait(a, id)
		if w["status"] != tc.status || w["message"] != tc.message || w["tab"] != tc.wantTab {
			t.Fatalf("%s: %+v", tc.name, w)
		}
		if _, has := w["tab"]; has != (tc.wantTab != "") {
			t.Fatalf("%s: tab key presence %+v", tc.name, w)
		}
		if _, has := w["alias"]; has {
			t.Fatalf("%s: an alias on a request that is not done: %+v", tc.name, w)
		}
		st := e.state(a)
		if r := st.request(id); r.State != tc.status || r.open() || r.Tab != tc.wantTab {
			t.Fatalf("%s: request %+v", tc.name, r)
		}
		if st.record(st.request(id).Record).Used != 0 || len(st.receiver(mac.rcv).Known) != known {
			t.Fatalf("%s: the record counts as used or known", tc.name)
		}
	}

	// An old outcome is unchanged: needs_code without a tab says what it said.
	id, err := fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeNeedsCode, "")
	if err != nil {
		t.Fatal(err)
	}
	if w := e.wait(a, id); w["status"] != statusNeedsCode || w["message"] != waitText[statusNeedsCode] {
		t.Fatalf("needs_code: %+v", w)
	}

	// A malformed tab on login_sent is refused like on done.
	id, err = fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeLoginSent, "has space")
	if apiCode(err) != "invalid" || !e.state(a).request(id).open() {
		t.Fatalf("login_sent with a bad tab: %v", err)
	}
}

// TestLoginDetailTexts (SR-D I1): two login details whose meaning differs from their status's sentence get their own:
// login_rejected/login_step (the site's login step again, also after the password step: the fill did reach that
// step) and not_accepted/no_effect (nothing answered the send: the receiver cannot know nothing was sent). Every
// other detail keeps the status's sentence.
func TestLoginDetailTexts(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	for _, tc := range []struct{ outcome, detail, status, message string }{
		{wire.OutcomeLoginRejected, "login_step", statusLoginRejected, waitLoginDetail["login_rejected/login_step"]},
		{wire.OutcomeLoginRejected, "login_stays", statusLoginRejected, waitText[statusLoginRejected]},
		{wire.OutcomeNotAccepted, "no_effect", statusNotAccepted, waitLoginDetail["not_accepted/no_effect"]},
		{wire.OutcomeNotAccepted, "value_reset", statusNotAccepted, waitText[statusNotAccepted]},
		// EF7 (bench F34): a challenge that came up after the send beside the form: it may not have taken the password,
		// and no "do not log in again".
		{wire.OutcomeCaptcha, "password_form", statusCaptcha, waitLoginDetail["captcha/password_form"]},
	} {
		id, err := fillAndReportDetail(e, mac, LoginIn{Alias: "example.com"}, tc.outcome, tc.detail, "")
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.outcome, tc.detail, err)
		}
		if w := e.wait(a, id); w["status"] != tc.status || w["message"] != tc.message || tc.message == "" {
			t.Fatalf("%s/%s: %+v", tc.outcome, tc.detail, w)
		}
	}
	// With a handed-over tab.
	id, err := fillAndReportDetail(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeCaptcha, "password_form", "bid_70")
	if err != nil {
		t.Fatal(err)
	}
	if w := e.wait(a, id); w["message"] != fmt.Sprintf(waitTabDetail["captcha/password_form"], "bid_70") ||
		w["tab"] != "bid_70" {
		t.Fatalf("captcha/password_form with a tab: %+v", w)
	}
}

// TestCaptcha (v1.4): a login that ends with a challenge waiting for a person is captcha, with a sentence and a screen
// word of its own. It keeps the tab like login_sent and, as nothing tells that the site took the password, it marks
// the record neither used nor known.
func TestCaptcha(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	known := len(e.state(a).receiver(mac.rcv).Known)

	withTab := "The site shows a 'verify you are human' check and waits for a person, in your tab bid_70 (your login " +
		"tab was closed). Nothing more was tried. Ask the owner to solve the check in that tab. Do not log in again. " +
		"Log out of the site when you are done."
	noTab := "The site showed a 'verify you are human' check that waits for a person, but the receiver could not hand " +
		"you that page safely and closed it. Nothing more was tried. Ask the owner to open the site in your tab and " +
		"finish the login there. Do not log in again. Log out of the site when you are done."
	for _, tc := range []struct {
		name, tab, detail, message string
	}{
		{"after the password step, with a tab", "bid_70", "password_step", withTab},
		{"after the login step, with a tab", "bid_70", "login_step", withTab},
		{"without a tab", "", "password_step", noTab},
	} {
		id, err := fillAndReportDetail(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeCaptcha, tc.detail, tc.tab)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		w := e.wait(a, id)
		if w["status"] != statusCaptcha || w["message"] != tc.message || w["tab"] != tc.tab {
			t.Fatalf("%s: %+v", tc.name, w)
		}
		if _, has := w["tab"]; has != (tc.tab != "") {
			t.Fatalf("%s: tab key presence %+v", tc.name, w)
		}
		if _, has := w["alias"]; has {
			t.Fatalf("%s: an alias on a request that is not done: %+v", tc.name, w)
		}
		st := e.state(a)
		if r := st.request(id); r.State != statusCaptcha || r.open() || r.Tab != tc.tab {
			t.Fatalf("%s: request %+v", tc.name, r)
		}
		if st.record(st.request(id).Record).Used != 0 || len(st.receiver(mac.rcv).Known) != known {
			t.Fatalf("%s: the record counts as used or known", tc.name)
		}
	}

	// A malformed tab on captcha is refused like on done.
	id, err := fillAndReport(e, mac, LoginIn{Alias: "example.com"}, wire.OutcomeCaptcha, "has space")
	if apiCode(err) != "invalid" || !e.state(a).request(id).open() {
		t.Fatalf("captcha with a bad tab: %v", err)
	}
}

// TestNewStatusesOnTheScreen: the recent requests name the newer outcomes in the person's language.
func TestNewStatusesOnTheScreen(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	for _, lang := range Languages {
		for _, tc := range []struct{ outcome, key string }{
			{wire.OutcomeNotAccepted, "status.not_accepted"},
			{wire.OutcomeLoginRejected, "status.login_rejected"},
			{wire.OutcomeLoginSent, "status.login_sent"},
			{wire.OutcomeCaptcha, "status.captcha"},
		} {
			id, err := fillAndReport(e, mac, LoginIn{Alias: "example.com"}, tc.outcome, "")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := e.svc.Tab(WithLanguage(context.Background(), lang), a)
			if err != nil {
				t.Fatal(err)
			}
			var sub string
			for _, sec := range doc.Sections {
				for _, r := range sec.Rows {
					if r.ID == id {
						sub = r.Subtitle
					}
				}
			}
			if want := tr(lang, tc.key); sub == "" || !strings.HasPrefix(sub, want+" · ") {
				t.Fatalf("%s %s: subtitle %q, want %q", lang, tc.outcome, sub, want)
			}
		}
	}
}

// TestLoginOnlyDone (SR4 L3): a v1.1.0 vaultd reports a round that sent the login only as done with detail
// login_only. The module ships first, so it takes that as login_sent: the tab is kept, the agent hears the login_sent
// sentence (no password was sent), and the record does not count as used or known. Any other done stays done.
func TestLoginOnlyDone(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	known := len(e.state(a).receiver(mac.rcv).Known)
	report := func(detail, tab string) string {
		t.Helper()
		in := LoginIn{Alias: "example.com", Receiver: "mac", Target: target}
		e.clock.add(confirmWindow + time.Second)
		mac.poll()
		id, _ := e.login(a, in)
		it := confirmed(e, mac, id)
		if err := e.svc.Result(e.ctx, a, e.phone.approve(it, e.clock.now())); err != nil {
			t.Fatal(err)
		}
		mac.poll() // the envelope
		if _, err := mac.call(wire.OpReport, wire.Report{Common: mac.common(), Req: id, Outcome: wire.OutcomeDone,
			Detail: detail, Tab: tab}); err != nil {
			t.Fatal(err)
		}
		return id
	}

	sentTab := "The login was sent and the site moved on without asking for a password, in your tab bid_60 (your login " +
		"tab was closed). It may wait for an e-mail link or a confirmation in an app: check the tab and ask the owner. " +
		"Log out of the site when you are done."
	id := report(detailLoginOnly, "bid_60")
	w := e.wait(a, id)
	if w["status"] != statusLoginSent || w["tab"] != "bid_60" || w["message"] != sentTab {
		t.Fatalf("done/login_only: %+v", w)
	}
	st := e.state(a)
	if r := st.request(id); r.State != statusLoginSent || r.Tab != "bid_60" || r.open() {
		t.Fatalf("request %+v", r)
	}
	if st.record(st.request(id).Record).Used != 0 || len(st.receiver(mac.rcv).Known) != known {
		t.Fatal("a login-only round marked the record used or known")
	}

	id = report(detailLoginOnly, "")
	if w := e.wait(a, id); w["status"] != statusLoginSent || w["tab"] != "" {
		t.Fatalf("done/login_only without a tab: %+v", w)
	}

	for _, detail := range []string{"", "left_origin"} {
		id = report(detail, "bid_61")
		if w := e.wait(a, id); w["status"] != statusDone || w["tab"] != "bid_61" {
			t.Fatalf("done/%q: %+v", detail, w)
		}
	}
	if st := e.state(a); st.record(st.request(id).Record).Used == 0 {
		t.Fatal("a done did not mark the record used")
	}
}

// TestFillTimeout (SR4 L3): the module waits 75 s for a report after the envelope is taken, so vaultd's 45 s fill, its
// 5 s finish and a 15 s report attempt fit; a report at 70 s still counts.
func TestFillTimeout(t *testing.T) {
	if fillTimeout != 75*time.Second {
		t.Fatalf("fillTimeout %v", fillTimeout)
	}
	e, mac, _ := setup(t)
	a := e.alice
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	it := confirmed(e, mac, id)
	if err := e.svc.Result(e.ctx, a, e.phone.approve(it, e.clock.now())); err != nil {
		t.Fatal(err)
	}
	mac.poll() // the envelope
	e.clock.add(70 * time.Second)
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if !e.state(a).request(id).open() {
		t.Fatal("the request ended before 75 s")
	}
	mac.report(id, wire.OutcomeDone)
	if w := e.wait(a, id); w["status"] != statusDone {
		t.Fatalf("a report at 70 s: %+v", w)
	}
}
