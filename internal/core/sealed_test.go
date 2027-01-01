package core

// Sealed receivers (PROTOCOL §8.10): a receiver on a server whose identity key, capability, pinned phone and instance
// id are sealed at rest, such as the browser module's main process. It pairs like any receiver, gets no re-pair ticket,
// is refused repair, shows as a server, and calls with one instance id for good.

import (
	"crypto/ecdh"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/wire"
)

// browserTarget is a target of the browser module's receiver: browser:<session>/<tab>.
const browserTarget = "browser:ses_1/tab_1"

// sealedReceiver pairs a receiver as the browser module does: the name browser, mode sealed, the one backend browser.
func (e *env) sealedReceiver(c Caller) *receiver {
	e.t.Helper()
	r := e.newReceiver()
	r.backends = []string{wire.BackendBrowser}
	r.pair(c, "browser", wire.ModeSealed)
	return r
}

// restarted is the receiver's sealed state loaded by a new process: the same identity key, capability and instance
// id, and no short-lived key (those live in memory).
func (r *receiver) restarted() *receiver {
	next := *r
	next.keys = map[string]*ecdh.PrivateKey{}
	return &next
}

// TestSealedPairing: pair_start takes mode sealed; the trust confirmation is the usual one; the pairing hands out no
// ticket and vault keeps none; the row and the page draw a server, with the usual states.
func TestSealedPairing(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.backends = []string{wire.BackendBrowser}
	code := r.start("browser", wire.ModeSealed)
	p, err := e.store.GetPairing(e.ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := e.svc.openPending(p); err != nil || info.Mode != wire.ModeSealed {
		t.Fatalf("pending %+v %v", info, err)
	}
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	item := e.trustItem(a, code)
	if item.Title != "Connect browser?" || !slices.Equal(item.Lines, []string{"For: Browser"}) || item.Trust == nil ||
		item.Trust.Identity != r.pub() {
		t.Fatalf("trust confirmation %+v", item)
	}
	if err := e.svc.Result(e.ctx, a, e.phone.decide(item, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	ans, err := r.waitPair(0)
	if err != nil || ans.Status != wire.PairPaired || ans.Ticket != "" || ans.Cap == "" || ans.Device == "" {
		t.Fatalf("pair_wait: %+v %v", ans, err)
	}
	r.rcv, r.cap = ans.Rcv, ans.Cap
	rc := e.state(a).receiver(r.rcv)
	if rc.Mode != wire.ModeSealed || rc.Ticket != "" || rc.Pair == nil || rc.Pair.Ticket != "" || !rc.Trusted ||
		!slices.Equal(rc.Backends, []string{wire.BackendBrowser}) {
		t.Fatalf("receiver %+v", rc)
	}
	r.poll()

	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	row := rowsOf(&doc, secReceivers)[0]
	if row.ID != r.rcv || row.Lead == nil || row.Lead.Symbol != "server" || row.Badge == nil ||
		row.Badge.Text != tr("en", "tab.online") {
		t.Fatalf("row %+v", row)
	}
	page, err := e.svc.TabPage(e.ctx, a, secReceivers, r.rcv)
	if err != nil {
		t.Fatal(err)
	}
	if page.Lead == nil || page.Lead.Symbol != "server" || page.Badge == nil || page.Badge.Text != tr("en", "tab.online") ||
		!strings.Contains(mustJSON(page.Blocks), `"value":"Browser"`) {
		t.Fatalf("page %s", mustJSON(page))
	}
	// Offline once its polls stop, as every receiver.
	e.clock.add(onlineGrace + time.Second)
	doc, err = e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if row := rowsOf(&doc, secReceivers)[0]; row.Lead.Symbol != "server" || row.Badge.Text != tr("en", "tab.offline") {
		t.Fatalf("offline row %+v", row)
	}
}

// TestSealedNoRepair: a sealed receiver has no ticket, so whatever a repair call brings is denied, and nothing is
// asked, written or revoked: no re-pair door, and no denial of one that could revoke it.
func TestSealedNoRepair(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.sealedReceiver(a)
	r.poll()
	confirms := len(e.state(a).Confirms)
	newKey := e.newReceiver()
	for name, ticket := range map[string]string{"a made-up ticket": newSecret(), "its capability": r.cap} {
		if _, err := newKey.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: ticket, Name: "browser",
			Pub: newKey.pub(), Wait: 0, TS: e.clock.now().Unix(), N: wire.Nonce()}); apiCode(err) != wire.ErrDenied {
			t.Fatalf("repair with %s: %v", name, err)
		}
	}
	st := e.state(a)
	if rc := st.receiver(r.rcv); rc.Revoked != 0 || rc.Repair != nil || len(st.Confirms) != confirms {
		t.Fatalf("after the refused repairs: %+v, %d confirmations", rc, len(st.Confirms))
	}
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:rp") {
			t.Fatalf("a re-pair item %s", it.ID)
		}
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if r := rowsOf(&doc, secReceivers)[0]; r.Lead.Tone == contract.ToneWarning {
		t.Fatal("a re-pair waits on the screen")
	}
	r.poll() // it goes on as before
}

// TestSealedRestart: restarts and swaps of the module load the sealed state, so every process calls with the same
// instance id, also while the old one still calls for a moment, also across vault's own restart: rule 5 sees one
// instance. A login whose rounds two processes answer in turn ends done, and vault_wait's sentence for a report
// without a tab names no tab of the receiver's own.
func TestSealedRestart(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.sealedReceiver(a)
	r.poll()
	for _, gap := range []time.Duration{time.Second, 5 * time.Minute, instWindow + time.Minute} {
		e.clock.add(gap)
		next := r.restarted()
		next.poll()
		r.poll() // the old process, during a swap
		next.poll()
		r = next
	}
	// vault restarts too: what it remembers of instances is in memory.
	svc, err := New(Config{Store: e.store, KEK: e.svc.kek, Hub: hub, Now: e.clock.now, Log: e.svc.log})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	r.poll()
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 {
		t.Fatalf("restarts revoked the receiver (%s)", rc.Why)
	}

	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	r.poll()
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "browser", Target: browserTarget})
	r.answer(r.poll()) // the probe
	next := r.restarted()
	next.answer(next.poll()) // the new process publishes the round's key
	// The confirmation names the receiver by its label, without the person's name: it goes to that person.
	if item := e.item(confirmID(id)); len(item.Lines) < 2 || item.Lines[1] != "Through: Browser" ||
		item.Bundle.Receiver.Name != "browser" {
		t.Fatalf("confirmation lines %q", item.Lines)
	}
	if err := e.svc.Result(e.ctx, a, e.phone.approve(e.item(confirmID(id)), e.clock.now())); err != nil {
		t.Fatal(err)
	}
	if ev := next.poll(); len(ev) != 1 || ev[0].Type != wire.EventEnvelope {
		t.Fatalf("events %+v", ev)
	}
	next.report(id, wire.OutcomeDone)
	w := e.wait(a, id)
	want := "Logged in: the receiver filled and sent the form in the browser. Check the page. Log out of the site " +
		"when you are done."
	if _, has := w["tab"]; has || w["status"] != statusDone || w["message"] != want || w["alias"] != "example.com" {
		t.Fatalf("done without a tab: %+v", w)
	}
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 || !slices.Contains(rc.Known, e.state(a).Records[0].ID) {
		t.Fatalf("receiver %+v", rc)
	}
}

// TestSealedTwoInstancesTrip: a sealed receiver's instance id never changes, so another id calling in turns with it is
// a second copy, as for any receiver: rule 5 revokes.
func TestSealedTwoInstancesTrip(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.sealedReceiver(a)
	r.poll()
	other := r.restarted()
	other.inst = randomB64(16) // its keys and capability, an instance id of its own
	other.poll()
	if _, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the first instance came back: %v", err)
	}
	if rc := e.state(a).receiver(r.rcv); rc.Revoked == 0 || rc.Why != whyTripwire || !e.hasTripAlert(r.rcv) {
		t.Fatal("two instance ids calling in turns did not trip the wire")
	}
}

// TestSealedCopyOfTheState pins the accepted limit (THREATS 4.17): a copy of the sealed state, made with the module's
// KEK, carries the instance id, so rule 5 cannot tell it from the receiver itself. Rule 1 still trips once both
// answer one key_needed with keys of their own.
func TestSealedCopyOfTheState(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.sealedReceiver(a)
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	r.poll()
	cp := r.restarted()
	for range 3 {
		cp.poll()
		r.poll()
	}
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 {
		t.Fatalf("revoked (%s): rule 5 is not expected to tell a copy with the same instance id", rc.Why)
	}
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "browser", Target: browserTarget})
	ev, evCopy := r.poll(), cp.poll()
	if len(ev) != 1 || len(evCopy) != 1 || evCopy[0].Type != wire.EventKeyNeeded {
		t.Fatalf("events %+v %+v", ev, evCopy)
	}
	r.answer(ev)
	if err := cp.publish(id, evCopy[0].Round, evCopy[0].NotAfter); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a second key for the round: %v", err)
	}
	st := e.state(a)
	if rc := st.receiver(r.rcv); rc.Why != whyTripwire || !e.hasTripAlert(r.rcv) ||
		st.request(id).Fail != failReceiverRevoked {
		t.Fatal("two keys for one round did not trip the wire")
	}
}

// TestReceiverModes: what the mode changes, side by side, keychain and memory as before. Only memory mode gets a
// re-pair ticket and re-pairs; keychain and sealed are refused. Memory and sealed receivers are servers on the screen,
// keychain ones laptops. Nothing else is a mode.
func TestReceiverModes(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		ticket bool
		icon   string
	}{
		{wire.ModeKeychain, false, "laptop"},
		{wire.ModeMemory, true, "server"},
		{wire.ModeSealed, false, "server"},
	} {
		e := newEnv(t)
		a := e.alice
		r := e.newReceiver()
		r.pair(a, "rcv", tc.mode) // the harness checks the ticket of the pair_wait answer too
		r.poll()
		rc := e.state(a).receiver(r.rcv)
		if rc.Mode != tc.mode || (rc.Ticket != "") != tc.ticket || (r.ticket != "") != tc.ticket {
			t.Fatalf("%s: receiver %+v", tc.mode, rc)
		}
		doc, err := e.svc.Tab(e.ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		if got := rowsOf(&doc, secReceivers)[0].Lead.Symbol; got != tc.icon {
			t.Fatalf("%s: icon %s, want %s", tc.mode, got, tc.icon)
		}
		ticket := r.ticket
		if ticket == "" {
			ticket = newSecret()
		}
		newKey := e.newReceiver()
		res, err := newKey.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: ticket, Name: "rcv", Pub: newKey.pub(),
			TS: e.clock.now().Unix(), N: wire.Nonce()})
		switch {
		case tc.ticket && (err != nil || res.(wire.RepairAnswer).Status != wire.RepairPending):
			t.Fatalf("%s: repair %+v %v", tc.mode, res, err)
		case !tc.ticket && apiCode(err) != wire.ErrDenied:
			t.Fatalf("%s: repair %v", tc.mode, err)
		}
	}

	e := newEnv(t)
	r := e.newReceiver()
	for _, mode := range []string{"", "Sealed", "disk", "sealed "} {
		if _, err := r.call(wire.OpPairStart, wire.PairStart{Pub: r.pub(), Name: "browser",
			Backends: []string{wire.BackendBrowser}, Mode: mode, TS: e.clock.now().Unix(),
			N: wire.Nonce()}); apiCode(err) != wire.ErrInvalid {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
}

// reportOn drives a direct login by the alias example.com through receiver r, named name, on tgt, up to r's report.
func reportOn(e *env, r *receiver, name, tgt, outcome, tab string) (string, error) {
	e.t.Helper()
	e.clock.add(confirmWindow + time.Second) // a fresh budget of confirmations and of the receiver's calls
	r.poll()
	id, _ := e.login(e.alice, LoginIn{Alias: "example.com", Receiver: name, Target: tgt})
	if err := e.svc.Result(e.ctx, e.alice, e.phone.approve(confirmed(e, r, id), e.clock.now())); err != nil {
		e.t.Fatal(err)
	}
	r.poll() // the envelope
	_, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: id, Outcome: outcome, Tab: tab})
	return id, err
}

// TestBrowserWaitSentences: needs_code and login_sent without a tab tell the assistant that the page stays open in
// the owner's browser session when the request's target is the browser module's, and keep the Paseo wording for a
// Paseo target, also on one receiver that declares both backends. done without a tab reads the same for both, and a
// report with a tab keeps the hand-over sentences.
func TestBrowserWaitSentences(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	browser := e.sealedReceiver(a)
	both := e.newReceiver()
	both.backends = []string{wire.BackendPaseo, wire.BackendBrowser}
	both.pair(a, "both", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "example.com", "u", "p")

	needsCode := "The form was sent and the site now asks for a one-time code. The page stays open in the owner's " +
		"browser session: continue in that tab. Ask the owner for the code and type it there, or call browser_handoff " +
		"so the owner types it themselves. Do not open the site again. Log out of the site when you are done."
	loginSent := "The login was sent and the site moved on without asking for a password. The page stays open in the " +
		"owner's browser session: continue in that tab. It may wait for an e-mail link or a confirmation in an app: " +
		"check the page and ask the owner, or call browser_handoff so the owner finishes it themselves. Do not open " +
		"the site again. Log out of the site when you are done."
	captcha := "The site shows a 'verify you are human' check and waits for a person. Nothing more was tried. The page " +
		"stays open in the owner's browser session: call browser_handoff so the owner solves it there. Do not log in " +
		"again. Log out of the site when you are done."
	for _, tc := range []struct {
		name     string
		r        *receiver
		rcv, tgt string
		outcome  string
		tab      string
		want     string
	}{
		{"browser needs_code", browser, "browser", browserTarget, wire.OutcomeNeedsCode, "", needsCode},
		{"browser login_sent", browser, "browser", browserTarget, wire.OutcomeLoginSent, "", loginSent},
		{"browser captcha", browser, "browser", browserTarget, wire.OutcomeCaptcha, "", captcha},
		{"browser done", browser, "browser", browserTarget, wire.OutcomeDone, "", waitText[statusDone]},
		{"browser needs_code with a tab", browser, "browser", browserTarget, wire.OutcomeNeedsCode, "tab_9",
			"The site asks for a one-time code, in your tab tab_9 (your login tab was closed). Ask the owner for the " +
				"code and type it there. Log out of the site when you are done."},
		{"both, a browser target", both, "both", "browser:ses_2/tab_2", wire.OutcomeNeedsCode, "", needsCode},
		{"both, a Paseo target: needs_code", both, "both", target, wire.OutcomeNeedsCode, "", waitText[statusNeedsCode]},
		{"both, a Paseo target: login_sent", both, "both", target, wire.OutcomeLoginSent, "", waitText[statusLoginSent]},
		{"both, a Paseo target: captcha", both, "both", target, wire.OutcomeCaptcha, "", waitText[statusCaptcha]},
	} {
		id, err := reportOn(e, tc.r, tc.rcv, tc.tgt, tc.outcome, tc.tab)
		if err != nil {
			t.Fatalf("%s: report: %v", tc.name, err)
		}
		w := e.wait(a, id)
		if _, has := w["tab"]; w["status"] != tc.outcome || w["message"] != tc.want || has != (tc.tab != "") {
			t.Errorf("%s: %+v", tc.name, w)
		}
	}
	// The Paseo sentences are today's: the receiver closed its tab, the agent opens the site again.
	for _, s := range []string{waitText[statusNeedsCode], waitText[statusLoginSent]} {
		if !strings.Contains(s, "could not hand you that page safely and closed it") ||
			!strings.Contains(s, "Open the site in your tab again") {
			t.Errorf("a Paseo sentence changed: %q", s)
		}
	}
}

// TestTextsNameBothPaths: the assistant's texts that told only Paseo's way to a target name the browser module's too.
func TestTextsNameBothPaths(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	res, err := e.svc.Aliases(e.ctx, a, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Text, "Vault plugin of Paseo") || !strings.Contains(res.Text, "Browser tab") {
		t.Fatalf("no receivers: %q", res.Text)
	}
	mac := e.newReceiver()
	mac.pair(a, "mac", wire.ModeKeychain)
	mac.poll()
	_, err = e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "mac", Target: browserTarget})
	if toolCode(err) != errTargetInvalid || !strings.Contains(err.Error(), "vault_target") ||
		!strings.Contains(err.Error(), "browser_login") {
		t.Fatalf("target_invalid: %v", err)
	}
	if s := waitText[statusTargetGone]; !strings.Contains(s, "vault_target") || !strings.Contains(s, "browser_login") {
		t.Fatalf("target_gone: %q", s)
	}
}

// TestBrowserOffline: vault_login on a browser target of a receiver that fills browser targets, while it does not
// poll, says that its browser session is starting or not running and how to go on; any other offline receiver keeps
// today's sentence. The error code stays receiver_offline.
func TestBrowserOffline(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.sealedReceiver(a) // paired, never polled: offline
	both := e.newReceiver()
	both.backends = []string{wire.BackendPaseo, wire.BackendBrowser}
	both.pair(a, "both", wire.ModeKeychain)
	e.newReceiver().pair(a, "mac", wire.ModeKeychain)
	browser := func(name string) string {
		return "Receiver “" + name + "” is starting, or its browser session is not running. Start the browser " +
			"session (browser_start) or try again in a few seconds."
	}
	paseo := func(name string) string {
		return "Receiver “" + name + "” is offline. Ask the owner to start it, then try again."
	}
	for _, tc := range []struct{ rcv, tgt, want string }{
		{"browser", browserTarget, browser("browser")},
		{"both", browserTarget, browser("both")},
		{"both", target, paseo("both")},
		{"mac", target, paseo("mac")},
		{"mac", browserTarget, paseo("mac")}, // not a receiver of browser targets
	} {
		_, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: tc.rcv, Target: tc.tgt})
		if toolCode(err) != errReceiverOffline || err.Error() != tc.want {
			t.Errorf("%s on %s: %v", tc.rcv, tc.tgt, err)
		}
	}
}

// TestBrowserReceiverStopped: a request on a browser target whose receiver stopped answering (no key within the
// probe's 10 s) tells the assistant to check the browser session and repeat the login; a Paseo target keeps today's
// sentence.
func TestBrowserReceiverStopped(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	browser := e.sealedReceiver(a)
	both := e.newReceiver()
	both.backends = []string{wire.BackendPaseo, wire.BackendBrowser}
	both.pair(a, "both", wire.ModeKeychain)
	stopped := "The browser's receiver stopped answering, so nothing was filled. Check browser_status: if the " +
		"browser session ended, start it again (browser_start) and repeat the login (browser_login, then vault_login)."
	for _, tc := range []struct {
		r        *receiver
		rcv, tgt string
		want     string
	}{
		{browser, "browser", browserTarget, stopped},
		{both, "both", "browser:ses_2/tab_2", stopped},
		{both, "both", target, "The receiver did not answer, so nothing was filled. Ask the owner to check that it is " +
			"running."},
	} {
		tc.r.poll() // online when the login comes
		id, _ := e.login(a, LoginIn{Site: "https://example.com", Receiver: tc.rcv, Target: tc.tgt})
		e.clock.add(probeTimeout + time.Second) // no key comes
		if w := e.wait(a, id); w["status"] != statusReceiverOffline || w["message"] != tc.want {
			t.Errorf("%s on %s: %+v", tc.rcv, tc.tgt, w)
		}
	}
}

// TestRogueBrowserConfirmation (SR3-module L5): a second receiver that pairs as the browser module's gets a name of
// its own (browser-2), and its login confirmation shows it: «Through: Browser · browser-2».
func TestRogueBrowserConfirmation(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.sealedReceiver(a).poll()
	rogue := e.sealedReceiver(a)
	rogue.poll()
	if rc := e.state(a).receiver(rogue.rcv); rc == nil || rc.Name != "browser-2" {
		t.Fatalf("rogue %+v", rc)
	}
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	rogue.poll()
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "browser-2", Target: browserTarget})
	rogue.answer(rogue.poll()) // the probe
	rogue.answer(rogue.poll()) // the round's key
	if item := e.item(confirmID(id)); len(item.Lines) < 2 || item.Lines[1] != "Through: Browser · browser-2" {
		t.Fatalf("confirmation lines %q", item.Lines)
	}
}
