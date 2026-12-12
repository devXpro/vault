package core

import (
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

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
	_, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: id, Outcome: outcome, Tab: tab})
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
	want := "Logged in, in a new tab of yours: bid_42. Your login tab was closed; continue in the new one " +
		"(browser_list_tabs shows it). Log out of the site when you are done."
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

	// Without a tab: the v1.0 texts and no "tab" key.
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

// TestUnansweredSameTime (SR3 L1): a login nobody answers ends expired for the assistant at the same moment, the
// request's creation plus pickTimeout, whether it went straight to a confirmation (the alias exists) or to a pick (it
// does not). Until then a direct one shows waiting and keeps its target busy; the person's screen shows it expired.
// The hub's expired result is held the same way; a denial is not.
func TestUnansweredSameTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alias string
		end   func(e *env, it contract.OutboxItem) // nil: no result, the confirmation's deadline passes
	}{
		{"direct, no result", "example.com", nil},
		{"direct, the hub's expired", "example.com", func(e *env, it contract.OutboxItem) {
			if err := e.svc.Result(e.ctx, e.alice, contract.NotifyResult{ID: it.ID, State: contract.ResultExpired}); err != nil {
				e.t.Fatal(err)
			}
		}},
		{"pick", "nothing", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, mac, _ := setup(t)
			a := e.alice
			mac.poll()
			created := e.clock.now()
			id, _ := e.login(a, LoginIn{Alias: tc.alias, Receiver: "mac", Target: target})
			e.clock.add(3 * time.Second) // the receiver's key comes a little later: the pick counts from the creation
			mac.answer(mac.poll())
			mac.answer(mac.poll())
			pick := tc.alias == "nothing"
			if got := e.state(a).request(id).State; got != map[bool]string{true: stPicking, false: stConfirming}[pick] {
				t.Fatalf("state %s", got)
			}
			if !pick {
				it := e.item(confirmID(id))
				if tc.end != nil {
					e.clock.add(confirmLife)
					tc.end(e, it)
				} else {
					e.clock.add(confirmLife + confirmSlack + time.Second)
				}
				if err := e.svc.Sweep(e.ctx); err != nil {
					t.Fatal(err)
				}
				r := e.state(a).request(id)
				if r.State != statusExpired || r.Held != created.Add(pickTimeout).Unix() {
					t.Fatalf("a direct login nobody answered: %s, held to %d", r.State, r.Held)
				}
				if doc, _ := e.store.Get(e.ctx, a.Acc, a.Sub); doc.Due != r.Held {
					t.Fatalf("the document is due at %d, want %d (the sweep wakes vault_wait then)", doc.Due, r.Held)
				}
				// The person's screen says expired.
				if raw := mustJSON(e.svc.document(e.state(a), e.clock.now(), "en")); !strings.Contains(raw, "xpired") {
					t.Fatalf("the screen does not show the expiry: %s", raw)
				}
			}
			e.clock.add(created.Add(pickTimeout - time.Second).Sub(e.clock.now()))
			if err := e.svc.Sweep(e.ctx); err != nil {
				t.Fatal(err)
			}
			if w := e.wait(a, id); w["status"] != statusWaiting {
				t.Fatalf("a second before the pick's time: %v", w)
			}
			mac.poll()
			if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: tc.alias, Receiver: "mac", Target: target}); toolCode(err) != errBusy {
				t.Fatalf("the target while the request shows waiting: %v", err)
			}
			e.clock.add(time.Second)
			if w := e.wait(a, id); w["status"] != statusExpired {
				t.Fatalf("at the pick's time: %v", w)
			}
			if err := e.svc.Sweep(e.ctx); err != nil {
				t.Fatal(err)
			}
			if r := e.state(a).request(id); r.State != statusExpired || r.Held != 0 {
				t.Fatalf("after the sweep: %s, held to %d", r.State, r.Held)
			}
			mac.poll()
			if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: tc.alias, Receiver: "mac", Target: target}); err != nil {
				t.Fatalf("the target once the request ended: %v", err)
			}
		})
	}

	// A denial ends at once for the assistant.
	e, mac, _ := setup(t)
	mac.poll()
	id, _ := e.login(e.alice, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	it := confirmed(e, mac, id)
	if err := e.svc.Result(e.ctx, e.alice, e.phone.decide(it, contract.ResultDenied, contract.ReasonUntrusted, "",
		e.clock.now())); err != nil {
		t.Fatal(err)
	}
	if w := e.wait(e.alice, id); w["status"] != statusDenied {
		t.Fatalf("a denial: %v", w)
	}
}
