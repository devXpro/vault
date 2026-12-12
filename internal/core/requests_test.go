package core

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

// setup pairs receivers "mac" and "srv", adds example.com, makes mac know it and keeps both online.
func setup(t *testing.T) (*env, *receiver, *receiver) {
	e := newEnv(t)
	a := e.alice
	mac, srv := e.newReceiver(), e.newReceiver()
	mac.pair(a, "mac", wire.ModeKeychain)
	srv.pair(a, "srv", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	rec := e.state(a).Records[0].ID
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.receiver(mac.rcv).Known = []string{rec}
		st.Confirms = nil // the two pairings' trust confirmations: the tests count the budget from zero
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mac.poll()
	srv.poll()
	return e, mac, srv
}

// confirmed drives a direct request up to its confirmation.
func confirmed(e *env, r *receiver, id string) contract.OutboxItem {
	e.t.Helper()
	r.answer(r.poll())
	r.answer(r.poll())
	return e.item(confirmID(id))
}

func TestLoginShapeAndChecks(t *testing.T) {
	e, _, _ := setup(t)
	a := e.alice
	for name, in := range map[string]LoginIn{
		"both":       {Alias: "example.com", Site: "https://example.com", Receiver: "mac", Target: target},
		"neither":    {Receiver: "mac", Target: target},
		"bad alias":  {Alias: "Example.com", Receiver: "mac", Target: target},
		"bad site":   {Site: "ftp://example.com", Receiver: "mac", Target: target},
		"long site":  {Site: "https://example.com/" + strings.Repeat("a", maxSiteArg), Receiver: "mac", Target: target},
		"bad name":   {Alias: "example.com", Receiver: "Mac", Target: target},
		"bad target": {Alias: "example.com", Receiver: "mac", Target: "paseo"},
	} {
		if _, err := e.svc.Login(e.ctx, a, in); toolCode(err) != errInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "pc", Target: target}); toolCode(err) != errReceiverUnknown {
		t.Errorf("unknown receiver: %v", err)
	}
	if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "mac", Target: "browser:s/t"}); toolCode(err) != errTargetInvalid {
		t.Errorf("a backend the receiver does not run: %v", err)
	}
	// Another person of the family sees none of it.
	bella := Caller{Acc: a.Acc, Sub: "per_bella", Client: "chatgpt"}
	if _, err := e.svc.Login(e.ctx, bella, LoginIn{Alias: "example.com", Receiver: "mac", Target: target}); toolCode(err) != errReceiverUnknown {
		t.Errorf("another person used alice's receiver: %v", err)
	}
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	if _, err := e.svc.Wait(e.ctx, bella, id, nil); toolCode(err) != errRequestUnknown {
		t.Error("another person saw alice's request")
	}
	if _, err := e.svc.Wait(e.ctx, a, "lr_nope", nil); toolCode(err) != errRequestUnknown {
		t.Error("a malformed id")
	}
	bad := 56
	if _, err := e.svc.Wait(e.ctx, a, id, &bad); toolCode(err) != errInvalid {
		t.Error("wait 56")
	}
}

func TestLimits(t *testing.T) {
	e, _, _ := setup(t)
	a := e.alice
	e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: "paseo:ag/1"})
	if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/1"}); toolCode(err) != errBusy {
		t.Fatalf("one per target: %v", err)
	}
	e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: "paseo:ag/2"})
	if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "mac", Target: "paseo:ag/3"}); toolCode(err) != errBusy {
		t.Fatalf("two per receiver: %v", err)
	}
	e.login(a, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/3"})
	if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/4"}); toolCode(err) != errBusy {
		t.Fatalf("three per person: %v", err)
	}
	// 20 calls in 10 minutes: each one times out unanswered before the next.
	e2, _, srv := setup(t)
	for i := range maxLogins {
		if _, err := e2.svc.Login(e2.ctx, e2.alice, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/x"}); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		e2.clock.add(probeTimeout + time.Second)
		srv.poll()
	}
	if _, err := e2.svc.Login(e2.ctx, e2.alice, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/x"}); toolCode(err) != errRateLimited {
		t.Fatalf("call 21: %v", err)
	}
	e2.clock.add(limitWindow)
	srv.poll()
	if _, err := e2.svc.Login(e2.ctx, e2.alice, LoginIn{Alias: "example.com", Receiver: "srv", Target: "paseo:ag/x"}); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestTimeouts(t *testing.T) {
	cases := []struct {
		name   string
		steps  func(e *env, mac *receiver, id string)
		after  time.Duration
		status string
		fail   string
	}{
		{"probe unanswered", func(*env, *receiver, string) {}, probeTimeout, statusReceiverOffline, ""},
		{"no key after the probe", func(_ *env, mac *receiver, _ string) { mac.answer(mac.poll()) }, probeTimeout,
			statusReceiverOffline, ""},
		{"no answer from the hub", func(e *env, mac *receiver, id string) { confirmed(e, mac, id) },
			confirmLife + confirmSlack, statusExpired, ""},
		{"envelope not taken", func(e *env, mac *receiver, id string) {
			it := confirmed(e, mac, id)
			if err := e.svc.Result(e.ctx, e.alice, e.phone.approve(it, e.clock.now())); err != nil {
				e.t.Fatal(err)
			}
		}, envelopeLife, statusReceiverOffline, ""},
		{"no report", func(e *env, mac *receiver, id string) {
			it := confirmed(e, mac, id)
			if err := e.svc.Result(e.ctx, e.alice, e.phone.approve(it, e.clock.now())); err != nil {
				e.t.Fatal(err)
			}
			mac.poll()
		}, fillTimeout, statusFailed, failNoReport},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, mac, _ := setup(t)
			id, _ := e.login(e.alice, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
			c.steps(e, mac, id)
			e.clock.add(c.after - time.Second)
			if e.wait(e.alice, id)["status"] == c.status {
				t.Fatal("timed out early")
			}
			e.clock.add(2 * time.Second)
			if err := e.svc.Sweep(e.ctx); err != nil {
				t.Fatal(err)
			}
			r := e.state(e.alice).request(id)
			if r.State != c.status || r.Fail != c.fail || r.Envelope != "" {
				t.Fatalf("state %s/%s", r.State, r.Fail)
			}
			if _, ok := r.Keys["1"]; ok && c.status != statusFailed && !slices.Contains(r.Cancel, 0) {
				t.Fatal("the receiver is not told to destroy its keys")
			}
			for _, it := range e.outbox() {
				if it.ID == confirmID(id) {
					t.Fatal("the confirmation of an ended request is still in the outbox")
				}
			}
		})
	}
	// A pick waits 5 minutes.
	e, mac, _ := setup(t)
	id, _ := e.login(e.alice, LoginIn{Alias: "other.example", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	e.clock.add(pickTimeout + time.Second)
	if e.wait(e.alice, id)["status"] != statusExpired {
		t.Fatal("a pick did not expire")
	}
	// Terminal requests are kept a day.
	e.clock.add(requestKeep)
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Wait(e.ctx, e.alice, id, nil); toolCode(err) != errRequestUnknown {
		t.Fatal("a day-old request is still known")
	}
}

func TestResults(t *testing.T) {
	for _, c := range []struct {
		state, reason, status, fail string
	}{
		{contract.ResultDenied, contract.ReasonUntrusted, statusDenied, ""},
		{contract.ResultExpired, "", statusExpired, ""},
		{contract.ResultNoDevices, contract.ReasonKeyGone, statusNoDevice, ""},
		{contract.ResultFailed, contract.ReasonMismatch, statusFailed, contract.ReasonMismatch},
		{contract.ResultFailed, contract.ReasonReceiverChanged, statusFailed, contract.ReasonReceiverChanged},
		{contract.ResultFailed, "something", statusFailed, failInternal},
		{contract.ResultRefused, contract.RefusedRateLimited, statusFailed, failConfirmLimit},
		{contract.ResultRefused, contract.RefusedInvalid, statusFailed, failInternal},
	} {
		e, mac, _ := setup(t)
		id, _ := e.login(e.alice, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
		it := confirmed(e, mac, id)
		res := contract.NotifyResult{ID: it.ID, State: c.state, Reason: c.reason}
		if err := e.svc.Result(e.ctx, e.alice, res); err != nil {
			t.Fatal(err)
		}
		// A repeat changes nothing.
		if err := e.svc.Result(e.ctx, e.alice, e.phone.approve(it, e.clock.now())); err != nil {
			t.Fatal(err)
		}
		r := e.state(e.alice).request(id)
		if r.State != c.status || r.Fail != c.fail || r.Envelope != "" {
			t.Errorf("%s/%s: %s/%s", c.state, c.reason, r.State, r.Fail)
		}
		ev := mac.poll()
		if !slices.ContainsFunc(ev, func(x wire.Event) bool { return x.Type == wire.EventCancel && x.Req == id }) {
			t.Errorf("%s: the receiver is not told to destroy its key", c.state)
		}
	}
	// An approval whose signature does not verify (a lying hub) fails the request; no envelope is handed out.
	e, mac, _ := setup(t)
	id, _ := e.login(e.alice, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	it := confirmed(e, mac, id)
	res := e.phone.approve(it, e.clock.now())
	res.Confirm.Sig = confirm.Encode(make([]byte, 64))
	if err := e.svc.Result(e.ctx, e.alice, res); err != nil {
		t.Fatal(err)
	}
	if r := e.state(e.alice).request(id); r.State != statusFailed || r.Envelope != "" {
		t.Fatalf("a forged approval: %s", r.State)
	}
	// A result for an unknown id is fine.
	if err := e.svc.Result(e.ctx, e.alice, contract.NotifyResult{ID: "vault:lr_unknown", State: "approved"}); err != nil {
		t.Fatal(err)
	}
}

func TestReveal(t *testing.T) {
	e, _, _ := setup(t)
	a := e.alice
	if _, err := e.svc.Reveal(e.ctx, a, "example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Reveal(e.ctx, a, "missing.example"); err != nil {
		t.Fatal(err)
	}
	var show, noshow *contract.OutboxItem
	for _, it := range e.outbox() {
		switch {
		case strings.HasPrefix(it.ID, "vault:show:"):
			show = &it
		case strings.HasPrefix(it.ID, "vault:noshow:"):
			noshow = &it
		}
	}
	if show == nil || show.Bundle == nil || show.Bundle.Show != 30 || show.Bundle.Receiver != nil ||
		show.Bundle.Expect["site"] != "https://example.com" || confirm.CheckItem(*show) != nil {
		t.Fatalf("show %+v", show)
	}
	if noshow == nil || noshow.Kind != contract.NotifyAlert || !strings.Contains(noshow.Body, "missing.example") {
		t.Fatalf("noshow %+v", noshow)
	}
	// 5 in 10 minutes, then the same answer and nothing sent.
	for range maxShows {
		if _, err := e.svc.Reveal(e.ctx, a, "example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.outbox()); n != maxShows {
		t.Fatalf("%d items after the limit", n)
	}
	if _, err := e.svc.Reveal(e.ctx, a, "Bad Alias"); toolCode(err) != errInvalid {
		t.Fatal("a bad alias")
	}
}

func TestOutboxOrderAndAck(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	bella := Caller{Acc: a.Acc, Sub: "per_bella"}
	if _, err := e.svc.Reveal(e.ctx, bella, "x"); err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Second)
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	confirmed(e, mac, id)
	items := e.outbox()
	if len(items) != 2 || items[0].Person != "per_bella" || items[1].ID != confirmID(id) {
		t.Fatalf("order %+v", items)
	}
	for _, it := range items {
		if it.Kind == contract.NotifyConfirm && confirm.CheckItem(it) != nil {
			t.Fatal("an item breaks the contract")
		}
	}
	if err := e.svc.Outbox().Ack(e.ctx, []string{items[0].ID, "vault:unknown"}); err != nil {
		t.Fatal(err)
	}
	if left := e.outbox(); len(left) != 1 || left[0].ID != confirmID(id) {
		t.Fatalf("after ack %+v", left)
	}
	// An acknowledged confirmation still gets its result.
	if err := e.svc.Outbox().Ack(e.ctx, []string{confirmID(id)}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Result(e.ctx, a, contract.NotifyResult{ID: confirmID(id), State: contract.ResultDenied}); err != nil {
		t.Fatal(err)
	}
	if e.state(a).request(id).State != statusDenied {
		t.Fatal("the result of an acknowledged item was lost")
	}
}

func TestDelete(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	confirmed(e, mac, id)
	bella := Caller{Acc: a.Acc, Sub: "per_bella"}
	e.addRecord(bella, "https://bella.example", "bella.example", "b", "b")
	if err := e.svc.DeletePerson(e.ctx, a.Acc, a.Sub); err != nil {
		t.Fatal(err)
	}
	if st := e.state(a); len(st.Records)+len(st.Receivers)+len(st.Requests)+len(st.Outbox) != 0 {
		t.Fatal("the person's data survived")
	}
	if _, err := mac.call(wire.OpPoll, wire.Poll{Common: mac.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatal("a deleted person's receiver still calls")
	}
	if len(e.state(bella).Records) != 1 {
		t.Fatal("another person's data went too")
	}
	if err := e.svc.DeletePerson(e.ctx, a.Acc, a.Sub); err != nil {
		t.Fatal("a second person delete failed")
	}
	if err := e.svc.DeleteAccount(e.ctx, a.Acc); err != nil {
		t.Fatal(err)
	}
	if len(e.state(bella).Records) != 0 {
		t.Fatal("the account's data survived")
	}
	if err := e.svc.DeleteAccount(e.ctx, a.Acc); err != nil {
		t.Fatal("a second account delete failed")
	}
	// The store holds nothing readable of the account: its key is gone.
	if _, err := e.store.Key(e.ctx, a.Acc); err == nil {
		t.Fatal("the account key survived")
	}
}

func TestWaitHolds(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	done := make(chan map[string]string)
	go func() {
		w := 5
		res, err := e.svc.Wait(e.ctx, a, id, &w)
		if err != nil {
			done <- nil
			return
		}
		done <- res.Data.(map[string]string)
	}()
	it := confirmed(e, mac, id) // still waiting
	if err := e.svc.Result(e.ctx, a, contract.NotifyResult{ID: it.ID, State: contract.ResultDenied}); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-done:
		if d == nil || d["status"] != statusDenied || !strings.Contains(d["message"], "Do not ask again") {
			t.Fatalf("wait %+v", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wait did not wake on the change")
	}
}

// vault writes at most contract.ConfirmMaxPer10Min confirmations for a person in confirmWindow, the hub's own limit
// (FX-H): a login past the budget is refused up front with the time to wait, a login whose confirmation comes due when
// the budget is spent fails too_many_confirmations without writing one, a reveal sends nothing, and the screen's Show
// is refused; a minute after the hub's window the budget has room again.
func TestConfirmBudget(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	recID := e.state(a).Records[0].ID
	for range maxConfirms - 1 {
		id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
		it := confirmed(e, mac, id)
		if err := e.svc.Result(e.ctx, a, contract.NotifyResult{ID: it.ID, State: contract.ResultDenied}); err != nil {
			t.Fatal(err)
		}
		e.clock.add(time.Minute)
		mac.poll()
	}
	// The last confirmation of the budget goes to a reveal while a login waits for its receiver's key.
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	if _, err := e.svc.Reveal(e.ctx, a, "example.com"); err != nil {
		t.Fatal(err)
	}
	mac.answer(mac.poll())
	w := e.wait(a, id)
	if w["status"] != statusFailed || w["message"] != txtConfirmFailed ||
		e.state(a).request(id).Fail != failConfirmLimit {
		t.Fatalf("a login past the budget: %v", w)
	}
	shows := func() int {
		n := 0
		for _, it := range e.outbox() {
			if it.ID == confirmID(id) {
				t.Fatal("a confirmation past the budget was written")
			}
			if strings.HasPrefix(it.ID, "vault:show:") {
				n++
			}
		}
		return n
	}
	if n := shows(); n != 1 || len(e.state(a).Confirms) != maxConfirms {
		t.Fatalf("%d reveals, %d confirmations counted", n, len(e.state(a).Confirms))
	}
	// Spent: the first counted confirmation leaves 6 minutes and a second from now, so the answer says 7.
	_, err := e.svc.Login(e.ctx, a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	if toolCode(err) != errRateLimited || !strings.Contains(err.Error(), txtConfirmLimit) ||
		!strings.Contains(err.Error(), "Try again in 7 min.") {
		t.Fatalf("a login with the budget spent: %v", err)
	}
	if _, err := e.svc.Reveal(e.ctx, a, "example.com"); err != nil {
		t.Fatal(err)
	}
	if shows() != 1 {
		t.Fatal("a reveal past the budget was written")
	}
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: recID,
		Action: actShow}); refusalCode(err) != "rate_limited" {
		t.Fatalf("the screen's Show with the budget spent: %v", err)
	}
	// The first confirmation leaves the budget a minute after the hub's window.
	e.clock.add(confirmWindow - 5*time.Minute)
	mac.poll()
	id, _ = e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	if it := confirmed(e, mac, id); it.ID != confirmID(id) {
		t.Fatal("no confirmation once the budget has room")
	}
}

// A re-pair waits while the person's budget is spent, and a re-pair the hub refused rate_limited never reached the
// person: it revokes nothing, and the receiver's next call asks again.
func TestConfirmBudgetRepair(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	r.poll()
	restarted := e.newReceiver()
	repair := func() error {
		_, err := restarted.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: r.ticket, Name: "srv",
			Pub: restarted.pub(), TS: e.clock.now().Unix(), N: wire.Nonce()})
		return err
	}
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
		for range maxConfirms {
			st.Confirms = append(st.Confirms, now.Unix())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := repair(); apiCode(err) != wire.ErrRateLimited {
		t.Fatalf("a re-pair with the budget spent: %v", err)
	}
	if rc := e.state(a).receiver(r.rcv); rc.Repair != nil || rc.Revoked != 0 {
		t.Fatalf("receiver %+v", rc)
	}
	e.clock.add(confirmWindow)
	if err := repair(); err != nil {
		t.Fatal(err)
	}
	rc := e.state(a).receiver(r.rcv)
	if rc.Repair == nil || len(e.state(a).Confirms) != 1 {
		t.Fatal("the re-pair was not asked, or not counted")
	}
	res := contract.NotifyResult{ID: rc.Repair.Item.ID, State: contract.ResultRefused, Reason: contract.RefusedRateLimited}
	if err := e.svc.Result(e.ctx, a, res); err != nil {
		t.Fatal(err)
	}
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 || rc.Repair != nil {
		t.Fatalf("after the hub's refusal: %+v", rc)
	}
	if err := repair(); err != nil {
		t.Fatal(err)
	}
	if rc := e.state(a).receiver(r.rcv); rc.Repair == nil || rc.Repair.Item.ID == res.ID {
		t.Fatal("the next call did not ask again")
	}
}
