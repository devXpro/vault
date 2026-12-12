package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

// spaced is a code as a person may type it: lower case, in groups, with a dash.
func spaced(code string) string {
	return strings.ToLower(code[:4] + " " + code[4:8] + "-" + code[8:12] + " " + code[12:])
}

// TestPairFlow: pairing v2 end to end. pair_start answers the key's code; the person enters it, typed loosely; the
// phone is asked to trust the key in a confirmation with trust and no bundle; pair_wait goes waiting, confirming,
// paired (the same answer until the receiver's first poll), and the pending pairing is gone after that poll.
func TestPairFlow(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)
	if p, err := e.store.GetPairing(e.ctx, code); err != nil || p.Expires != e.clock.now().Add(pendingLife).Unix() ||
		p.Acc != "" || strings.Contains(string(p.Sealed), "mac") || strings.Contains(string(p.Sealed), r.pub()) {
		t.Fatalf("pending pairing %+v %v: unbound, 10 minutes, its details sealed", p, err)
	}
	if ans, err := r.waitPair(0); err != nil || ans != (wire.PairWaitAnswer{Status: wire.PairWaiting}) {
		t.Fatalf("pair_wait before the code is entered: %+v %v", ans, err)
	}

	res, err := e.submitPair(a, spaced(code))
	if err != nil || res.Toast != tr("en", "toast.pair_confirm") || res.Document == nil {
		t.Fatalf("the form pair: %+v %v", res, err)
	}
	st := e.state(a)
	if len(st.Receivers) != 1 {
		t.Fatal("no receiver")
	}
	rc := st.Receivers[0]
	if rc.Name != "mac" || rc.Identity != r.pub() || rc.Trusted || rc.Pair == nil || rc.Pair.Code != code ||
		rc.Cap != hashHex(rc.Pair.Cap) || !slices.Equal(rc.Backends, []string{"paseo"}) || len(st.Confirms) != 1 {
		t.Fatalf("receiver %+v", rc)
	}
	if ans, err := r.waitPair(0); err != nil || ans != (wire.PairWaitAnswer{Status: wire.PairConfirming, Name: "mac"}) {
		t.Fatalf("pair_wait while the phone asks: %+v %v", ans, err)
	}
	item := e.item(trustID(rc.ID))
	fp := r.fingerprint()
	if err := confirm.CheckItem(item); err != nil {
		t.Fatalf("the trust confirmation breaks the contract: %v", err)
	}
	if item.Kind != contract.NotifyConfirm || item.Requires != contract.RequiresDevice || item.Bundle != nil ||
		item.Title != "Pair mac?" || !slices.Equal(item.Lines, []string{"Code: " + fp, "For: Paseo"}) ||
		item.Code != wire.PairCode(fp)[:4] || item.Trust == nil ||
		*item.Trust != (contract.ConfirmTrust{ID: rc.ID, Name: "mac", Identity: r.pub()}) ||
		item.ExpiresAt != e.clock.now().Add(pairLife).UTC().Format(time.RFC3339) {
		t.Fatalf("trust confirmation %+v", item)
	}
	// Until the phone approves, the receiver can do nothing: its capability is vault's alone, and it is refused.
	r.rcv, r.cap = rc.ID, rc.Pair.Cap
	if _, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a poll before the approval: %v", err)
	}
	r.rcv, r.cap = "", ""

	if err := e.svc.Result(e.ctx, a, e.phone.decide(item, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	rc = *e.state(a).receiver(rc.ID)
	phone := confirm.Encode(confirm.PublicKey(e.phone.sign))
	if !rc.Trusted || rc.Device != phone || rc.Pair == nil || rc.Pair.Item != nil {
		t.Fatalf("approved receiver %+v", rc)
	}
	want := wire.PairWaitAnswer{Status: wire.PairPaired, Name: "mac", Rcv: rc.ID, Cap: rc.Pair.Cap, Fingerprint: fp,
		Hub: hub, Device: phone}
	for range 2 {
		if ans, err := r.waitPair(0); err != nil || ans != want {
			t.Fatalf("pair_wait after the approval: %+v %v", ans, err)
		}
	}
	// A result again (the hub sends at least once) changes nothing.
	if err := e.svc.Result(e.ctx, a, e.phone.decide(item, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	// The screen lists it now, with no "not trusted yet".
	doc, _ := e.svc.Tab(e.ctx, a)
	if raw := mustJSON(doc); !strings.Contains(raw, `"title":"mac"`) || strings.Contains(raw, tr("en", "tab.untrusted")) {
		t.Fatalf("the screen %s", raw)
	}

	r.rcv, r.cap = want.Rcv, want.Cap
	r.poll()
	if e.state(a).receiver(rc.ID).Pair != nil {
		t.Fatal("the capability in clear stays after the first poll")
	}
	if _, err := e.store.GetPairing(e.ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the pending pairing stays after the first poll: %v", err)
	}
	if _, err := r.waitPair(0); apiCode(err) != wire.ErrDenied {
		t.Fatalf("pair_wait after the first poll: %v", err)
	}
	if strings.Contains(e.logs.String(), want.Cap) || strings.Contains(e.logs.String(), code) ||
		strings.Contains(e.logs.String(), fp) {
		t.Fatal("the logs hold the capability or the code")
	}
}

// TestPairStart: the checks of pair_start, the cleaned name, a refresh of the same key, and the cap of 500 pending
// pairings, which expired ones do not count against.
func TestPairStart(t *testing.T) {
	e := newEnv(t)
	r := e.newReceiver()
	call := func(k *ecdsa.PrivateKey, p wire.PairStart) (wire.PairStartAnswer, error) {
		res, err := r.callAs(k, wire.OpPairStart, p)
		if err != nil {
			return wire.PairStartAnswer{}, err
		}
		return res.(wire.PairStartAnswer), nil
	}
	ps := func() wire.PairStart {
		return wire.PairStart{Pub: r.pub(), Name: "Bella's MacBook Pro", Backends: []string{"paseo", "browser"},
			Mode: wire.ModeKeychain, TS: e.clock.now().Unix(), N: wire.Nonce()}
	}
	ans, err := call(r.identity, ps())
	if err != nil || ans.Code != wire.PairCode(r.fingerprint()) || ans.Hub != hub ||
		ans.ExpiresAt != e.clock.now().Add(pendingLife).Unix() {
		t.Fatalf("pair_start: %+v %v", ans, err)
	}
	p, _ := e.store.GetPairing(e.ctx, ans.Code)
	info, err := e.svc.openPending(p)
	if err != nil || info.Name != "bella-s-macbook-pro" || info.Pub != r.pub() || len(info.Backends) != 2 {
		t.Fatalf("pending %+v %v", info, err)
	}
	// The same key again: the same code, a new expiry.
	e.clock.add(3 * time.Minute)
	if again, err := call(r.identity, ps()); err != nil || again.Code != ans.Code ||
		again.ExpiresAt != e.clock.now().Add(pendingLife).Unix() {
		t.Fatalf("pair_start again: %+v %v", again, err)
	}
	// Refusals.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := call(other, ps()); apiCode(err) != wire.ErrDenied {
		t.Fatalf("signed by another key: %v", err)
	}
	replay := ps()
	if _, err := call(r.identity, replay); err != nil {
		t.Fatal(err)
	}
	if _, err := call(r.identity, replay); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a replayed nonce: %v", err)
	}
	for name, change := range map[string]func(*wire.PairStart){
		"no backend":       func(p *wire.PairStart) { p.Backends = nil },
		"unknown backend":  func(p *wire.PairStart) { p.Backends = []string{"cdp"} },
		"repeated backend": func(p *wire.PairStart) { p.Backends = []string{"paseo", "paseo"} },
		"unknown mode":     func(p *wire.PairStart) { p.Mode = "disk" },
		"bad instance":     func(p *wire.PairStart) { p.Inst = "x" },
	} {
		p := ps()
		change(&p)
		if _, err := call(r.identity, p); apiCode(err) != wire.ErrInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.Receive(e.ctx, wire.OpPair, []byte(`{"p":"e30","s":"x"}`)); apiCode(err) != "not_found" {
		t.Fatalf("the v1 op pair is gone: %v", err)
	}

	// The cap: 500 pending pairings that have not expired.
	now := e.clock.now().Unix()
	for i := range pendingMax - 1 {
		exp := now + 60
		if _, err := e.store.PutPairing(e.ctx, store.Pairing{Code: fmt.Sprintf("FILL%012d", i), Expires: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.store.PutPairing(e.ctx, store.Pairing{Code: "GONE234567ABCDEF", Expires: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(r.identity, ps()); err != nil {
		t.Fatalf("a refresh with the cap reached: %v", err)
	}
	r2 := e.newReceiver()
	if _, err := r2.call(wire.OpPairStart, wire.PairStart{Pub: r2.pub(), Name: "x", Backends: []string{"paseo"},
		Mode: wire.ModeKeychain, TS: now, N: wire.Nonce()}); apiCode(err) != wire.ErrRateLimited {
		t.Fatalf("pair_start past the cap: %v", err)
	}
	e.clock.add(61 * time.Second)
	r2.start("x", wire.ModeKeychain)
	// Expired ones are dropped by the sweep.
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.store.CountPairings(e.ctx, 0); n != 2 {
		t.Fatalf("%d pending pairings after the sweep, want 2", n)
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"mac": "mac", "Carlos-MBP": "carlos-mbp", "Dana's Mac mini": "dana-s-mac-mini", "2024 mac": "mac",
		"": "receiver", "---": "receiver", "日本": "receiver", "x": "x",
		strings.Repeat("a", 40):        strings.Repeat("a", 32),
		strings.Repeat("a", 31) + "-b": strings.Repeat("a", 31),
	} {
		if got := cleanName(in); got != want || !wire.ReceiverName.MatchString(got) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestPairNames: the name is the suggestion, made unique among the person's live receivers with -2, -3…, within 32
// characters; a revoked receiver frees its name.
func TestPairNames(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	long := strings.Repeat("m", 32)
	for _, want := range []string{"mac", "mac-2", "mac-3"} {
		e.newReceiver().pair(a, "mac", wire.ModeKeychain)
		if e.state(a).liveReceiver(want) == nil {
			t.Fatalf("no receiver %s", want)
		}
	}
	e.newReceiver().pair(a, long, wire.ModeKeychain)
	r := e.newReceiver()
	code := r.start(long, wire.ModeKeychain)
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	if got := e.trustItem(a, code).Trust.Name; got != strings.Repeat("m", 30)+"-2" {
		t.Fatalf("a long name with a suffix: %q", got)
	}
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
		e.svc.revoke(st, st.liveReceiver("mac"), whyPerson, now.Unix())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.clock.add(11 * time.Minute) // past the confirmation budget's window
	e.newReceiver().pair(a, "mac", wire.ModeKeychain)
}

// TestPairDecisions: a denial, a failure, no devices, a forged approval and an expiry delete the receiver and end the
// pending pairing denied or expired; no devices also tells the person why.
func TestPairDecisions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(e *env, it contract.OutboxItem) contract.NotifyResult
		want   string
	}{
		{"denied", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			return e.phone.decide(it, contract.ResultDenied, contract.ReasonUntrusted, "", e.clock.now())
		}, wire.PairDenied},
		{"failed", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultFailed}
		}, wire.PairDenied},
		{"no devices", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultNoDevices, Reason: contract.ReasonNoKeys}
		}, wire.PairDenied},
		{"expired", func(_ *env, it contract.OutboxItem) contract.NotifyResult {
			return contract.NotifyResult{ID: it.ID, State: contract.ResultExpired}
		}, wire.PairExpired},
		{"forged approval", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			res := e.phone.decide(it, contract.ResultApproved, "", "", e.clock.now())
			res.Confirm.Sig = confirm.Encode(make([]byte, confirm.SigLen))
			return res
		}, wire.PairDenied},
		{"approval of another item", func(e *env, it contract.OutboxItem) contract.NotifyResult {
			other := it
			other.Lines = []string{"Code: AAAA AAAA AAAA AAAA", "For: Paseo"}
			res := e.phone.decide(other, contract.ResultApproved, "", "", e.clock.now())
			res.ID = it.ID
			return res
		}, wire.PairDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			a := e.alice
			r := e.newReceiver()
			code := r.start("mac", wire.ModeKeychain)
			if _, err := e.submitPair(a, code); err != nil {
				t.Fatal(err)
			}
			it := e.trustItem(a, code)
			if err := e.svc.Result(e.ctx, a, tc.answer(e, it)); err != nil {
				t.Fatal(err)
			}
			st := e.state(a)
			if len(st.Receivers) != 0 || slices.ContainsFunc(st.Outbox, func(o contract.OutboxItem) bool { return o.ID == it.ID }) {
				t.Fatalf("the receiver or its confirmation stays: %+v", st.Receivers)
			}
			if ans, err := r.waitPair(0); err != nil || ans != (wire.PairWaitAnswer{Status: tc.want}) {
				t.Fatalf("pair_wait: %+v %v", ans, err)
			}
			alert := slices.ContainsFunc(st.Outbox, func(o contract.OutboxItem) bool {
				return strings.HasPrefix(o.ID, "vault:nopair:") && o.Body == tr("en", "alert.pair_no_devices")
			})
			if alert != (tc.name == "no devices") {
				t.Fatalf("the no-devices alert: %v", alert)
			}
			// The code works no more.
			if _, err := e.submitPair(a, code); refusalCode(err) != "not_found" {
				t.Fatalf("a code whose pairing ended: %v", err)
			}
		})
	}
}

// TestPairNoDecision: no result comes; past the confirmation's life and the slack, the receiver goes and pair_wait
// answers expired. An approved pairing nobody fetches loses its capability in clear after 2 minutes.
func TestPairNoDecision(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	e.clock.add(pairLife + confirmSlack + time.Second)
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.state(a).Receivers) != 0 {
		t.Fatal("a receiver nobody approved stays")
	}
	if ans, err := r.waitPair(0); err != nil || ans.Status != wire.PairExpired {
		t.Fatalf("pair_wait: %+v %v", ans, err)
	}

	r2 := e.newReceiver()
	code = r2.start("srv", wire.ModeMemory)
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	it := e.trustItem(a, code)
	if err := e.svc.Result(e.ctx, a, e.phone.decide(it, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	ans, err := r2.waitPair(0)
	if err != nil || ans.Status != wire.PairPaired || ans.Ticket == "" || e.state(a).receiver(ans.Rcv).Ticket != hashHex(ans.Ticket) {
		t.Fatalf("a memory-mode pairing: %+v %v", ans, err)
	}
	e.clock.add(pairedKeep)
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if e.state(a).receiver(ans.Rcv).Pair != nil {
		t.Fatal("the capability in clear outlives the hand-over")
	}
	if _, err := r2.waitPair(0); apiCode(err) != wire.ErrDenied {
		t.Fatalf("pair_wait after the hand-over: %v", err)
	}
	// The receiver got its pairing in time, so it works.
	r2.rcv, r2.cap, r2.ticket = ans.Rcv, ans.Cap, ans.Ticket
	r2.poll()
	// The pending pairing itself is dropped once expired.
	e.clock.add(pairLife + confirmSlack + pairedKeep)
	e.svc.pendSwept = time.Time{}
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.store.CountPairings(e.ctx, 0); n != 0 {
		t.Fatalf("%d pending pairings left", n)
	}
}

// TestPairForm: what the form pair refuses, and the per-person limit of codes that match nothing.
func TestPairForm(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	bob := Caller{Acc: a.Acc, Sub: "per_bob"}
	if _, err := e.svc.FormGet(e.ctx, a, formPair, contract.TabActionRequest{Action: actPair}); err != nil {
		t.Fatalf("FormGet pair: %v", err)
	}
	if _, err := e.svc.FormGet(e.ctx, a, formPair, contract.TabActionRequest{Section: secLogins, Action: actPair}); refusalCode(err) != "gone" {
		t.Fatalf("FormGet pair from a row: %v", err)
	}
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)

	for _, typed := range []string{"", "ABCD", code + "A", strings.Replace(code, code[:1], "1", 1), "ABCD EFGH IJKL MNO!"} {
		_, err := e.submitPair(a, typed)
		var ref *Refusal
		if !asRefusal(err, &ref) || ref.Code != "invalid" || ref.Field != "code" || ref.Message != tr("en", "ref.pair_invalid") {
			t.Fatalf("%q: %v", typed, err)
		}
	}
	_, err := e.submitPair(a, "AAAABBBBCCCCDDDD")
	var ref *Refusal
	if !asRefusal(err, &ref) || ref.Code != "not_found" || ref.Field != "code" || ref.Status != 422 ||
		ref.Message != "No Mac is waiting with this code. Press Connect on the Mac again and scan the new code." {
		t.Fatalf("an unknown code: %+v", err)
	}
	// In the person's language.
	if _, err := e.svc.FormPost(WithLanguage(e.ctx, "de"), a, formPair, contract.FormRequest{
		Values: map[string]string{"code": "AAAABBBBCCCCDDDD"}, Action: actPair}); !asRefusal(err, &ref) ||
		ref.Message != textsDE["ref.pair_not_found"] {
		t.Fatalf("a refusal in German: %v", err)
	}
	if _, err := e.svc.FormPost(e.ctx, a, formPair, contract.FormRequest{Values: map[string]string{"code": code},
		Section: secLogins, Row: "x", Action: actPair}); refusalCode(err) != "gone" {
		t.Fatalf("the form opened from elsewhere: %v", err)
	}
	// Ten misses an hour (two so far): then even the right code is refused, for this person only.
	for range pairMissMax - 2 {
		if _, err := e.submitPair(a, "AAAABBBBCCCCDDDD"); refusalCode(err) != "not_found" {
			t.Fatal(err)
		}
	}
	if _, err := e.submitPair(a, code); !asRefusal(err, &ref) || ref.Code != "rate_limited" || ref.Status != 429 ||
		ref.Message != tr("en", "ref.pair_misses") {
		t.Fatalf("after ten misses: %v", err)
	}
	if _, err := e.submitPair(bob, code); err != nil {
		t.Fatalf("another person: %v", err)
	}
	// Bound to Bob: a second binding finds nothing.
	e.clock.add(pairMissWindow)
	if _, err := e.submitPair(a, code); refusalCode(err) != "not_found" {
		t.Fatalf("a bound code: %v", err)
	}
	// An expired code finds nothing either.
	r2 := e.newReceiver()
	code2 := r2.start("mac", wire.ModeKeychain)
	e.clock.add(pendingLife)
	if _, err := e.submitPair(a, code2); refusalCode(err) != "not_found" {
		t.Fatalf("an expired code: %v", err)
	}
	if ans, err := r2.waitPair(0); err != nil || ans.Status != wire.PairExpired {
		t.Fatalf("pair_wait of an expired code: %+v %v", ans, err)
	}
}

// TestPairBudget: with the person's confirmation budget spent, the form refuses and the code stays unbound, so it
// works once the budget has room.
func TestPairBudget(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://example.com", "", "u", "p")
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
		for range maxConfirms {
			st.Confirms = append(st.Confirms, now.Unix())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)
	var ref *Refusal
	if _, err := e.submitPair(a, code); !asRefusal(err, &ref) || ref.Code != "rate_limited" ||
		ref.Message != tr("en", "ref.pair_confirms") {
		t.Fatalf("with the budget spent: %v", err)
	}
	if p, _ := e.store.GetPairing(e.ctx, code); p.Acc != "" {
		t.Fatal("a refused form bound the pairing")
	}
	e.clock.add(confirmWindow)
	r.start("mac", wire.ModeKeychain) // the Mac keeps its code alive
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatalf("once the budget has room: %v", err)
	}
}

// TestPairWaitHolds: a held pair_wait answers as soon as the person enters the code, and again as soon as the phone
// approves; one never started, or of another key, is denied.
func TestPairWaitHolds(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)
	held := func() chan wire.PairWaitAnswer {
		done := make(chan wire.PairWaitAnswer, 1)
		go func() {
			ans, err := r.waitPair(wire.MaxWait)
			if err != nil {
				ans.Status = "error " + err.Error()
			}
			done <- ans
		}()
		return done
	}
	got := func(done chan wire.PairWaitAnswer) wire.PairWaitAnswer {
		select {
		case ans := <-done:
			return ans
		case <-time.After(5 * time.Second):
			t.Fatal("pair_wait did not wake")
			return wire.PairWaitAnswer{}
		}
	}
	done := held()
	time.Sleep(50 * time.Millisecond)
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	if ans := got(done); ans.Status != wire.PairConfirming {
		t.Fatalf("after the code: %+v", ans)
	}
	done = held()
	time.Sleep(50 * time.Millisecond)
	it := e.trustItem(a, code)
	if err := e.svc.Result(e.ctx, a, e.phone.decide(it, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	if ans := got(done); ans.Status != wire.PairPaired || ans.Cap == "" {
		t.Fatalf("after the approval: %+v", ans)
	}
	if _, err := e.newReceiver().waitPair(0); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a key that never started: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := r.callAs(other, wire.OpPairWait, wire.PairWait{Pub: r.pub(), TS: e.clock.now().Unix(),
		N: wire.Nonce()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("signed by another key: %v", err)
	}
	if _, err := r.call(wire.OpPairWait, wire.PairWait{Pub: r.pub(), Wait: 26, TS: e.clock.now().Unix(),
		N: wire.Nonce()}); apiCode(err) != wire.ErrInvalid {
		t.Fatalf("a wait too long: %v", err)
	}
}

// TestPairPersonDeleted: deleting the person ends a pending pairing bound to them.
func TestPairPersonDeleted(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	code := r.start("mac", wire.ModeKeychain)
	if _, err := e.submitPair(a, code); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeletePerson(e.ctx, a.Acc, a.Sub); err != nil {
		t.Fatal(err)
	}
	if _, err := r.waitPair(0); apiCode(err) != wire.ErrDenied {
		t.Fatalf("pair_wait after the person's delete: %v", err)
	}
}
