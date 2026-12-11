package core

// The SR2 review's reproductions (M2, M4, L1, L4, L5, L6, C1's tool status), kept as regression tests.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

// repairTo re-pairs r (memory mode) with a fresh identity and the person's approval; it returns the new generation.
func (e *env) repairTo(a Caller, r *receiver) *receiver {
	e.t.Helper()
	nr := e.newReceiver()
	call := func() wire.RepairAnswer {
		res, err := nr.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: r.ticket, Name: "srv", Pub: nr.pub(),
			TS: e.clock.now().Unix(), N: wire.Nonce()})
		if err != nil {
			e.t.Fatalf("repair: %v", err)
		}
		return res.(wire.RepairAnswer)
	}
	call()
	item := e.repairItem()
	if err := e.svc.Result(e.ctx, a, e.phone.decide(item, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		e.t.Fatal(err)
	}
	ans := call()
	nr.rcv, nr.cap, nr.ticket = ans.Rcv, ans.Cap, ans.Ticket
	return nr
}

// repairItem is the newest re-pair confirmation in the outbox.
func (e *env) repairItem() contract.OutboxItem {
	e.t.Helper()
	var item contract.OutboxItem
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:rp:") {
			item = it
		}
	}
	if item.ID == "" {
		e.t.Fatal("no re-pair confirmation")
	}
	return item
}

// L1: a body the superseded generation sent long ago, replayed, is denied and never revokes the current generation.
func TestReplayOfSupersededBodyIsOnlyDenied(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	b, err := wire.Sign(r.identity, wire.OpPoll, wire.Poll{Common: r.common()})
	if err != nil {
		t.Fatal(err)
	}
	captured, _ := json.Marshal(b)
	if _, err := e.svc.Receive(e.ctx, wire.OpPoll, captured); err != nil {
		t.Fatalf("the original poll: %v", err)
	}
	nr := e.repairTo(a, r)
	nr.poll()
	e.clock.add(3 * 24 * time.Hour)
	if _, err := e.svc.Receive(e.ctx, wire.OpPoll, captured); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the replay answered %v, want denied", err)
	}
	if got := e.state(a).receiver(nr.rcv); got.Revoked != 0 {
		t.Fatalf("a replayed old body revoked the current generation (%s)", got.Why)
	}
	// A fresh call of the old generation still trips the wire (rule 3).
	if _, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()}); apiCode(err) != wire.ErrRevoked {
		t.Fatalf("a fresh call of the old generation: %v", err)
	}
	if got := e.state(a).receiver(nr.rcv); got.Revoked == 0 || got.Why != whyTripwire {
		t.Fatal("rule 3 did not trip")
	}
}

// M4: two holders of one ticket asking at once write a bounded number of re-pair confirmations, not a storm.
func TestConcurrentRepairsAreBounded(t *testing.T) {
	e := newEnv(t)
	e.clock.t = time.Now()
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	e.svc.now = time.Now // held calls need a moving clock
	before := strings.Count(e.logs.String(), "re-pair asked")
	first, second := e.newReceiver(), e.newReceiver()
	var wg sync.WaitGroup
	for _, k := range []*receiver{first, second} {
		wg.Go(func() {
			b, err := wire.Sign(k.identity, wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: r.ticket, Name: "srv",
				Pub: k.pub(), Wait: 2, TS: time.Now().Unix(), N: wire.Nonce()})
			if err != nil {
				t.Error(err)
				return
			}
			raw, _ := json.Marshal(b)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = e.svc.Receive(ctx, wire.OpRepair, raw)
		})
	}
	wg.Wait()
	if asked := strings.Count(e.logs.String(), "re-pair asked") - before; asked < 1 || asked > 2 {
		t.Fatalf("two held repair calls wrote %d re-pair confirmations, want 1 or 2", asked)
	}
}

// M4: a different key replacing a pending re-pair names the replaced key on the new confirmation and alerts the
// person; one ticket causes at most maxRepairAsks confirmations in the window.
func TestReplacedRepairAlertsAndIsLimited(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	first, second := e.newReceiver(), e.newReceiver()
	ask := func(k *receiver) error {
		_, err := k.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: r.ticket, Name: "srv", Pub: k.pub(),
			TS: e.clock.now().Unix(), N: wire.Nonce()})
		return err
	}
	if err := ask(first); err != nil {
		t.Fatal(err)
	}
	if len(e.repairItem().Lines) != 3 {
		t.Fatal("a first re-pair names a replaced key")
	}
	if err := ask(first); err != nil { // the same key again: no new confirmation
		t.Fatal(err)
	}
	if err := ask(second); err != nil {
		t.Fatal(err)
	}
	item := e.repairItem()
	if len(item.Lines) != 4 || !strings.Contains(item.Lines[1], second.fingerprint()) ||
		!strings.Contains(item.Lines[2], first.fingerprint()) {
		t.Fatalf("the replacing confirmation: %q", item.Lines)
	}
	alerted := false
	for _, it := range e.outbox() {
		alerted = alerted || strings.HasPrefix(it.ID, "vault:rpx:") && it.Urgent
	}
	if !alerted {
		t.Fatal("no urgent alert for a replaced re-pair")
	}
	if err := ask(first); err != nil {
		t.Fatal(err)
	}
	if err := ask(second); apiCode(err) != wire.ErrRateLimited {
		t.Fatalf("a fourth confirmation for one ticket: %v", err)
	}
	if n := strings.Count(e.logs.String(), "re-pair asked"); n != maxRepairAsks {
		t.Fatalf("%d re-pair confirmations, want %d", n, maxRepairAsks)
	}
}

// M2: a clone with the copied Keychain item spends only its own poll budget: when the genuine receiver calls again after
// it, the two instances calling in turns trip the wire.
func TestCloneCannotStarveAndTrips(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	genuine := e.newReceiver()
	genuine.pair(a, "mac", wire.ModeKeychain)
	genuine.poll()
	clone := *genuine // the Keychain item, copied, in another vaultd process
	clone.inst = randomB64(16)
	for range opLimits[wire.OpPoll].n {
		clone.poll()
	}
	if _, err := genuine.call(wire.OpPoll, wire.Poll{Common: genuine.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the genuine receiver after the clone: %v", err)
	}
	if rc := e.state(a).receiver(genuine.rcv); rc.Revoked == 0 || rc.Why != whyTripwire || !e.hasTripAlert(genuine.rcv) {
		t.Fatal("two instances calling in turns did not trip the wire")
	}
}

// M2: the clone polls first (the genuine vaultd was asleep), spends the whole budget, and the genuine one is still served
// once and then trips the wire when the clone calls again.
func TestCloneFirstThenRealTrips(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	genuine := e.newReceiver()
	genuine.pair(a, "mac", wire.ModeKeychain)
	clone := *genuine
	clone.inst = randomB64(16)
	for range opLimits[wire.OpPoll].n {
		clone.poll()
	}
	if _, err := clone.call(wire.OpPoll, wire.Poll{Common: clone.common()}); apiCode(err) != wire.ErrRateLimited {
		t.Fatalf("the clone's budget: %v", err)
	}
	if _, err := genuine.call(wire.OpPoll, wire.Poll{Common: genuine.common()}); err != nil {
		t.Fatalf("the genuine receiver was starved: %v", err)
	}
	if _, err := clone.call(wire.OpPoll, wire.Poll{Common: clone.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the clone after the genuine one: %v", err)
	}
	if rc := e.state(a).receiver(genuine.rcv); rc.Revoked == 0 || rc.Why != whyTripwire || !e.hasTripAlert(genuine.rcv) {
		t.Fatal("no tripwire")
	}
}

// M2: a clone that takes a new instance id for every call runs out of instances, and the genuine one still trips it.
func TestRotatingInstancesAreBounded(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	genuine := e.newReceiver()
	genuine.pair(a, "mac", wire.ModeKeychain)
	genuine.poll()
	clone := *genuine
	limited := false
	for range maxInstances + 2 {
		clone.inst = randomB64(16)
		if _, err := clone.call(wire.OpPoll, wire.Poll{Common: clone.common()}); apiCode(err) == wire.ErrRateLimited {
			limited = true
		}
	}
	if !limited {
		t.Fatal("unbounded instances")
	}
	if _, err := genuine.call(wire.OpPoll, wire.Poll{Common: genuine.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the genuine receiver after a rotating clone: %v", err)
	}
	if rc := e.state(a).receiver(genuine.rcv); rc.Why != whyTripwire {
		t.Fatal("no tripwire")
	}
}

// A restarted vaultd (a new instance id, the old one never again) does not trip the wire.
func TestRestartDoesNotTrip(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	for range 4 {
		r.poll()
		r.inst = randomB64(16)
	}
	r.poll()
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 {
		t.Fatal("restarts tripped the wire")
	}
}

// L4: at most maxWaits vault_wait calls of a person are held at once.
func TestConcurrentWaitsAreCapped(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()
	e.addRecord(a, "https://example.com", "ex", "u", "p")
	id, _ := e.login(a, LoginIn{Alias: "ex", Receiver: "mac", Target: "paseo:ag_1/tab_1"})
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range maxWaits {
		wg.Go(func() { _, _ = e.svc.Wait(ctx, a, id, nil) })
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.svc.held.mu.Lock()
		n := e.svc.held.m["wait|"+personKey(a.Acc, a.Sub)]
		e.svc.held.mu.Unlock()
		if n == maxWaits {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waits held", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := e.svc.Wait(ctx, a, id, nil); toolCode(err) != errRateLimited {
		t.Fatalf("one wait too many: %v", err)
	}
	cancel()
	wg.Wait()
	zero := 0
	if _, err := e.svc.Wait(e.ctx, a, id, &zero); err != nil {
		t.Fatalf("after the held waits ended: %v", err)
	}
}

// L5: while one pick waits, a second pick does not push urgently.
func TestOnePickAlertUrgentAtATime(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()
	id1, _ := e.login(a, LoginIn{Site: "https://one.example", Receiver: "mac", Target: "paseo:ag_1/tab_1"})
	r.answer(r.poll())
	id2, _ := e.login(a, LoginIn{Site: "https://two.example", Receiver: "mac", Target: "paseo:ag_1/tab_2"})
	r.answer(r.poll())
	if !e.item(pickID(id1)).Urgent || e.item(pickID(id2)).Urgent {
		t.Fatal("want the first pick urgent and the second quiet")
	}
}

// L6: the receiver's name for the target reaches the confirmation; a label of the wrong shape is dropped.
func TestTargetLabelOnConfirmation(t *testing.T) {
	for label, want := range map[string]bool{"Fix the build": true, "bad\u202elabel": false, `"quoted"`: false} {
		e := newEnv(t)
		a := e.alice
		r := e.newReceiver()
		r.pair(a, "mac", wire.ModeKeychain)
		e.addRecord(a, "https://example.com", "ex", "u", "p")
		if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
			st.receiver(r.rcv).Known = []string{st.Records[0].ID}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		r.poll()
		id, _ := e.login(a, LoginIn{Alias: "ex", Receiver: "mac", Target: "paseo:ag_1/tab_1"})
		ev := r.poll()
		if len(ev) == 0 || ev[0].Target != "paseo:ag_1/tab_1" {
			t.Fatalf("key_needed without the target: %+v", ev)
		}
		r.label = label
		r.answer(ev)
		r.answer(r.poll())
		lines := strings.Join(e.item(confirmID(id)).Lines, "\n")
		if got := strings.Contains(lines, "Agent: "); got != want {
			t.Fatalf("label %q shown %t: %q", label, got, lines)
		}
	}
}

// C1: done with left_origin shows as such on the person's screen.
func TestLeftOriginOnScreen(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "ex", "u", "p")
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.receiver(r.rcv).Known = []string{st.Records[0].ID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.poll()
	id, _ := e.login(a, LoginIn{Alias: "ex", Receiver: "mac", Target: "paseo:ag_1/tab_1"})
	r.answer(r.poll())
	r.answer(r.poll())
	if err := e.svc.Result(e.ctx, a, e.phone.approve(e.item(confirmID(id)), e.clock.now())); err != nil {
		t.Fatal(err)
	}
	r.poll()
	if _, err := r.call(wire.OpReport, wire.Report{Common: r.common(), Req: id, Outcome: wire.OutcomeDone,
		Detail: "left_origin"}); err != nil {
		t.Fatal(err)
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustJSON(doc), tr("en", "status.done_left")) {
		t.Fatal("the screen does not say the site moved on")
	}
}

// countingStore counts receiver lookups.
type countingStore struct {
	store.Store
	byReceiver int
}

func (c *countingStore) ByReceiver(ctx context.Context, rcv string) (store.Doc, error) {
	c.byReceiver++
	return c.Store.ByReceiver(ctx, rcv)
}

// L4: a known receiver's call with neither its capability nor its signature costs no store read.
func TestForgedCallSkipsTheStore(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()
	cs := &countingStore{Store: e.svc.store}
	e.svc.store = cs
	stranger := e.newReceiver()
	c := r.common()
	c.Cap = newSecret()
	if _, err := stranger.callAs(stranger.identity, wire.OpPoll, wire.Poll{Common: c}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a forged call: %v", err)
	}
	if cs.byReceiver != 0 {
		t.Fatal("a forged call read the store")
	}
	r.poll()
	if cs.byReceiver != 1 {
		t.Fatalf("a good call: %d reads", cs.byReceiver)
	}
}
