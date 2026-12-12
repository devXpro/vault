package core

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

func (e *env) hasTripAlert(rcv string) bool {
	for _, it := range e.outbox() {
		if it.ID == "vault:trip:"+rcv && it.Kind == contract.NotifyAlert && it.Urgent {
			return true
		}
	}
	return false
}

func TestReceiverAuth(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()

	call := func(c wire.Common, k *ecdsa.PrivateKey) error {
		_, err := r.callAs(k, wire.OpPoll, wire.Poll{Common: c})
		return err
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Unknown receiver, wrong capability, stale time, replayed nonce: denied, nothing tripped.
	c := r.common()
	c.Rcv = newID("rcv_")
	if apiCode(call(c, r.identity)) != wire.ErrDenied {
		t.Fatal("an unknown receiver was let in")
	}
	c = r.common()
	c.Cap = newSecret()
	if apiCode(call(c, r.identity)) != wire.ErrDenied {
		t.Fatal("a wrong capability was let in")
	}
	c = r.common()
	c.TS -= 121
	if apiCode(call(c, r.identity)) != wire.ErrDenied {
		t.Fatal("an old timestamp was let in")
	}
	c = r.common()
	if call(c, r.identity) != nil {
		t.Fatal("a good call was refused")
	}
	if apiCode(call(c, r.identity)) != wire.ErrDenied {
		t.Fatal("a replayed nonce was let in")
	}
	if e.state(a).receiver(r.rcv).Revoked != 0 {
		t.Fatal("a refusal revoked the receiver")
	}
	// A malformed body is invalid.
	if _, err := e.svc.Receive(e.ctx, wire.OpPoll, []byte(`{"p":"%%%","s":"x"}`)); apiCode(err) != wire.ErrInvalid {
		t.Fatalf("a malformed body: %v", err)
	}
	if _, err := e.svc.Receive(e.ctx, "nope", []byte(`{"p":"e30","s":"x"}`)); apiCode(err) != "not_found" {
		t.Fatalf("an unknown op: %v", err)
	}

	// The right capability with another key's signature: every hop sees the capability (L2), so it only alerts,
	// once an hour.
	for range 3 {
		if apiCode(call(r.common(), other)) != wire.ErrDenied {
			t.Fatal("a foreign signature was let in")
		}
	}
	if rc := e.state(a).receiver(r.rcv); rc.Revoked != 0 {
		t.Fatal("a capability without the key revoked the receiver")
	}
	alerts := 0
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:capsig:") {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("%d forged-call alerts, want 1", alerts)
	}
	// Two instances calling in turns: two copies, the wire trips (rule 5).
	copyInst := *r
	copyInst.inst = randomB64(16)
	if call(copyInst.common(), r.identity) != nil {
		t.Fatal("another instance's first call was refused")
	}
	if apiCode(call(r.common(), r.identity)) != wire.ErrDenied {
		t.Fatal("the first instance came back and was let in")
	}
	st := e.state(a)
	if rc := st.receiver(r.rcv); rc.Revoked == 0 || rc.Why != whyTripwire {
		t.Fatal("the tripwire did not revoke")
	}
	if !e.hasTripAlert(r.rcv) {
		t.Fatal("no urgent alert")
	}
	// Revoked: the right capability and signature learn it; anything else is denied.
	if apiCode(call(r.common(), r.identity)) != wire.ErrRevoked {
		t.Fatal("a revoked receiver was not told")
	}
	c = r.common()
	c.Cap = newSecret()
	if apiCode(call(c, r.identity)) != wire.ErrDenied {
		t.Fatal("a revoked receiver with a wrong capability learnt it is revoked")
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustJSON(doc), tr("en", "tab.tripwire")) {
		t.Fatal("the screen does not show the tripwire")
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestTripwireTwoKeys: a second, different key for the same request and round revokes the receiver; the same key
// again is a retry.
func TestTripwireTwoKeys(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	r.poll()
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	ev := r.poll()
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	if err := r.publishKey(id, 1, k.PublicKey().Bytes(), ev[0].NotAfter); err != nil {
		t.Fatal(err)
	}
	if err := r.publishKey(id, 1, k.PublicKey().Bytes(), ev[0].NotAfter); err != nil {
		t.Fatalf("a retry of the same key: %v", err)
	}
	k2, _ := ecdh.P256().GenerateKey(rand.Reader)
	if err := r.publishKey(id, 1, k2.PublicKey().Bytes(), ev[0].NotAfter); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a second key: %v", err)
	}
	st := e.state(a)
	if st.receiver(r.rcv).Why != whyTripwire || st.request(id).State != statusFailed ||
		st.request(id).Fail != failReceiverRevoked || !e.hasTripAlert(r.rcv) {
		t.Fatal("two keys did not trip the wire")
	}
}

// TestKeyChecks: a key statement must be signed for this hub, module, receiver and request, and not expire too
// soon or too late.
func TestKeyChecks(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()
	id, _ := e.login(a, LoginIn{Site: "https://example.com", Receiver: "mac", Target: target})
	now := e.clock.now().Unix()
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	pub := k.PublicKey().Bytes()
	for name, p := range map[string]wire.Key{
		"expired":  {Req: id, Round: 1, NotAfter: now},
		"too long": {Req: id, Round: 1, NotAfter: now + 3600},
		"round 3":  {Req: id, Round: 3, NotAfter: now + 300},
		"bad req":  {Req: "lr_x", Round: 1, NotAfter: now + 300},
	} {
		sig, _ := confirm.Sign(r.identity, confirm.ReceiverKeyStatement(hub, wire.Module, r.rcv, pub, p.NotAfter, p.Req))
		p.Common, p.Kid, p.Pub, p.Sig = r.common(), confirm.KID(pub), confirm.Encode(pub), confirm.Encode(sig)
		if _, err := r.call(wire.OpKey, p); apiCode(err) != wire.ErrInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Signed for another request.
	sig, _ := confirm.Sign(r.identity, confirm.ReceiverKeyStatement(hub, wire.Module, r.rcv, pub, now+300, "lr_other"))
	if _, err := r.call(wire.OpKey, wire.Key{Common: r.common(), Req: id, Round: 1, Kid: confirm.KID(pub),
		Pub: confirm.Encode(pub), NotAfter: now + 300, Sig: confirm.Encode(sig)}); apiCode(err) != wire.ErrInvalid {
		t.Fatalf("a statement for another request: %v", err)
	}
	// A wrong kid.
	sig, _ = confirm.Sign(r.identity, confirm.ReceiverKeyStatement(hub, wire.Module, r.rcv, pub, now+300, id))
	if _, err := r.call(wire.OpKey, wire.Key{Common: r.common(), Req: id, Round: 1, Kid: "AAAAAAAAAAAAAAAAAAAAAA",
		Pub: confirm.Encode(pub), NotAfter: now + 300, Sig: confirm.Encode(sig)}); apiCode(err) != wire.ErrInvalid {
		t.Fatalf("a wrong kid: %v", err)
	}
	if e.state(a).request(id).State != stProbing {
		t.Fatal("a refused key moved the request")
	}
}

// TestRepair: a memory-mode receiver restarts, re-pairs with its ticket, the person approves, a new generation (a
// new id) gets a new capability and ticket and keeps the known logins; the old generation trips the wire.
func TestRepair(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	if r.ticket == "" {
		t.Fatal("memory mode got no ticket")
	}
	e.addRecord(a, "https://example.com", "example.com", "u", "p")
	recID := e.state(a).Records[0].ID
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.receiver(r.rcv).Known = []string{recID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.poll()

	// The restart: a new identity key, the old id and the ticket, right after the old generation's last poll (it
	// still counts as online): a quick restart does not trip the wire; only a call of the old copy would.
	restarted := e.newReceiver()
	repair := func(k *receiver, ticket string) (wire.RepairAnswer, error) {
		res, err := k.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: ticket, Name: "srv", Pub: k.pub(),
			TS: e.clock.now().Unix(), N: wire.Nonce()})
		if err != nil {
			return wire.RepairAnswer{}, err
		}
		return res.(wire.RepairAnswer), nil
	}
	if _, err := repair(restarted, newSecret()); apiCode(err) != wire.ErrDenied {
		t.Fatalf("a wrong ticket: %v", err)
	}
	ans, err := repair(restarted, r.ticket)
	if err != nil || ans.Status != wire.RepairPending {
		t.Fatalf("repair: %+v %v", ans, err)
	}
	var item contract.OutboxItem
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:rp:") {
			item = it
		}
	}
	if item.Bundle != nil || item.Requires != contract.RequiresDevice || confirm.CheckItem(item) != nil {
		t.Fatalf("re-pair confirmation %+v", item)
	}
	if !strings.Contains(strings.Join(item.Lines, " "), confirm.Fingerprint(confirm.PublicKey(restarted.identity))) {
		t.Fatal("the confirmation does not show the new key's fingerprint")
	}
	// Another phone of the person approves (a new iPhone): the answer names it, so vaultd pins it (v1.1).
	other := newPhone(t)
	if err := e.svc.Result(e.ctx, a, other.decide(item, contract.ResultApproved, "", "", e.clock.now())); err != nil {
		t.Fatal(err)
	}
	ans, err = repair(restarted, r.ticket)
	if err != nil || ans.Status != wire.RepairApproved || ans.Rcv == r.rcv || ans.Cap == "" || ans.Ticket == "" {
		t.Fatalf("after approval: %+v %v", ans, err)
	}
	if ans.Device != confirm.Encode(confirm.PublicKey(other.sign)) {
		t.Fatalf("the re-pair answer names device %q, not the phone that approved it", ans.Device)
	}
	old := *r
	restarted.rcv, restarted.cap, restarted.ticket = ans.Rcv, ans.Cap, ans.Ticket
	restarted.poll()
	st := e.state(a)
	nx := st.receiver(ans.Rcv)
	if nx == nil || nx.Name != "srv" || nx.Trusted || len(nx.Known) != 1 || st.receiver(old.rcv).Why != whySuperseded {
		t.Fatalf("the new generation: %+v", nx)
	}
	if _, err := repair(restarted, old.ticket); apiCode(err) != wire.ErrDenied {
		t.Fatal("the old ticket works after the new generation's first call")
	}
	// The old copy still runs: it trips the wire on the new generation.
	if _, err := old.call(wire.OpPoll, wire.Poll{Common: old.common()}); apiCode(err) != wire.ErrRevoked {
		t.Fatalf("the old generation: %v", err)
	}
	if e.state(a).receiver(ans.Rcv).Why != whyTripwire || !e.hasTripAlert(ans.Rcv) {
		t.Fatal("the old generation did not trip the wire")
	}
}

// TestRepairDeniedOrLive: a denied re-pair revokes; a re-pair while the old generation still calls trips the wire.
func TestRepairDeniedOrLive(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "srv", wire.ModeMemory)
	r.poll()
	restarted := e.newReceiver()
	call := func() (any, error) {
		return restarted.call(wire.OpRepair, wire.Repair{Old: r.rcv, Ticket: r.ticket, Name: "srv",
			Pub: restarted.pub(), TS: e.clock.now().Unix(), N: wire.Nonce()})
	}
	if _, err := call(); err != nil {
		t.Fatal(err)
	}
	// The old generation calls while its re-pair waits: two copies.
	if _, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()}); apiCode(err) != wire.ErrDenied {
		t.Fatalf("the old generation during a re-pair: %v", err)
	}
	if e.state(a).receiver(r.rcv).Why != whyTripwire {
		t.Fatal("no tripwire")
	}
	if _, err := call(); apiCode(err) != wire.ErrDenied {
		t.Fatal("a re-pair of a tripped receiver went on")
	}

	// Denied: revoked.
	r2 := e.newReceiver()
	r2.pair(a, "srv2", wire.ModeMemory)
	re2 := e.newReceiver()
	if _, err := re2.call(wire.OpRepair, wire.Repair{Old: r2.rcv, Ticket: r2.ticket, Name: "srv2", Pub: re2.pub(),
		TS: e.clock.now().Unix(), N: wire.Nonce()}); err != nil {
		t.Fatal(err)
	}
	var item contract.OutboxItem
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:rp:") {
			item = it
		}
	}
	if err := e.svc.Result(e.ctx, a, contract.NotifyResult{ID: item.ID, State: contract.ResultDenied}); err != nil {
		t.Fatal(err)
	}
	if e.state(a).receiver(r2.rcv).Why != whyRepair {
		t.Fatal("a denied re-pair did not revoke")
	}
	// Keychain receivers never re-pair.
	r3 := e.newReceiver()
	r3.pair(a, "mac", wire.ModeKeychain)
	if _, err := e.newReceiver().call(wire.OpRepair, wire.Repair{Old: r3.rcv, Ticket: newSecret(), Name: "mac",
		Pub: r3.pub(), TS: e.clock.now().Unix(), N: wire.Nonce()}); apiCode(err) != wire.ErrDenied {
		t.Fatal("a keychain receiver re-paired")
	}
}

func TestUnpairAndRevoke(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	r.poll()
	if _, err := r.call(wire.OpUnpair, wire.Unpair{Common: r.common()}); err != nil {
		t.Fatal(err)
	}
	if e.state(a).receiver(r.rcv).Why != whyUnpair {
		t.Fatal("unpair did not revoke")
	}
	ev, err := r.call(wire.OpPoll, wire.Poll{Common: r.common()})
	if apiCode(err) != wire.ErrRevoked || ev != nil {
		t.Fatal("an unpaired receiver can poll")
	}
	// The name is free again.
	r2 := e.newReceiver()
	r2.pair(a, "mac", wire.ModeKeychain)
	r2.poll()
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secReceivers, Row: r2.rcv,
		Action: actRevoke}); err != nil {
		t.Fatal(err)
	}
	if e.state(a).receiver(r2.rcv).Why != whyPerson {
		t.Fatal("the screen's revoke did not revoke")
	}
	// Revoked receivers are forgotten after 30 days.
	e.clock.add(revokedKeep + time.Second)
	if err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.state(a).Receivers) != 0 {
		t.Fatal("revoked receivers are kept past 30 days")
	}
}
