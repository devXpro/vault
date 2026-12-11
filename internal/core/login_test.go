package core

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

const (
	markerLogin    = "alice-marker-login@example.com"
	markerPassword = "Marker-Password-7f3a9"
	target         = "paseo:ag_1/tab_1"
)

// TestLoginEndToEnd: a first login is picked on the screen, approved on the phone and filled by the receiver; from
// then on the receiver knows the record and the next login goes straight to the phone.
func TestLoginEndToEnd(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://login.example.com", "example.com", markerLogin, markerPassword)
	r.poll() // online

	id, code := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	if got := e.wait(a, id)["status"]; got != statusWaiting {
		t.Fatalf("status %s", got)
	}
	// The probe: the receiver answers round 1, vault cancels it and, the record being unknown to the receiver,
	// asks the person to pick.
	ev := r.poll()
	if len(ev) != 1 || ev[0].Type != wire.EventKeyNeeded || ev[0].Round != 1 {
		t.Fatalf("events %+v", ev)
	}
	r.answer(ev)
	if got := e.state(a).request(id).State; got != stPicking {
		t.Fatalf("state %s, want picking", got)
	}
	pick := e.item(pickID(id))
	if !pick.Urgent || !strings.Contains(pick.Body, code) {
		t.Fatalf("pick alert %+v", pick)
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Sections[0].ID != secPickPrefix+id || doc.RefreshAfter != 15 {
		t.Fatalf("the pick is not first on the screen: %+v", doc.Sections[0])
	}
	rec := e.state(a).Records[0]
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + id, Row: rec.ID,
		Action: actPick}); err != nil {
		t.Fatal(err)
	}
	ev = r.poll()
	if !slices.ContainsFunc(ev, func(x wire.Event) bool { return x.Type == wire.EventCancel && x.Round == 1 }) {
		t.Fatalf("no cancel of the probe key: %+v", ev)
	}
	r.answer(ev)
	item := e.item(confirmID(id))
	if item.Code != code || item.Title != "Log in to example.com?" || item.Bundle.Expect["site"] != rec.Site ||
		item.Bundle.Receiver.ID != r.rcv || item.Bundle.Receiver.KeyNonce != id {
		t.Fatalf("confirm %+v", item)
	}
	var cx loginContext
	if err := json.Unmarshal([]byte(item.Bundle.Context), &cx); err != nil || cx.Req != id || cx.Rcv != r.rcv ||
		cx.Target != target || cx.Alias != "example.com" {
		t.Fatalf("context %s", item.Bundle.Context)
	}

	// The phone approves; the envelope reaches the receiver, which opens it.
	if err := e.svc.Result(e.ctx, a, e.phone.approve(item, e.clock.now())); err != nil {
		t.Fatal(err)
	}
	// The assistant sees waiting until the report: the start of a fill never shows (SR2 C1).
	if got := e.wait(a, id)["status"]; got != statusWaiting {
		t.Fatalf("status %s, want waiting", got)
	}
	ev = r.poll()
	var envelope string
	for _, x := range ev {
		if x.Type == wire.EventEnvelope && x.Req == id {
			envelope = x.Envelope
		}
	}
	key := r.keys[id+"/2"]
	opened, err := confirm.OpenEnvelope(key, envelope, hub, wire.Module, r.rcv, confirmID(id))
	if err != nil {
		t.Fatalf("the receiver cannot open the envelope: %v", err)
	}
	if opened.Values["login"] != markerLogin || opened.Values["password"] != markerPassword ||
		opened.Bound["site"] != rec.Site || opened.Context != item.Bundle.Context {
		t.Fatal("the envelope holds other values")
	}
	if got := e.state(a).request(id).State; got != stFilling {
		t.Fatalf("handing out the envelope did not start filling: %s", got)
	}
	r.report(id, wire.OutcomeDone)
	w := e.wait(a, id)
	if w["status"] != statusDone || w["alias"] != "example.com" || !strings.Contains(w["message"], "Log out") {
		t.Fatalf("wait %+v", w)
	}
	st := e.state(a)
	if st.request(id).Envelope != "" || !slices.Contains(st.receiver(r.rcv).Known, rec.ID) || !st.receiver(r.rcv).Trusted {
		t.Fatal("after done: the envelope is kept, or the record is not known, or the receiver not trusted")
	}

	// The second login goes direct: probe, real key, confirmation; no pick.
	e.clock.add(time.Second)
	id2, _ := e.login(a, LoginIn{Site: "https://login.example.com/signin", Receiver: "mac", Target: target})
	r.answer(r.poll())
	if got := e.state(a).request(id2).State; got != stKeying {
		t.Fatalf("a known record was not direct: %s", got)
	}
	r.answer(r.poll())
	if e.state(a).request(id2).State != stConfirming {
		t.Fatal("no confirmation")
	}
	for _, it := range e.outbox() {
		if it.ID == pickID(id2) {
			t.Fatal("a direct request asked for a pick")
		}
	}

	// Aliases lists what the receiver knows.
	res, err := e.svc.Aliases(e.ctx, a, "mac")
	if err != nil {
		t.Fatal(err)
	}
	d := res.Data.(map[string]any)
	if !slices.Equal(d["aliases"].([]string), []string{"example.com"}) || d["recent"] != true {
		t.Fatalf("aliases %+v", d)
	}
	e.noSecretsInLogs(r)
}

// noSecretsInLogs: the logs never hold a value, the capability, the ticket, a pairing code, an alias, a site or a
// hint.
func (e *env) noSecretsInLogs(r *receiver) {
	e.t.Helper()
	logs := e.logs.String()
	if logs == "" {
		e.t.Fatal("no logs at all")
	}
	for _, s := range []string{markerLogin, markerPassword, r.cap, "example.com", "Marker"} {
		if s != "" && strings.Contains(logs, s) {
			e.t.Fatalf("the logs hold %q", s)
		}
	}
	if r.ticket != "" && strings.Contains(logs, r.ticket) {
		e.t.Fatal("the logs hold the ticket")
	}
}

// TestEnumerationResistance: vault_login and vault_reveal answer the same, and the receiver sees the same, whether
// the alias exists, is known to the receiver, or does not exist (PROTOCOL §6).
func TestEnumerationResistance(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://bank.example", "bank.example", "u", "p")
	r.poll()

	shape := func(in LoginIn) (map[string]string, []wire.Event, string) {
		res, err := e.svc.Login(e.ctx, a, in)
		if err != nil {
			t.Fatalf("%+v: %v", in, err)
		}
		d := res.Data.(map[string]string)
		text := strings.ReplaceAll(strings.ReplaceAll(res.Text, d["request_id"], "ID"), d["code"], "CODE")
		if got := e.state(a).request(d["request_id"]).State; got != stProbing {
			t.Fatalf("a request skipped the probe: %s", got)
		}
		ev := r.poll()
		for i := range ev {
			ev[i].Req, ev[i].NotAfter, ev[i].Target = "", 0, "" // the target is the assistant's own string
		}
		// Let it time out unanswered, so that the next one is not refused as busy.
		e.clock.add(probeTimeout + time.Second)
		r.poll()
		return map[string]string{"status": d["status"], "keys": strings.Join(keys(d), ",")}, ev, text
	}
	var first map[string]string
	var firstEv []wire.Event
	var firstText string
	for i, in := range []LoginIn{
		{Alias: "bank.example", Receiver: "mac", Target: "paseo:ag_1/a"},
		{Alias: "nothing.example", Receiver: "mac", Target: "paseo:ag_1/b"},
		{Site: "https://nowhere.example", Receiver: "mac", Target: "paseo:ag_1/c"},
	} {
		d, ev, text := shape(in)
		if i == 0 {
			first, firstEv, firstText = d, ev, text
			continue
		}
		if !mapsEqual(d, first) || text != firstText || len(ev) != len(firstEv) || ev[len(ev)-1] != firstEv[len(firstEv)-1] {
			t.Fatalf("answer %d differs: %v %q %+v / %v %q %+v", i, d, text, ev, first, firstText, firstEv)
		}
	}
	t1, err := e.svc.Reveal(e.ctx, a, "bank.example")
	if err != nil {
		t.Fatal(err)
	}
	t2, err := e.svc.Reveal(e.ctx, a, "nothing.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(t1.Text, "bank.example", "X") != strings.ReplaceAll(t2.Text, "nothing.example", "X") ||
		!mapsEqual(t1.Data.(map[string]string), t2.Data.(map[string]string)) {
		t.Fatal("reveal answers differ")
	}
	// An offline receiver answers the same for every alias.
	e.clock.add(time.Minute)
	for _, alias := range []string{"bank.example", "nothing.example"} {
		if _, err := e.svc.Login(e.ctx, a, LoginIn{Alias: alias, Receiver: "mac", Target: "paseo:ag_2/x"}); toolCode(err) != errReceiverOffline {
			t.Fatalf("offline for %s: %v", alias, err)
		}
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func mapsEqual(a, b map[string]string) bool {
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
