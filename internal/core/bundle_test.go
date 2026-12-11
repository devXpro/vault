package core

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/wire"
)

// The module never opens or re-encodes a bundle: the string the form brought is stored and forwarded byte for byte,
// through the sealed state and the outbox, in a login's and a reveal's confirmation. Whatever the phone puts inside a
// bundle string (FX-M1's signature included) reaches the phone again unchanged.
func TestBundlePassesThroughByteForByte(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	values := map[string]string{"site": "https://mail.example.com", "alias": "mail", "hint": ""}
	sent := e.phone.bundle(a, formAdd, values, "alice@example.com", "FAKE-pass")
	// The form body as the hub sends it, decoded the way the server decodes it.
	body, _ := json.Marshal(map[string]any{"values": values, "action": formAdd, "bundle": sent})
	var req contract.FormRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.FormPost(e.ctx, a, formAdd, req); err != nil {
		t.Fatal(err)
	}
	if got := e.state(a).Records[0].Bundle; got != sent {
		t.Fatal("the stored bundle differs from the one sent")
	}
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.receiver(r.rcv).Known = []string{st.Records[0].ID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.poll()
	req1, _ := e.login(a, LoginIn{Alias: "mail", Receiver: "mac", Target: "paseo:ag_1/tab_1"})
	r.answer(r.poll())
	r.answer(r.poll())
	item := e.item(confirmID(req1))
	if item.Bundle == nil || item.Bundle.Value != sent {
		t.Fatal("the login confirmation does not carry the bundle as sent")
	}
	// The outbox item as the hub reads it on the wire.
	raw, _ := json.Marshal(item)
	if !strings.Contains(string(raw), `"value":"`+sent+`"`) {
		t.Fatal("the bundle changed on the wire")
	}
	if _, err := e.svc.Reveal(e.ctx, a, "mail"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:show:") {
			found = it.Bundle != nil && it.Bundle.Value == sent
		}
	}
	if !found {
		t.Fatal("the reveal confirmation does not carry the bundle as sent")
	}
}
