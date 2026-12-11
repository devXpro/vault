package wire_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/wire"
)

func TestSignVerify(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := confirm.PublicKey(k)
	payload := wire.Poll{Common: wire.Common{Rcv: "rcv_x", Cap: "c", TS: 1, N: wire.Nonce()}, Wait: 25}
	b, err := wire.Sign(k, wire.OpPoll, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.Verify(pub, wire.OpPoll, b); err != nil {
		t.Fatal(err)
	}
	// The signature names the op: a poll body is not a report.
	if wire.Verify(pub, wire.OpReport, b) == nil {
		t.Fatal("verified for another op")
	}
	// Any change to the payload breaks it.
	raw, _ := base64.RawURLEncoding.DecodeString(b.P)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["wait"] = 0
	raw, _ = json.Marshal(m)
	if wire.Verify(pub, wire.OpPoll, wire.Body{P: base64.RawURLEncoding.EncodeToString(raw), S: b.S}) == nil {
		t.Fatal("verified a changed payload")
	}
	if string(wire.Message("poll", "abc")) != "fh-vault/v1\npoll\nabc" {
		t.Fatal("message layout")
	}
}

func TestPayloadLimit(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	big := make([]byte, wire.MaxPayload)
	if _, err := wire.Sign(k, wire.OpReport, map[string]string{"x": string(big)}); err == nil {
		t.Fatal("signed an oversized payload")
	}
}
