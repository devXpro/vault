package daemon_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/vaultd/vaulttest"
	"github.com/devXpro/vault/internal/wire"
)

// The whole pairing as the plugin sees it: the code and its QR code, the phase after the code is entered, then
// paired with the approving phone pinned.
func TestPairV2(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, store.NewMemory(dir), &recBackend{})
	if err := e.d.StartPair(context.Background(), e.v.Hub); err != nil {
		t.Fatal(err)
	}
	st := waitState(t, e.d, daemon.StatePairing)
	pg := st.Pairing
	if pg == nil || pg.Phase != daemon.PhaseScan || st.Name != "alices-macbook-pro" || st.Hub != e.v.Hub ||
		pg.ExpiresAt <= time.Now().Unix() || st.Online || st.DeviceFingerprint != "" {
		t.Fatalf("status while pairing: %+v", st)
	}
	codes := e.v.Codes()
	if len(codes) != 1 || wire.NormCode(pg.Code) != codes[0] || pg.Code != st.Fingerprint ||
		len(strings.Fields(pg.Code)) != 4 {
		t.Fatalf("code %q, vault has %v", pg.Code, codes)
	}
	raw, err := base64.StdEncoding.DecodeString(pg.QRPNG)
	if err != nil {
		t.Fatal(err)
	}
	if img, err := png.Decode(bytes.NewReader(raw)); err != nil || img.Bounds().Dx() < (21+8)*4 {
		t.Fatalf("not a QR code PNG: %v", err)
	}
	// A second pair while pairing keeps the running one.
	if err := e.d.StartPair(context.Background(), e.v.Hub); err != nil {
		t.Fatal(err)
	}
	if again := e.d.Status(); again.Pairing == nil || again.Pairing.Code != pg.Code {
		t.Fatalf("a second pair replaced the first: %+v", again)
	}

	if err := e.v.Enter(pg.Code); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for st = e.d.Status(); st.Pairing == nil || st.Pairing.Phase != daemon.PhaseConfirm; st = e.d.Status() {
		if time.Now().After(deadline) {
			t.Fatalf("no confirm phase: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r, err := e.v.Approve(pg.Code, e.dev)
	if err != nil {
		t.Fatal(err)
	}
	st = waitState(t, e.d, daemon.StatePaired)
	if st.Pairing != nil || st.Name != r.Name || st.Fingerprint != pg.Code || st.LastError != "" ||
		st.DeviceFingerprint != confirm.Fingerprint(confirm.PublicKey(e.dev)) {
		t.Fatalf("status after pairing: %+v", st)
	}
	p, err := e.st.Load()
	if err != nil || p.Rcv != r.ID || p.Issuer != e.v.Issuer ||
		!slices.Equal(p.Devices, []string{confirm.Encode(confirm.PublicKey(e.dev))}) {
		t.Fatalf("kept %+v (%v)", p, err)
	}
	if _, ticket, err := store.NewMemory(dir).Previous(); err != nil || ticket == "" {
		t.Fatalf("memory mode keeps its ticket: %v", err)
	}
	if err := e.d.Forget(); err != nil {
		t.Fatal(err)
	}
	if st := e.d.Status(); st.DeviceFingerprint != "" {
		t.Fatalf("a pinned phone after forget: %+v", st)
	}
}

// The name vault gives wins over the suggestion: a second Mac of the same name gets a suffix.
func TestPairNameFromVault(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	other := daemon.New(testConfig(store.NewMemory(""), &syncBuf{}, &recBackend{}))
	pairWith(t, e.v, other, vaulttest.NewDevice())
	r := e.pair(t)
	if r.Name != "alices-macbook-pro-2" || e.d.Status().Name != r.Name {
		t.Fatalf("name %q, status %+v", r.Name, e.d.Status())
	}
}

// Pairings that end without a pairing: denied, expired, forgotten by vault, cancelled here, an invalid answer.
func TestPairEndsUnpaired(t *testing.T) {
	cases := []struct {
		name string
		end  func(e *env, code string)
		want string
	}{
		{"denied", func(e *env, code string) { _ = e.v.Deny(code) }, "pair_denied"},
		{"expired", func(e *env, code string) { _ = e.v.Expire(code) }, "pair_expired"},
		{"vault forgot it", func(e *env, code string) { e.v.Forget(code) }, "pair_expired"},
		{"cancelled", func(e *env, _ string) { e.d.CancelPair() }, ""},
		{"another fingerprint", func(e *env, code string) {
			e.v.Tamper(func(a *wire.PairWaitAnswer) { a.Fingerprint = "AAAA BBBB CCCC DDDD" })
			_, _ = e.v.Approve(code, e.dev)
		}, "pair_invalid"},
		{"another hub", func(e *env, code string) {
			e.v.Tamper(func(a *wire.PairWaitAnswer) { a.Hub = "https://evil.example.com" })
			_, _ = e.v.Approve(code, e.dev)
		}, "pair_invalid"},
		{"no device", func(e *env, code string) {
			e.v.Tamper(func(a *wire.PairWaitAnswer) { a.Device = "" })
			_, _ = e.v.Approve(code, e.dev)
		}, "pair_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, store.NewMemory(""), &recBackend{})
			if err := e.d.StartPair(context.Background(), e.v.Hub); err != nil {
				t.Fatal(err)
			}
			st := waitState(t, e.d, daemon.StatePairing)
			c.end(e, st.Pairing.Code)
			st = waitState(t, e.d, daemon.StateUnpaired)
			if st.LastError != c.want || st.Pairing != nil || st.Hub != e.v.Hub {
				t.Fatalf("status %+v, want last_error %q", st, c.want)
			}
			if _, err := e.st.Load(); err == nil {
				t.Fatal("a pairing was kept")
			}
			// No pair_wait goes out any more.
			time.Sleep(100 * time.Millisecond)
			n := e.v.CallCount(wire.OpPairWait)
			time.Sleep(400 * time.Millisecond)
			if e.v.CallCount(wire.OpPairWait) != n {
				t.Fatal("pair_wait goes on after the end")
			}
			// A new pairing can start.
			e.v.Tamper(nil)
			pairWith(t, e.v, e.d, e.dev)
		})
	}
}

// The hub stays known after an unpair; the status keeps it for the next Connect.
func TestHubKeptAfterUnpair(t *testing.T) {
	e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
	if st := e.d.Status(); st.Hub != "" {
		t.Fatalf("a hub out of nothing: %+v", st)
	}
	e.pair(t)
	if err := e.d.Unpair(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := e.d.Status(); st.State != daemon.StateUnpaired || st.Hub != e.v.Hub || st.Name != "" {
		t.Fatalf("status after unpair: %+v", st)
	}
}

func TestSuggestedName(t *testing.T) {
	for host, want := range map[string]string{
		"Alices-MacBook-Pro.local":                  "alices-macbook-pro",
		"carlos.example.com":                        "carlos-example-com",
		"Dana's MacBook Air":                        "dana-s-macbook-air",
		"a-very-long-host-name-that-goes-on-and-on": "a-very-long-host-name-that-goes-",
		"3f2a9c":           "mac",
		"":                 "mac",
		".local":           "mac",
		"Bellas-Mac.LOCAL": "bellas-mac",
	} {
		if got := daemon.SuggestedName(host); got != want || !wire.ReceiverName.MatchString(got) {
			t.Errorf("SuggestedName(%q) = %q, want %q", host, got, want)
		}
	}
}

// The status JSON has exactly the fields the plugin reads.
func TestStatusJSON(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	keys := func() []string {
		raw, err := json.Marshal(e.d.Status())
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	base := []string{"device_fingerprint", "fingerprint", "hub", "last_error", "mode", "name", "online", "recent",
		"state", "version"}
	if got := keys(); !slices.Equal(got, base) {
		t.Fatalf("unpaired: %v", got)
	}
	if err := e.d.StartPair(context.Background(), e.v.Hub); err != nil {
		t.Fatal(err)
	}
	waitState(t, e.d, daemon.StatePairing)
	want := append(slices.Clone(base), "pairing")
	slices.Sort(want)
	if got := keys(); !slices.Equal(got, want) {
		t.Fatalf("pairing: %v", got)
	}
	raw, _ := json.Marshal(e.d.Status().Pairing)
	if s := string(raw); !strings.Contains(s, `"code"`) || !strings.Contains(s, `"qr_png"`) ||
		!strings.Contains(s, `"expires_at"`) || !strings.Contains(s, `"phase":"scan"`) {
		t.Fatalf("pairing: %s", s)
	}
}
