package daemon_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/vaultd/vaulttest"
	"github.com/devXpro/vault/internal/wire"
)

const (
	site           = "https://bank.example/login"
	target         = "browser:s1/t1"
	markerLogin    = "bella-marker-login@example.com"
	markerPassword = "MARKER-pw-41d8-never-leak" //nolint:gosec // G101: a fake marker for the leak checks
)

// recBackend records what it was asked to fill.
type recBackend struct {
	mu      sync.Mutex
	got     []string
	origins [][]string
	outcome backend.Outcome
	tab     string // the tab the backend hands to the agent
	prefix  string // "browser" when empty
}

func (b *recBackend) Prefix() string {
	if b.prefix != "" {
		return b.prefix
	}
	return "browser"
}

func (b *recBackend) ValidTarget(t string) bool {
	return strings.HasPrefix(t, b.Prefix()+":") && strings.Contains(t, "/")
}

func (b *recBackend) Fill(_ context.Context, r backend.FillRequest) backend.FillResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.got = append(b.got, string(r.Fields.Login)+"|"+string(r.Fields.Password))
	b.origins = append(b.origins, r.Origins)
	o := b.outcome
	if o == "" {
		o = backend.Done
	}
	return backend.FillResult{Outcome: o, Tab: b.tab}
}

// syncBuf is a log sink safe for concurrent writes.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	v    *vaulttest.Vault
	d    *daemon.Daemon
	st   store.Store
	dev  *ecdsa.PrivateKey // the phone that approves the pairing
	logs *syncBuf
	stop context.CancelFunc
	done chan struct{}
}

// fast are limits that never slow a test down; the calm polling tests use the defaults.
var fast = &api.Limits{}

// testConfig is a daemon's config for tests: fast limits and gaps, a fixed host name.
func testConfig(st store.Store, logs io.Writer, bs ...backend.Backend) daemon.Config {
	return daemon.Config{Store: st, Backends: bs, Version: "test", QuickPoll: 50 * time.Millisecond,
		Limits: fast, EventGap: 10 * time.Millisecond,
		Hostname: func() (string, error) { return "Alices-MacBook-Pro.local", nil },
		Log:      slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
}

func newEnv(t *testing.T, st store.Store, bs ...backend.Backend) *env {
	t.Helper()
	v := vaulttest.New()
	t.Cleanup(v.Close)
	logs := &syncBuf{}
	return &env{v: v, d: daemon.New(testConfig(st, logs, bs...)), st: st, logs: logs, dev: vaulttest.NewDevice()}
}

func (e *env) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.stop, e.done = cancel, make(chan struct{})
	go func() {
		_ = e.d.Run(ctx)
		close(e.done)
	}()
	t.Cleanup(e.halt)
}

func (e *env) halt() {
	if e.stop != nil {
		e.stop()
		<-e.done
		e.stop = nil
	}
}

// pair pairs e's daemon (pairing v2), approved by e.dev.
func (e *env) pair(t *testing.T) *vaulttest.Receiver {
	t.Helper()
	return pairWith(t, e.v, e.d, e.dev)
}

// pairWith starts a pairing of d with v, waits for its code, approves it with dev and waits until d is paired.
func pairWith(t *testing.T, v *vaulttest.Vault, d *daemon.Daemon, dev *ecdsa.PrivateKey) *vaulttest.Receiver {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := d.StartPair(ctx, v.Hub); err != nil {
		t.Fatal(err)
	}
	st := waitState(t, d, daemon.StatePairing)
	if st.Pairing == nil {
		t.Fatalf("no pairing in the status: %+v", st)
	}
	r, err := v.Approve(st.Pairing.Code, dev)
	if err != nil {
		t.Fatal(err)
	}
	waitState(t, d, daemon.StatePaired)
	return r
}

// waitState waits until d's state is want and gives the status.
func waitState(t *testing.T, d *daemon.Daemon, want string) daemon.Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := d.Status()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("state %q, want %q: %+v", st.State, want, st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func key(t *testing.T, v *vaulttest.Vault) vaulttest.Key {
	t.Helper()
	select {
	case k := <-v.Keys:
		return k
	case <-time.After(5 * time.Second):
		t.Fatal("no key published")
		return vaulttest.Key{}
	}
}

func report(t *testing.T, v *vaulttest.Vault) vaulttest.Report {
	t.Helper()
	select {
	case r := <-v.Reports:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no report")
		return vaulttest.Report{}
	}
}

func noKey(t *testing.T, v *vaulttest.Vault, d time.Duration) {
	t.Helper()
	select {
	case k := <-v.Keys:
		t.Fatalf("unexpected key for %s round %d", k.Req, k.Round)
	case <-time.After(d):
	}
}

func notAfter() int64 { return time.Now().Add(3 * time.Minute).Unix() }

// login runs one request for tgt through both rounds (probe, real key) and returns the round-2 key.
func login(t *testing.T, e *env, rcv, req, tgt string) vaulttest.Key {
	t.Helper()
	e.v.Push(rcv, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 1, NotAfter: notAfter(), Target: tgt})
	k1 := key(t, e.v)
	if k1.Req != req || k1.Round != 1 {
		t.Fatalf("probe key for %s/%d", k1.Req, k1.Round)
	}
	e.v.Push(rcv, wire.Event{Type: wire.EventCancel, Req: req, Round: 1})
	e.v.Push(rcv, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter(), Target: tgt})
	k2 := key(t, e.v)
	if k2.Round != 2 || bytes.Equal(k1.Pub, k2.Pub) {
		t.Fatal("round 2 must get a new key")
	}
	return k2
}

func exp() int64 { return time.Now().Add(time.Minute).Unix() }

// The report carries the backend's tab after done, needs_code and login_sent only, and only when it has the syntax of
// a tab.
func TestReportCarriesTab(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	dev := e.dev // the phone that approved the pairing: the only key vaultd accepts (C2)
	for i, c := range []struct {
		outcome backend.Outcome
		tab     string
		want    string
	}{
		{backend.Done, "1765480000001-1", "1765480000001-1"},
		{backend.NeedsCode, "1765480000001-2", "1765480000001-2"},
		{backend.Rejected, "1765480000001-3", ""},
		{backend.Done, "not a tab!", ""},
		{backend.Done, "", ""},
		{backend.LoginSent, "1765480000001-4", "1765480000001-4"},
		{backend.LoginRejected, "1765480000001-5", ""},
		{backend.NotAccepted, "1765480000001-6", ""},
		{backend.Captcha, "1765480000001-9", "1765480000001-9"},
	} {
		b.mu.Lock()
		b.outcome, b.tab = c.outcome, c.tab
		b.mu.Unlock()
		req := "lr_TTTTTTTTTTTTTTTTTTTTT" + string(rune('A'+i))
		k := login(t, e, r.ID, req, target)
		e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
			Envelope: e.v.Seal(dev, k, site, "bella@example.com", "pw", target, exp())})
		if rep := report(t, e.v); rep.Outcome != string(c.outcome) || rep.Tab != c.want {
			t.Fatalf("case %d: report %+v, want tab %q", i, rep, c.want)
		}
	}
}

// A vault from before v1.1.1 refuses the new outcomes as invalid: the report goes once more at once with the nearest
// outcome it knows and the real one as the detail (login_sent keeps its tab); the status keeps the real outcome.
func TestReportFallback(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	e.v.V110 = true
	r := e.pair(t)
	e.start(t)
	cases := []struct {
		outcome backend.Outcome
		tab     string
		want    vaulttest.Report
	}{
		{backend.NotAccepted, "", vaulttest.Report{Outcome: "rejected", Detail: "not_accepted"}},
		{backend.LoginRejected, "", vaulttest.Report{Outcome: "rejected", Detail: "login_rejected"}},
		{backend.LoginSent, "1765480000001-7",
			vaulttest.Report{Outcome: "needs_code", Detail: "login_sent", Tab: "1765480000001-7"}},
		{backend.Done, "1765480000001-8", vaulttest.Report{Outcome: "done", Tab: "1765480000001-8"}},
	}
	for i, c := range cases {
		b.mu.Lock()
		b.outcome, b.tab = c.outcome, c.tab
		b.mu.Unlock()
		req := "lr_FFFFFFFFFFFFFFFFFFFFF" + string(rune('A'+i))
		k := login(t, e, r.ID, req, target)
		start := time.Now()
		e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
			Envelope: e.v.Seal(e.dev, k, site, "bella@example.com", "pw", target, exp())})
		rep := report(t, e.v)
		if rep.Req != req || rep.Outcome != c.want.Outcome || rep.Detail != c.want.Detail || rep.Tab != c.want.Tab {
			t.Fatalf("%s: report %+v, want %+v", c.outcome, rep, c.want)
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Fatalf("%s: the report took %v", c.outcome, el)
		}
	}
	refused := e.v.Refused()
	if len(refused) != 3 {
		t.Fatalf("refused %+v", refused)
	}
	for i, rf := range refused {
		if rf.Outcome != string(cases[i].outcome) || rf.Tab != cases[i].tab {
			t.Fatalf("refused report %d: %+v", i, rf)
		}
	}
	st := e.d.Status()
	if len(st.Recent) != len(cases) {
		t.Fatalf("recent %+v", st.Recent)
	}
	for i, f := range st.Recent {
		if f.Outcome != string(cases[i].outcome) {
			t.Fatalf("recent %d: %s, want %s", i, f.Outcome, cases[i].outcome)
		}
	}
	if n := strings.Count(e.logs.String(), "sent again as the nearest"); n != 3 {
		t.Fatalf("%d fallback log lines", n)
	}
}

// A vault from before v1.4 refuses captcha as invalid: the report goes once more at once as login_sent (its tab kept,
// the record untouched) with captcha as the detail; the status keeps captcha.
func TestReportFallbackCaptcha(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	e.v.V13 = true
	r := e.pair(t)
	e.start(t)
	b.mu.Lock()
	b.outcome, b.tab = backend.Captcha, "1765480000001-10"
	b.mu.Unlock()
	req := "lr_CCCCCCCCCCCCCCCCCCCCCA"
	k := login(t, e, r.ID, req, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(e.dev, k, site, "bella@example.com", "pw", target, exp())})
	want := vaulttest.Report{Rcv: r.ID, Req: req, Outcome: "login_sent", Detail: "captcha", Tab: "1765480000001-10"}
	if rep := report(t, e.v); rep != want {
		t.Fatalf("report %+v, want %+v", rep, want)
	}
	if rf := e.v.Refused(); len(rf) != 1 || rf[0].Outcome != "captcha" || rf[0].Tab != "1765480000001-10" {
		t.Fatalf("refused %+v", rf)
	}
	if st := e.d.Status(); len(st.Recent) != 1 || st.Recent[0].Outcome != "captcha" {
		t.Fatalf("recent %+v", st.Recent)
	}
}

func TestPairLoginReport(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	st := e.d.Status()
	if st.State != daemon.StatePaired || st.Fingerprint != confirm.Fingerprint(r.Identity) ||
		st.Name != "alices-macbook-pro" || st.Pairing != nil || st.Hub != e.v.Hub {
		t.Fatalf("status after pairing: %+v", st)
	}
	if r.Mode != wire.ModeMemory || len(r.Backends) != 1 || r.Backends[0] != "browser" {
		t.Fatalf("pair payload: %+v", r)
	}
	e.start(t)
	req := "lr_AAAAAAAAAAAAAAAAAAAAAA"
	k := login(t, e, r.ID, req, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(e.dev, k, site, "bella@example.com", "pw-1", target, exp())})
	rep := report(t, e.v)
	if rep.Req != req || rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	if len(b.got) != 1 || b.got[0] != "bella@example.com|pw-1" || b.origins[0][0] != "https://bank.example" {
		t.Fatalf("backend got %v", b.got)
	}
	st = e.d.Status()
	if len(st.Recent) != 1 || st.Recent[0].Outcome != "done" || st.Recent[0].Req != req ||
		st.Recent[0].Alias != "bank.example" {
		t.Fatalf("recent %+v", st.Recent)
	}
	// A repeated envelope event (vault missed the report) repeats the report, not the fill.
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(e.dev, k, site, "x", "y", target, exp())})
	time.Sleep(500 * time.Millisecond)
	if len(b.got) != 1 {
		t.Fatal("filled twice")
	}
}

func TestPairRefusals(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	ctx := context.Background()
	for _, hub := range []string{"http://hub.example.com", "https://hub.example.com/x", ""} {
		if err := e.d.StartPair(ctx, hub); !errors.Is(err, daemon.ErrInvalid) {
			t.Fatalf("hub %q: %v", hub, err)
		}
	}
	if err := e.d.StartPair(ctx, "http://127.0.0.1:1"); !errors.Is(err, daemon.ErrUnreachable) {
		t.Fatalf("no hub there: %v", err)
	}
	if st := e.d.Status(); st.State != daemon.StateUnpaired {
		t.Fatalf("state %+v", st)
	}
	e.pair(t)
	if err := e.d.StartPair(ctx, e.v.Hub); !errors.Is(err, daemon.ErrAlreadyPaired) {
		t.Fatalf("second pairing: %v", err)
	}
}

func TestSameKeyForARepeatedRound(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	r := e.pair(t)
	e.start(t)
	req := "lr_BBBBBBBBBBBBBBBBBBBBBB"
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter()})
	k := key(t, e.v)
	// vault repeats key_needed (it lost the answer): no second key within the window.
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter()})
	noKey(t, e.v, 500*time.Millisecond)
	// After the window it publishes again: the same key (a different one would trip vault's wire).
	time.Sleep(3 * time.Second)
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter()})
	if k2 := key(t, e.v); !bytes.Equal(k.Pub, k2.Pub) {
		t.Fatal("a repeated round got a different key")
	}
}

func TestKeyNeededRefusals(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	r := e.pair(t)
	e.start(t)
	for _, ev := range []wire.Event{
		{Type: wire.EventKeyNeeded, Req: "lr_short", Round: 1, NotAfter: notAfter()},
		{Type: wire.EventKeyNeeded, Req: "lr_CCCCCCCCCCCCCCCCCCCCCC", Round: 0, NotAfter: notAfter()},
		{Type: wire.EventKeyNeeded, Req: "lr_CCCCCCCCCCCCCCCCCCCCCC", Round: 1, NotAfter: time.Now().Unix() - 1},
		{Type: wire.EventKeyNeeded, Req: "lr_CCCCCCCCCCCCCCCCCCCCCC", Round: 1, NotAfter: time.Now().Add(time.Hour).Unix()},
	} {
		e.v.Push(r.ID, ev)
	}
	noKey(t, e.v, 700*time.Millisecond)
}

func TestEnvelopeRefusals(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	dev := e.dev

	// An envelope for a request vaultd made no key for.
	req0 := "lr_DDDDDDDDDDDDDDDDDDDDDD"
	k0 := login(t, e, r.ID, req0, target)
	k0.Req = "lr_EEEEEEEEEEEEEEEEEEEEEE"
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: k0.Req,
		Envelope: e.v.Seal(dev, k0, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "no_key" {
		t.Fatalf("report %+v", rep)
	}

	// The phone paired opens; another device is refused: device_changed, nothing filled.
	req1 := "lr_FFFFFFFFFFFFFFFFFFFFFF"
	k1 := login(t, e, r.ID, req1, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req1, Envelope: e.v.Seal(dev, k1, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	other := vaulttest.NewDevice()
	req2 := "lr_GGGGGGGGGGGGGGGGGGGGGG"
	k2 := login(t, e, r.ID, req2, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req2, Envelope: e.v.Seal(other, k2, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "device_changed" {
		t.Fatalf("report %+v", rep)
	}
	if st := e.d.Status(); st.LastError != "device_changed" {
		t.Fatalf("status %+v", st)
	}
	// The refusal stays shown while polls go on, and the paired phone still logs in.
	time.Sleep(200 * time.Millisecond)
	if st := e.d.Status(); st.LastError != "device_changed" {
		t.Fatalf("status after polls %+v", st)
	}
	req3 := "lr_HHHHHHHHHHHHHHHHHHHHHH"
	k3 := login(t, e, r.ID, req3, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req3, Envelope: e.v.Seal(dev, k3, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("the paired phone refused: %+v", rep)
	}

	// The probe key (round 1) was destroyed by cancel: an envelope to it does not open.
	req4 := "lr_IIIIIIIIIIIIIIIIIIIIII"
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req4, Round: 1, NotAfter: notAfter()})
	kp := key(t, e.v)
	e.v.Push(r.ID, wire.Event{Type: wire.EventCancel, Req: req4, Round: 1})
	time.Sleep(300 * time.Millisecond)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req4, Envelope: e.v.Seal(dev, kp, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "no_key" {
		t.Fatalf("cancelled key opened: %+v", rep)
	}
	if len(b.got) != 2 {
		t.Fatalf("fills: %d", len(b.got))
	}
}

func TestKeyExpires(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	r := e.pair(t)
	e.start(t)
	req := "lr_JJJJJJJJJJJJJJJJJJJJJJ"
	e.v.Push(r.ID, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: time.Now().Unix() + 2})
	k := key(t, e.v)
	time.Sleep(3500 * time.Millisecond)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(e.dev, k, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "no_key" {
		t.Fatalf("expired key opened: %+v", rep)
	}
}

func TestRevoked(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, store.NewMemory(dir), &recBackend{})
	r := e.pair(t)
	e.start(t)
	e.v.Revoke(r.ID)
	deadline := time.Now().Add(5 * time.Second)
	for e.d.Status().State != daemon.StateRevoked {
		if time.Now().After(deadline) {
			t.Fatalf("not revoked: %+v", e.d.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, _, err := store.NewMemory(dir).Previous(); !errors.Is(err, store.ErrNotPaired) {
		t.Fatal("the pairing survived a revoke")
	}
}

func TestUnpair(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	r := e.pair(t)
	if err := e.d.Unpair(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !e.v.Receiver(r.ID).Revoked || e.d.Status().State != daemon.StateUnpaired {
		t.Fatal("not unpaired")
	}
}

func TestRepairAfterRestart(t *testing.T) {
	for _, decision := range []string{wire.RepairApproved, "denied"} {
		t.Run(decision, func(t *testing.T) {
			dir := t.TempDir()
			e := newEnv(t, store.NewMemory(dir), &recBackend{})
			old := e.pair(t)
			oldTicket, _ := os.ReadFile(filepath.Join(dir, "ticket")) //nolint:gosec // G304: test temp dir
			// A restart: a new process with a new memory store over the same files.
			e.v.RepairAnswer = decision
			d2 := daemon.New(testConfig(store.NewMemory(dir), io.Discard, &recBackend{}))
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { _ = d2.Run(ctx); close(done) }()
			defer func() { cancel(); <-done }()
			want := daemon.StatePaired
			if decision == "denied" {
				want = daemon.StateRevoked
			}
			deadline := time.Now().Add(5 * time.Second)
			for d2.Status().State != want {
				if time.Now().After(deadline) {
					t.Fatalf("state %+v", d2.Status())
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !e.v.Receiver(old.ID).Revoked {
				t.Fatal("the old generation lives on")
			}
			if decision == "denied" {
				if _, _, err := store.NewMemory(dir).Previous(); !errors.Is(err, store.ErrNotPaired) {
					t.Fatal("state kept after a denied re-pair")
				}
				return
			}
			nr := e.v.Only()
			if nr == nil || nr.ID == old.ID || d2.Status().Fingerprint != confirm.Fingerprint(nr.Identity) {
				t.Fatal("no new generation")
			}
			st, ticket, err := store.NewMemory(dir).Previous()
			if err != nil || st.Rcv != nr.ID || ticket == string(oldTicket) {
				t.Fatal("the new ticket and id were not written")
			}
			// The phone pinned at pairing stays pinned across the re-pair.
			if !slices.Equal(st.Devices, []string{confirm.Encode(confirm.PublicKey(e.dev))}) {
				t.Fatalf("pin after the re-pair: %v", st.Devices)
			}
			req := "lr_AAAAAAAAAAAAAAAAAAAAAA"
			k := login(t, &env{v: e.v, d: d2}, nr.ID, req, target)
			e.v.Push(nr.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
				Envelope: e.v.Seal(e.dev, k, site, "a", "b", target, exp())})
			if rep := report(t, e.v); rep.Outcome != "done" {
				t.Fatalf("the paired phone after the re-pair: %+v", rep)
			}
		})
	}
}

// TestNoLeak runs a whole login with a marker password through the real Paseo backend against the fake Paseo, and
// looks for the marker everywhere it must never be: the logs (debug level), every body sent to vault, every Paseo
// tool argument, the status, and every file left in the state and workspace directories.
func TestNoLeak(t *testing.T) {
	cwd := t.TempDir()
	state := t.TempDir()
	fp := paseotest.New(cwd)
	defer fp.Close()
	pb, err := paseo.New(fp.Socket, nil)
	if err != nil {
		t.Fatal(err)
	}
	pb.PageWait, pb.Watch, pb.ResultWait, pb.Step, pb.UploadWait = 300*time.Millisecond, 300*time.Millisecond,
		200*time.Millisecond, 5*time.Millisecond, 200*time.Millisecond
	e := newEnv(t, store.NewMemory(state), pb)
	r := e.pair(t)
	e.start(t)
	if err := e.d.BindTarget(fp.Target(), "Fix the build"); err != nil {
		t.Fatal(err)
	}
	dev := e.dev
	req := "lr_KKKKKKKKKKKKKKKKKKKKKK"
	k := login(t, e, r.ID, req, fp.Target())
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(dev, k, site, markerLogin, markerPassword, fp.Target(), exp())})
	// The report names vaultd's own tab, which the agent continues in; its login tab was closed.
	if rep := report(t, e.v); rep.Outcome != "done" || rep.Tab == "" || rep.Tab == fp.Browser ||
		!wire.TabSyntax.MatchString(rep.Tab) || fp.AgentTabOpen() {
		t.Fatalf("report %+v", rep)
	}
	// A second login whose fill fails after the hand-over, in a new tab of the agent's.
	fp.Lock()
	fp.After.Password = true
	fp.Unlock()
	fp.Reset()
	fp.ReopenAgentTab()
	req2 := "lr_LLLLLLLLLLLLLLLLLLLLLL"
	k2 := login(t, e, r.ID, req2, fp.Target())
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req2,
		Envelope: e.v.Seal(dev, k2, site, markerLogin, markerPassword, fp.Target(), exp())})
	if rep := report(t, e.v); rep.Outcome != "rejected" || rep.Tab != "" || !fp.AgentTabOpen() {
		t.Fatalf("report %+v", rep)
	}
	e.halt()

	fp.Lock()
	if len(fp.Got) != 2 || fp.Got[0].Password != markerPassword {
		fp.Unlock()
		t.Fatal("the page did not get the values")
	}
	var calls []string
	for _, c := range fp.Calls {
		calls = append(calls, c.Raw)
	}
	fp.Unlock()
	status, _ := json.Marshal(e.d.Status())
	haystacks := map[string]string{"logs": e.logs.String(), "status": string(status),
		"paseo calls": strings.Join(calls, "\n")}
	for i, b := range e.v.Bodies {
		haystacks["vault body "+string(rune('a'+i%26))] = string(b)
	}
	for _, dir := range []string{cwd, state} {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, _ := os.ReadFile(path) //nolint:gosec // G304: test temp dir
			haystacks["file "+d.Name()] = string(data)
			return nil
		})
	}
	for where, s := range haystacks {
		for _, m := range []string{markerPassword, markerLogin} {
			if strings.Contains(s, m) {
				t.Errorf("a value leaked into %s", where)
			}
		}
	}
	if !strings.Contains(e.logs.String(), "fill finished") {
		t.Fatal("the logs are not captured")
	}
}

// waitLastError waits until d's last error is want.
func waitLastError(t *testing.T, d *daemon.Daemon, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for d.Status().LastError != want {
		if time.Now().After(deadline) {
			t.Fatalf("last error %q, want %q", d.Status().LastError, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Paseo refuses vaultd (here its agent endpoint is turned off, 404): the fill ends backend_unavailable/paseo_auth and
// the status says paseo_auth. Once Paseo takes vaultd again the next fill works and clears it; a Paseo that is down
// then says paseo_unavailable, and so does a missing owner socket (Paseo not running).
func TestPaseoAuth(t *testing.T) {
	fp := paseotest.New(t.TempDir())
	defer fp.Close()
	fp.Disabled = true
	blogs := &syncBuf{} // the backend's own debug log
	pb, err := paseo.New(fp.Socket, slog.New(slog.NewTextHandler(blogs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	pb.PageWait, pb.Watch, pb.ResultWait, pb.Step, pb.UploadWait = 300*time.Millisecond, 300*time.Millisecond,
		200*time.Millisecond, 5*time.Millisecond, 200*time.Millisecond
	e := newEnv(t, store.NewMemory(""), pb)
	r := e.pair(t)
	e.start(t)
	if err := e.d.BindTarget(fp.Target(), "Fix the build"); err != nil {
		t.Fatal(err)
	}
	fillOnce := func(req string) vaulttest.Report {
		k := login(t, e, r.ID, req, fp.Target())
		e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
			Envelope: e.v.Seal(e.dev, k, site, markerLogin, markerPassword, fp.Target(), exp())})
		return report(t, e.v)
	}

	if rep := fillOnce("lr_MMMMMMMMMMMMMMMMMMMMMM"); rep.Outcome != "backend_unavailable" || rep.Detail != "paseo_auth" {
		t.Fatalf("refused: %+v", rep)
	}
	waitLastError(t, e.d, "paseo_auth")

	fp.Lock()
	fp.Disabled = false
	fp.Unlock()
	if rep := fillOnce("lr_NNNNNNNNNNNNNNNNNNNNNN"); rep.Outcome != "done" {
		t.Fatalf("taken: %+v", rep)
	}
	waitLastError(t, e.d, "")

	fp.Lock()
	fp.Down = true
	fp.Unlock()
	fp.Reset()
	fp.ReopenAgentTab()
	if rep := fillOnce("lr_PPPPPPPPPPPPPPPPPPPPPP"); rep.Outcome != "backend_unavailable" || rep.Detail != "list_tabs" {
		t.Fatalf("Paseo down: %+v", rep)
	}
	waitLastError(t, e.d, "paseo_unavailable")

	if err := os.Remove(fp.Socket); err != nil {
		t.Fatal(err)
	}
	if rep := fillOnce("lr_QQQQQQQQQQQQQQQQQQQQQQ"); rep.Outcome != "backend_unavailable" || rep.Detail != "paseo_socket" {
		t.Fatalf("no socket: %+v", rep)
	}
	waitLastError(t, e.d, "paseo_unavailable")
	e.halt()

	if !strings.Contains(e.logs.String(), "fill finished") || !strings.Contains(blogs.String(), "paseo fill ended") {
		t.Fatal("the logs are not captured")
	}
}

// Polls that come back at once and empty mean that another copy is polling: vaultd says so and slows down.
func TestSupersededPolls(t *testing.T) {
	v := vaulttest.New()
	defer v.Close()
	cfg := testConfig(store.NewMemory(""), io.Discard, &recBackend{})
	cfg.QuickPoll = 10 * time.Second
	d := daemon.New(cfg)
	pairWith(t, v, d, vaulttest.NewDevice())
	v.HoldMax = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for d.Status().LastError != "poll_superseded" {
		if time.Now().After(deadline) {
			t.Fatalf("not detected: %+v", d.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// issuerSpelling is the same loopback server under another name: the hub calls itself localhost, vaultd was typed
// 127.0.0.1.
func issuerSpelling(t *testing.T, v *vaulttest.Vault) string {
	t.Helper()
	i := strings.LastIndex(v.Hub, ":")
	if i < 0 || !strings.HasPrefix(v.Hub, "http://127.0.0.1") {
		t.Fatalf("unexpected fake address %s", v.Hub)
	}
	return "http://localhost" + v.Hub[i:]
}

// TestIssuerFromThePairAnswer: what statements and envelopes are bound to is the hub's name in the pair answer, not
// the address typed at pairing. The fake checks the key statement and seals the envelope against its issuer, so a
// login only works when vaultd used it; the issuer also survives a memory-mode re-pair.
func TestIssuerFromThePairAnswer(t *testing.T) {
	dir := t.TempDir()
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(dir), b)
	e.v.Issuer = issuerSpelling(t, e.v)
	r := e.pair(t)
	st, _, err := store.NewMemory(dir).Previous()
	if err != nil || st.Hub != e.v.Hub || st.Issuer != e.v.Issuer {
		t.Fatalf("state %+v (%v): want the typed hub %s and the issuer %s", st, err, e.v.Hub, e.v.Issuer)
	}
	e.start(t)
	req := "lr_AAAAAAAAAAAAAAAAAAAAAA"
	k := login(t, e, r.ID, req, target)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(e.dev, k, site, "bella@example.com", "pw-1", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	e.halt()

	// A restart: the re-pair carries the issuer, and the new generation signs against it.
	d2 := daemon.New(testConfig(store.NewMemory(dir), io.Discard, &recBackend{}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d2.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for d2.Status().State != daemon.StatePaired {
		if time.Now().After(deadline) {
			t.Fatalf("not re-paired: %+v", d2.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	nr := e.v.Only()
	if nr == nil || nr.ID == r.ID {
		t.Fatal("no new generation")
	}
	e.v.Push(nr.ID, wire.Event{Type: wire.EventKeyNeeded, Req: "lr_BBBBBBBBBBBBBBBBBBBBBB", Round: 1, NotAfter: notAfter()})
	if k := key(t, e.v); k.Rcv != nr.ID {
		t.Fatalf("key for %s", k.Rcv)
	}
	if st, _, err := store.NewMemory(dir).Previous(); err != nil || st.Issuer != e.v.Issuer || st.Rcv != nr.ID {
		t.Fatalf("state after the re-pair: %+v (%v)", st, err)
	}
}

// TestPairStartIssuer: pair_start must name the hub's issuer as a plain https URL (or a loopback http one); without
// it, or with another, nothing starts and nothing is kept.
func TestPairStartIssuer(t *testing.T) {
	for _, bad := range []string{"", "https://hub.example.com/", "ftp://hub.example.com", "https://u:p@hub.example.com",
		"https://hub.example.com?x=1", "hub.example.com", "https://hub example.com", "http://hub.example.com"} {
		e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
		e.v.Issuer, e.v.OmitIssuer = bad, bad == ""
		if err := e.d.StartPair(context.Background(), e.v.Hub); !errors.Is(err, daemon.ErrInvalid) {
			t.Errorf("issuer %q: %v, want invalid", bad, err)
		}
		if st := e.d.Status(); st.State != daemon.StateUnpaired {
			t.Errorf("issuer %q: state %s", bad, st.State)
		}
		if _, err := e.st.Load(); !errors.Is(err, store.ErrNotPaired) {
			t.Errorf("issuer %q: a pairing was kept", bad)
		}
	}
}

// A re-pair approved on another phone pins that phone in place of the old one (the answer's device).
func TestRepairPinsTheApprovingPhone(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, store.NewMemory(dir), &recBackend{})
	e.pair(t)
	phone := vaulttest.NewDevice()
	e.v.SetRepairDevice(phone)
	d2 := daemon.New(testConfig(store.NewMemory(dir), io.Discard, &recBackend{}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d2.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitState(t, d2, daemon.StatePaired)
	st, _, err := store.NewMemory(dir).Previous()
	if err != nil || !slices.Equal(st.Devices, []string{confirm.Encode(confirm.PublicKey(phone))}) {
		t.Fatalf("pin after the re-pair: %v %v", st.Devices, err)
	}
	nr := e.v.Only()
	run := func(dev *ecdsa.PrivateKey, req string) vaulttest.Report {
		k := login(t, &env{v: e.v, d: d2}, nr.ID, req, target)
		e.v.Push(nr.ID, wire.Event{Type: wire.EventEnvelope, Req: req, Envelope: e.v.Seal(dev, k, site, "a", "b", target, exp())})
		return report(t, e.v)
	}
	if rep := run(e.dev, "lr_AAAAAAAAAAAAAAAAAAAAAA"); rep.Detail != "device_changed" {
		t.Fatalf("the old phone after the re-pair: %+v", rep)
	}
	if rep := run(phone, "lr_BBBBBBBBBBBBBBBBBBBBBB"); rep.Outcome != "done" {
		t.Fatalf("the approving phone: %+v", rep)
	}
}
