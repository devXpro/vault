package daemon_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/vaultd/vaulttest"
	"github.com/devXpro/vault/internal/wire"
)

const (
	code           = "ABCDE12345"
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
	logs *syncBuf
	stop context.CancelFunc
	done chan struct{}
}

func newEnv(t *testing.T, st store.Store, bs ...backend.Backend) *env {
	t.Helper()
	v := vaulttest.New()
	t.Cleanup(v.Close)
	logs := &syncBuf{}
	d := daemon.New(daemon.Config{Store: st, Backends: bs, Version: "test", QuickPoll: 50 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	return &env{v: v, d: d, st: st, logs: logs}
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

func (e *env) pair(t *testing.T) *vaulttest.Receiver {
	t.Helper()
	e.v.AddCode(code)
	if err := e.d.Pair(context.Background(), e.v.Hub, "mac", "abcde-12345"); err != nil {
		t.Fatal(err)
	}
	r := e.v.Only()
	if r == nil {
		t.Fatal("not paired")
	}
	return r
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

// login runs one request through both rounds (probe, real key) and returns the round-2 key.
func login(t *testing.T, e *env, rcv, req string) vaulttest.Key {
	t.Helper()
	e.v.Push(rcv, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 1, NotAfter: notAfter()})
	k1 := key(t, e.v)
	if k1.Req != req || k1.Round != 1 {
		t.Fatalf("probe key for %s/%d", k1.Req, k1.Round)
	}
	e.v.Push(rcv, wire.Event{Type: wire.EventCancel, Req: req, Round: 1})
	e.v.Push(rcv, wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter()})
	k2 := key(t, e.v)
	if k2.Round != 2 || bytes.Equal(k1.Pub, k2.Pub) {
		t.Fatal("round 2 must get a new key")
	}
	return k2
}

func exp() int64 { return time.Now().Add(time.Minute).Unix() }

// The report carries the backend's tab after done and needs_code only, and only when it has the syntax of a tab.
func TestReportCarriesTab(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	dev := vaulttest.NewDevice()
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
	} {
		b.mu.Lock()
		b.outcome, b.tab = c.outcome, c.tab
		b.mu.Unlock()
		req := "lr_TTTTTTTTTTTTTTTTTTTTT" + string(rune('A'+i))
		k := login(t, e, r.ID, req)
		e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
			Envelope: e.v.Seal(dev, k, site, "bella@example.com", "pw", target, exp())})
		if rep := report(t, e.v); rep.Outcome != string(c.outcome) || rep.Tab != c.want {
			t.Fatalf("case %d: report %+v, want tab %q", i, rep, c.want)
		}
	}
}

func TestPairLoginReport(t *testing.T) {
	b := &recBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	st := e.d.Status()
	if st.State != daemon.StatePaired || st.Fingerprint != confirm.Fingerprint(r.Identity) || st.Name != "mac" {
		t.Fatalf("status after pairing: %+v", st)
	}
	if r.Mode != wire.ModeMemory || len(r.Backends) != 1 || r.Backends[0] != "browser" {
		t.Fatalf("pair payload: %+v", r)
	}
	e.start(t)
	req := "lr_AAAAAAAAAAAAAAAAAAAAAA"
	k := login(t, e, r.ID, req)
	dev := vaulttest.NewDevice()
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(dev, k, site, "bella@example.com", "pw-1", target, exp())})
	rep := report(t, e.v)
	if rep.Req != req || rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	if len(b.got) != 1 || b.got[0] != "bella@example.com|pw-1" || b.origins[0][0] != "https://bank.example" {
		t.Fatalf("backend got %v", b.got)
	}
	st = e.d.Status()
	if len(st.DeviceFingerprints) != 1 || st.DeviceFingerprints[0] != confirm.Fingerprint(confirm.PublicKey(dev)) {
		t.Fatalf("device not pinned: %+v", st)
	}
	if len(st.Recent) != 1 || st.Recent[0].Outcome != "done" {
		t.Fatalf("recent %+v", st.Recent)
	}
	// A repeated envelope event (vault missed the report) repeats the report, not the fill.
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(dev, k, site, "x", "y", target, exp())})
	time.Sleep(500 * time.Millisecond)
	if len(b.got) != 1 {
		t.Fatal("filled twice")
	}
}

func TestPairRefusals(t *testing.T) {
	e := newEnv(t, store.NewMemory(""), &recBackend{})
	ctx := context.Background()
	if err := e.d.Pair(ctx, e.v.Hub, "mac", "short"); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("bad code: %v", err)
	}
	if err := e.d.Pair(ctx, e.v.Hub, "Mac!", code); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("bad name: %v", err)
	}
	if err := e.d.Pair(ctx, "http://hub.example.com", "mac", code); !errors.Is(err, daemon.ErrInvalid) {
		t.Fatalf("plain http hub: %v", err)
	}
	if err := e.d.Pair(ctx, e.v.Hub, "mac", code); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("unknown code: %v", err)
	}
	e.pair(t)
	if err := e.d.Pair(ctx, e.v.Hub, "mac2", code); !errors.Is(err, daemon.ErrAlreadyPaired) {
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
	dev := vaulttest.NewDevice()

	// An envelope for a request vaultd made no key for.
	req0 := "lr_DDDDDDDDDDDDDDDDDDDDDD"
	k0 := login(t, e, r.ID, req0)
	k0.Req = "lr_EEEEEEEEEEEEEEEEEEEEEE"
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: k0.Req,
		Envelope: e.v.Seal(dev, k0, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "no_key" {
		t.Fatalf("report %+v", rep)
	}

	// The first envelope pins its device; another device is refused and shown.
	req1 := "lr_FFFFFFFFFFFFFFFFFFFFFF"
	k1 := login(t, e, r.ID, req1)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req1, Envelope: e.v.Seal(dev, k1, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	other := vaulttest.NewDevice()
	req2 := "lr_GGGGGGGGGGGGGGGGGGGGGG"
	k2 := login(t, e, r.ID, req2)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req2, Envelope: e.v.Seal(other, k2, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "envelope_invalid" || rep.Detail != "device_unpinned" {
		t.Fatalf("report %+v", rep)
	}
	fp := confirm.Fingerprint(confirm.PublicKey(other))
	if st := e.d.Status(); st.RefusedDevice != fp || st.LastError != "device_unpinned" {
		t.Fatalf("status %+v", st)
	}
	if err := e.d.TrustDevice("AAAA BBBB CCCC DDDD", false); !errors.Is(err, daemon.ErrUnknownDevice) {
		t.Fatalf("trusted an unseen device: %v", err)
	}
	if err := e.d.TrustDevice(strings.ToLower(strings.ReplaceAll(fp, " ", "-")), false); err != nil {
		t.Fatal(err)
	}
	req3 := "lr_HHHHHHHHHHHHHHHHHHHHHH"
	k3 := login(t, e, r.ID, req3)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req3, Envelope: e.v.Seal(other, k3, site, "a", "b", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("trusted device refused: %+v", rep)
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
		Envelope: e.v.Seal(vaulttest.NewDevice(), k, site, "a", "b", target, exp())})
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
			d2 := daemon.New(daemon.Config{Store: store.NewMemory(dir), Backends: []backend.Backend{&recBackend{}},
				Log: slog.New(slog.DiscardHandler), QuickPoll: 50 * time.Millisecond})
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
	pb, err := paseo.New(fp.Server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	pb.PageWait, pb.Settle, pb.Step, pb.UploadWait = 300*time.Millisecond, 200*time.Millisecond, 5*time.Millisecond,
		200*time.Millisecond
	e := newEnv(t, store.NewMemory(state), pb)
	r := e.pair(t)
	e.start(t)
	if err := e.d.BindTarget(fp.Target(), "Fix the build"); err != nil {
		t.Fatal(err)
	}
	dev := vaulttest.NewDevice()
	req := "lr_KKKKKKKKKKKKKKKKKKKKKK"
	k := login(t, e, r.ID, req)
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
	k2 := login(t, e, r.ID, req2)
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

// Polls that come back at once and empty mean that another copy is polling: vaultd says so and slows down.
func TestSupersededPolls(t *testing.T) {
	v := vaulttest.New()
	defer v.Close()
	d := daemon.New(daemon.Config{Store: store.NewMemory(""), Backends: []backend.Backend{&recBackend{}},
		Log: slog.New(slog.DiscardHandler), QuickPoll: 10 * time.Second})
	v.HoldMax = 10 * time.Millisecond
	v.AddCode(code)
	if err := d.Pair(context.Background(), v.Hub, "mac", code); err != nil {
		t.Fatal(err)
	}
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
	k := login(t, e, r.ID, req)
	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.Seal(vaulttest.NewDevice(), k, site, "bella@example.com", "pw-1", target, exp())})
	if rep := report(t, e.v); rep.Outcome != "done" {
		t.Fatalf("report %+v", rep)
	}
	e.halt()

	// A restart: the re-pair carries the issuer, and the new generation signs against it.
	d2 := daemon.New(daemon.Config{Store: store.NewMemory(dir), Backends: []backend.Backend{&recBackend{}},
		Log: slog.New(slog.DiscardHandler), QuickPoll: 50 * time.Millisecond})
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

// TestPairAnswerWithoutIssuer: a vault that does not name its hub (older) leaves the typed address in charge.
func TestPairAnswerWithoutIssuer(t *testing.T) {
	e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
	e.v.OmitIssuer = true
	r := e.pair(t)
	e.start(t)
	k := login(t, e, r.ID, "lr_AAAAAAAAAAAAAAAAAAAAAA")
	if k.Round != 2 {
		t.Fatalf("round %d", k.Round)
	}
}

// TestPairAnswerInvalidIssuer: an issuer that is not a plain https URL is refused and nothing is kept.
func TestPairAnswerInvalidIssuer(t *testing.T) {
	for _, bad := range []string{"https://hub.example.com/", "ftp://hub.example.com", "https://u:p@hub.example.com",
		"https://hub.example.com?x=1", "hub.example.com", "https://hub example.com", "http://hub.example.com"} {
		e := newEnv(t, store.NewMemory(t.TempDir()), &recBackend{})
		e.v.Issuer = bad
		e.v.AddCode(code)
		if err := e.d.Pair(context.Background(), e.v.Hub, "mac", code); !errors.Is(err, daemon.ErrInvalid) {
			t.Errorf("issuer %q: %v, want invalid", bad, err)
		}
		if _, err := e.st.Load(); !errors.Is(err, store.ErrNotPaired) {
			t.Errorf("issuer %q: a pairing was kept", bad)
		}
	}
}
