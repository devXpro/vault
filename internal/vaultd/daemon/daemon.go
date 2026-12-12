// Package daemon is vaultd's core (docs/PROTOCOL.md §9): pairing, the pull loop, short-lived keys and their
// statements, opening envelopes, running fills, reports, re-pairing in memory mode, and the status the control socket
// shows.
package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// States of the daemon (§9.3).
const (
	StateUnpaired  = "unpaired"
	StatePaired    = "paired"
	StateRepairing = "repairing"
	StateRevoked   = "revoked"
)

// Timings of the protocol.
const (
	pollWait       = wire.MaxWait // seconds a poll is held
	onlineFor      = 40 * time.Second
	maxBackoff     = 60 * time.Second
	reportFor      = 60 * time.Second // how long a report is retried
	doneKeep       = 10 * time.Minute // how long a request's outcome is remembered for repeats
	maxKeyAhead    = 5 * time.Minute
	clockSkew      = 2 * time.Minute
	republishAfter = 3 * time.Second
	recentFills    = 10
)

// Errors of Pair, TrustDevice and Unpair; their text is the control socket's error code.
var (
	ErrAlreadyPaired = errors.New("already_paired")
	ErrInvalid       = errors.New("invalid")
	ErrUnknownDevice = errors.New("unknown_device")
	ErrNotPaired     = errors.New("not_paired")
	ErrFingerprint   = errors.New("fingerprint_mismatch")
	ErrStore         = errors.New("store")
)

// Config is what a daemon needs.
type Config struct {
	Store    store.Store
	Backends []backend.Backend
	Log      *slog.Logger
	Version  string
	// NewClient makes the receiver API client for a hub (api.New by default; tests point it at a fake).
	NewClient func(hub string) *api.Client
	// Now is the clock (time.Now by default).
	Now func() time.Time
	// QuickPoll is how fast an empty poll answer must come to count as cut short by another copy's poll (1 s by
	// default; vault holds a poll 25 s).
	QuickPoll time.Duration
}

// Fill is a fill's outcome as status shows it.
type Fill struct {
	Req     string `json:"req"`
	Outcome string `json:"outcome"`
	At      int64  `json:"at"`
}

// Status is what the control socket's status answers. Nothing secret.
type Status struct {
	State              string   `json:"state"`
	Mode               string   `json:"mode"`
	Name               string   `json:"name,omitempty"`
	Hub                string   `json:"hub,omitempty"`
	Fingerprint        string   `json:"fingerprint,omitempty"`
	Online             bool     `json:"online"`
	DeviceFingerprints []string `json:"device_fingerprints"`
	RefusedDevice      string   `json:"refused_device,omitempty"`
	// UnconfirmedDevices are pinned on first use and not yet confirmed against the app (SR2 L3).
	UnconfirmedDevices []string `json:"unconfirmed_devices"`
	// ExpectedDevices are the phones named at pairing, while none is pinned yet.
	ExpectedDevices []string `json:"expected_devices,omitempty"`
	// PinsSuspect: an envelope came from an unknown device while others are pinned. Either the phone changed, or the
	// pinned key is not the person's phone (a forged first login): replace rather than add, unless both phones are
	// the person's.
	PinsSuspect bool   `json:"pins_suspect,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	Version     string `json:"version"`
	Recent      []Fill `json:"recent"`
}

// shortKey is one short-lived key: for one request and round, in memory only.
type shortKey struct {
	priv      *ecdh.PrivateKey
	pub       []byte
	notAfter  int64
	published time.Time
}

// doneReq is a request vaultd finished: its outcome, and whether vault has the report.
type doneReq struct {
	outcome   backend.Outcome
	detail    string
	tab       string // the tab handed to the agent after done or needs_code, "" when none
	reported  bool
	reporting bool
	at        time.Time
}

// Daemon is one vaultd.
type Daemon struct {
	cfg Config
	log *slog.Logger

	mu        sync.Mutex
	state     string
	pairing   *store.Pairing
	client    *api.Client
	lastPoll  time.Time
	lastError string
	refused   []byte
	keys      map[string]map[int]*shortKey
	done      map[string]*doneReq
	filling   map[string]bool
	recent    []Fill
	targets   map[string]*sync.Mutex
	wake      chan struct{}
	fills     sync.WaitGroup
	inst      string                 // this process's instance id (wire.Common.Inst), new at every start
	bound     map[string]boundTarget // targets vault_target made (BindTarget)
}

// New is a daemon; Run starts it.
func New(cfg Config) *Daemon {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.NewClient == nil {
		cfg.NewClient = api.New
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.QuickPoll == 0 {
		cfg.QuickPoll = time.Second
	}
	return &Daemon{
		cfg:     cfg,
		log:     cfg.Log,
		state:   StateUnpaired,
		keys:    map[string]map[int]*shortKey{},
		done:    map[string]*doneReq{},
		filling: map[string]bool{},
		targets: map[string]*sync.Mutex{},
		wake:    make(chan struct{}, 1),
		inst:    wire.Nonce(),
		bound:   map[string]boundTarget{},
	}
}

func (d *Daemon) now() time.Time { return d.cfg.Now() }

// prefixes are the backend prefixes vaultd runs.
func (d *Daemon) prefixes() []string {
	out := make([]string, 0, len(d.cfg.Backends))
	for _, b := range d.cfg.Backends {
		out = append(out, b.Prefix())
	}
	return out
}

// backendFor is the backend for a target prefix, nil when vaultd runs none.
func (d *Daemon) backendFor(prefix string) backend.Backend {
	for _, b := range d.cfg.Backends {
		if b.Prefix() == prefix {
			return b
		}
	}
	return nil
}

func (d *Daemon) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Status is the daemon's state for the control socket.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{
		State:              d.state,
		Mode:               d.cfg.Store.Mode(),
		Online:             d.state == StatePaired && !d.lastPoll.IsZero() && d.now().Sub(d.lastPoll) < onlineFor,
		DeviceFingerprints: []string{},
		UnconfirmedDevices: []string{},
		LastError:          d.lastError,
		Version:            d.cfg.Version,
		Recent:             slices.Clone(d.recent),
	}
	if s.Recent == nil {
		s.Recent = []Fill{}
	}
	if p := d.pairing; p != nil {
		s.Name, s.Hub, s.Fingerprint = p.Name, p.Hub, p.Fingerprint()
		s.DeviceFingerprints = p.DeviceFingerprints()
		s.UnconfirmedDevices = p.UnconfirmedFingerprints()
		if len(p.Devices) == 0 {
			s.ExpectedDevices = slices.Clone(p.Expect)
		}
		s.PinsSuspect = d.refused != nil && len(p.Devices) > 0
	}
	if d.refused != nil {
		s.RefusedDevice = confirm.Fingerprint(d.refused)
	}
	return s
}

// NormalizeCode normalises a pairing code (§3): upper case, spaces and dashes removed, O→0, I and L→1; it must then
// be 10 characters of Crockford base32.
func NormalizeCode(code string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", r) {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != 10 {
		return "", false
	}
	return b.String(), true
}

// Pair pairs with vault on hub under name with a pairing code (§8.3) and keeps the pairing.
func (d *Daemon) Pair(ctx context.Context, hub, name, code string) error {
	return d.PairExpecting(ctx, hub, name, code, nil)
}

// PairExpecting is Pair with the fingerprints of the phones the person expects to approve logins: the first envelope
// pins its device only if it is one of them.
func (d *Daemon) PairExpecting(ctx context.Context, hub, name, code string, devices []string) error {
	expect, ok := expectedDevices(devices)
	if !ok {
		return ErrInvalid
	}
	hub, err := api.NormalizeHub(hub)
	if err != nil || !wire.ReceiverName.MatchString(name) {
		return ErrInvalid
	}
	code, ok = NormalizeCode(code)
	if !ok {
		return ErrInvalid
	}
	d.mu.Lock()
	if d.pairing != nil || d.state == StateRepairing {
		d.mu.Unlock()
		return ErrAlreadyPaired
	}
	d.mu.Unlock()
	if _, err := d.cfg.Store.Load(); err == nil {
		return ErrAlreadyPaired
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pub := confirm.PublicKey(priv)
	client := d.cfg.NewClient(hub)
	var ans wire.PairAnswer
	err = client.Call(ctx, priv, wire.OpPair, wire.Pair{
		Code: code, Name: name, Pub: confirm.Encode(pub), Backends: d.prefixes(), Mode: d.cfg.Store.Mode(),
		TS: d.now().Unix(), N: wire.Nonce(),
	}, &ans)
	if err != nil {
		d.log.Warn("pairing refused", "error", api.Code(err))
		return err
	}
	if !wire.ReceiverID.MatchString(ans.Rcv) || !wire.Capability.MatchString(ans.Cap) {
		return ErrInvalid
	}
	if ans.Fingerprint != confirm.Fingerprint(pub) {
		d.log.Warn("pairing answer names another key: not paired")
		return ErrFingerprint
	}
	memory := d.cfg.Store.Mode() == wire.ModeMemory
	if memory && !wire.Capability.MatchString(ans.Ticket) {
		return ErrInvalid
	}
	p := &store.Pairing{V: 1, Hub: hub, Name: name, Rcv: ans.Rcv, Cap: ans.Cap, Mode: d.cfg.Store.Mode(),
		Backends: d.prefixes(), Expect: expect}
	if ans.Hub != "" {
		// What the hub binds statements and envelopes to is what it says it is, not what was typed.
		if !api.ValidIssuer(ans.Hub) {
			d.log.Warn("pairing answer names an invalid hub: not paired")
			return ErrInvalid
		}
		p.Issuer = ans.Hub
	}
	if memory {
		p.Ticket = ans.Ticket
	}
	if err := p.SetKey(priv, !memory); err != nil {
		return err
	}
	if err := d.cfg.Store.Save(p); err != nil {
		d.log.Error("cannot keep the pairing", "error", err.Error())
		return ErrStore
	}
	d.adopt(p, client)
	d.log.Info("paired", "name", name, "rcv", ans.Rcv, "fingerprint", ans.Fingerprint)
	return nil
}

// adopt makes p the current pairing.
func (d *Daemon) adopt(p *store.Pairing, client *api.Client) {
	d.mu.Lock()
	d.pairing, d.client = p, client
	d.state, d.lastError, d.refused = StatePaired, "", nil
	d.lastPoll = time.Time{}
	d.mu.Unlock()
	d.signal()
}

// fpRe is a normalised device fingerprint (confirm.Fingerprint without spaces): 16 characters of base32.
var fpRe = regexp.MustCompile(`^[A-Z2-7]{16}$`)

// maxExpected bounds the phones named at pairing.
const maxExpected = 4

// expectedDevices normalises the fingerprints named at pairing; false when one is not a fingerprint.
func expectedDevices(devices []string) ([]string, bool) {
	if len(devices) > maxExpected {
		return nil, false
	}
	var out []string
	for _, fp := range devices {
		n := store.NormFP(fp)
		if !fpRe.MatchString(n) {
			return nil, false
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, true
}

// TrustDevice handles the person's word on a device fingerprint (§9.2 trust-device, SR2 L3). For the device an
// envelope was refused for, it pins it: in place of every pinned device with replace (the phone changed, or the pinned
// key was never the person's phone), next to them without. For a device pinned on first use, it confirms it.
func (d *Daemon) TrustDevice(fp string, replace bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pairing == nil {
		return ErrNotPaired
	}
	p := d.pairing
	want := store.NormFP(fp)
	refused := d.refused != nil && want == store.NormFP(confirm.Fingerprint(d.refused))
	switch {
	case refused:
		if replace {
			p.Devices, p.Unconfirmed = nil, nil
		}
		p.Pin(d.refused)
	case slices.ContainsFunc(p.UnconfirmedFingerprints(), func(u string) bool { return store.NormFP(u) == want }):
		p.Unconfirmed = slices.DeleteFunc(p.Unconfirmed, func(dv string) bool {
			b, err := confirm.DecodeKey(dv)
			return err == nil && store.NormFP(confirm.Fingerprint(b)) == want
		})
	default:
		return ErrUnknownDevice
	}
	p.Expect = nil
	if err := d.cfg.Store.Save(p); err != nil {
		d.log.Error("cannot keep the pinned device", "error", err.Error())
		return ErrStore
	}
	d.log.Info("device trusted", "device", want, "replace", replace)
	if refused {
		d.refused = nil
		if d.lastError == "device_unpinned" {
			d.lastError = ""
		}
	}
	return nil
}

// ForgetDevice removes a pinned device by its fingerprint. With none left, the next envelope pins its device again
// (only one the person named at pairing, if any).
func (d *Daemon) ForgetDevice(fp string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pairing == nil {
		return ErrNotPaired
	}
	if !d.pairing.Unpin(fp) {
		return ErrUnknownDevice
	}
	if err := d.cfg.Store.Save(d.pairing); err != nil {
		d.log.Error("cannot forget the device", "error", err.Error())
		return ErrStore
	}
	d.log.Info("device forgotten", "device", store.NormFP(fp))
	return nil
}

// Targets the Paseo plugin's vault_target tool made (SR2 L6): vaultd fills only a target an agent asked for itself,
// within targetLife, and names that agent on the confirmation.
const (
	targetLife = 30 * time.Minute
	maxTargets = 256
)

type boundTarget struct {
	label string
	until time.Time
}

// BindTarget records that the agent the target names made it with vault_target; label is that agent's title, shown
// to the person on the confirmation ("" for none).
func (d *Daemon) BindTarget(target, label string) error {
	if len(target) > 256 || label != "" && !validLabel(label) {
		return ErrInvalid
	}
	if b := d.backendFor(backend.Prefix(target)); b == nil || !b.ValidTarget(target) {
		return ErrInvalid
	}
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for t, bt := range d.bound {
		if now.After(bt.until) {
			delete(d.bound, t)
		}
	}
	if _, ok := d.bound[target]; !ok && len(d.bound) >= maxTargets {
		return ErrInvalid
	}
	d.bound[target] = boundTarget{label: label, until: now.Add(targetLife)}
	return nil
}

// targetLabel is the label of a bound target, and whether it is bound now.
func (d *Daemon) targetLabel(target string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	bt, ok := d.bound[target]
	if !ok || d.now().After(bt.until) {
		return "", false
	}
	return bt.label, true
}

func validLabel(s string) bool { return utf8.ValidString(s) && wire.LabelSyntax.MatchString(s) }

// Unpair tells vault (when it is reachable) and forgets the pairing.
func (d *Daemon) Unpair(ctx context.Context) error {
	d.mu.Lock()
	p, client := d.pairing, d.client
	d.mu.Unlock()
	if p == nil {
		if pp, err := d.cfg.Store.Load(); err == nil {
			p, client = pp, d.cfg.NewClient(pp.Hub)
		}
	}
	if p != nil && client != nil {
		if key, err := p.Key(); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := client.Call(cctx, key, wire.OpUnpair, d.common(p), nil)
			cancel()
			if err != nil {
				d.log.Warn("unpair not confirmed by vault; forgetting anyway", "error", api.Code(err))
			}
		}
	}
	return d.Forget()
}

// Forget deletes the pairing here only.
func (d *Daemon) Forget() error {
	err := d.cfg.Store.Delete()
	d.mu.Lock()
	d.pairing, d.client = nil, nil
	d.state, d.refused = StateUnpaired, nil
	d.keys = map[string]map[int]*shortKey{}
	d.mu.Unlock()
	d.signal()
	if err != nil {
		d.log.Error("cannot delete the pairing", "error", err.Error())
		return ErrStore
	}
	d.log.Info("pairing forgotten")
	return nil
}

// revoked handles vault's revoke: stop, wipe the pairing, say so.
func (d *Daemon) revoked(why string) {
	if err := d.cfg.Store.Delete(); err != nil {
		d.log.Error("cannot delete the revoked pairing", "error", err.Error())
	}
	d.mu.Lock()
	d.pairing, d.client = nil, nil
	d.state, d.lastError = StateRevoked, why
	d.keys = map[string]map[int]*shortKey{}
	d.mu.Unlock()
	d.log.Warn("vault revoked this receiver: it stops; pair it again with vaultd pair", "reason", why)
}

// Run is the daemon until ctx ends: it loads the pairing (or re-pairs in memory mode), then polls.
func (d *Daemon) Run(ctx context.Context) error {
	go d.sweep(ctx)
	backoff := time.Duration(0)
	quick := 0
	for ctx.Err() == nil {
		d.mu.Lock()
		p, client, state := d.pairing, d.client, d.state
		d.mu.Unlock()
		if p == nil {
			if state == StateUnpaired {
				if lp, err := d.cfg.Store.Load(); err == nil {
					d.adopt(lp, d.cfg.NewClient(lp.Hub))
					d.log.Info("pairing loaded", "name", lp.Name, "rcv", lp.Rcv)
					continue
				} else if !errors.Is(err, store.ErrNotPaired) {
					d.setError("store")
					d.log.Error("cannot load the pairing", "error", err.Error())
				}
				if mem, ok := d.cfg.Store.(*store.Memory); ok {
					if st, ticket, err := mem.Previous(); err == nil {
						d.repair(ctx, mem, st, ticket)
						continue
					}
				}
			}
			d.idle(ctx, 10*time.Second)
			continue
		}
		start := d.now()
		ans, err := d.poll(ctx, p, client)
		if ctx.Err() != nil {
			break
		}
		switch {
		case err == nil:
			backoff = 0
			d.mu.Lock()
			d.lastPoll = d.now()
			if d.lastError != "device_unpinned" {
				d.lastError = ""
			}
			d.mu.Unlock()
			if len(ans.Events) == 0 && d.now().Sub(start) < d.cfg.QuickPoll {
				quick++
			} else {
				quick = 0
			}
			d.handle(ctx, p, client, ans.Events)
			if quick >= 5 {
				// A newer poll of the same receiver answers ours at once: another copy may be polling.
				d.setError("poll_superseded")
				d.log.Warn("polls end at once: another copy of this receiver may be running")
				quick = 0
				d.idle(ctx, 30*time.Second)
			}
		case api.IsCode(err, wire.ErrRevoked):
			d.revoked("revoked")
		default:
			d.setError(api.Code(err))
			backoff = next(backoff)
			wait := max(backoff, api.RetryAfter(err))
			d.log.Warn("poll failed", "error", api.Code(err), "retry_in", wait.String())
			d.idle(ctx, wait)
		}
	}
	d.fills.Wait()
	return nil
}

func next(b time.Duration) time.Duration {
	if b == 0 {
		return time.Second
	}
	return min(2*b, maxBackoff)
}

func (d *Daemon) setError(code string) {
	d.mu.Lock()
	d.lastError = code
	d.mu.Unlock()
}

// idle waits for d, a wake-up, or the end of ctx.
func (d *Daemon) idle(ctx context.Context, wait time.Duration) {
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-d.wake:
	case <-t.C:
	}
}

func (d *Daemon) common(p *store.Pairing) wire.Common {
	return wire.Common{Rcv: p.Rcv, Cap: p.Cap, TS: d.now().Unix(), N: wire.Nonce(), Inst: d.inst}
}

func (d *Daemon) poll(ctx context.Context, p *store.Pairing, client *api.Client) (wire.PollAnswer, error) {
	var ans wire.PollAnswer
	key, err := p.Key()
	if err != nil {
		return ans, err
	}
	cctx, cancel := context.WithTimeout(ctx, (pollWait+20)*time.Second)
	defer cancel()
	err = client.Call(cctx, key, wire.OpPoll, wire.Poll{Common: d.common(p), Wait: pollWait}, &ans)
	if err != nil && ctx.Err() == nil && cctx.Err() != nil {
		err = api.ErrUnreachable
	}
	return ans, err
}

// handle acts on a poll's events in order.
func (d *Daemon) handle(ctx context.Context, p *store.Pairing, client *api.Client, events []wire.Event) {
	for _, ev := range events {
		switch ev.Type {
		case wire.EventKeyNeeded:
			d.keyNeeded(ctx, p, client, ev)
		case wire.EventCancel:
			d.cancel(ev.Req, ev.Round)
		case wire.EventEnvelope:
			d.envelope(ctx, p, client, ev)
		case wire.EventRevoked:
			d.revoked("revoked")
			return
		default:
			d.log.Debug("unknown event ignored")
		}
	}
}

// keyNeeded makes (once per request and round) and publishes a short-lived key (§8.6). A repeat publishes the same
// key again: a different one would trip vault's wire (§8.9 rule 1).
func (d *Daemon) keyNeeded(ctx context.Context, p *store.Pairing, client *api.Client, ev wire.Event) {
	if !wire.RequestID.MatchString(ev.Req) || ev.Round < 1 || ev.Round > 9 {
		d.log.Warn("key_needed refused: bad request id or round")
		return
	}
	now := d.now()
	if ev.NotAfter <= now.Unix() || ev.NotAfter > now.Add(maxKeyAhead+clockSkew).Unix() {
		d.log.Warn("key_needed refused: not_after out of range", "req", ev.Req)
		return
	}
	d.mu.Lock()
	if _, finished := d.done[ev.Req]; finished || d.filling[ev.Req] {
		d.mu.Unlock()
		return
	}
	rounds := d.keys[ev.Req]
	if rounds == nil {
		rounds = map[int]*shortKey{}
		d.keys[ev.Req] = rounds
	}
	k := rounds[ev.Round]
	if k == nil {
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			d.mu.Unlock()
			d.log.Error("cannot make a key", "error", err.Error())
			return
		}
		k = &shortKey{priv: priv, pub: priv.PublicKey().Bytes(), notAfter: ev.NotAfter}
		rounds[ev.Round] = k
	}
	if !k.published.IsZero() && now.Sub(k.published) < republishAfter {
		d.mu.Unlock()
		return
	}
	pub, notAfter := k.pub, k.notAfter
	label := ""
	if bt, ok := d.bound[ev.Target]; ok && now.Before(bt.until) {
		label = bt.label // the agent that made the target, for the confirmation (SR2 L6)
	}
	d.mu.Unlock()

	idKey, err := p.Key()
	if err != nil {
		return
	}
	sig, err := confirm.Sign(idKey, confirm.ReceiverKeyStatement(p.HubIssuer(), wire.Module, p.Rcv, pub, notAfter, ev.Req))
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err = client.Call(cctx, idKey, wire.OpKey, wire.Key{
		Common: d.common(p), Req: ev.Req, Round: ev.Round, Kid: confirm.KID(pub), Pub: confirm.Encode(pub),
		NotAfter: notAfter, Sig: confirm.Encode(sig), Label: label,
	}, nil)
	if err != nil {
		if api.IsCode(err, wire.ErrRevoked) {
			d.revoked("revoked")
			return
		}
		// The next poll repeats key_needed; the same key goes out again.
		d.log.Warn("key not published", "req", ev.Req, "round", ev.Round, "error", api.Code(err))
		return
	}
	d.mu.Lock()
	k.published = d.now()
	d.mu.Unlock()
	d.log.Info("key published", "req", ev.Req, "round", ev.Round, "kid", confirm.KID(pub))
}

// cancel destroys the key of a round, or every key of the request (round 0).
func (d *Daemon) cancel(req string, round int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rounds := d.keys[req]
	if rounds == nil {
		return
	}
	if round == 0 {
		delete(d.keys, req)
	} else {
		delete(rounds, round)
		if len(rounds) == 0 {
			delete(d.keys, req)
		}
	}
	d.log.Info("key destroyed", "req", req, "round", round)
}

// sweep destroys keys past their not_after and forgets old outcomes.
func (d *Daemon) sweep(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := d.now()
		d.mu.Lock()
		for req, rounds := range d.keys {
			for round, k := range rounds {
				if k.notAfter <= now.Unix() {
					delete(rounds, round)
					d.log.Info("key expired", "req", req, "round", round)
				}
			}
			if len(rounds) == 0 {
				delete(d.keys, req)
			}
		}
		for req, dr := range d.done {
			if now.Sub(dr.at) > doneKeep {
				delete(d.done, req)
			}
		}
		d.mu.Unlock()
	}
}

// envelope starts the fill of an envelope, or repeats the report of one already handled.
func (d *Daemon) envelope(ctx context.Context, p *store.Pairing, client *api.Client, ev wire.Event) {
	if !wire.RequestID.MatchString(ev.Req) {
		return
	}
	d.mu.Lock()
	if dr := d.done[ev.Req]; dr != nil {
		d.mu.Unlock()
		// vault did not get the report yet: send it again.
		d.fills.Go(func() { d.report(ctx, p, client, ev.Req, dr) })
		return
	}
	if d.filling[ev.Req] {
		d.mu.Unlock()
		return
	}
	d.filling[ev.Req] = true
	// The keys of this request: whatever happens, they are destroyed now (§9.5 step 2).
	rounds := d.keys[ev.Req]
	delete(d.keys, ev.Req)
	d.mu.Unlock()
	d.fills.Go(func() { d.fill(ctx, p, client, ev.Req, ev.Envelope, rounds) })
}
