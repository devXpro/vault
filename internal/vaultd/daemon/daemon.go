// Package daemon is vaultd's core (docs/PROTOCOL.md §9): pairing, the pull loop, short-lived keys and their
// statements, opening envelopes, running fills, reports, re-pairing in memory mode, and the status the control socket
// shows.
package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"log/slog"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// States of the daemon (§9.3).
const (
	StateUnpaired  = "unpaired"
	StatePairing   = "pairing"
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
	precheckFor    = 8 * time.Second // a sign-up's pre-check (§9.4); vault waits 20 s for the key or the report
	maxPrechecks   = 2               // pre-checks at once: vault keeps at most two requests open per receiver (§9.4)
	maxSignupLogin = 256             // bytes of a sign-up's login (§9.4)
	recentFills    = 10
	// busyWait is the longest pause after a poll whose only events are envelopes vaultd is still filling (vault
	// repeats them until the report): the end of the fill ends it sooner.
	busyWait = 3 * time.Second
	// Pauses after a 429: at least minLimited, doubling up to maxLimited, with jitter; longer when Retry-After says so.
	minLimited = 2 * time.Second
	maxLimited = 30 * time.Second
)

// Errors of the daemon's operations; their text is the control socket's error code.
var (
	ErrAlreadyPaired = errors.New("already_paired")
	ErrInvalid       = errors.New("invalid")
	ErrNotPaired     = errors.New("not_paired")
	ErrStore         = errors.New("store")
	ErrUnreachable   = errors.New("unreachable")
	ErrRateLimited   = errors.New("rate_limited")
)

// Codes of Status.LastError the Paseo plugin turns into sentences (with pair_expired, pair_denied, pair_invalid and
// poll_superseded).
const (
	errStore          = "store"
	errKeychainDenied = "keychain_denied"
	errDeviceChanged  = "device_changed"
	errRevoked        = "revoked"
	errUnreachable    = "unreachable"
	errRateLimited    = "rate_limited"
	errPaseo          = "paseo_unavailable"
	errPaseoAuth      = "paseo_auth" // a fill ended backend_unavailable with this detail: Paseo refused vaultd
	errSuperseded     = "poll_superseded"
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
	// Limits space all calls to the hub (api.DefaultLimits when nil).
	Limits *api.Limits
	// EventGap is the least time between a poll that brought events and the next one (1 s by default).
	EventGap time.Duration
	// Hostname gives the computer's name for the receiver name vaultd suggests (os.Hostname by default).
	Hostname func() (string, error)
}

// Fill is a fill's outcome as status shows it.
type Fill struct {
	Req     string `json:"req"`
	Outcome string `json:"outcome"`
	At      int64  `json:"at"`
	// Alias is the record's alias the envelope named, or its site's host; "" when the envelope did not open.
	Alias string `json:"alias"`
}

// PairingStatus is a pairing in progress as status shows it: the code to scan or type on the phone.
type PairingStatus struct {
	Code      string `json:"code"`   // the identity key's fingerprint, in groups of four
	QRPNG     string `json:"qr_png"` // base64 of a PNG of a QR code of the code without spaces
	ExpiresAt int64  `json:"expires_at"`
	Phase     string `json:"phase"` // PhaseScan or PhaseConfirm
}

// Phases of a pairing.
const (
	PhaseScan    = "scan"    // nobody entered the code yet
	PhaseConfirm = "confirm" // a person entered it; the phone asks them to pair
)

// Status is what the control socket's status answers (the Paseo plugin's only view). Nothing secret.
type Status struct {
	State   string `json:"state"`
	Mode    string `json:"mode"`
	Version string `json:"version"`
	// Hub is the current pairing's hub, or the last one used; "" when never set.
	Hub         string `json:"hub"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	// DeviceFingerprint is the pinned phone's: the fingerprint of its signing key, as the app's list of devices shows
	// it; "" when no phone is pinned, or several (a pairing made by 1.0).
	DeviceFingerprint string         `json:"device_fingerprint"`
	Online            bool           `json:"online"`
	Pairing           *PairingStatus `json:"pairing,omitempty"`
	LastError         string         `json:"last_error"`
	Recent            []Fill         `json:"recent"`
}

// shortKey is one short-lived key: for one request and round, in memory only.
type shortKey struct {
	priv      *ecdh.PrivateKey
	pub       []byte
	notAfter  int64
	published time.Time
	// A sign-up's key goes out with its mode and the rules its pre-check read (§8.6); a login's has neither.
	mode  string
	rules *wire.Rules
	// target is the target of the key_needed the key was made for: an envelope it opens must name the same, and the
	// same mode (§9.5 step 4).
	target string
}

// doneReq is a request vaultd finished: its outcome, and whether vault has the report.
type doneReq struct {
	outcome   backend.Outcome
	detail    string
	tab       string // the tab handed to the agent after done, needs_code or login_sent, "" when none
	older     bool   // vault refused the outcome as unknown: it is reported as the nearest older one (olderOutcome)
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
	pend      *pending // a pairing in progress
	starting  bool     // a pair_start is on its way
	lastHub   string
	lastPoll  time.Time
	lastError string
	keys      map[string]map[int]*shortKey
	done      map[string]*doneReq
	filling   map[string]bool
	checks    map[string]bool // sign-ups whose pre-check runs
	recent    []Fill
	aliases   map[string]string // request id → alias, for recent
	targets   map[string]*sync.Mutex
	wake      chan struct{}
	fills     sync.WaitGroup
	polling   atomic.Bool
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
	if cfg.Limits == nil {
		cfg.Limits = &api.DefaultLimits
	}
	if cfg.EventGap == 0 {
		cfg.EventGap = time.Second
	}
	limit := api.NewLimiter(*cfg.Limits)
	mk := cfg.NewClient
	cfg.NewClient = func(hub string) *api.Client { // every client of this daemon shares one limiter
		c := mk(hub)
		c.Limit = limit
		return c
	}
	return &Daemon{
		cfg:     cfg,
		log:     cfg.Log,
		state:   StateUnpaired,
		lastHub: cfg.Store.LastHub(),
		keys:    map[string]map[int]*shortKey{},
		done:    map[string]*doneReq{},
		filling: map[string]bool{},
		checks:  map[string]bool{},
		aliases: map[string]string{},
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
		State:     d.state,
		Mode:      d.cfg.Store.Mode(),
		Version:   d.cfg.Version,
		Hub:       d.lastHub,
		Online:    d.state == StatePaired && !d.lastPoll.IsZero() && d.now().Sub(d.lastPoll) < onlineFor,
		LastError: d.lastError,
		Recent:    make([]Fill, 0, len(d.recent)),
	}
	for _, f := range d.recent {
		f.Alias = d.aliases[f.Req]
		s.Recent = append(s.Recent, f)
	}
	if p := d.pairing; p != nil {
		s.Name, s.Hub, s.Fingerprint = p.Name, p.Hub, p.Fingerprint()
		if len(p.Devices) == 1 {
			if dev, err := confirm.DecodeKey(p.Devices[0]); err == nil {
				s.DeviceFingerprint = confirm.Fingerprint(dev)
			}
		}
	}
	if pd := d.pend; pd != nil {
		s.Name, s.Hub, s.Fingerprint = pd.name, pd.hub, confirm.Fingerprint(pd.pub)
		s.Pairing = &PairingStatus{Code: s.Fingerprint, QRPNG: pd.qr, ExpiresAt: pd.expires, Phase: pd.phase}
	}
	return s
}

// noteAlias keeps the alias an opened envelope named for the request's line in recent.
func (d *Daemon) noteAlias(req, alias string) {
	if alias != "" && !validLabel(alias) {
		alias = ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.aliases[req] = alias
	if len(d.aliases) <= 2*recentFills {
		return
	}
	for r := range d.aliases {
		if r != req && !slices.ContainsFunc(d.recent, func(f Fill) bool { return f.Req == r }) {
			delete(d.aliases, r)
		}
	}
}

// adopt makes p the current pairing.
func (d *Daemon) adopt(p *store.Pairing, client *api.Client) {
	d.mu.Lock()
	d.pairing, d.client, d.pend = p, client, nil
	d.state, d.lastError, d.lastHub = StatePaired, "", p.Hub
	d.lastPoll = time.Time{}
	d.mu.Unlock()
	d.signal()
}

// storeError is the last_error code of a store failure.
func storeError(err error) string {
	if errors.Is(err, store.ErrKeychainDenied) {
		return errKeychainDenied
	}
	return errStore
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

// Unpair tells vault (when it is reachable) and forgets the pairing; a pairing in progress is cancelled.
func (d *Daemon) Unpair(ctx context.Context) error {
	d.CancelPair()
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

// Forget deletes the pairing here only; the hub stays known for the next pairing.
func (d *Daemon) Forget() error {
	d.CancelPair()
	err := d.cfg.Store.Delete()
	d.mu.Lock()
	d.pairing, d.client = nil, nil
	d.state, d.lastError = StateUnpaired, ""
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
	d.log.Warn("vault revoked this receiver: it stops; pair it again", "reason", why)
}

// Run is the daemon until ctx ends: it loads the pairing (or re-pairs in memory mode), then polls.
func (d *Daemon) Run(ctx context.Context) error {
	go d.sweep(ctx)
	backoff, limited := time.Duration(0), time.Duration(0)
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
					d.setError(storeError(err))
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
			backoff, limited = 0, 0
			d.mu.Lock()
			d.lastPoll = d.now()
			d.clearTransient()
			d.mu.Unlock()
			if len(ans.Events) == 0 && d.now().Sub(start) < d.cfg.QuickPoll {
				quick++
			} else {
				quick = 0
			}
			d.handle(ctx, p, client, ans.Events)
			// After handle: an envelope seen for the first time is being filled by now, and polling again at once
			// would only bring it back.
			busy := d.busyOnly(ans.Events)
			switch {
			case quick >= 5:
				// A newer poll of the same receiver answers ours at once: another copy may be polling.
				d.setError(errSuperseded)
				d.log.Warn("polls end at once: another copy of this receiver may be running")
				quick = 0
				d.idle(ctx, 30*time.Second)
			case busy:
				// vault repeats the envelope of a fill until its report: wait for the fill, not for vault.
				d.idle(ctx, busyWait)
			case len(ans.Events) > 0:
				pause(ctx, d.cfg.EventGap)
			}
		case api.IsCode(err, wire.ErrRevoked):
			d.revoked(errRevoked)
		case api.IsCode(err, wire.ErrRateLimited):
			d.setError(errRateLimited)
			limited = nextLimited(limited)
			wait := max(jitter(limited), api.RetryAfter(err))
			d.log.Warn("poll failed", "error", api.Code(err), "retry_in", wait.String())
			pause(ctx, wait)
		default:
			d.setError(errUnreachable)
			backoff = next(backoff)
			wait := max(backoff, api.RetryAfter(err))
			d.log.Warn("poll failed", "error", api.Code(err), "retry_in", wait.String())
			d.idle(ctx, wait)
		}
	}
	d.fills.Wait()
	return nil
}

// busyOnly reports whether every event is an envelope vaultd is still filling or reporting: vault repeats it on every
// poll until the report, so polling again at once would only spend the hub's rate limit.
func (d *Daemon) busyOnly(events []wire.Event) bool {
	if len(events) == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, ev := range events {
		if ev.Type != wire.EventEnvelope {
			return false
		}
		if dr := d.done[ev.Req]; !d.filling[ev.Req] && (dr == nil || !dr.reporting) {
			return false
		}
	}
	return true
}

// clearTransient drops a last error a working poll disproves. d.mu is held.
func (d *Daemon) clearTransient() {
	switch d.lastError {
	case errDeviceChanged, errPaseo, errPaseoAuth:
	default:
		d.lastError = ""
	}
}

func next(b time.Duration) time.Duration {
	if b == 0 {
		return time.Second
	}
	return min(2*b, maxBackoff)
}

// nextLimited is the next pause after a 429: minLimited, then doubling up to maxLimited.
func nextLimited(b time.Duration) time.Duration {
	if b == 0 {
		return minLimited
	}
	return min(2*b, maxLimited)
}

// jitter is d plus up to a quarter of it, at random, so that copies of vaultd behind one address spread out.
func jitter(d time.Duration) time.Duration {
	return d + time.Duration(mathrand.Int64N(int64(d)/4+1)) //nolint:gosec // G404: a retry delay, not a secret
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

// pause waits for d or the end of ctx; a wake-up does not end it.
func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (d *Daemon) common(p *store.Pairing) wire.Common {
	return wire.Common{Rcv: p.Rcv, Cap: p.Cap, TS: d.now().Unix(), N: wire.Nonce(), Inst: d.inst}
}

// errPollBusy is poll's answer while another poll is in flight (never expected: Run polls in turn).
var errPollBusy = errors.New("a poll is in flight")

func (d *Daemon) poll(ctx context.Context, p *store.Pairing, client *api.Client) (wire.PollAnswer, error) {
	var ans wire.PollAnswer
	if !d.polling.CompareAndSwap(false, true) {
		return ans, errPollBusy
	}
	defer d.polling.Store(false)
	key, err := p.Key()
	if err != nil {
		return ans, err
	}
	cctx, cancel := context.WithTimeout(ctx, (pollWait+20)*time.Second)
	defer cancel()
	if d.awaitingEnvelope() {
		cctx = api.Urgent(cctx) // the poll that brings the envelope once the person approves
	}
	err = client.Call(cctx, key, wire.OpPoll, wire.Poll{Common: d.common(p), Wait: pollWait}, &ans)
	if err != nil && ctx.Err() == nil && cctx.Err() != nil {
		err = api.ErrUnreachable
	}
	return ans, err
}

// awaitingEnvelope reports whether a key vaultd published still waits for its envelope: the person may be approving
// on the phone, and the poll that brings the envelope may use the limiter's reserve.
func (d *Daemon) awaitingEnvelope() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, rounds := range d.keys {
		for _, k := range rounds {
			if !k.published.IsZero() {
				return true
			}
		}
	}
	return false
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
	switch ev.Mode {
	case "":
	case wire.ModeSignup:
		if !signupEvent(ev) {
			d.log.Warn("key_needed refused: a sign-up without one site or a login", "req", ev.Req)
			return // vault times the request out (receiver_offline)
		}
	default:
		d.log.Warn("key_needed refused: unknown mode", "req", ev.Req)
		return
	}
	d.mu.Lock()
	if _, finished := d.done[ev.Req]; finished || d.filling[ev.Req] || d.checks[ev.Req] {
		d.mu.Unlock()
		return
	}
	rounds := d.keys[ev.Req]
	if rounds == nil {
		rounds = map[int]*shortKey{}
		d.keys[ev.Req] = rounds
	}
	k := rounds[ev.Round]
	if k == nil && ev.Mode == wire.ModeSignup {
		if len(d.checks) >= maxPrechecks {
			// Poll answers are not signed: a flood of sign-up events must not drive the agent's tab (SR-A I5). vault
			// repeats key_needed on the next poll.
			d.mu.Unlock()
			d.log.Debug("key_needed deferred: pre-checks are running", "req", ev.Req)
			return
		}
		// A sign-up's tab is pre-checked before any key exists for it (§9.4): its key carries the form's rules.
		d.checks[ev.Req] = true
		d.mu.Unlock()
		d.fills.Go(func() { d.precheck(ctx, p, client, ev) })
		return
	}
	if k == nil {
		var err error
		if k, err = d.newKey(ev.NotAfter, "", nil, ev.Target); err != nil {
			d.mu.Unlock()
			d.log.Error("cannot make a key", "error", err.Error())
			return
		}
		rounds[ev.Round] = k
	}
	d.mu.Unlock()
	d.publish(ctx, p, client, ev, k)
}

// signupEvent reports whether a sign-up's key_needed names exactly one origin and a login of 1 to 256 bytes without
// NUL or control characters (§9.4).
func signupEvent(ev wire.Event) bool {
	origins, err := origin.Parse(ev.Site)
	if err != nil || len(origins) != 1 || ev.Login == "" || len(ev.Login) > maxSignupLogin ||
		!utf8.ValidString(ev.Login) {
		return false
	}
	for _, r := range ev.Login {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return false
		}
	}
	return true
}

// newKey makes a short-lived key for a key_needed of target.
func (d *Daemon) newKey(notAfter int64, mode string, rules *wire.Rules, target string) (*shortKey, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &shortKey{priv: priv, pub: priv.PublicKey().Bytes(), notAfter: notAfter, mode: mode, rules: rules,
		target: target}, nil
}

// precheck runs a sign-up's pre-check on the agent's tab (§9.4): the target must be one the agent bound, and the
// backend must look at it (backend.Prechecker). A refusal is reported, and no key exists; a pass makes the key and
// publishes it with the mode and the form's rules.
func (d *Daemon) precheck(ctx context.Context, p *store.Pairing, client *api.Client, ev wire.Event) {
	outcome, detail, rules := d.runPrecheck(ctx, ev)
	d.mu.Lock()
	delete(d.checks, ev.Req)
	if _, finished := d.done[ev.Req]; finished || d.filling[ev.Req] {
		d.mu.Unlock()
		return
	}
	if outcome != "" {
		dr := &doneReq{outcome: outcome, detail: detail, at: d.now()}
		d.done[ev.Req] = dr
		d.recent = append(d.recent, Fill{Req: ev.Req, Outcome: string(outcome), At: d.now().Unix()})
		if len(d.recent) > recentFills {
			d.recent = d.recent[len(d.recent)-recentFills:]
		}
		d.mu.Unlock()
		d.noteAlias(ev.Req, origin.Host(ev.Site))
		d.log.Info("sign-up refused before the phone", "req", ev.Req, "outcome", string(outcome), "detail", detail)
		d.report(ctx, p, client, ev.Req, dr)
		return
	}
	rounds := d.keys[ev.Req]
	if rounds == nil {
		rounds = map[int]*shortKey{}
		d.keys[ev.Req] = rounds
	}
	k := rounds[ev.Round]
	if k == nil {
		var err error
		if k, err = d.newKey(ev.NotAfter, wire.ModeSignup, &rules, ev.Target); err != nil {
			d.mu.Unlock()
			d.log.Error("cannot make a key", "error", err.Error())
			return
		}
		rounds[ev.Round] = k
	}
	d.mu.Unlock()
	d.publish(ctx, p, client, ev, k)
	d.signal()
}

// precheckOutcomes are the outcomes vault takes from a sign-up's pre-check (§8.6); any other refusal goes as
// backend_unavailable with the outcome as its detail.
var precheckOutcomes = []backend.Outcome{backend.WrongSite, backend.TargetGone, backend.NoSignupForm,
	backend.LoginMismatch, backend.PasswordRules, backend.BackendUnavailable}

// runPrecheck asks the target's backend whether the agent's tab holds a sign-up form vaultd may fill. It returns ""
// and the form's rules when it does, else the outcome and detail to report.
func (d *Daemon) runPrecheck(ctx context.Context, ev wire.Event) (backend.Outcome, string, wire.Rules) {
	prefix := backend.Prefix(ev.Target)
	if prefix == wire.BackendPaseo {
		d.mu.Lock()
		bt, ok := d.bound[ev.Target]
		ok = ok && !d.now().After(bt.until)
		d.mu.Unlock()
		if !ok {
			// Not a target the agent made with vault_target in the last 30 minutes (SR2 L6).
			return backend.TargetGone, "unbound", wire.Rules{}
		}
	}
	b := d.backendFor(prefix)
	if b == nil || !b.ValidTarget(ev.Target) {
		return backend.TargetGone, "target", wire.Rules{}
	}
	pc, ok := b.(backend.Prechecker)
	if !ok {
		return backend.BackendUnavailable, "no_signup", wire.Rules{}
	}
	cctx, cancel := context.WithTimeout(ctx, precheckFor)
	defer cancel()
	origins, _ := origin.Parse(ev.Site)
	res := pc.Precheck(cctx, backend.PrecheckRequest{Target: ev.Target, Origins: origins, Login: ev.Login})
	detail := res.Detail
	if !wire.DetailCode.MatchString(detail) {
		detail = ""
	}
	switch {
	case res.OK():
		return "", "", wireRules(res.Rules)
	case slices.Contains(precheckOutcomes, res.Outcome):
		return res.Outcome, detail, wire.Rules{}
	case wire.DetailCode.MatchString(string(res.Outcome)):
		return backend.BackendUnavailable, string(res.Outcome), wire.Rules{}
	}
	return backend.BackendUnavailable, "", wire.Rules{}
}

// wireRules are the backend's rules as the key op carries them: lengths within 0..wire.MaxRuleLength (a longer
// maxlength caps nothing the phone makes; a longer minlength still asks more than it can), texts within
// wire.MaxRuleText bytes of valid UTF-8, else left out.
func wireRules(r backend.Rules) wire.Rules {
	w := wire.Rules{MinLength: min(max(r.MinLength, 0), wire.MaxRuleLength),
		MaxLength: min(max(r.MaxLength, 0), wire.MaxRuleLength), Pattern: r.Pattern, PasswordRules: r.PasswordRules}
	if len(w.Pattern) > wire.MaxRuleText || !utf8.ValidString(w.Pattern) {
		w.Pattern = ""
	}
	if len(w.PasswordRules) > wire.MaxRuleText || !utf8.ValidString(w.PasswordRules) {
		w.PasswordRules = ""
	}
	return w
}

// publish signs and publishes a request's short-lived key (§8.6), at most every republishAfter.
func (d *Daemon) publish(ctx context.Context, p *store.Pairing, client *api.Client, ev wire.Event, k *shortKey) {
	now := d.now()
	d.mu.Lock()
	if !k.published.IsZero() && now.Sub(k.published) < republishAfter {
		d.mu.Unlock()
		return
	}
	pub, notAfter, mode, rules := k.pub, k.notAfter, k.mode, k.rules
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
		NotAfter: notAfter, Sig: confirm.Encode(sig), Label: label, Mode: mode, Rules: rules,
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
	d.fills.Go(func() {
		d.fill(ctx, p, client, ev.Req, ev.Envelope, rounds)
		d.afterFill(ev.Req)
	})
}

// afterFill notes what a fill's outcome says about Paseo and wakes a poll loop that waits for the fill to end.
func (d *Daemon) afterFill(req string) {
	d.mu.Lock()
	if dr := d.done[req]; dr != nil && d.backendFor(wire.BackendPaseo) != nil {
		switch {
		case dr.outcome == backend.BackendUnavailable && dr.detail == errPaseoAuth:
			d.lastError = errPaseoAuth
		case dr.outcome == backend.BackendUnavailable:
			d.lastError = errPaseo
		case (d.lastError == errPaseo || d.lastError == errPaseoAuth) && dr.outcome != backend.EnvelopeInvalid &&
			dr.outcome != backend.TargetGone:
			d.lastError = ""
		}
	}
	d.mu.Unlock()
	d.signal()
}
