// Package core is the vault module's logic (docs/PROTOCOL.md): records and their aliases, the screen and its forms,
// the MCP tools, login requests and their confirmations, and the receiver API. It never holds a plaintext password:
// every login and password is in a bundle sealed to the person's phone, and only the receiver can open what the
// phone seals again for it. Nothing here logs an alias, a site, a hint, a code, a capability or a key.
package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

// Config is what the Service needs.
type Config struct {
	Store store.Store
	KEK   []byte
	// Hub is the hub's public URL ($HUB_ISSUER): key statements, confirmations and envelopes are bound to it.
	Hub string
	Log *slog.Logger
	// Now is the clock; nil: time.Now.
	Now func() time.Time
}

// Service is the module.
type Service struct {
	store store.Store
	kek   []byte
	hub   string
	log   *slog.Logger
	now   func() time.Time

	keysMu sync.Mutex
	keys   map[string][]byte // account -> data key

	locks [64]sync.Mutex // per person, by hash

	waitMu  sync.Mutex
	waiters map[string]chan struct{} // person key -> closed on the next change

	started   time.Time // when this process started: what it does not know yet it says as it was (onlineBefore)
	presence  presence
	held      counter
	auth      authCache
	instances instances
	limits    limiter
	nonces    nonces
	pairSaid  saidStatus
	usage     usageCache

	pairBox   *crypt.Box // seals the details of pending pairings, which belong to no account yet
	pendMu    sync.Mutex // orders the changes of pending pairings in this process
	pendSwept time.Time  // when the expired pending pairings were last dropped
}

// New returns the Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || len(cfg.KEK) != crypt.KeySize || cfg.Hub == "" {
		return nil, errors.New("core: a store, a 32-byte KEK and the hub's URL are required")
	}
	box, err := crypt.NewBox(pairingKey(cfg.KEK), pairingAccount)
	if err != nil {
		return nil, err
	}
	s := &Service{store: cfg.Store, kek: cfg.KEK, hub: cfg.Hub, log: cfg.Log, now: cfg.Now,
		keys: map[string][]byte{}, waiters: map[string]chan struct{}{}, pairBox: box}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.started = s.now()
	s.presence.m = map[string]*pres{}
	s.limits.m = map[string]limitEvents{}
	s.held.m = map[string]int{}
	s.auth.m = map[string]authKey{}
	s.instances.m = map[string]*instSeen{}
	s.nonces.m = map[string]time.Time{}
	s.pairSaid.m = map[string]saidAt{}
	return s, nil
}

// Caller is the person an identity names: the account, the person and the client (clt).
type Caller struct {
	Acc    string
	Sub    string
	Client string
}

// Healthy reports whether the store answers.
func (s *Service) Healthy(ctx context.Context) error { return s.store.Ping(ctx) }

// errSkip, returned by an update's function, ends it without a write.
var errSkip = errors.New("core: nothing to write")

func personKey(acc, person string) string { return acc + "/" + person }

func (s *Service) lock(acc, person string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(personKey(acc, person)))
	return &s.locks[h.Sum32()%uint32(len(s.locks))]
}

// box is the account's data key, made and stored on first use.
func (s *Service) box(ctx context.Context, acc string, create bool) (*crypt.Box, error) {
	s.keysMu.Lock()
	k, ok := s.keys[acc]
	s.keysMu.Unlock()
	if !ok {
		wrapped, err := s.store.Key(ctx, acc)
		if errors.Is(err, store.ErrNotFound) && create {
			fresh, werr := crypt.Wrap(s.kek, crypt.NewDataKey(), acc)
			if werr != nil {
				return nil, werr
			}
			wrapped, err = s.store.AddKey(ctx, acc, fresh)
		}
		if err != nil {
			return nil, err
		}
		if k, err = crypt.Unwrap(s.kek, wrapped, acc); err != nil {
			return nil, err
		}
		s.keysMu.Lock()
		s.keys[acc] = k
		s.keysMu.Unlock()
	}
	return crypt.NewBox(k, acc)
}

func stateWhere(person string) string { return "person/" + person }

// load reads a person's document and state; a person without one has an empty state and Ver 0.
func (s *Service) load(ctx context.Context, acc, person string, create bool) (store.Doc, State, error) {
	doc, err := s.store.Get(ctx, acc, person)
	if errors.Is(err, store.ErrNotFound) {
		return store.Doc{Acc: acc, Person: person}, State{acc: acc, person: person, name: personNameOf(ctx)}, nil
	}
	if err != nil {
		return doc, State{}, err
	}
	box, err := s.box(ctx, acc, create)
	if err != nil {
		return doc, State{}, err
	}
	plain, err := box.Open(doc.State, stateWhere(person))
	if err != nil {
		return doc, State{}, fmt.Errorf("core: a person's state does not open: %w", err)
	}
	var st State
	err = json.Unmarshal(plain, &st)
	clear(plain)
	if err != nil {
		return doc, State{}, fmt.Errorf("core: a person's state does not parse: %w", err)
	}
	st.acc, st.person, st.name = acc, person, personNameOf(ctx)
	return doc, st, nil
}

// view is the person's state as it is now (timeouts applied, not stored).
func (s *Service) view(ctx context.Context, acc, person string) (State, error) {
	_, st, err := s.load(ctx, acc, person, false)
	if err != nil {
		return State{}, err
	}
	s.expire(&st, s.now())
	return st, nil
}

// update changes a person's state under the person's lock: it applies the timeouts, runs fn, and stores the result
// with its index fields, then wakes the person's waiters. fn returning errSkip ends it without a write and without an
// error; any other error ends it without a write.
func (s *Service) update(ctx context.Context, acc, person string, fn func(st *State, now time.Time) error) error {
	mu := s.lock(acc, person)
	mu.Lock()
	defer mu.Unlock()
	for range 3 {
		doc, st, err := s.load(ctx, acc, person, true)
		if err != nil {
			return err
		}
		now := s.now()
		s.expire(&st, now)
		if err := fn(&st, now); err != nil {
			if errors.Is(err, errSkip) {
				return nil
			}
			return err
		}
		if doc.Ver == 0 && st.empty() {
			return nil
		}
		if err := s.put(ctx, doc, &st); errors.Is(err, store.ErrConflict) {
			continue
		} else if err != nil {
			return err
		}
		s.wake(acc, person)
		return nil
	}
	return store.ErrConflict
}

// language is the language of the confirmations written for the person away from a request.
func (st *State) language() string {
	if st.Lang == "" {
		return "en"
	}
	return st.Lang
}

func (st *State) empty() bool {
	return len(st.Records) == 0 && len(st.Receivers) == 0 && len(st.Requests) == 0 && len(st.Outbox) == 0 &&
		st.Recent == ""
}

func (s *Service) put(ctx context.Context, doc store.Doc, st *State) error {
	box, err := s.box(ctx, doc.Acc, true)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(st)
	if err != nil {
		return err
	}
	doc.State = box.Seal(plain, stateWhere(doc.Person))
	clear(plain)
	doc.Receivers = doc.Receivers[:0]
	for _, rc := range st.Receivers {
		doc.Receivers = append(doc.Receivers, rc.ID)
	}
	doc.OutIDs = doc.OutIDs[:0]
	for _, it := range st.Outbox {
		doc.OutIDs = append(doc.OutIDs, it.ID)
	}
	doc.Due = st.due()
	_, err = s.store.Put(ctx, doc)
	return err
}

// changed is a channel closed at the person's next change.
func (s *Service) changed(acc, person string) <-chan struct{} {
	return s.changedKey(personKey(acc, person))
}

func (s *Service) wake(acc, person string) { s.wakeKey(personKey(acc, person)) }

// changedKey is a channel closed at the next wakeKey of k: a person (personKey) or a pending pairing (pairKey).
func (s *Service) changedKey(k string) <-chan struct{} {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	ch, ok := s.waiters[k]
	if !ok {
		ch = make(chan struct{})
		s.waiters[k] = ch
	}
	return ch
}

func (s *Service) wakeKey(k string) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if ch, ok := s.waiters[k]; ok {
		close(ch)
		delete(s.waiters, k)
	}
}

// Ids, codes and secrets.

func randomB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newID(prefix string) string { return prefix + randomB64(16) }

// newSecret is a capability or a ticket: 32 random bytes, base64url (43 characters).
func newSecret() string { return randomB64(32) }

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// newCode is a 4-digit code not in use among taken.
func newCode(taken []string) string {
	for {
		n, _ := rand.Int(rand.Reader, big.NewInt(10000))
		c := fmt.Sprintf("%04d", n.Int64())
		if !slices.Contains(taken, c) {
			return c
		}
	}
}

// Presence: which receivers hold a poll now (online), in memory: after a restart none is known to until its next poll,
// which comes within seconds. Until then the screen says what was last known (onlineBefore); a login waits for a poll.

const onlineGrace = 40 * time.Second

type presence struct {
	mu sync.Mutex
	m  map[string]*pres
}

type pres struct {
	held    int
	lastEnd time.Time
	kick    chan struct{} // closed to end the receiver's held polls
}

func (p *presence) get(rcv string) *pres {
	x, ok := p.m[rcv]
	if !ok {
		x = &pres{kick: make(chan struct{})}
		p.m[rcv] = x
	}
	return x
}

// start registers a poll and ends every earlier held poll of the receiver (a newer poll answers the older at once).
func (p *presence) start(rcv string) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.get(rcv)
	close(x.kick)
	x.kick = make(chan struct{})
	x.held++
	return x.kick
}

func (p *presence) end(rcv string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.get(rcv)
	x.held--
	x.lastEnd = now
}

// kick ends the receiver's held polls.
func (p *presence) kick(rcv string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.get(rcv)
	close(x.kick)
	x.kick = make(chan struct{})
}

func (p *presence) online(rcv string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.m[rcv]
	return ok && (x.held > 0 || !x.lastEnd.IsZero() && now.Sub(x.lastEnd) < onlineGrace)
}

// limiter counts events per key in a sliding window, in memory.
type limiter struct {
	mu sync.Mutex
	m  map[string]limitEvents
}

// limitEvents are a key's events within its window.
type limitEvents struct {
	ts     []time.Time
	window time.Duration
}

// allow records an event for key unless n already happened within window.
func (l *limiter) allow(key string, n int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := slices.DeleteFunc(l.m[key].ts, func(t time.Time) bool { return now.Sub(t) >= window })
	if len(ts) >= n {
		l.m[key] = limitEvents{ts: ts, window: window}
		return false
	}
	l.m[key] = limitEvents{ts: append(ts, now), window: window}
	return true
}

// full reports whether n events of key happened within window, without recording one.
func (l *limiter) full(key string, n int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[key]
	if !ok {
		return false
	}
	e.ts = slices.DeleteFunc(e.ts, func(t time.Time) bool { return now.Sub(t) >= window })
	l.m[key] = e
	return len(e.ts) >= n
}

// sweep drops the keys none of whose events is within its window any more (L3): a key that comes back starts empty,
// which is what it would find anyway.
func (l *limiter) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, e := range l.m {
		if len(e.ts) == 0 || now.Sub(e.ts[len(e.ts)-1]) >= e.window {
			delete(l.m, k)
		}
	}
}

// nonces remembers the receiver calls' nonces for 5 minutes.
type nonces struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const nonceLife = 5 * time.Minute

// fresh records key and reports whether it was not seen in the last nonceLife.
func (n *nonces) fresh(key string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.m) > 10000 {
		for k, t := range n.m {
			if now.Sub(t) >= nonceLife {
				delete(n.m, k)
			}
		}
	}
	if t, ok := n.m[key]; ok && now.Sub(t) < nonceLife {
		return false
	}
	n.m[key] = now
	return true
}

// freshCall checks a call's timestamp and nonce.
func (s *Service) freshCall(who string, ts int64, n string, now time.Time) bool {
	d := now.Unix() - ts
	return d <= wire.MaxSkew && d >= -wire.MaxSkew && wire.NonceSyntax.MatchString(n) && s.nonces.fresh(who+"|"+n, now)
}

// counter counts the calls held at once per key, in memory.
type counter struct {
	mu sync.Mutex
	m  map[string]int
}

// take counts a call for key unless n are held already; release ends it.
func (c *counter) take(key string, n int) (release func(), ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[key] >= n {
		return nil, false
	}
	c.m[key]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.m[key]--; c.m[key] <= 0 {
			delete(c.m, key)
		}
	}, true
}

// authCache remembers, per receiver id, the identity key and capability hash of its last authenticated call, so that
// a call with neither is refused before a store read (L4). It never lets a call through: the full check still runs.
type authCache struct {
	mu sync.Mutex
	m  map[string]authKey
}

type authKey struct {
	identity []byte
	cap      string
}

const authCacheMax = 10000

func (a *authCache) get(rcv string) (authKey, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.m[rcv]
	return k, ok
}

func (a *authCache) put(rcv string, identity []byte, capHash string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.m[rcv]; !ok && len(a.m) >= authCacheMax {
		for k := range a.m {
			delete(a.m, k) // any one: the cache only saves work
			break
		}
	}
	a.m[rcv] = authKey{identity: identity, cap: capHash}
}

// Instances of a receiver (PROTOCOL §8.9 rule 5): every vaultd process sends a random instance id, new at each start.
// One process calls strictly in turn, and a restarted one never comes back to its old id, so an id that calls again
// after another id called is a second copy running alongside.
const (
	instWindow   = 10 * time.Minute // how long an instance is remembered after its last call
	maxInstances = 6                // distinct instances of one receiver within instWindow
)

const (
	instOK = iota
	instInterleaved
	instTooMany
)

type instances struct {
	mu sync.Mutex
	m  map[string]*instSeen
}

type instSeen struct {
	cur  string
	seen map[string]time.Time // instance -> its last call
}

// see records a call of instance inst of receiver rcv.
func (x *instances) see(rcv, inst string, now time.Time) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.m[rcv]
	if s == nil {
		s = &instSeen{seen: map[string]time.Time{}}
		x.m[rcv] = s
	}
	for k, t := range s.seen {
		if now.Sub(t) >= instWindow {
			delete(s.seen, k)
		}
	}
	if inst == s.cur {
		s.seen[inst] = now
		return instOK
	}
	if _, ok := s.seen[inst]; ok {
		return instInterleaved
	}
	if len(s.seen) >= maxInstances {
		return instTooMany
	}
	s.cur, s.seen[inst] = inst, now
	return instOK
}
