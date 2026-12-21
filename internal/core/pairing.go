package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

// Pairing (PROTOCOL §8.3): the receiver starts it with pair_start and shows its code, the fingerprint of its identity
// key; the person enters the code in the form pair on the phone; vault binds the pending pairing to the person, makes
// the receiver and asks the phone to trust its key (a confirmation with trust); the phone pins the key with one Face
// ID, and pair_wait hands the receiver its capability and the approving phone's signing key.
//
// A pending pairing belongs to no person until bound, so it is a document of its own (store.Pairing), found by its
// code. Its details (the key, the suggested name, the backends, the mode) are sealed under a key derived from the KEK.
// Once bound, the receiver in the person's sealed state carries the rest (PairOpen), the capability in clear included,
// until the receiver fetched it.

const (
	formPair = "pair"

	pendingMax     = 500 // pending pairings of the whole module that have not expired
	pairMissMax    = 10  // codes a person enters that match no pairing, in pairMissWindow
	pairMissWindow = time.Hour
	pairWaitHeld   = 2  // pair_wait calls held at once per pending pairing
	pairWaitMax    = 30 // pair_wait calls a minute per key
	pendSweepEvery = time.Minute
	pairSaidKeep   = 2 * time.Minute // a code's last pair_wait answer is remembered this long after it
	pairSaidMax    = 10000           // codes whose last answer is remembered at once

	pairingAccount = "pairings" // the place the pairing box binds its values to
)

// pairingKey is the key that seals pending pairings: an HMAC of a fixed label under the KEK, so that the KEK itself
// seals nothing but data keys.
func pairingKey(kek []byte) []byte {
	m := hmac.New(sha256.New, kek)
	m.Write([]byte("vault/pairings/v1"))
	return m.Sum(nil)
}

func pairKey(code string) string { return "pair:" + code }

func pairWhere(code string) string { return "pairing/" + code }

func trustID(rcv string) string { return "vault:pair:" + rcv }

// pendingInfo is what a pending pairing keeps sealed.
type pendingInfo struct {
	Pub      string   `json:"pub"`
	Name     string   `json:"name"`
	Backends []string `json:"backends"`
	Mode     string   `json:"mode"`
}

func (s *Service) sealPending(code string, info pendingInfo) []byte {
	raw, _ := json.Marshal(info)
	return s.pairBox.Seal(raw, pairWhere(code))
}

func (s *Service) openPending(p store.Pairing) (pendingInfo, error) {
	raw, err := s.pairBox.Open(p.Sealed, pairWhere(p.Code))
	if err != nil {
		return pendingInfo{}, err
	}
	var info pendingInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return pendingInfo{}, err
	}
	return info, nil
}

// cleanName makes a receiver name (wire.ReceiverName) of a suggestion: lower case, any other character a dash, cut to
// 32 characters, starting with a letter; "receiver" when nothing is left.
func cleanName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
		if b.Len() > 64 {
			break
		}
	}
	n := strings.TrimLeft(b.String(), "-0123456789")
	n = strings.TrimRight(n[:min(len(n), 32)], "-")
	if !wire.ReceiverName.MatchString(n) {
		return "receiver"
	}
	return n
}

// freeName is name, or name-2, name-3… when a live receiver of the person has it.
func (st *State) freeName(name string) string {
	if st.liveReceiver(name) == nil {
		return name
	}
	for i := 2; ; i++ {
		suffix := "-" + strconv.Itoa(i)
		n := strings.TrimRight(name[:min(len(name), 32-len(suffix))], "-") + suffix
		if st.liveReceiver(n) == nil {
			return n
		}
	}
}

// checkBackends reports whether backends is a non-empty list of known prefixes without repeats.
func checkBackends(backends []string) bool {
	if len(backends) == 0 || len(backends) > len(knownBackends) {
		return false
	}
	for i, be := range backends {
		if !slices.Contains(knownBackends, be) || slices.Contains(backends[:i], be) {
			return false
		}
	}
	return true
}

var knownBackends = []string{wire.BackendPaseo, wire.BackendBrowser}

// knownModes are the modes a receiver may declare at pairing (PROTOCOL §8.10, §9.1). Only memory mode gets a re-pair
// ticket: a keychain or sealed receiver keeps its identity across restarts.
var knownModes = []string{wire.ModeKeychain, wire.ModeMemory, wire.ModeSealed}

// backendNames are the backends as the trust confirmation names them.
func backendNames(backends []string) string {
	names := make([]string, 0, len(backends))
	for _, be := range backends {
		switch be {
		case wire.BackendPaseo:
			names = append(names, "Paseo")
		case wire.BackendBrowser:
			names = append(names, "Browser")
		}
	}
	return strings.Join(names, ", ")
}

// pairStart takes a receiver's pair_start (PROTOCOL §8.3): it keeps a pending pairing under the code of the key, or
// refreshes the expiry of the one it has, and answers the code.
func (s *Service) pairStart(ctx context.Context, b wire.Body) (any, error) {
	raw, sig, err := wire.Open(b)
	if err != nil {
		return nil, apiInvalid
	}
	var p wire.PairStart
	if json.Unmarshal(raw, &p) != nil {
		return nil, apiInvalid
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil {
		return nil, apiInvalid
	}
	if wire.Verify(pub, wire.OpPairStart, b.P, sig) != nil {
		return nil, apiDenied
	}
	now := s.now()
	if !s.freshCall(p.Pub, p.TS, p.N, now) {
		return nil, apiDenied
	}
	if p.Inst != "" && !wire.InstanceID.MatchString(p.Inst) || !slices.Contains(knownModes, p.Mode) ||
		!checkBackends(p.Backends) {
		return nil, apiInvalid
	}
	code := wire.PairCode(confirm.Fingerprint(pub))
	t := now.Unix()
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	cur, err := s.store.GetPairing(ctx, code)
	switch {
	case errors.Is(err, store.ErrNotFound):
		cur = store.Pairing{Code: code}
	case err != nil:
		return nil, err
	default:
		if info, err := s.openPending(cur); err != nil || info.Pub != p.Pub {
			return nil, apiDenied // another key with the same fingerprint: 80 bits make it out of reach
		}
		if cur.Acc != "" {
			// A person entered the code already: nothing changes, pair_wait tells the rest.
			return wire.PairStartAnswer{Code: code, ExpiresAt: cur.Expires, Hub: s.hub}, nil
		}
	}
	if cur.Ver == 0 || cur.Expires <= t {
		if err := s.makeRoom(ctx, t); err != nil {
			return nil, err
		}
		cur.Created = t
	}
	cur.Sealed = s.sealPending(code, pendingInfo{Pub: p.Pub, Name: cleanName(p.Name), Backends: slices.Clone(p.Backends),
		Mode: p.Mode})
	cur.Expires = now.Add(pendingLife).Unix()
	if _, err := s.store.PutPairing(ctx, cur); errors.Is(err, store.ErrConflict) {
		return nil, apiLimited(time.Second) // another process changed it meanwhile
	} else if err != nil {
		return nil, err
	}
	return wire.PairStartAnswer{Code: code, ExpiresAt: cur.Expires, Hub: s.hub}, nil
}

// makeRoom keeps a place for a new pending pairing (L3): at the cap the oldest unbound one expires now, so pending
// pairings nobody enters never block new ones; its receiver's pair_wait answers expired. Only when every pending
// pairing is bound (each one a person's code entry) is a new one refused.
func (s *Service) makeRoom(ctx context.Context, t int64) error {
	n, err := s.store.CountPairings(ctx, t)
	if err != nil || n < pendingMax {
		return err
	}
	code, err := s.store.ExpireOldestPairing(ctx, t)
	if errors.Is(err, store.ErrNotFound) {
		s.log.Warn("pairing refused: too many pending pairings, all of them bound")
		return apiLimited(time.Minute)
	}
	if err != nil {
		return err
	}
	s.log.Warn("too many pending pairings: the oldest one expired to make room")
	s.wakeKey(pairKey(code))
	return nil
}

// pairWait answers the state of a receiver's pending pairing (PROTOCOL §8.3). It holds the call up to wait seconds
// while the state is the one it last answered for the code (pairSaid) and still open (waiting or confirming), so a
// change between two calls is answered at once.
func (s *Service) pairWait(ctx context.Context, b wire.Body) (any, error) {
	raw, sig, err := wire.Open(b)
	if err != nil {
		return nil, apiInvalid
	}
	var p wire.PairWait
	if json.Unmarshal(raw, &p) != nil {
		return nil, apiInvalid
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil {
		return nil, apiInvalid
	}
	if wire.Verify(pub, wire.OpPairWait, b.P, sig) != nil {
		return nil, apiDenied
	}
	now := s.now()
	if !s.freshCall(p.Pub, p.TS, p.N, now) {
		return nil, apiDenied
	}
	if p.Wait < 0 || p.Wait > wire.MaxWait || p.Inst != "" && !wire.InstanceID.MatchString(p.Inst) {
		return nil, apiInvalid
	}
	code := wire.PairCode(confirm.Fingerprint(pub))
	// Look the pairing up before anything is kept in memory for the key (L3): a key that never started a pairing
	// leaves no limiter entry, waiter or last answer behind.
	if _, _, _, err := s.pairStatus(ctx, code, p.Pub); err != nil {
		return nil, err
	}
	if !s.limits.allow("pairwait|"+p.Pub, pairWaitMax, time.Minute, now) {
		return nil, apiLimited(time.Minute / pairWaitMax)
	}
	release, ok := s.held.take("pairwait|"+code, pairWaitHeld)
	if !ok {
		return nil, apiLimited(time.Second)
	}
	defer func() {
		release()
		// Drop the code's waiter channel, so that one made for a pairing that ends meanwhile does not stay. A call
		// still held for the code wakes, reads the status again and goes on holding.
		s.wakeKey(pairKey(code))
	}()
	deadline := now.Add(time.Duration(p.Wait) * time.Second)
	said := s.pairSaid.get(code, now)
	for {
		chCode := s.changedKey(pairKey(code))
		ans, chPerson, due, err := s.pairStatus(ctx, code, p.Pub)
		if err != nil {
			return nil, err
		}
		left := deadline.Sub(s.now())
		if ans.Status != said || ans.Status != wire.PairWaiting && ans.Status != wire.PairConfirming || left <= 0 {
			s.pairSaid.put(code, ans.Status, s.now())
			return ans, nil
		}
		next := left
		if due > 0 {
			next = min(next, max(time.Unix(due, 0).Sub(s.now())+time.Second, time.Second))
		}
		t := time.NewTimer(next)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-chCode:
		case <-chPerson:
		case <-t.C:
		}
		t.Stop()
	}
}

// saidStatus remembers per pairing code the status pair_wait last answered (the phase lag of INT3v): a held call
// compares with what the receiver was last told, not with what it finds when the call comes in, so a code entered
// between two calls is answered at once. It is a hint only: a code it does not know counts as told "waiting", so an
// entry may go any time; entries go pairSaidKeep after their answer, and there are never more than pairSaidMax.
type saidStatus struct {
	mu sync.Mutex
	m  map[string]saidAt
}

type saidAt struct {
	status string
	at     time.Time
}

func (x *saidStatus) get(code string, now time.Time) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if e, ok := x.m[code]; ok && now.Sub(e.at) < pairSaidKeep {
		return e.status
	}
	return wire.PairWaiting
}

func (x *saidStatus) put(code, status string, now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, ok := x.m[code]; !ok && len(x.m) >= pairSaidMax {
		x.sweepLocked(now)
		if len(x.m) >= pairSaidMax {
			return
		}
	}
	x.m[code] = saidAt{status: status, at: now}
}

func (x *saidStatus) sweep(now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.sweepLocked(now)
}

func (x *saidStatus) sweepLocked(now time.Time) {
	maps.DeleteFunc(x.m, func(_ string, e saidAt) bool { return now.Sub(e.at) >= pairSaidKeep })
}

// pairStatus is the answer of pair_wait now, the channel of the bound person's next change (nil while unbound) and
// the Unix second the answer changes by itself (0: none).
func (s *Service) pairStatus(ctx context.Context, code, pubText string) (wire.PairWaitAnswer, <-chan struct{}, int64, error) {
	p, err := s.store.GetPairing(ctx, code)
	if errors.Is(err, store.ErrNotFound) {
		return wire.PairWaitAnswer{}, nil, 0, apiDenied
	}
	if err != nil {
		return wire.PairWaitAnswer{}, nil, 0, err
	}
	if info, err := s.openPending(p); err != nil || info.Pub != pubText {
		return wire.PairWaitAnswer{}, nil, 0, apiDenied
	}
	t := s.now().Unix()
	switch {
	case p.Acc == "" && p.Expires <= t:
		return wire.PairWaitAnswer{Status: wire.PairExpired}, nil, 0, nil
	case p.Acc == "":
		return wire.PairWaitAnswer{Status: wire.PairWaiting}, nil, p.Expires, nil
	case p.Status != "":
		return wire.PairWaitAnswer{Status: p.Status}, nil, 0, nil
	}
	ch := s.changed(p.Acc, p.Person)
	st, err := s.view(ctx, p.Acc, p.Person)
	if err != nil {
		return wire.PairWaitAnswer{}, nil, 0, err
	}
	rc := st.receiver(p.Rcv)
	switch {
	case rc == nil && t >= p.Deadline:
		return wire.PairWaitAnswer{Status: wire.PairExpired}, nil, 0, nil
	case rc == nil:
		// Bound a moment ago, the receiver not written yet (or the binding is being undone).
		return wire.PairWaitAnswer{Status: wire.PairWaiting}, ch, p.Deadline, nil
	case rc.Revoked != 0:
		return wire.PairWaitAnswer{Status: wire.PairDenied}, nil, 0, nil
	case rc.Pair == nil || rc.Pair.Code != code:
		return wire.PairWaitAnswer{}, nil, 0, apiDenied // handed out already: the pending pairing is over
	case rc.pairing():
		return wire.PairWaitAnswer{Status: wire.PairConfirming, Name: rc.Name}, ch, rc.Pair.Deadline, nil
	}
	pub, _ := confirm.DecodeKey(rc.Identity)
	return wire.PairWaitAnswer{Status: wire.PairPaired, Name: rc.Name, Rcv: rc.ID, Cap: rc.Pair.Cap,
		Fingerprint: confirm.Fingerprint(pub), Hub: s.hub, Device: rc.Device, Ticket: rc.Pair.Ticket}, nil, 0, nil
}

// Refusals of the form pair. Their sentences are in the catalogs under their keys.
var (
	refPairInvalid  = newRefusalKey(422, "invalid", "code", "ref.pair_invalid")
	refPairNotFound = newRefusalKey(422, "not_found", "code", "ref.pair_not_found")
	refPairMisses   = newRefusalKey(429, "rate_limited", "code", "ref.pair_misses")
	refPairConfirms = newRefusalKey(429, "rate_limited", "", "ref.pair_confirms")
)

// pairForm takes the form pair (PROTOCOL §8.3): the code a person scanned or typed binds the pending pairing with
// that code to the person, and in one write of the person's state makes the receiver and asks the phone to trust it.
func (s *Service) pairForm(ctx context.Context, c Caller, req contract.FormRequest, lang string) (contract.TabActionResult, error) {
	if !pairOpener(contract.TabActionRequest{Section: req.Section, Row: req.Row, Action: req.Action}) {
		return contract.TabActionResult{}, localize(refGone, lang)
	}
	code := wire.NormCode(req.Values["code"])
	if !wire.PairCodeSyntax.MatchString(code) {
		return contract.TabActionResult{}, localize(refPairInvalid, lang)
	}
	now := s.now()
	t := now.Unix()
	misses := "pairmiss|" + personKey(c.Acc, c.Sub)
	if s.limits.full(misses, pairMissMax, pairMissWindow, now) {
		return contract.TabActionResult{}, localize(refPairMisses, lang)
	}
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	p, err := s.store.GetPairing(ctx, code)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return contract.TabActionResult{}, err
	}
	var info pendingInfo
	if err == nil {
		info, err = s.openPending(p)
	}
	if err != nil || p.Acc != "" || p.Expires <= t {
		s.limits.allow(misses, pairMissMax, pairMissWindow, now)
		s.log.Info("a pairing code matched no pending pairing")
		return contract.TabActionResult{}, localize(refPairNotFound, lang)
	}
	pub, err := confirm.DecodeKey(info.Pub)
	if err != nil {
		return contract.TabActionResult{}, err
	}
	if st, err := s.view(ctx, c.Acc, c.Sub); err != nil {
		return contract.TabActionResult{}, err
	} else if st.confirmRetry(now) > 0 {
		return contract.TabActionResult{}, localize(refPairConfirms, lang)
	}

	// Bind first: from here on no other person can take this code.
	unbound := p
	rcv := newID("rcv_")
	deadline := now.Add(pairLife + confirmSlack).Unix()
	p.Acc, p.Person, p.Rcv, p.Deadline = c.Acc, c.Sub, rcv, deadline
	p.Expires = deadline + int64(pairedKeep/time.Second) + 60
	ver, err := s.store.PutPairing(ctx, p)
	if errors.Is(err, store.ErrConflict) {
		return contract.TabActionResult{}, localize(refPairNotFound, lang)
	}
	if err != nil {
		return contract.TabActionResult{}, err
	}
	s.wakeKey(pairKey(code))

	var res contract.TabActionResult
	err = s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		st.Lang = lang
		t := now.Unix()
		capability := newSecret()
		rc := Receiver{ID: rcv, Name: st.freeName(info.Name), Identity: info.Pub, Cap: hashHex(capability),
			Backends: info.Backends, Mode: info.Mode, Created: t}
		open := &PairOpen{Code: code, Cap: capability, Deadline: deadline}
		if info.Mode == wire.ModeMemory { // the only mode that re-pairs (§8.7): keychain and sealed get no ticket
			ticket := newSecret()
			rc.Ticket, open.Ticket = hashHex(ticket), ticket
		}
		fp := confirm.Fingerprint(pub)
		item := contract.OutboxItem{ID: trustID(rcv), Account: st.acc, Person: st.person, Kind: contract.NotifyConfirm,
			Title: tr(lang, "confirm.pair_title", rc.Name),
			Lines: []string{tr(lang, "confirm.pair_for", backendNames(rc.Backends))},
			Code:  wire.PairCode(fp)[:4], Requires: contract.RequiresDevice, CreatedAt: now.UTC().Format(time.RFC3339),
			ExpiresAt: now.Add(pairLife).UTC().Format(time.RFC3339),
			Trust:     &contract.ConfirmTrust{ID: rcv, Name: rc.Name, Identity: info.Pub}}
		if err := confirm.CheckItem(item); err != nil {
			return fmt.Errorf("core: a trust confirmation breaks the contract: %w", err)
		}
		if !st.takeConfirm(t) {
			return refPairConfirms
		}
		open.Item = &item
		rc.Pair = open
		st.Receivers = append(st.Receivers, rc)
		st.Outbox = append(st.Outbox, item)
		// The app turns the form's own sheet into this confirmation at once; an old app shows the toast.
		res = contract.TabActionResult{Document: s.document(st, now, lang), Toast: tr(lang, "toast.pair_confirm"),
			Confirm: item.ID}
		return nil
	})
	if err != nil {
		// Undo the binding, so that the code works again.
		unbound.Ver = ver
		if _, uerr := s.store.PutPairing(ctx, unbound); uerr != nil {
			s.log.Error("a binding of a pending pairing was not undone", "err", uerr)
		}
		s.wakeKey(pairKey(code))
		return contract.TabActionResult{}, localize(err, lang)
	}
	s.log.Info("pairing bound: the phone is asked to trust the receiver", "receiver", rcv)
	return res, nil
}

// pairResult takes the result of a trust confirmation (vault:pair:<rcv>): approved (and verified) makes the receiver
// trusted, keeps the approving phone's key and lets pair_wait hand the pairing out; anything else deletes the receiver
// and ends the pending pairing denied or expired.
func (s *Service) pairResult(ctx context.Context, c Caller, res contract.NotifyResult) error {
	rcv := strings.TrimPrefix(res.ID, "vault:pair:")
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return err
	}
	rc := st.receiver(rcv)
	if rc == nil || !rc.pairing() || rc.Pair.Item.ID != res.ID {
		return nil
	}
	code := rc.Pair.Code
	approved := res.State == contract.ResultApproved
	if approved {
		if err := confirm.VerifyAnswer(s.hub, wire.Module, *rc.Pair.Item, res); err != nil {
			s.log.Error("a pairing approval does not verify", "receiver", rcv, "err", err)
			approved = false
		}
	}
	status := wire.PairDenied
	if res.State == contract.ResultExpired {
		status = wire.PairExpired
	}
	if !approved {
		// The pending pairing learns its end first: pair_wait never takes the receiver's absence for a binding.
		if err := s.setPending(ctx, code, func(p *store.Pairing) { p.Status = status }); err != nil {
			return err
		}
	}
	err = s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		rc := st.receiver(rcv)
		if rc == nil || !rc.pairing() || rc.Pair.Item.ID != res.ID {
			return errSkip
		}
		if !approved {
			st.dropReceiver(rcv)
			if res.State == contract.ResultNoDevices {
				st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:nopair:" + randomB64(16), Account: st.acc,
					Person: st.person, Kind: contract.NotifyAlert, Title: "Vault",
					Body: tr(st.language(), "alert.pair_no_devices"), CreatedAt: now.UTC().Format(time.RFC3339)})
			}
			return nil
		}
		rc.Trusted, rc.Device = true, res.Confirm.DevicePub
		rc.Pair.Item, rc.Pair.Deadline, rc.Pair.Until = nil, 0, now.Add(pairedKeep).Unix()
		return nil
	})
	if err != nil {
		return err
	}
	if !approved {
		s.log.Info("pairing ended", "receiver", rcv, "status", status, "result", res.State)
		return nil
	}
	s.log.Info("receiver paired", "receiver", rcv, "mode", rc.Mode)
	// The pending pairing lives until the hand-over is over (best effort: it was made to last that long anyway).
	until := s.now().Add(pairedKeep).Unix() + 60
	if err := s.setPending(ctx, code, func(p *store.Pairing) { p.Expires = max(p.Expires, until) }); err != nil {
		s.log.Warn("a pending pairing's expiry was not extended", "err", err)
	}
	return nil
}

// setPending changes a pending pairing and wakes its pair_wait calls; a missing one is fine.
func (s *Service) setPending(ctx context.Context, code string, fn func(p *store.Pairing)) error {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for range 3 {
		p, err := s.store.GetPairing(ctx, code)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		fn(&p)
		if _, err := s.store.PutPairing(ctx, p); errors.Is(err, store.ErrConflict) {
			continue
		} else if err != nil {
			return err
		}
		s.wakeKey(pairKey(code))
		return nil
	}
	return store.ErrConflict
}

// handedOut ends a pending pairing whose receiver polled with its capability: the pairing is no longer handed out.
func (s *Service) handedOut(ctx context.Context, code string) {
	if err := s.store.DeletePairing(ctx, code); err != nil {
		s.log.Warn("a fetched pending pairing was not deleted", "err", err)
	}
	s.wakeKey(pairKey(code))
}

// dropPending drops the expired pending pairings and the in-memory entries past their time, at most once every
// pendSweepEvery.
func (s *Service) dropPending(ctx context.Context) error {
	now := s.now()
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if now.Sub(s.pendSwept) < pendSweepEvery {
		return nil
	}
	if err := s.store.DropPairings(ctx, now.Unix()); err != nil {
		return err
	}
	s.pendSwept = now
	// The in-memory entries go with them (L3): limiter keys with no event left in their window, and the last pair_wait
	// answers past their time.
	s.limits.sweep(now)
	s.pairSaid.sweep(now)
	return nil
}

// pairOpener reports whether the form pair was opened by an action that opens it: the connections' last row, or the
// header of a document of v1.1 or older that an app may still show.
func pairOpener(q contract.TabActionRequest) bool {
	return q.Action == actPair && (q.Section == secReceivers && q.Row == rowPair || q.Section == "" && q.Row == "")
}
