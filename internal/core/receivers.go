package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

// APIError is a refusal of the receiver API (PROTOCOL §8.1).
type APIError struct {
	Status     int
	Code       string
	RetryAfter int // seconds, with 429
}

func (e *APIError) Error() string { return "receiver api: " + e.Code }

var (
	apiDenied   = &APIError{Status: 403, Code: wire.ErrDenied}
	apiRevoked  = &APIError{Status: 403, Code: wire.ErrRevoked}
	apiInvalid  = &APIError{Status: 400, Code: wire.ErrInvalid}
	apiNameUsed = &APIError{Status: 409, Code: wire.ErrNameTaken}
)

func apiLimited(retry time.Duration) *APIError {
	return &APIError{Status: 429, Code: wire.ErrRateLimited, RetryAfter: max(1, int(retry/time.Second))}
}

// Per receiver limits (PROTOCOL §8.8) and the pairing guard (§8.3).
var opLimits = map[string]struct {
	n      int
	window time.Duration
}{
	wire.OpPoll:   {30, time.Minute},
	wire.OpKey:    {10, time.Minute},
	wire.OpReport: {10, time.Minute},
	wire.OpUnpair: {6, time.Minute},
	wire.OpRepair: {40, 10 * time.Minute},
}

const (
	pairFailWindow = time.Hour
	pairFailMax    = 20
	pairPause      = 15 * time.Minute
	codeAlphabet   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	codeLen        = 10
)

// dummyKey verifies the signature of a call that names no receiver, so that an unknown receiver costs about the same
// time as a known one.
var dummyKey = func() []byte {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return confirm.PublicKey(k)
}()

// Receive serves one call of the receiver API: op is the path's last segment, body the request body. The answer is the
// JSON to send with 200; an *APIError is a refusal.
func (s *Service) Receive(ctx context.Context, op string, body []byte) (any, error) {
	if !slices.Contains([]string{wire.OpPair, wire.OpRepair, wire.OpPoll, wire.OpKey, wire.OpReport, wire.OpUnpair}, op) {
		return nil, &APIError{Status: 404, Code: "not_found"}
	}
	var b wire.Body
	if err := json.Unmarshal(body, &b); err != nil || b.P == "" || b.S == "" {
		return nil, apiInvalid
	}
	switch op {
	case wire.OpPair:
		return s.pair(ctx, b)
	case wire.OpRepair:
		return s.repair(ctx, b)
	}
	a, err := s.authenticate(ctx, op, b)
	if err != nil {
		return nil, err
	}
	switch op {
	case wire.OpPoll:
		var p wire.Poll
		if json.Unmarshal(a.raw, &p) != nil || p.Wait < 0 || p.Wait > wire.MaxWait {
			return nil, apiInvalid
		}
		return s.poll(ctx, a, p.Wait)
	case wire.OpKey:
		var p wire.Key
		if json.Unmarshal(a.raw, &p) != nil {
			return nil, apiInvalid
		}
		return s.key(ctx, a, p)
	case wire.OpReport:
		var p wire.Report
		if json.Unmarshal(a.raw, &p) != nil || !wire.RequestID.MatchString(p.Req) || !knownOutcome(p.Outcome) ||
			p.Detail != "" && !wire.DetailCode.MatchString(p.Detail) ||
			p.Tab != "" && !wire.TabSyntax.MatchString(p.Tab) {
			return nil, apiInvalid
		}
		if p.Outcome != wire.OutcomeDone && p.Outcome != wire.OutcomeNeedsCode {
			p.Tab = "" // a tab is handed over only after a fill that went through
		}
		return struct{}{}, s.update(ctx, a.acc, a.person, func(st *State, now time.Time) error {
			if rc := st.receiver(a.rcv); rc != nil && rc.Revoked == 0 {
				s.report(st, rc, p, now)
			}
			return nil
		})
	default: // unpair
		return struct{}{}, s.update(ctx, a.acc, a.person, func(st *State, now time.Time) error {
			if rc := st.receiver(a.rcv); rc != nil && rc.Revoked == 0 {
				s.revoke(st, rc, whyUnpair, now.Unix())
			}
			return nil
		})
	}
}

func knownOutcome(o string) bool {
	return slices.Contains([]string{wire.OutcomeDone, wire.OutcomeNeedsCode, wire.OutcomeRejected, wire.OutcomeWrongSite,
		wire.OutcomeNoLoginForm, wire.OutcomeTargetGone, wire.OutcomeBackendUnavailable, wire.OutcomeTimeout,
		wire.OutcomeEnvelopeInvalid}, o)
}

// authed is a call the receiver API authorized.
type authed struct {
	acc, person, rcv string
	raw              []byte
}

// authenticate authorizes a call of a paired receiver (PROTOCOL §8.1): the capability's hash, the signature of the
// receiver's current identity key, the time and the nonce. It trips the wire on a fresh call of a generation a re-pair
// replaced, on a call of a generation whose re-pair is pending, and on two instances of one receiver calling in turns
// (§8.9); a right capability with a wrong signature only alerts the person (L2: the capability is seen by every hop).
func (s *Service) authenticate(ctx context.Context, op string, b wire.Body) (authed, error) {
	raw, sig, err := wire.Open(b)
	if err != nil {
		return authed{}, apiInvalid
	}
	var c wire.Common
	if json.Unmarshal(raw, &c) != nil || c.Inst != "" && !wire.InstanceID.MatchString(c.Inst) {
		return authed{}, apiInvalid
	}
	if !wire.ReceiverID.MatchString(c.Rcv) {
		_ = wire.Verify(dummyKey, op, b.P, sig)
		return authed{}, apiDenied
	}
	// The cheap path (L4): a known receiver's call with neither its capability nor its signature is refused before any
	// store read or decrypt, as the full path would refuse it.
	if k, ok := s.auth.get(c.Rcv); ok {
		if !capMatches(c.Cap, k.cap) && wire.Verify(k.identity, op, b.P, sig) != nil {
			return authed{}, apiDenied
		}
	}
	doc, err := s.store.ByReceiver(ctx, c.Rcv)
	if err != nil {
		_ = wire.Verify(dummyKey, op, b.P, sig)
		if errors.Is(err, store.ErrNotFound) {
			return authed{}, apiDenied
		}
		return authed{}, err
	}
	var refusal error
	err = s.update(ctx, doc.Acc, doc.Person, func(st *State, now time.Time) error {
		refusal = nil
		rc := st.receiver(c.Rcv)
		if rc == nil {
			refusal = apiDenied
			return errSkip
		}
		capOK := capMatches(c.Cap, rc.Cap)
		id, _ := confirm.DecodeKey(rc.Identity)
		sigOK := wire.Verify(id, op, b.P, sig) == nil
		if capOK && sigOK {
			s.auth.put(rc.ID, id, rc.Cap)
		}
		switch {
		case rc.Revoked != 0:
			if !capOK || !sigOK || !s.freshCall(rc.ID, c.TS, c.N, now) {
				// L1: an old body of a superseded generation, replayed, is only denied.
				refusal = apiDenied
				return errSkip
			}
			refusal = apiRevoked
			if nx := st.receiver(rc.Next); rc.Why == whySuperseded && nx != nil && nx.Revoked == 0 {
				s.tripwire(st, nx, 3, now)
				return nil
			}
			return errSkip
		case !capOK:
			refusal = apiDenied
			return errSkip
		case !sigOK:
			refusal = apiDenied
			if !s.capAlert(st, rc, now) {
				return errSkip
			}
			return nil
		case !s.freshCall(rc.ID, c.TS, c.N, now):
			refusal = apiDenied
			return errSkip
		case rc.Repair != nil && rc.Repair.State == repairPending:
			s.tripwire(st, rc, 4, now)
			refusal = apiDenied
			return nil
		}
		switch s.instances.see(rc.ID, c.Inst, now) {
		case instInterleaved:
			s.tripwire(st, rc, 5, now)
			refusal = apiDenied
			return nil
		case instTooMany:
			refusal = apiLimited(instWindow / maxInstances)
			return errSkip
		}
		changed := false
		if rc.Issue {
			// The new generation is in use: its re-pair is over, the old one's ticket goes.
			rc.Issue, changed = false, true
			for i := range st.Receivers {
				if old := &st.Receivers[i]; old.Next == rc.ID {
					old.Ticket, old.Repair = "", nil
				}
			}
		}
		if now.Unix()-rc.Seen >= int64(seenEvery/time.Second) {
			rc.Seen, changed = now.Unix(), true
		}
		if !changed {
			return errSkip
		}
		return nil
	})
	if err != nil {
		return authed{}, err
	}
	if refusal != nil {
		return authed{}, refusal
	}
	// Limits per instance (M2): a copy of the receiver spends its own budget, never the real one's.
	if l := opLimits[op]; !s.limits.allow(op+"|"+c.Rcv+"|"+c.Inst, l.n, l.window, s.now()) {
		return authed{}, apiLimited(l.window / time.Duration(l.n))
	}
	return authed{acc: doc.Acc, person: doc.Person, rcv: c.Rcv, raw: raw}, nil
}

// capMatches compares a capability with a stored hash in constant time.
func capMatches(capability, hash string) bool {
	return hash != "" && wire.Capability.MatchString(capability) &&
		subtle.ConstantTimeCompare([]byte(hashHex(capability)), []byte(hash)) == 1
}

// capAlert tells the person, at most once an hour per receiver, that a call came with the receiver's capability but
// not its signature. It reports whether it wrote an alert.
func (s *Service) capAlert(st *State, rc *Receiver, now time.Time) bool {
	s.log.Warn("a call with a receiver's capability and a wrong signature", "receiver", rc.ID)
	if !s.limits.allow("capalert|"+rc.ID, 1, time.Hour, now) {
		return false
	}
	st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:capsig:" + randomB64(16), Account: st.acc,
		Person: st.person, Kind: contract.NotifyAlert, Title: fmt.Sprintf("Vault: a forged call for “%s”", rc.Name),
		Body:      "Someone sent its secret without its key. Nothing was done. If it repeats, unpair and pair it again.",
		CreatedAt: now.UTC().Format(time.RFC3339)})
	return true
}

// poll holds the call until an event is ready for the receiver or wait seconds pass (PROTOCOL §8.5). A newer poll
// of the same receiver, or its revocation, ends a held one at once with no events. It sleeps until the person's state
// changes or its next timeout is due; it never reloads the state on a clock (L4).
func (s *Service) poll(ctx context.Context, a authed, wait int) (wire.PollAnswer, error) {
	kick := s.presence.start(a.rcv)
	defer func() { s.presence.end(a.rcv, s.now()) }()
	deadline := s.now().Add(time.Duration(wait) * time.Second)
	for {
		ch := s.changed(a.acc, a.person)
		var events []wire.Event
		var due int64
		err := s.update(ctx, a.acc, a.person, func(st *State, now time.Time) error {
			rc := st.receiver(a.rcv)
			if rc == nil || rc.Revoked != 0 {
				events = []wire.Event{{Type: wire.EventRevoked}}
				return errSkip
			}
			events, due = s.events(st, rc, now), st.due()
			if len(events) == 0 {
				return errSkip
			}
			return nil
		})
		if err != nil {
			return wire.PollAnswer{}, err
		}
		left := deadline.Sub(s.now())
		if len(events) > 0 || left <= 0 {
			if events == nil {
				events = []wire.Event{}
			}
			return wire.PollAnswer{Events: events}, nil
		}
		next := left
		if due > 0 {
			next = min(next, max(time.Unix(due, 0).Sub(s.now())+time.Second, time.Second))
		}
		t := time.NewTimer(next)
		select {
		case <-ctx.Done():
			t.Stop()
			return wire.PollAnswer{}, ctx.Err()
		case <-kick:
			t.Stop()
			return wire.PollAnswer{Events: []wire.Event{}}, nil
		case <-ch:
		case <-t.C:
		}
		t.Stop()
	}
}

const maxEvents = 20

// events are the receiver's events, oldest request first. Handing out an envelope moves its request to filling;
// handing out a cancel forgets it.
func (s *Service) events(st *State, rc *Receiver, now time.Time) []wire.Event {
	var out []wire.Event
	t := now.Unix()
	for i := range st.Requests {
		r := &st.Requests[i]
		if r.Receiver != rc.ID {
			continue
		}
		if len(out)+len(r.Cancel)+1 > maxEvents {
			break
		}
		for _, round := range r.Cancel {
			out = append(out, wire.Event{Type: wire.EventCancel, Req: r.ID, Round: round})
		}
		r.Cancel = nil
		switch r.State {
		case stProbing, stKeying:
			if _, ok := r.Keys[strconv.Itoa(r.Round)]; !ok {
				out = append(out, wire.Event{Type: wire.EventKeyNeeded, Req: r.ID, Round: r.Round, NotAfter: r.KeyNA,
					Target: r.Target})
			}
		case stApproved, stFilling:
			if r.Envelope != "" {
				out = append(out, wire.Event{Type: wire.EventEnvelope, Req: r.ID, Envelope: r.Envelope})
				if r.State == stApproved {
					r.State, r.Deadline = stFilling, t+int64(fillTimeout/time.Second)
				}
			}
		}
	}
	return out
}

// key takes a receiver's short-lived key for a request and round (PROTOCOL §8.6, §8.9).
func (s *Service) key(ctx context.Context, a authed, p wire.Key) (any, error) {
	now := s.now()
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil || !wire.RequestID.MatchString(p.Req) || p.Round != 1 && p.Round != 2 || p.Kid != confirm.KID(pub) ||
		p.NotAfter <= now.Unix() || p.NotAfter > now.Unix()+wire.MaxKeyLife+wire.MaxSkew {
		return nil, apiInvalid
	}
	sig, err := confirm.Decode(p.Sig)
	if err != nil || len(sig) != confirm.SigLen {
		return nil, apiInvalid
	}
	var refusal error
	err = s.update(ctx, a.acc, a.person, func(st *State, now time.Time) error {
		rc := st.receiver(a.rcv)
		if rc == nil || rc.Revoked != 0 {
			refusal = apiDenied
			return errSkip
		}
		id, _ := confirm.DecodeKey(rc.Identity)
		if confirm.Verify(id, confirm.ReceiverKeyStatement(s.hub, wire.Module, rc.ID, pub, p.NotAfter, p.Req), sig) != nil {
			refusal = apiInvalid
			return errSkip
		}
		if s.keyRound(st, rc, p, now) {
			s.tripwire(st, rc, 1, now)
			refusal = apiDenied
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, refusal
	}
	return struct{}{}, nil
}

// normalizeCode is a pairing code as typed: upper case, spaces and dashes gone, O as 0, I and L as 1. "" when it is
// not 10 characters of Crockford base32 then.
func normalizeCode(s string) string {
	s = strings.ToUpper(s)
	s = strings.NewReplacer(" ", "", "-", "", "O", "0", "I", "1", "L", "1").Replace(s)
	if len(s) != codeLen || strings.Trim(s, codeAlphabet) != "" {
		return ""
	}
	return s
}

// newPairingCode is 10 random characters of Crockford base32 (50 bits).
func newPairingCode() string {
	b := make([]byte, codeLen)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[b[i]&31]
	}
	return string(b)
}

// pairFailed counts a wrong pairing code; 20 in an hour pause pairing for 15 minutes (PROTOCOL §8.3).
func (s *Service) pairFailed(now time.Time) {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	s.pairFailures = slices.DeleteFunc(s.pairFailures, func(t time.Time) bool { return now.Sub(t) >= pairFailWindow })
	s.pairFailures = append(s.pairFailures, now)
	if len(s.pairFailures) >= pairFailMax {
		s.pairPaused = now.Add(pairPause)
		s.pairFailures = nil
		s.log.Warn("pairing paused after many wrong codes")
	}
}

// pairingPaused is how long pairing stays paused, 0 when it is not.
func (s *Service) pairingPaused(now time.Time) time.Duration {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	return max(0, s.pairPaused.Sub(now))
}

var knownBackends = []string{wire.BackendPaseo, wire.BackendBrowser}

// pair pairs a receiver with an open pairing code (PROTOCOL §8.3).
func (s *Service) pair(ctx context.Context, b wire.Body) (any, error) {
	raw, sig, err := wire.Open(b)
	if err != nil {
		return nil, apiInvalid
	}
	var p wire.Pair
	if json.Unmarshal(raw, &p) != nil {
		return nil, apiInvalid
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil {
		return nil, apiInvalid
	}
	if wire.Verify(pub, wire.OpPair, b.P, sig) != nil {
		return nil, apiDenied
	}
	now := s.now()
	if d := s.pairingPaused(now); d > 0 {
		return nil, apiLimited(d)
	}
	if !s.freshCall(p.Pub, p.TS, p.N, now) {
		return nil, apiDenied
	}
	if !wire.ReceiverName.MatchString(p.Name) || p.Mode != wire.ModeKeychain && p.Mode != wire.ModeMemory ||
		len(p.Backends) == 0 || len(p.Backends) > len(knownBackends) {
		return nil, apiInvalid
	}
	for i, be := range p.Backends {
		if !slices.Contains(knownBackends, be) || slices.Contains(p.Backends[:i], be) {
			return nil, apiInvalid
		}
	}
	code := normalizeCode(p.Code)
	if code == "" {
		s.pairFailed(now)
		return nil, apiDenied
	}
	hash := hashHex(code)
	doc, err := s.store.ByPairHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		s.pairFailed(now)
		return nil, apiDenied
	}
	if err != nil {
		return nil, err
	}
	var ans wire.PairAnswer
	var refusal error
	err = s.update(ctx, doc.Acc, doc.Person, func(st *State, now time.Time) error {
		if st.Pairing == nil || st.Pairing.Hash != hash {
			refusal = apiDenied
			return errSkip
		}
		if st.liveReceiver(p.Name) != nil {
			refusal = apiNameUsed
			return errSkip
		}
		capability := newSecret()
		rc := Receiver{ID: newID("rcv_"), Name: p.Name, Identity: p.Pub, Cap: hashHex(capability),
			Backends: slices.Clone(p.Backends), Mode: p.Mode, Created: now.Unix(), Seen: now.Unix()}
		ans = wire.PairAnswer{Rcv: rc.ID, Cap: capability, Name: rc.Name, Fingerprint: confirm.Fingerprint(pub), Hub: s.hub}
		if p.Mode == wire.ModeMemory {
			ticket := newSecret()
			rc.Ticket, ans.Ticket = hashHex(ticket), ticket
		}
		st.Receivers = append(st.Receivers, rc)
		st.Pairing = nil
		s.log.Info("receiver paired", "receiver", rc.ID, "mode", rc.Mode)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if errors.Is(refusal, apiDenied) {
		s.pairFailed(now)
	}
	if refusal != nil {
		return nil, refusal
	}
	return ans, nil
}

// repair re-pairs a receiver in memory mode after a restart, once the person approves on the phone (PROTOCOL §8.7).
// The call is held up to wait seconds while the approval is pending.
func (s *Service) repair(ctx context.Context, b wire.Body) (any, error) {
	raw, sig, err := wire.Open(b)
	if err != nil {
		return nil, apiInvalid
	}
	var p wire.Repair
	if json.Unmarshal(raw, &p) != nil {
		return nil, apiInvalid
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil {
		return nil, apiInvalid
	}
	if wire.Verify(pub, wire.OpRepair, b.P, sig) != nil {
		return nil, apiDenied
	}
	now := s.now()
	if !s.freshCall(p.Pub, p.TS, p.N, now) {
		return nil, apiDenied
	}
	if !wire.ReceiverID.MatchString(p.Old) || !wire.Capability.MatchString(p.Ticket) ||
		!wire.ReceiverName.MatchString(p.Name) || p.Wait < 0 || p.Wait > wire.MaxWait {
		return nil, apiInvalid
	}
	if l := opLimits[wire.OpRepair]; !s.limits.allow("repair|"+p.Old, l.n, l.window, now) {
		return nil, apiLimited(l.window / time.Duration(l.n))
	}
	doc, err := s.store.ByReceiver(ctx, p.Old)
	if errors.Is(err, store.ErrNotFound) {
		return nil, apiDenied
	}
	if err != nil {
		return nil, err
	}
	ticket := hashHex(p.Ticket)
	deadline := now.Add(time.Duration(p.Wait) * time.Second)
	asked := false // this call wrote a re-pair confirmation: it never writes another (M4)
	for {
		ch := s.changed(doc.Acc, doc.Person)
		var ans wire.RepairAnswer
		var refusal error
		var due int64
		askedNow := false
		err := s.update(ctx, doc.Acc, doc.Person, func(st *State, now time.Time) error {
			refusal, askedNow, due = nil, false, st.due()
			rc := st.receiver(p.Old)
			ticketOK := rc != nil && rc.Ticket != "" &&
				subtle.ConstantTimeCompare([]byte(ticket), []byte(rc.Ticket)) == 1
			switch {
			case !ticketOK || rc.Name != p.Name:
				refusal = apiDenied
				return errSkip
			case rc.Revoked != 0:
				nx := st.receiver(rc.Next)
				if rc.Why != whySuperseded || rc.Repair == nil || rc.Repair.Pub != p.Pub || nx == nil ||
					nx.Revoked != 0 || !nx.Issue {
					refusal = apiDenied
					return errSkip
				}
				capability, newTicket := newSecret(), newSecret()
				nx.Cap, nx.Ticket = hashHex(capability), hashHex(newTicket)
				ans = wire.RepairAnswer{Status: wire.RepairApproved, Rcv: nx.ID, Cap: capability, Ticket: newTicket,
					Fingerprint: confirm.Fingerprint(pub)}
				return nil
			case rc.Mode != wire.ModeMemory:
				refusal = apiDenied
				return errSkip
			}
			ans = wire.RepairAnswer{Status: wire.RepairPending}
			if rc.Repair != nil && rc.Repair.State == repairPending && rc.Repair.Pub == p.Pub || asked {
				// Ours is pending, or another key replaced ours: a held call does not ask again on a wake-up.
				return errSkip
			}
			if d := st.confirmRetry(now); d > 0 {
				// The hub would refuse the confirmation: the receiver asks again once the budget has room.
				refusal = apiLimited(d)
				return errSkip
			}
			if !s.limits.allow("repairask|"+ticket, maxRepairAsks, limitWindow, now) {
				refusal = apiLimited(limitWindow / maxRepairAsks)
				return errSkip
			}
			replaced := ""
			if rc.Repair != nil {
				st.dropOutbox(rc.Repair.Item.ID)
				if rc.Repair.State == repairPending {
					if old, err := confirm.DecodeKey(rc.Repair.Pub); err == nil {
						replaced = confirm.Fingerprint(old)
					}
				}
			}
			s.askRepair(st, rc, p.Pub, pub, replaced, now)
			askedNow = true
			return nil
		})
		if err != nil {
			return nil, err
		}
		asked = asked || askedNow
		if refusal != nil {
			return nil, refusal
		}
		left := deadline.Sub(s.now())
		if ans.Status == wire.RepairApproved || left <= 0 {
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
		case <-ch:
		case <-t.C:
		}
		t.Stop()
	}
}

// maxRepairAsks is how many re-pair confirmations one ticket may cause in limitWindow (M4).
const maxRepairAsks = 3

// askRepair writes the re-pair confirmation and ends the old generation's held polls: a copy of it that still runs
// polls again and trips the wire. replaced is the fingerprint of a pending re-pair this one replaces: the confirmation
// names it, and an urgent alert tells the person that two holders of the ticket are asking.
func (s *Service) askRepair(st *State, rc *Receiver, pubText string, pub []byte, replaced string, now time.Time) {
	code, lang := newCode(st.openCodes()), st.language()
	lines := []string{tr(lang, "confirm.repair_1"), tr(lang, "confirm.repair_2", confirm.Fingerprint(pub))}
	if replaced != "" {
		lines = append(lines, cut(tr(lang, "confirm.repair_replaced", replaced), contract.ConfirmMaxLine))
	}
	lines = append(lines, tr(lang, "confirm.repair_3"))
	item := contract.OutboxItem{ID: "vault:rp:" + randomB64(16), Account: st.acc, Person: st.person,
		Kind: contract.NotifyConfirm, Title: tr(lang, "confirm.repair_title", rc.Name), Lines: lines,
		Code: code, Requires: contract.RequiresDevice, CreatedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(repairLife).UTC().Format(time.RFC3339)}
	rc.Repair = &Repair{Pub: pubText, Item: &item, Code: code, Created: now.Unix(), Expires: now.Add(repairLife).Unix(),
		State: repairPending}
	st.Outbox = append(st.Outbox, item)
	st.Confirms = append(st.Confirms, now.Unix()) // the caller checked that the budget has room (confirmRetry)
	if replaced != "" {
		st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:rpx:" + randomB64(16), Account: st.acc,
			Person: st.person, Kind: contract.NotifyAlert, Title: fmt.Sprintf("Vault: two re-pairs of “%s”", rc.Name),
			Body: "Two copies asked with different keys. Approve only the key its log shows, or deny.", Urgent: true,
			CreatedAt: now.UTC().Format(time.RFC3339)})
		s.log.Warn("a pending re-pair was replaced by another key", "receiver", rc.ID)
	}
	s.presence.kick(rc.ID)
	s.log.Info("re-pair asked", "receiver", rc.ID)
}

// repairResult takes the person's decision on a re-pair: approved makes a new generation (a new id, so that the
// phone asks to trust its new key), anything else revokes the receiver. A confirmation the hub refused rate_limited
// never reached the person, so nobody decided: the re-pair is dropped and the receiver's next call asks again.
func (s *Service) repairResult(st *State, rc *Receiver, res contract.NotifyResult, now time.Time) {
	t := now.Unix()
	if res.State == contract.ResultRefused && res.Reason == contract.RefusedRateLimited {
		s.log.Warn("the hub refused a re-pair confirmation: too many for the person", "receiver", rc.ID)
		rc.Repair = nil
		return
	}
	if res.State != contract.ResultApproved {
		s.revoke(st, rc, whyRepair, t)
		return
	}
	if err := confirm.VerifyAnswer(s.hub, wire.Module, *rc.Repair.Item, res); err != nil {
		s.log.Error("a re-pair approval does not verify", "receiver", rc.ID, "err", err)
		s.revoke(st, rc, whyRepair, t)
		return
	}
	nx := Receiver{ID: newID("rcv_"), Name: rc.Name, Identity: rc.Repair.Pub, Backends: slices.Clone(rc.Backends),
		Mode: rc.Mode, Created: t, Seen: t, Known: slices.Clone(rc.Known), Issue: true}
	rc.Repair.State, rc.Repair.New, rc.Next = repairApproved, nx.ID, nx.ID
	s.revoke(st, rc, whySuperseded, t)
	s.log.Info("receiver re-paired", "old", rc.ID, "receiver", nx.ID)
	st.Receivers = append(st.Receivers, nx) // rc is not used after this: append may move it
}
