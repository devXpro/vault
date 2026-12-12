package core

import (
	"context"
	"slices"
	"time"
)

// Timeouts and lifetimes (PROTOCOL §7.1, §8).
const (
	probeTimeout   = 10 * time.Second // probing and keying without a valid key
	pickTimeout    = 5 * time.Minute
	confirmLife    = 2 * time.Minute // the confirmation's expires_at
	confirmSlack   = time.Minute     // after expires_at, when vault gives up waiting for the hub's result
	envelopeLife   = 60 * time.Second
	fillTimeout    = 60 * time.Second
	keyLife        = 5 * time.Minute // the not_after vault asks for
	keyMinLife     = 2*time.Minute + 30*time.Second
	requestKeep    = 24 * time.Hour // terminal requests
	revokedKeep    = 30 * 24 * time.Hour
	tripwireShown  = 7 * 24 * time.Hour
	pendingLife    = 10 * time.Minute // an unbound pending pairing, after the receiver's last pair_start
	pairLife       = 5 * time.Minute  // the trust confirmation's expires_at
	pairedKeep     = 2 * time.Minute  // pair_wait hands an approved pairing out this long, or until the first poll
	repairLife     = 5 * time.Minute
	limitWindow    = 10 * time.Minute
	seenEvery      = time.Minute // how often a poll stores the receiver's last-seen time
	sweepInterval  = time.Second
	sweepBatchSize = 100
	confirmWindow  = limitWindow + time.Minute // the window of the confirmation budget (takeConfirm)
)

// expire applies every timeout due at now (PROTOCOL §7.1) and drops what is kept no longer. It changes st only.
func (s *Service) expire(st *State, now time.Time) {
	t := now.Unix()
	for i := range st.Requests {
		r := &st.Requests[i]
		if !r.open() || r.Deadline == 0 || r.Deadline > t {
			continue
		}
		switch r.State {
		case stProbing, stKeying, stApproved:
			s.end(st, r, statusReceiverOffline, "", r.Deadline)
		case stPicking, stConfirming:
			s.end(st, r, statusExpired, "", r.Deadline)
		case stFilling:
			s.end(st, r, statusFailed, failNoReport, r.Deadline)
		}
	}
	for i := range st.Requests {
		if r := &st.Requests[i]; r.Held > 0 && r.Held <= t {
			r.Held = 0
		}
	}
	st.Requests = slices.DeleteFunc(st.Requests, func(r Request) bool {
		return !r.open() && r.Ended > 0 && t-r.Ended >= int64(requestKeep/time.Second)
	})
	var lapsed []string
	for i := range st.Receivers {
		rc := &st.Receivers[i]
		if rc.Revoked == 0 && rc.Repair != nil && rc.Repair.State == repairPending && rc.Repair.Expires <= t {
			s.revoke(st, rc, whyRepair, t)
		}
		switch {
		case rc.pairing() && rc.Pair.Deadline <= t:
			// No decision came: the receiver goes, and pair_wait answers expired.
			lapsed = append(lapsed, rc.ID)
		case rc.Pair != nil && !rc.pairing() && rc.Pair.Until <= t:
			rc.Pair = nil // nobody fetched the pairing in time: its capability in clear goes
		}
	}
	for _, id := range lapsed {
		st.dropReceiver(id)
	}
	st.Receivers = slices.DeleteFunc(st.Receivers, func(rc Receiver) bool {
		return rc.Revoked > 0 && t-rc.Revoked >= int64(revokedKeep/time.Second)
	})
	cut := t - int64(limitWindow/time.Second)
	st.Logins = slices.DeleteFunc(st.Logins, func(x int64) bool { return x <= cut })
	st.Shows = slices.DeleteFunc(st.Shows, func(x int64) bool { return x <= cut })
	cut = t - int64(confirmWindow/time.Second)
	st.Confirms = slices.DeleteFunc(st.Confirms, func(x int64) bool { return x <= cut })
}

// unansweredAt is when a login nobody answered ends for the assistant (Request.Held): the pick's deadline.
func (r *Request) unansweredAt() int64 { return r.Created + int64(pickTimeout/time.Second) }

// due is the next Unix second at which expire changes st, 0 when nothing is pending.
func (st *State) due() int64 {
	var d int64
	at := func(x int64) {
		if x > 0 && (d == 0 || x < d) {
			d = x
		}
	}
	for _, r := range st.Requests {
		if r.open() {
			at(r.Deadline)
		} else if r.Ended > 0 {
			at(r.Held) // a held request stops being held at the same sweep a pick nobody answers expires
			at(r.Ended + int64(requestKeep/time.Second))
		}
	}
	for _, rc := range st.Receivers {
		if rc.Revoked > 0 {
			at(rc.Revoked + int64(revokedKeep/time.Second))
		} else if rc.Repair != nil && rc.Repair.State == repairPending {
			at(rc.Repair.Expires)
		}
		switch {
		case rc.pairing():
			at(rc.Pair.Deadline)
		case rc.Pair != nil:
			at(rc.Pair.Until)
		}
	}
	return d
}

// Sweep stores the timeouts due now: the documents the store says are due, at most a batch per call. Once a minute it
// drops the expired pending pairings too.
func (s *Service) Sweep(ctx context.Context) error {
	if err := s.dropPending(ctx); err != nil {
		return err
	}
	docs, err := s.store.DueBy(ctx, s.now().Unix(), sweepBatchSize)
	if err != nil {
		return err
	}
	for _, d := range docs {
		if err := s.update(ctx, d.Acc, d.Person, func(*State, time.Time) error { return nil }); err != nil {
			return err
		}
	}
	return nil
}

// Run sweeps every second until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("the sweep failed", "err", err)
			}
		}
	}
}
