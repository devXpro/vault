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
	pairingLife    = 10 * time.Minute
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
	st.Requests = slices.DeleteFunc(st.Requests, func(r Request) bool {
		return !r.open() && r.Ended > 0 && t-r.Ended >= int64(requestKeep/time.Second)
	})
	if st.Pairing != nil && st.Pairing.Expires <= t {
		st.Pairing = nil
	}
	for i := range st.Receivers {
		rc := &st.Receivers[i]
		if rc.Revoked == 0 && rc.Repair != nil && rc.Repair.State == repairPending && rc.Repair.Expires <= t {
			s.revoke(st, rc, whyRepair, t)
		}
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
			at(r.Ended + int64(requestKeep/time.Second))
		}
	}
	if st.Pairing != nil {
		at(st.Pairing.Expires)
	}
	for _, rc := range st.Receivers {
		if rc.Revoked > 0 {
			at(rc.Revoked + int64(revokedKeep/time.Second))
		} else if rc.Repair != nil && rc.Repair.State == repairPending {
			at(rc.Repair.Expires)
		}
	}
	return d
}

// Sweep stores the timeouts due now: the documents the store says are due, at most a batch per call.
func (s *Service) Sweep(ctx context.Context) error {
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
