package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/envelope"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// fill opens an envelope with the request's key, checks it, runs the backend and reports (§9.4-9.7).
func (d *Daemon) fill(ctx context.Context, p *store.Pairing, client *api.Client, req, value string,
	rounds map[int]*shortKey) {
	var tab string
	outcome, detail := d.openAndFill(ctx, p, req, value, rounds, &tab)
	dr := &doneReq{outcome: outcome, detail: detail, tab: tab, at: d.now()}
	d.mu.Lock()
	delete(d.filling, req)
	d.done[req] = dr
	d.recent = append(d.recent, Fill{Req: req, Outcome: string(outcome), At: d.now().Unix()})
	if len(d.recent) > recentFills {
		d.recent = d.recent[len(d.recent)-recentFills:]
	}
	d.mu.Unlock()
	d.log.Info("fill finished", "req", req, "outcome", string(outcome), "detail", detail)
	d.report(ctx, p, client, req, dr)
}

func (d *Daemon) openAndFill(ctx context.Context, p *store.Pairing, req, value string,
	rounds map[int]*shortKey, tab *string) (backend.Outcome, string) {
	kid, _, err := confirm.ParseEnvelope(value)
	if err != nil {
		return backend.EnvelopeInvalid, "format"
	}
	var priv *ecdh.PrivateKey
	for _, k := range rounds {
		if confirm.KID(k.pub) == kid && k.notAfter > d.now().Unix() {
			priv = k.priv
		}
	}
	clear(rounds) // the keys go with this call
	if priv == nil {
		return backend.EnvelopeInvalid, "no_key"
	}
	d.mu.Lock()
	devices := append([]string(nil), p.Devices...)
	expect := append([]string(nil), p.Expect...)
	d.mu.Unlock()
	opened, err := envelope.Open(priv, value, envelope.Params{
		Hub: p.HubIssuer(), Rcv: p.Rcv, Req: req, Now: d.now(), Devices: devices, Expect: expect,
		Backend: d.backendFor,
	})
	if err != nil {
		var r *envelope.Refusal
		if errors.As(err, &r) && r.Device != nil {
			d.mu.Lock()
			d.refused = r.Device
			d.lastError = "device_unpinned"
			d.mu.Unlock()
			d.log.Warn("envelope signed by a device that is not trusted: compare its fingerprint with the iPhone app, then run vaultd trust-device",
				"req", req, "device", confirm.Fingerprint(r.Device))
		}
		return backend.EnvelopeInvalid, envelope.RefusalCode(err)
	}
	defer opened.Fields.Wipe()
	if opened.Pin {
		d.mu.Lock()
		p.Pin(opened.Device)
		if len(p.Expect) == 0 {
			p.Unconfirmed = append(p.Unconfirmed, confirm.Encode(opened.Device)) // TOFU: the person confirms it later
		}
		p.Expect = nil
		err := d.cfg.Store.Save(p)
		d.mu.Unlock()
		if err != nil {
			d.log.Error("cannot keep the pinned device", "error", err.Error())
		}
		d.log.Info("device pinned on first use", "device", confirm.Fingerprint(opened.Device))
	}
	b := d.backendFor(backend.Prefix(opened.Target))
	if b == nil {
		return backend.EnvelopeInvalid, "target"
	}
	if backend.Prefix(opened.Target) == wire.BackendPaseo {
		if _, ok := d.targetLabel(opened.Target); !ok {
			// Not a target the agent made with vault_target in the last 30 minutes: another assistant may be aiming
			// at that agent's tab (SR2 L6).
			return backend.TargetGone, "unbound"
		}
	}
	lock := d.targetLock(opened.Target)
	lock.Lock()
	defer lock.Unlock()
	deadline := d.now().Add(backend.MaxFill)
	fctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	res := b.Fill(fctx, backend.FillRequest{Target: opened.Target, Origins: opened.Origins, URL: opened.URL,
		Fields: opened.Fields, Deadline: deadline})
	detail := res.Detail
	if !wire.DetailCode.MatchString(detail) {
		detail = ""
	}
	if (res.Outcome == backend.Done || res.Outcome == backend.NeedsCode) && wire.TabSyntax.MatchString(res.Tab) {
		*tab = res.Tab // the tab the agent continues in (D4)
	}
	return res.Outcome, detail
}

// targetLock serialises fills on one target.
func (d *Daemon) targetLock(target string) *sync.Mutex {
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.targets[target]
	if l == nil {
		l = &sync.Mutex{}
		d.targets[target] = l
	}
	return l
}

// report sends a request's outcome, retrying for up to a minute; the poll's repeated envelope event also repeats it.
func (d *Daemon) report(ctx context.Context, p *store.Pairing, client *api.Client, req string, dr *doneReq) {
	d.mu.Lock()
	if dr.reported || dr.reporting {
		d.mu.Unlock()
		return
	}
	dr.reporting = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		dr.reporting = false
		d.mu.Unlock()
	}()
	key, err := p.Key()
	if err != nil {
		return
	}
	until := d.now().Add(reportFor)
	backoff := time.Duration(0)
	for {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := client.Call(cctx, key, wire.OpReport, wire.Report{Common: d.common(p), Req: req,
			Outcome: string(dr.outcome), Detail: dr.detail, Tab: dr.tab}, nil)
		cancel()
		if err == nil {
			d.mu.Lock()
			dr.reported = true
			d.mu.Unlock()
			return
		}
		if api.IsCode(err, wire.ErrRevoked) {
			d.revoked("revoked")
			return
		}
		if api.IsCode(err, wire.ErrInvalid) || api.IsCode(err, wire.ErrDenied) {
			d.log.Warn("report refused", "req", req, "error", api.Code(err))
			return
		}
		backoff = next(backoff)
		if d.now().Add(backoff).After(until) || ctx.Err() != nil {
			d.log.Warn("report not delivered", "req", req, "error", api.Code(err))
			return
		}
		t := time.NewTimer(max(backoff, api.RetryAfter(err)))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// repair asks vault for a new generation after a memory-mode restart (§8.7): a new identity key, the old receiver
// id and the ticket; the person approves on the phone.
func (d *Daemon) repair(ctx context.Context, mem *store.Memory, st store.State, ticket string) {
	d.mu.Lock()
	d.state = StateRepairing
	d.mu.Unlock()
	if !wire.ReceiverID.MatchString(st.Rcv) || !wire.ReceiverName.MatchString(st.Name) {
		d.log.Error("the state files are damaged: pair again")
		d.revoked("state_invalid")
		return
	}
	hub, err := api.NormalizeHub(st.Hub)
	if err != nil || st.Issuer != "" && !api.ValidIssuer(st.Issuer) {
		d.revoked("state_invalid")
		return
	}
	d.log.Info("re-pairing after a restart: approve on the phone", "name", st.Name, "old_rcv", st.Rcv)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	pub := confirm.PublicKey(priv)
	client := d.cfg.NewClient(hub)
	d.log.Info("new identity key", "fingerprint", confirm.Fingerprint(pub))
	backoff := time.Duration(0)
	for ctx.Err() == nil {
		var ans wire.RepairAnswer
		start := d.now()
		cctx, cancel := context.WithTimeout(ctx, (wire.MaxWait+20)*time.Second)
		err := client.Call(cctx, priv, wire.OpRepair, wire.Repair{Old: st.Rcv, Ticket: ticket, Name: st.Name,
			Pub: confirm.Encode(pub), Wait: wire.MaxWait, TS: d.now().Unix(), N: wire.Nonce()}, &ans)
		cancel()
		switch {
		case err == nil && ans.Status == wire.RepairApproved:
			if !wire.ReceiverID.MatchString(ans.Rcv) || !wire.Capability.MatchString(ans.Cap) ||
				!wire.Capability.MatchString(ans.Ticket) || ans.Fingerprint != confirm.Fingerprint(pub) {
				d.log.Error("re-pair answer is not valid")
				d.revoked("repair_invalid")
				return
			}
			p := &store.Pairing{V: 1, Hub: hub, Issuer: st.Issuer, Name: st.Name, Rcv: ans.Rcv, Cap: ans.Cap,
				Mode: wire.ModeMemory, Backends: d.prefixes(), Ticket: ans.Ticket}
			_ = p.SetKey(priv, false)
			if err := mem.Save(p); err != nil {
				d.log.Error("cannot keep the new ticket", "error", err.Error())
			}
			d.adopt(p, client)
			d.log.Info("re-paired", "name", st.Name, "rcv", ans.Rcv, "fingerprint", ans.Fingerprint)
			return
		case err == nil && ans.Status == wire.RepairPending:
			backoff = 0
			if d.now().Sub(start) < 2*time.Second {
				d.idle(ctx, 2*time.Second)
			}
		case err == nil:
			d.log.Warn("re-pair answer not understood")
			d.idle(ctx, 5*time.Second)
		case api.IsCode(err, wire.ErrDenied) || api.IsCode(err, wire.ErrRevoked):
			d.revoked("repair_denied")
			return
		default:
			d.setError(api.Code(err))
			backoff = next(backoff)
			d.log.Warn("re-pair failed", "error", api.Code(err))
			d.idle(ctx, max(backoff, api.RetryAfter(err)))
		}
	}
}
