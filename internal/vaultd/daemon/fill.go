package daemon

import (
	"context"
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
	var key *shortKey
	for _, k := range rounds {
		if confirm.KID(k.pub) == kid && k.notAfter > d.now().Unix() {
			key = k
		}
	}
	clear(rounds) // the keys go with this call
	if key == nil {
		return backend.EnvelopeInvalid, "no_key"
	}
	opened, err := envelope.Open(key.priv, value, envelope.Params{
		Hub: p.HubIssuer(), Rcv: p.Rcv, Req: req, Now: d.now(), Devices: p.Devices, Backend: d.backendFor,
	})
	if err != nil {
		var r *envelope.Refusal
		if errors.As(err, &r) && r.Code == envelope.DeviceChanged {
			d.setError(errDeviceChanged)
			d.log.Warn("envelope signed by another phone than the one paired: nothing filled; pair this Mac again",
				"req", req, "device", confirm.Fingerprint(r.Device))
		}
		return backend.EnvelopeInvalid, envelope.RefusalCode(err)
	}
	defer opened.Fields.Wipe()
	// The key was made for one mode and target (§9.5 step 4, SR-A M1): a sign-up's key only after its pre-check of
	// that tab, a login's for a login. An envelope that names another one is refused: a login's key never fills in
	// sign-up mode (the agent's own tab), and every sign-up fill had its pre-check.
	switch {
	case opened.Mode != key.mode:
		return backend.EnvelopeInvalid, "mode"
	case opened.Target != key.target:
		return backend.EnvelopeInvalid, "target"
	}
	d.noteAlias(req, opened.Alias)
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
		Fields: opened.Fields, Deadline: deadline, Mode: opened.Mode})
	detail := res.Detail
	if !wire.DetailCode.MatchString(detail) {
		detail = ""
	}
	if (res.Outcome == backend.Done || res.Outcome == backend.NeedsCode || res.Outcome == backend.LoginSent ||
		res.Outcome == backend.Captcha) && wire.TabSyntax.MatchString(res.Tab) {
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

// olderOutcome is the nearest outcome an older vault knows, for the outcomes it does not; "" for the rest: before
// v1.1.1 not_accepted, login_rejected and login_sent, before v1.4 captcha. A sign-up's outcomes have none: a vault that
// asks for a sign-up knows them (§9.7).
func olderOutcome(o backend.Outcome) backend.Outcome {
	switch o {
	case backend.NotAccepted, backend.LoginRejected:
		return backend.Rejected
	case backend.LoginSent:
		return backend.NeedsCode // the session goes on in the handed-over tab, as after a code request
	case backend.Captcha:
		// The tab is handed over and the site waits for something outside the fill; the record is not touched (a
		// done would mark it used and confirm a sign-up's password).
		return backend.LoginSent
	}
	return ""
}

// report sends a request's outcome, retrying for up to a minute; the poll's repeated envelope event also repeats it.
// An older vault refuses the outcomes it does not know as invalid: the report then goes once more, at once, with the
// nearest outcome it knows and the real one as the detail (the status keeps the real one).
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
		d.mu.Lock()
		outcome, detail := dr.outcome, dr.detail
		if dr.older {
			outcome, detail = olderOutcome(dr.outcome), string(dr.outcome)
		}
		d.mu.Unlock()
		cctx, cancel := context.WithTimeout(api.Urgent(ctx), 15*time.Second) // the person waits for it
		err := client.Call(cctx, key, wire.OpReport, wire.Report{Common: d.common(p), Req: req,
			Outcome: string(outcome), Detail: detail, Tab: dr.tab}, nil)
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
		if api.IsCode(err, wire.ErrInvalid) && outcome == dr.outcome && olderOutcome(dr.outcome) != "" {
			d.mu.Lock()
			dr.older = true
			d.mu.Unlock()
			d.log.Info("report refused: vault does not know the outcome; sent again as the nearest it knows",
				"req", req, "outcome", string(dr.outcome), "sent_as", string(olderOutcome(dr.outcome)))
			continue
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
			devices, okDev := repairDevices(st.Devices, ans.Device)
			if !okDev || !wire.ReceiverID.MatchString(ans.Rcv) || !wire.Capability.MatchString(ans.Cap) ||
				!wire.Capability.MatchString(ans.Ticket) || ans.Fingerprint != confirm.Fingerprint(pub) {
				d.log.Error("re-pair answer is not valid")
				d.revoked("repair_invalid")
				return
			}
			p := &store.Pairing{V: 1, Hub: hub, Issuer: st.Issuer, Name: st.Name, Rcv: ans.Rcv, Cap: ans.Cap,
				Mode: wire.ModeMemory, Backends: d.prefixes(), Ticket: ans.Ticket, Devices: devices}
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
