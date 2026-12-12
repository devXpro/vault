package daemon

// Pairing v2 (PROTOCOL §8.3, §9.2): vaultd starts. It makes an identity key, asks vault to keep it pending
// (pair_start), shows its fingerprint as the code and a QR code, and waits (pair_wait) while the person enters the
// code in the app and approves on the phone. The answer names the phone that approved: that one device is pinned.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/qrcode"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// Last errors of a pairing that did not end paired.
const (
	errPairExpired = "pair_expired"
	errPairDenied  = "pair_denied"
	errPairInvalid = "pair_invalid"
)

// pairGrace is how long after its code's expiry vaultd still waits for a pairing whose confirmation is out (vault's
// confirmation lives 5 minutes from the moment the code was entered).
const pairGrace = 6 * time.Minute

// pending is a pairing in progress. Only the daemon's mutex guards phase and name.
type pending struct {
	hub     string // the typed address, NormalizeHub's form
	issuer  string // vault's HUB_ISSUER from pair_start
	name    string // the suggestion, then the name vault gave
	priv    *ecdsa.PrivateKey
	pub     []byte
	qr      string // base64 PNG
	expires int64
	phase   string
	cancel  context.CancelFunc
}

// SuggestedName is the receiver name vaultd suggests for a computer's host name: without ".local", in lower case,
// every character but a-z, 0-9 and "-" as "-", cut to wire.ReceiverName's 32 characters; "mac" when that is no name.
func SuggestedName(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".local")
	var b strings.Builder
	for _, r := range h {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	n := b.String()
	if len(n) > 32 {
		n = n[:32]
	}
	if !wire.ReceiverName.MatchString(n) {
		return "mac"
	}
	return n
}

func (d *Daemon) suggestedName() string {
	hostname := d.cfg.Hostname
	if hostname == nil {
		hostname = os.Hostname
	}
	h, err := hostname()
	if err != nil {
		return "mac"
	}
	return SuggestedName(h)
}

// StartPair starts a pairing with the vault of hub: pair_start, then the state pairing with the code, while
// pair_wait runs until the pairing ends or ctx does. A pairing already in progress is kept (nil). Errors:
// ErrInvalid, ErrAlreadyPaired, ErrStore, ErrUnreachable, ErrRateLimited.
func (d *Daemon) StartPair(ctx context.Context, hub string) error {
	hub, err := api.NormalizeHub(hub)
	if err != nil {
		return ErrInvalid
	}
	d.mu.Lock()
	switch {
	case d.pend != nil || d.starting:
		d.mu.Unlock()
		return nil
	case d.pairing != nil || d.state == StateRepairing:
		d.mu.Unlock()
		return ErrAlreadyPaired
	}
	d.starting = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.starting = false
		d.mu.Unlock()
	}()
	if _, err := d.cfg.Store.Load(); err == nil {
		return ErrAlreadyPaired
	} else if !errors.Is(err, store.ErrNotPaired) {
		d.log.Error("cannot read the pairing", "error", err.Error())
		d.setError(storeError(err))
		return ErrStore
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pub := confirm.PublicKey(priv)
	name := d.suggestedName()
	client := d.cfg.NewClient(hub)
	var ans wire.PairStartAnswer
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = client.Call(cctx, priv, wire.OpPairStart, wire.PairStart{Pub: confirm.Encode(pub), Name: name,
		Backends: d.prefixes(), Mode: d.cfg.Store.Mode(), TS: d.now().Unix(), N: wire.Nonce(), Inst: d.inst}, &ans)
	cancel()
	if err != nil {
		d.log.Warn("pair_start refused", "error", api.Code(err))
		switch {
		case api.IsCode(err, wire.ErrRateLimited):
			return ErrRateLimited
		case api.IsCode(err, wire.ErrInvalid):
			return ErrInvalid
		default:
			return ErrUnreachable // also a vault that predates pairing v2 (404)
		}
	}
	code := wire.PairCode(confirm.Fingerprint(pub))
	if ans.Code != code || !api.ValidIssuer(ans.Hub) || ans.ExpiresAt <= d.now().Unix() {
		d.log.Warn("pair_start answer is not valid: not pairing")
		return ErrInvalid
	}
	png, err := qrcode.PNG(code)
	if err != nil {
		return err
	}
	if err := d.cfg.Store.KeepHub(hub); err != nil {
		d.log.Warn("cannot keep the hub address", "error", err.Error())
	}
	pctx, pcancel := context.WithCancel(ctx)
	pd := &pending{hub: hub, issuer: ans.Hub, name: name, priv: priv, pub: pub,
		qr: base64.StdEncoding.EncodeToString(png), expires: ans.ExpiresAt, phase: PhaseScan, cancel: pcancel}
	d.mu.Lock()
	d.pend, d.state, d.lastError, d.lastHub = pd, StatePairing, "", hub
	d.mu.Unlock()
	d.log.Info("pairing: scan the code or type it in the Family Hub app (Vault, Pair)", "code",
		confirm.Fingerprint(pub), "name", name, "expires_at", time.Unix(ans.ExpiresAt, 0).Format(time.TimeOnly))
	go d.pairWait(pctx, pd, client)
	return nil
}

// CancelPair ends a pairing in progress (none: nothing happens).
func (d *Daemon) CancelPair() {
	d.mu.Lock()
	pd := d.pend
	if pd != nil {
		d.pend = nil
		if d.pairing == nil {
			d.state = StateUnpaired
		}
	}
	d.mu.Unlock()
	if pd != nil {
		pd.cancel()
		d.log.Info("pairing cancelled")
	}
}

// endPair ends pd unpaired with a last error ("" for none), unless it ended already.
func (d *Daemon) endPair(pd *pending, why string) {
	pd.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pend != pd {
		return
	}
	d.pend, d.lastError = nil, why
	if d.pairing == nil {
		d.state = StateUnpaired
	}
	if why != "" {
		d.log.Warn("pairing ended unpaired", "reason", why)
	}
}

// pairWait asks vault, held up to 25 s at a time, until the pairing is approved, denied or lapses.
func (d *Daemon) pairWait(ctx context.Context, pd *pending, client *api.Client) {
	backoff, limited := time.Duration(0), time.Duration(0)
	stop := time.Unix(pd.expires, 0).Add(pairGrace)
	for {
		if ctx.Err() != nil {
			d.endPair(pd, "")
			return
		}
		if d.now().After(stop) {
			d.endPair(pd, errPairExpired)
			return
		}
		var ans wire.PairWaitAnswer
		start := d.now()
		cctx, cancel := context.WithTimeout(ctx, (wire.MaxWait+20)*time.Second)
		err := client.Call(cctx, pd.priv, wire.OpPairWait, wire.PairWait{Pub: confirm.Encode(pd.pub),
			Wait: wire.MaxWait, TS: d.now().Unix(), N: wire.Nonce(), Inst: d.inst}, &ans)
		cancel()
		if ctx.Err() != nil {
			d.endPair(pd, "")
			return
		}
		switch {
		case err == nil:
			backoff, limited = 0, 0
			switch ans.Status {
			case wire.PairWaiting, wire.PairConfirming:
				d.mu.Lock()
				if ans.Status == wire.PairConfirming && wire.ReceiverName.MatchString(ans.Name) {
					pd.name = ans.Name
				}
				if ans.Status == wire.PairConfirming {
					pd.phase = PhaseConfirm
				} else {
					pd.phase = PhaseScan
				}
				if d.pend == pd {
					d.lastError = ""
				}
				d.mu.Unlock()
			case wire.PairPaired:
				d.finishPair(pd, client, ans)
				return
			case wire.PairDenied:
				d.endPair(pd, errPairDenied)
				return
			case wire.PairExpired:
				d.endPair(pd, errPairExpired)
				return
			default:
				d.log.Warn("pair_wait answer not understood")
			}
			if d.now().Sub(start) < time.Second {
				pause(ctx, 2*time.Second) // an answer at once is not asked again at once
			}
		case api.IsCode(err, wire.ErrDenied):
			// vault does not know this key (any more): the code lapsed, or vault restarted.
			d.endPair(pd, errPairExpired)
			return
		case api.IsCode(err, wire.ErrRateLimited):
			d.setPairError(pd, errRateLimited)
			limited = nextLimited(limited)
			pause(ctx, max(jitter(limited), api.RetryAfter(err)))
		default:
			d.log.Warn("pair_wait failed", "error", api.Code(err))
			d.setPairError(pd, errUnreachable)
			backoff = next(backoff)
			pause(ctx, max(backoff, api.RetryAfter(err)))
		}
	}
}

// setPairError shows a passing error of pd's pair_wait.
func (d *Daemon) setPairError(pd *pending, code string) {
	d.mu.Lock()
	if d.pend == pd {
		d.lastError = code
	}
	d.mu.Unlock()
}

// finishPair checks the approved pairing, keeps it with the phone's key pinned, and makes it the current one.
func (d *Daemon) finishPair(pd *pending, client *api.Client, ans wire.PairWaitAnswer) {
	memory := d.cfg.Store.Mode() == wire.ModeMemory
	dev, derr := confirm.DecodeKey(ans.Device)
	if !wire.ReceiverID.MatchString(ans.Rcv) || !wire.Capability.MatchString(ans.Cap) ||
		!wire.ReceiverName.MatchString(ans.Name) || ans.Fingerprint != confirm.Fingerprint(pd.pub) || derr != nil ||
		ans.Hub != "" && ans.Hub != pd.issuer || memory && !wire.Capability.MatchString(ans.Ticket) {
		d.log.Warn("pair_wait answer is not valid: not paired")
		d.endPair(pd, errPairInvalid)
		return
	}
	p := &store.Pairing{V: 1, Hub: pd.hub, Issuer: pd.issuer, Name: ans.Name, Rcv: ans.Rcv, Cap: ans.Cap,
		Mode: d.cfg.Store.Mode(), Backends: d.prefixes(), Devices: []string{confirm.Encode(dev)}}
	if memory {
		p.Ticket = ans.Ticket
	}
	if err := p.SetKey(pd.priv, !memory); err != nil {
		d.endPair(pd, errStore)
		return
	}
	if err := d.cfg.Store.Save(p); err != nil {
		d.log.Error("cannot keep the pairing: revoke this receiver on the Vault screen and pair again",
			"error", err.Error())
		d.endPair(pd, storeError(err))
		return
	}
	pd.cancel()
	d.adopt(p, client)
	d.log.Info("paired", "name", p.Name, "rcv", p.Rcv, "fingerprint", ans.Fingerprint, "device",
		confirm.Fingerprint(dev))
}

// repairDevices is the pin after an approved re-pair: the phone that approved it when the answer names one, else
// the pin as it was; false when the answer names something that is not a key.
func repairDevices(old []string, device string) ([]string, bool) {
	if device == "" {
		return old, true
	}
	dev, err := confirm.DecodeKey(device)
	if err != nil {
		return nil, false
	}
	return []string{confirm.Encode(dev)}, true
}
