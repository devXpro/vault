package vaulttest

// Pairing v2 as vault serves it (PROTOCOL §8.3): pair_start keeps a pending pairing under its code, pair_wait reports
// on it; the test plays the person and the phone with Enter, Approve, Deny and Expire.

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

// Pending is a pairing the fake keeps: what pair_start sent, and how far it got.
type Pending struct {
	Code     string
	Pub      []byte
	Name     string // the suggestion
	Backends []string
	Mode     string
	Expires  time.Time
	Status   string // a wire.Pair* status
	answer   wire.PairWaitAnswer
}

// PairTTL is how long a pending pairing lives.
const PairTTL = 10 * time.Minute

// ErrNoPairing is the answer of a control for a code nobody started.
var ErrNoPairing = errors.New("vaulttest: no pending pairing with that code")

func (v *Vault) pairStart(w http.ResponseWriter, body wire.Body, payload []byte) {
	var p wire.PairStart
	if json.Unmarshal(payload, &p) != nil || !wire.ReceiverName.MatchString(p.Name) || len(p.Backends) == 0 {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil || wire.VerifyBody(pub, wire.OpPairStart, body) != nil || !v.fresh(p.TS, p.N) {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	code := wire.PairCode(confirm.Fingerprint(pub))
	v.mu.Lock()
	pd := v.pending[code]
	if pd == nil {
		pd = &Pending{Code: code, Pub: pub, Name: p.Name, Backends: p.Backends, Mode: p.Mode, Status: wire.PairWaiting}
		v.pending[code] = pd
	}
	pd.Expires = time.Now().Add(PairTTL)
	ans := wire.PairStartAnswer{Code: code, ExpiresAt: pd.Expires.Unix()}
	if !v.OmitIssuer {
		ans.Hub = v.issuer()
	}
	v.mu.Unlock()
	answer(w, http.StatusOK, ans)
}

func (v *Vault) pairWait(w http.ResponseWriter, r *http.Request, body wire.Body, payload []byte) {
	var p wire.PairWait
	if json.Unmarshal(payload, &p) != nil || p.Wait < 0 || p.Wait > wire.MaxWait {
		answer(w, http.StatusBadRequest, wire.ErrorAnswer{Error: wire.ErrInvalid})
		return
	}
	pub, err := confirm.DecodeKey(p.Pub)
	if err != nil || wire.VerifyBody(pub, wire.OpPairWait, body) != nil || !v.fresh(p.TS, p.N) {
		answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
		return
	}
	code := wire.PairCode(confirm.Fingerprint(pub))
	deadline := time.Now().Add(min(time.Duration(p.Wait)*time.Second, v.HoldMax))
	first := ""
	for {
		v.mu.Lock()
		pd := v.pending[code]
		if pd == nil {
			v.mu.Unlock()
			answer(w, http.StatusForbidden, wire.ErrorAnswer{Error: wire.ErrDenied})
			return
		}
		if pd.Status == wire.PairWaiting && time.Now().After(pd.Expires) {
			pd.Status = wire.PairExpired
		}
		if first == "" {
			first = pd.Status
		}
		ans := pd.answer
		ans.Status = pd.Status
		wake := v.wake
		tamper := v.tamper
		v.mu.Unlock()
		if ans.Status != first || ans.Status != wire.PairWaiting && ans.Status != wire.PairConfirming ||
			!time.Now().Before(deadline) {
			if ans.Status == wire.PairPaired && tamper != nil {
				tamper(&ans)
			}
			answer(w, http.StatusOK, ans)
			return
		}
		t := time.NewTimer(time.Until(deadline))
		select {
		case <-r.Context().Done():
			t.Stop()
			return
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// Codes are the codes of the pending pairings.
func (v *Vault) Codes() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]string, 0, len(v.pending))
	for c := range v.pending {
		out = append(out, c)
	}
	return out
}

// Enter plays the person who types the code on the phone: the pairing is bound and its confirmation is out. The
// receiver name is the suggestion, made unique among the live receivers with -2, -3, ...
func (v *Vault) Enter(code string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	pd := v.pending[wire.NormCode(code)]
	if pd == nil || pd.Status != wire.PairWaiting {
		return ErrNoPairing
	}
	name := pd.Name
	for i := 2; v.nameTaken(name); i++ {
		name = pd.Name + "-" + strconv.Itoa(i)
	}
	pd.Status, pd.answer.Name = wire.PairConfirming, name
	v.wakeAll()
	return nil
}

func (v *Vault) nameTaken(name string) bool {
	for _, r := range v.receivers {
		if r.Name == name && !r.Revoked {
			return true
		}
	}
	return false
}

// Approve plays the phone that approves the pairing with its device key dev (entering the code first when nobody
// did): the receiver is made, and pair_wait answers paired with dev's public key.
func (v *Vault) Approve(code string, dev *ecdsa.PrivateKey) (*Receiver, error) {
	code = wire.NormCode(code)
	v.mu.Lock()
	pd := v.pending[code]
	waiting := pd != nil && pd.Status == wire.PairWaiting
	v.mu.Unlock()
	if waiting {
		if err := v.Enter(code); err != nil {
			return nil, err
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if pd == nil || pd.Status != wire.PairConfirming {
		return nil, ErrNoPairing
	}
	c := randCap()
	rc := &Receiver{ID: randID("rcv_"), Name: pd.answer.Name, Identity: pd.Pub, CapHash: sha256.Sum256([]byte(c)),
		Backends: pd.Backends, Mode: pd.Mode}
	pd.answer = wire.PairWaitAnswer{Name: rc.Name, Rcv: rc.ID, Cap: c, Fingerprint: confirm.Fingerprint(pd.Pub),
		Hub: v.issuer(), Device: confirm.Encode(confirm.PublicKey(dev))}
	if pd.Mode == wire.ModeMemory {
		rc.Ticket = randCap()
		pd.answer.Ticket = rc.Ticket
	}
	pd.Status = wire.PairPaired
	v.receivers[rc.ID] = rc
	v.wakeAll()
	return rc, nil
}

// Deny plays the phone that denies the pairing (or a confirmation that failed).
func (v *Vault) Deny(code string) error { return v.end(code, wire.PairDenied) }

// Expire lapses the pairing.
func (v *Vault) Expire(code string) error { return v.end(code, wire.PairExpired) }

func (v *Vault) end(code, status string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	pd := v.pending[wire.NormCode(code)]
	if pd == nil {
		return ErrNoPairing
	}
	pd.Status = status
	v.wakeAll()
	return nil
}

// Forget drops a pending pairing, as vault does after a restart: pair_wait then answers 403 denied.
func (v *Vault) Forget(code string) {
	v.mu.Lock()
	delete(v.pending, wire.NormCode(code))
	v.wakeAll()
	v.mu.Unlock()
}

// Tamper makes pair_wait pass its paired answers through f (nil: as they are).
func (v *Vault) Tamper(f func(*wire.PairWaitAnswer)) {
	v.mu.Lock()
	v.tamper = f
	v.mu.Unlock()
}
