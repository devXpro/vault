package core

import (
	"slices"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/wire"
)

// State is everything vault keeps of one person, sealed as one value under the account's data key (package store).
type State struct {
	Records   []Record   `json:"records,omitempty"`
	Recent    string     `json:"recent,omitempty"` // the record the person added or marked "Use next" last
	Receivers []Receiver `json:"receivers,omitempty"`
	Requests  []Request  `json:"requests,omitempty"`
	// Outbox holds the items the hub has not acknowledged yet.
	Outbox []contract.OutboxItem `json:"outbox,omitempty"`
	// Logins and Shows are the Unix seconds of the person's vault_login and reveal calls of the last 10 minutes.
	Logins []int64 `json:"logins,omitempty"`
	Shows  []int64 `json:"shows,omitempty"`
	// Confirms are the Unix seconds of the confirmations vault wrote for the person in the last 10 minutes (logins,
	// reveals and re-pairs): the hub takes at most contract.ConfirmMaxPer10Min of them (takeConfirm).
	Confirms []int64 `json:"confirms,omitempty"`
	// Lang is the language the person last read the screen in: the confirmations written away from a request use it.
	Lang string `json:"lang,omitempty"`

	acc, person string // whose state it is (not stored)
	name        string // the person's display name when the hub sent one with the request (not stored)
}

// Record is one login: metadata vault reads, and a bundle sealed to the person's phone that it cannot open.
type Record struct {
	ID      string   `json:"id"`
	Alias   string   `json:"alias"`
	Site    string   `json:"site"` // the site text exactly as the form sent it: the bundle carries it bound in
	Origins []string `json:"origins"`
	Hint    string   `json:"hint,omitempty"`
	Form    string   `json:"form"`   // the form whose submission the bundle is (add or edit)
	Bundle  string   `json:"bundle"` // dsealed.v2.<kid>.<ct>.<sig>, kept byte for byte
	Device  string   `json:"device"` // the kid of the phone key the bundle is sealed to
	Created int64    `json:"created"`
	Updated int64    `json:"updated"`
	Used    int64    `json:"used,omitempty"`
	// Bound is the alias text the bundle carries bound in, exactly as the form sent it with the bundle: a rename keeps
	// the bundle and so this text. Every confirmation of the record expects it (Record.expect). Empty when the person
	// left the alias empty (the domain is the alias) and for a record saved before aliases were bound: its
	// confirmations expect the site only (see State.needsName).
	Bound string `json:"bound,omitempty"`
	// Signup is set on a record a sign-up made (PROTOCOL §7.4): until a login with it went through, or a new bundle
	// replaced it.
	Signup *SignupInfo `json:"signup,omitempty"`
	// Drift: a rename that kept the bundle changed the alias or the hint, so the text the bundle carries bound in no
	// longer equals the record's. The edit form then offers no bundle to prefill from (the phone would refuse it after
	// Face ID). A new bundle clears it. See drifted for records saved before the flag.
	Drift bool `json:"drift,omitempty"`
}

// SignupInfo is how a record came from a sign-up (vault_signup) and what is known of it.
type SignupInfo struct {
	State    string `json:"state"`            // signupPending, signupNew, signupUnclear
	At       int64  `json:"at"`               // the approval
	Client   string `json:"client,omitempty"` // the identity's clt of the assistant
	Receiver string `json:"receiver"`         // the receiver id
	Name     string `json:"name"`             // the receiver's label then (for the fact when it is gone)
	Key      string `json:"key"`              // Request.SignKey: matches a later sign-up of the same site and login
}

// States of a sign-up record.
const (
	signupPending = "pending" // approved, the receiver has not reported yet
	signupNew     = "new"     // the receiver reported signed_up
	signupUnclear = "unclear" // the form may have been sent, but the site did not show that it took it
)

// Receiver is one pairing generation of a receiver (vaultd).
type Receiver struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Identity string   `json:"identity"`         // the identity public key, base64url of the 65-byte point
	Cap      string   `json:"cap,omitempty"`    // hex SHA-256 of the capability
	Ticket   string   `json:"ticket,omitempty"` // hex SHA-256 of the re-pair ticket (memory mode)
	Backends []string `json:"backends"`
	Mode     string   `json:"mode"`
	Created  int64    `json:"created"`
	Seen     int64    `json:"seen,omitempty"`
	Trusted  bool     `json:"trusted,omitempty"` // the phone approved its pairing, or a login for it once
	Known    []string `json:"known,omitempty"`   // record ids approved with it
	Revoked  int64    `json:"revoked,omitempty"`
	Why      string   `json:"why,omitempty"`  // why it was revoked: why*
	Next     string   `json:"next,omitempty"` // the generation that replaced it (re-pair)
	// Issue: a new generation whose capability a re-pair hands out (again, if the answer was lost) until its first
	// call.
	Issue  bool    `json:"issue,omitempty"`
	Repair *Repair `json:"repair,omitempty"`
	// Device is the signing key of the phone that approved the pairing (base64url of the 65-byte point), the one key
	// the receiver takes envelopes from (PROTOCOL §8.3). For a generation a re-pair made: the phone that approved the
	// re-pair (§8.7; empty for one made before v1.1).
	Device string `json:"device,omitempty"`
	// Pair is the receiver's pairing while it is open (PROTOCOL §8.3): until the person decides, then until the
	// receiver fetched its capability.
	Pair *PairOpen `json:"pair,omitempty"`
}

// PairOpen is a receiver's open pairing. A receiver whose pairing waits for the person's decision (Item set) is not
// usable and not shown; an approved one keeps its capability and ticket in clear here (only in the sealed state) until
// the receiver's first poll or Until, whichever comes first.
type PairOpen struct {
	Code     string               `json:"code"`               // the pending pairing's code
	Item     *contract.OutboxItem `json:"item,omitempty"`     // the trust confirmation as sent, until decided
	Deadline int64                `json:"deadline,omitempty"` // when vault stops waiting for the decision
	Cap      string               `json:"cap"`                // the capability in clear
	Ticket   string               `json:"ticket,omitempty"`   // the re-pair ticket in clear (memory mode)
	Until    int64                `json:"until,omitempty"`    // approved: pair_wait hands the pairing out until then
}

// pairing reports whether the receiver's pairing waits for the person's decision.
func (rc *Receiver) pairing() bool { return rc.Pair != nil && rc.Pair.Item != nil }

// Why a receiver was revoked.
const (
	whyPerson     = "person"     // the person revoked it on the screen
	whyUnpair     = "unpair"     // vaultd unpair
	whyRepair     = "repair"     // a re-pair was denied or expired
	whyTripwire   = "tripwire"   // two copies of it
	whySuperseded = "superseded" // a re-pair replaced it with a new generation
)

// Repair is a re-pair of a receiver in memory mode waiting for the person (PROTOCOL §8.7).
type Repair struct {
	Pub     string               `json:"pub"`  // the new identity key
	Item    *contract.OutboxItem `json:"item"` // the confirmation as sent
	Code    string               `json:"code"`
	Created int64                `json:"created"`
	Expires int64                `json:"expires"`
	State   string               `json:"state"`         // repairPending, repairApproved
	New     string               `json:"new,omitempty"` // the new generation's id once approved
}

const (
	repairPending  = "pending"
	repairApproved = "approved"
)

// Request is one login or sign-up request (PROTOCOL §7).
type Request struct {
	ID       string `json:"id"`
	Kind     string `json:"kind,omitempty"` // "" a login; kindSignup
	Code     string `json:"code"`
	Receiver string `json:"receiver"`
	Target   string `json:"target"`
	Label    string `json:"label,omitempty"`  // the receiver's name for the target (wire.Key.Label), shown on the confirmation
	Client   string `json:"client,omitempty"` // the identity's clt
	Alias    string `json:"alias,omitempty"`  // the alias asked for ("recent" included), or
	Site     string `json:"site,omitempty"`   // the origin of the site asked for
	Pick     bool   `json:"pick,omitempty"`   // the person picks the record
	Record   string `json:"record,omitempty"` // the record, once known
	State    string `json:"state"`
	Fail     string `json:"fail,omitempty"`   // the code of a failed request
	Detail   string `json:"detail,omitempty"` // a detail the screen or vault_wait names ("left_origin", "form_reset")
	Round    int    `json:"round"`
	// KeyNA is the not_after vault asks for in the current round's key_needed.
	KeyNA int64 `json:"key_na,omitempty"`
	// Keys are the short-lived keys received per round ("1", "2"): a second different one trips the wire.
	Keys map[string]string `json:"keys,omitempty"`
	// Cancel are the rounds whose keys the receiver must destroy at its next poll; 0 means every key of the request.
	Cancel   []int                `json:"cancel,omitempty"`
	Item     *contract.OutboxItem `json:"item,omitempty"` // the confirmation as sent, to check the phone's answer
	Envelope string               `json:"envelope,omitempty"`
	Created  int64                `json:"created"`
	Deadline int64                `json:"deadline,omitempty"` // when the current open state times out
	Ended    int64                `json:"ended,omitempty"`

	// Tab is the receiver's own tab the site's session continues in, handed to the agent (done, needs_code, login_sent
	// and captcha only).
	Tab string `json:"tab,omitempty"`

	// A sign-up's own fields (PROTOCOL §7.4). Site holds its origin, as for a login; Record is set when the phone's
	// approval wrote the record.
	Login    string      `json:"login,omitempty"`     // the login of the new account, cleared when the request ends
	Want     *SignupWant `json:"want,omitempty"`      // the assistant's rules and typed alias
	Rules    *wire.Rules `json:"rules,omitempty"`     // the receiver's field rules from its key
	NewAlias string      `json:"new_alias,omitempty"` // the alias bound into the mint
	SignKey  string      `json:"sign_key,omitempty"`  // hex SHA-256 of Tuple("vault-signup/v1", origin, login)
}

// SignupWant is what the assistant asked for besides the site and the login.
type SignupWant struct {
	Alias   string `json:"alias,omitempty"` // the typed alias, "" for the default
	Length  int    `json:"length"`          // 8..64, default 20
	Symbols string `json:"symbols"`         // none, basic (default), extended
}

// Request states. The open ones come first; vault_wait shows them all as statusWaiting, the screen as statusWaiting
// or statusFilling.
const (
	stProbing    = "probing"
	stPicking    = "picking"
	stKeying     = "keying"
	stConfirming = "confirming"
	stApproved   = "approved"
	stFilling    = "filling"
)

// Statuses of a request (statusFilling only on the screen). The terminal ones are also the request's final state.
const (
	statusWaiting         = "waiting"
	statusFilling         = "filling" // the screen only: an assistant sees statusWaiting
	statusDone            = "done"
	statusNeedsCode       = "needs_code"
	statusLoginSent       = "login_sent"
	statusRejected        = "rejected"
	statusLoginRejected   = "login_rejected"
	statusNotAccepted     = "not_accepted"
	statusCaptcha         = "captcha" // v1.4: the site shows a challenge that waits for a person
	statusDenied          = "denied"
	statusExpired         = "expired"
	statusWrongSite       = "wrong_site"
	statusNoLoginForm     = "no_login_form"
	statusTargetGone      = "target_gone"
	statusReceiverOffline = "receiver_offline"
	statusNoDevice        = "no_device"
	statusFailed          = "failed"
	// A sign-up's own (PROTOCOL §7.4).
	statusSignedUp      = "signed_up"
	statusSignupUnclear = "signup_unclear"
	statusNoSignupForm  = "no_signup_form"
	statusLoginMismatch = "login_mismatch"
	statusPasswordRules = "password_rules"
)

// Failure codes of statusFailed (PROTOCOL §6.3, §9.7), and the phone's reasons it passes on.
const (
	failBackend         = "backend_unavailable"
	failTimeout         = "timeout"
	failEnvelopeInvalid = "envelope_invalid"
	failRecordGone      = "record_gone"
	failReceiverRevoked = "receiver_revoked"
	failNoReport        = "no_report"
	failInternal        = "internal"
	failConfirmLimit    = "too_many_confirmations" // the person's confirmation budget was spent (takeConfirm)
	failNeedsName       = "needs_name"             // the login has no alias of its own and another login shares its site
	// failReceiverOutdated: the receiver published a sign-up's key without echoing its mode, so it predates sign-ups.
	failReceiverOutdated = "receiver_outdated"
	// failDeviceChanged: another phone than the one the receiver pinned approved a sign-up; the receiver would refuse
	// its envelope (PROTOCOL §7.4).
	failDeviceChanged = "device_changed"
)

func (r *Request) open() bool {
	switch r.State {
	case stProbing, stPicking, stKeying, stConfirming, stApproved, stFilling:
		return true
	}
	return false
}

// status is what the person's screen shows of the request.
func (r *Request) status() string {
	switch r.State {
	case stProbing, stPicking, stKeying, stConfirming:
		return statusWaiting
	case stApproved, stFilling:
		return statusFilling
	}
	return r.State
}

// toolStatus is what vault_wait shows an assistant: an open request is waiting until the receiver's report, so that
// the moment a fill starts never shows (SR2 C1: it would time a hook in the page).
func (r *Request) toolStatus() string {
	if r.open() {
		return statusWaiting
	}
	return r.State
}

func (st *State) record(id string) *Record {
	for i := range st.Records {
		if st.Records[i].ID == id {
			return &st.Records[i]
		}
	}
	return nil
}

func (st *State) recordByAlias(alias string) *Record {
	if alias == aliasRecent {
		return st.record(st.Recent)
	}
	for i := range st.Records {
		if st.Records[i].Alias == alias {
			return &st.Records[i]
		}
	}
	return nil
}

func (st *State) receiver(id string) *Receiver {
	for i := range st.Receivers {
		if st.Receivers[i].ID == id {
			return &st.Receivers[i]
		}
	}
	return nil
}

// liveReceiver is the receiver of that name that is not revoked.
func (st *State) liveReceiver(name string) *Receiver {
	for i := range st.Receivers {
		if st.Receivers[i].Name == name && st.Receivers[i].Revoked == 0 {
			return &st.Receivers[i]
		}
	}
	return nil
}

func (st *State) request(id string) *Request {
	for i := range st.Requests {
		if st.Requests[i].ID == id {
			return &st.Requests[i]
		}
	}
	return nil
}

// dropOutbox removes items not acknowledged yet whose id is one of ids: the hub has not taken them, so it never sends
// them.
func (st *State) dropOutbox(ids ...string) {
	st.Outbox = slices.DeleteFunc(st.Outbox, func(it contract.OutboxItem) bool { return slices.Contains(ids, it.ID) })
}

// dropReceiver removes a receiver whose pairing failed, with its trust confirmation if the hub has not taken it.
func (st *State) dropReceiver(id string) {
	if rc := st.receiver(id); rc != nil && rc.Pair != nil && rc.Pair.Item != nil {
		st.dropOutbox(rc.Pair.Item.ID)
	}
	st.Receivers = slices.DeleteFunc(st.Receivers, func(rc Receiver) bool { return rc.ID == id })
}

// openCodes are the codes in use by the person's open requests and re-pairs.
func (st *State) openCodes() []string {
	var codes []string
	for _, r := range st.Requests {
		if r.open() {
			codes = append(codes, r.Code)
		}
	}
	for _, rc := range st.Receivers {
		if rc.Repair != nil && rc.Repair.State == repairPending {
			codes = append(codes, rc.Repair.Code)
		}
	}
	return codes
}
