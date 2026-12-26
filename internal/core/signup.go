package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/wire"
)

// Sign-ups (PROTOCOL §6.7, §7.4): an assistant asks for a new account's login on a website. The receiver pre-checks
// the assistant's tab and publishes its key with the sign-up form's rules; vault asks the person's phone to mint the
// login (a mint confirmation); the phone makes the password, seals the record's bundle to itself and the envelope to
// the receiver; vault keeps the bundle as a new record, and the receiver fills the sign-up form in the agent's tab.

const kindSignup = "signup"

// Limits and defaults of vault_signup (PROTOCOL §6.7).
const (
	maxLoginArg     = 256 // bytes of the login of a sign-up
	defaultLength   = 20
	signupNewFor    = 24 * time.Hour // a record that signed up shows "new" this long
	signupKeyLabel  = "vault-signup/v1"
	maxAliasSuffix  = 99
	formAddPassword = "password" // the add form's password field: the phone generates it
	formAddLogin    = "login"    // the add form's login field: the assistant gives it
)

// SignupIn is vault_signup's input. Length nil and Symbols "" take the defaults.
type SignupIn struct {
	Site     string
	Login    string
	Receiver string
	Target   string
	Alias    string
	Length   *int
	Symbols  string
}

// Signup asks for a new account's login on a receiver's tab (PROTOCOL §6.7). Its answer and its checks never depend
// on the person's records, but for their count: the alias the login gets is told only after the person approved.
func (s *Service) Signup(ctx context.Context, c Caller, in SignupIn) (ToolResult, error) {
	want := SignupWant{Alias: in.Alias, Length: defaultLength, Symbols: contract.SymbolsBasic}
	if in.Length != nil {
		want.Length = *in.Length
	}
	if in.Symbols != "" {
		want.Symbols = in.Symbols
	}
	switch {
	case in.Site == "":
		return ToolResult{}, toolErr(errInvalid, "site is required")
	case len(in.Site) > maxSiteArg:
		return ToolResult{}, toolErr(errInvalid, "site is too long")
	case in.Login == "" || len(in.Login) > maxLoginArg || !clean(in.Login) || strings.TrimSpace(in.Login) == "":
		return ToolResult{}, toolErr(errInvalid, "login is 1 to 256 bytes of text on one line")
	case !wire.ReceiverName.MatchString(in.Receiver):
		return ToolResult{}, toolErr(errInvalid, "receiver is not a receiver name")
	case !reTarget.MatchString(in.Target):
		return ToolResult{}, toolErr(errInvalid, "target is not a target")
	case in.Alias != "" && (in.Alias == aliasRecent || !reAlias.MatchString(in.Alias)):
		return ToolResult{}, toolErr(errInvalid, "alias is not a login name")
	case want.Length < contract.GenerateMinLength || want.Length > contract.GenerateMaxLength:
		return ToolResult{}, toolErr(errInvalid, "rules.length is 8 to 64")
	case !slices.Contains([]string{contract.SymbolsNone, contract.SymbolsBasic, contract.SymbolsExtended}, want.Symbols):
		return ToolResult{}, toolErr(errInvalid, "rules.symbols is none, basic or extended")
	}
	site, err := origin.One(in.Site)
	if err != nil {
		return ToolResult{}, toolErr(errInvalid, "site is not a web address")
	}
	var req Request
	err = s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		t := now.Unix()
		rc, err := s.admit(st, in.Receiver, in.Target, now)
		if err != nil {
			return err
		}
		if len(st.Confirms) >= maxConfirms {
			return toolErr(errRateLimited, "confirms", int((st.confirmRetry(now)+time.Minute-1)/time.Minute))
		}
		if len(st.Records)+st.openSignups() >= maxRecords {
			return toolErr(errTooManyRecords)
		}
		st.Logins = append(st.Logins, t)
		req = Request{ID: newID("lr_"), Kind: kindSignup, Code: newCode(st.openCodes()), Receiver: rc.ID,
			Target: in.Target, Client: c.Client, Site: site, Login: in.Login, Want: &want, SignKey: signKey(site, in.Login),
			State: stKeying, Round: 2, Created: t, KeyNA: t + int64(keyLife/time.Second),
			Deadline: t + int64(signupKeyTimeout/time.Second)}
		st.Requests = append(st.Requests, req)
		return nil
	})
	if err != nil {
		return ToolResult{}, err
	}
	s.log.Info("sign-up requested", "request", req.ID, "receiver", req.Receiver)
	return ToolResult{
		Text: fmt.Sprintf("Tell the owner the code %s and ask them to approve on their phone. Then call vault_wait "+
			"with request_id %s.", req.Code, req.ID),
		Data: map[string]string{"request_id": req.ID, "code": req.Code, "status": statusWaiting},
	}, nil
}

// signKey matches sign-ups of the same site and login without keeping the login (THREATS 4.20).
func signKey(site, login string) string {
	sum := sha256.Sum256(confirm.Tuple([]byte(signupKeyLabel), []byte(site), []byte(login)))
	return hex.EncodeToString(sum[:])
}

// openSignups counts the person's open sign-ups: each may add a record at its approval.
func (st *State) openSignups() int {
	n := 0
	for _, r := range st.Requests {
		if r.open() && r.Kind == kindSignup {
			n++
		}
	}
	return n
}

// reserved reports whether an open sign-up other than the one that made record self binds alias into its mint.
func (st *State) reserved(alias, self string) bool {
	for _, r := range st.Requests {
		if r.open() && r.Kind == kindSignup && r.NewAlias == alias && (self == "" || r.Record != self) {
			return true
		}
	}
	return false
}

// pickSignupAlias is the alias a sign-up binds into its mint (PROTOCOL §4.3): the typed one, else the site's domain;
// when that is taken (an alias or a bound alias of a record, or the alias of another open sign-up), the first free of
// base-2 to base-99. ok is false when none is free.
func (st *State) pickSignupAlias(r *Request) (string, bool) {
	base := strings.TrimSpace(r.Want.Alias)
	if base == "" {
		base = origin.DefaultAlias([]string{r.Site})
	}
	taken := func(a string) bool {
		if a == aliasRecent || !reAlias.MatchString(a) || st.reserved(a, "") {
			return true
		}
		return slices.ContainsFunc(st.Records, func(rec Record) bool {
			return rec.Alias == a || strings.TrimSpace(rec.Bound) == a
		})
	}
	if !taken(base) {
		return base, true
	}
	for n := 2; n <= maxAliasSuffix; n++ {
		suffix := "-" + strconv.Itoa(n)
		a := base
		if len(a)+len(suffix) > 63 {
			a = a[:63-len(suffix)]
		}
		if a += suffix; !taken(a) {
			return a, true
		}
	}
	return "", false
}

// confirmSignup writes the mint confirmation of a sign-up whose receiver published its key with the sign-up form's
// rules (PROTOCOL §7.4), and moves the request to confirming. Rules no password of the phone can meet end it
// password_rules; a confirmation the hub would refuse fails it.
func (s *Service) confirmSignup(st *State, r *Request, rc *Receiver, pub string, keyExp int64, sig string, now time.Time) {
	t := now.Unix()
	rule, ok := genRule(*r.Want, r.Rules)
	if !ok {
		s.log.Info("a sign-up ends before its confirmation: the site's password rules", "request", r.ID)
		s.end(st, r, statusPasswordRules, "", t)
		return
	}
	alias, ok := st.pickSignupAlias(r)
	if !ok {
		s.log.Error("a sign-up finds no free alias", "request", r.ID)
		s.end(st, r, statusFailed, failInternal, t)
		return
	}
	expires := now.Add(confirmLife)
	ctxJSON, _ := json.Marshal(loginContext{V: 1, Req: r.ID, Rcv: rc.ID, Alias: alias, Target: r.Target,
		Exp: expires.Unix() + int64(envelopeLife/time.Second), Mode: wire.ModeSignup})
	lang := st.language()
	lines := []string{cut(tr(lang, "confirm.receiver", st.receiverLabel(lang, rc, "")), contract.ConfirmMaxLine)}
	if r.Label != "" {
		lines = append(lines, cut(tr(lang, "confirm.agent", r.Label), contract.ConfirmMaxLine))
	}
	lines = append(lines, tr(lang, "confirm.asked", clientName(r.Client, lang)))
	item := contract.OutboxItem{ID: confirmID(r.ID), Account: st.acc, Person: st.person, Kind: contract.NotifyConfirm,
		Title: tr(lang, "confirm.signup_title", origin.Host(r.Site)), Lines: lines, Code: r.Code,
		Requires: contract.RequiresDevice, CreatedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: expires.UTC().Format(time.RFC3339),
		Mint: &contract.ConfirmMint{Form: formAdd, Values: map[string]string{formAddLogin: r.Login},
			Generate: map[string]contract.GenerateRule{formAddPassword: rule},
			Bound:    map[string]string{"site": r.Site, "alias": alias},
			Receiver: &contract.ConfirmReceiver{ID: rc.ID, Name: rc.Name, Identity: rc.Identity, Key: pub,
				KeyExp: keyExp, KeyNonce: r.ID, KeySig: sig},
			Context: string(ctxJSON)}}
	if err := confirm.CheckItem(item); err != nil {
		s.log.Error("a sign-up confirmation breaks the contract", "request", r.ID, "err", err)
		s.end(st, r, statusFailed, failInternal, t)
		return
	}
	if !st.takeConfirm(t) {
		s.log.Info("a sign-up fails before its confirmation: the person's budget is spent", "request", r.ID)
		s.end(st, r, statusFailed, failConfirmLimit, t)
		return
	}
	r.NewAlias, r.Item = alias, &item
	r.State, r.Deadline = stConfirming, expires.Add(confirmSlack).Unix()
	st.Outbox = append(st.Outbox, item)
}

// signupResult takes the hub's result of a sign-up's mint confirmation. An approval writes the record from the bundle
// the phone made, in the same write that hands the envelope to the receiver: a crash after the fill never loses a
// password the site got. recent does not move (an assistant must not steer vault_login("recent")).
func (s *Service) signupResult(st *State, r *Request, res contract.NotifyResult, now time.Time) {
	t := now.Unix()
	switch res.State {
	case contract.ResultApproved:
		if err := confirm.VerifyAnswer(s.hub, wire.Module, *r.Item, res); err != nil || res.Confirm == nil ||
			!confirm.ValidBundle(res.Confirm.Bundle) {
			s.log.Error("a sign-up approval does not verify", "request", r.ID, "err", err)
			s.end(st, r, statusFailed, failInternal, t)
			return
		}
		rc := st.receiver(r.Receiver)
		if rc == nil {
			s.end(st, r, statusFailed, failInternal, t)
			return
		}
		if !pinnedPhone(rc, res.Confirm.DevicePub) {
			// A mint rings every phone of the person that can make one, and another than the one that paired the
			// receiver approved: the receiver would refuse the envelope and stay "pair again" (SR-A L2). Nothing is
			// written or handed out; the password was never used.
			s.log.Info("a sign-up approved on another phone than the receiver's", "request", r.ID)
			s.end(st, r, statusFailed, failDeviceChanged, t)
			return
		}
		lang := st.language()
		bundle := res.Confirm.Bundle
		rec := Record{ID: newID("rec_"), Alias: r.NewAlias, Site: r.Site, Origins: []string{r.Site}, Form: formAdd,
			Bundle: bundle, Bound: r.NewAlias, Device: confirm.BundleKID(bundle), Created: t, Updated: t,
			Signup: &SignupInfo{State: signupPending, At: t, Client: r.Client, Receiver: rc.ID,
				Name: st.receiverLabel(lang, rc, ""), Key: r.SignKey}}
		st.Records = append(st.Records, rec)
		r.Record = rec.ID
		r.State, r.Envelope, r.Deadline = stApproved, res.Confirm.Envelope, t+int64(envelopeLife/time.Second)
		rc.Trusted = true
		s.log.Info("sign-up approved", "request", r.ID)
	case contract.ResultDenied:
		s.end(st, r, statusDenied, "", t)
	case contract.ResultExpired:
		s.end(st, r, statusExpired, "", t)
	case contract.ResultNoDevices:
		s.end(st, r, statusNoDevice, "", t)
		st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:nodev:" + r.ID, Account: st.acc,
			Person: st.person, Kind: contract.NotifyAlert, Title: "Vault",
			Body: tr(st.language(), "alert.no_device_signup"), CreatedAt: now.UTC().Format(time.RFC3339)})
	case contract.ResultFailed:
		switch {
		case res.Reason == contract.ReasonRules:
			s.end(st, r, statusPasswordRules, "", t)
		case slices.Contains(phoneFailures, res.Reason):
			s.end(st, r, statusFailed, res.Reason, t)
		default:
			s.end(st, r, statusFailed, failInternal, t)
		}
	case contract.ResultRefused:
		s.end(st, r, statusFailed, s.refusedFail(r.ID, res.Reason), t)
	default:
		return
	}
	if !r.open() {
		s.log.Info("sign-up ended", "request", r.ID, "status", r.State)
	}
}

// pinnedPhone reports whether the phone whose signing key is devicePub is the one the receiver takes envelopes from,
// compared as the receiver compares it (PROTOCOL §9.5 step 3). A receiver that pinned none (one paired before v1.1)
// decides itself.
func pinnedPhone(rc *Receiver, devicePub string) bool {
	if rc.Device == "" {
		return true
	}
	dev, err := confirm.DecodeKey(devicePub)
	return err == nil && confirm.Encode(dev) == rc.Device
}

// precheckOutcomes are the outcomes a receiver may report for a sign-up still in keying: its pre-check of the tab
// refused it before any key existed (PROTOCOL §8.6).
var precheckOutcomes = []string{wire.OutcomeWrongSite, wire.OutcomeTargetGone, wire.OutcomeNoSignupForm,
	wire.OutcomeLoginMismatch, wire.OutcomePasswordRules, wire.OutcomeBackendUnavailable}

// signupReport takes a receiver's report of a sign-up: a pre-check refusal in keying, or the outcome of the fill.
// It never hands a tab over: the fill is in the agent's own tab.
func (s *Service) signupReport(st *State, r *Request, p wire.Report, now time.Time) {
	t := now.Unix()
	switch r.State {
	case stKeying:
		if !slices.Contains(precheckOutcomes, p.Outcome) {
			return
		}
		if p.Outcome == wire.OutcomeBackendUnavailable {
			s.end(st, r, statusFailed, failBackend, t)
		} else {
			s.end(st, r, p.Outcome, "", t)
		}
		r.Cancel = []int{0}
	case stApproved, stFilling:
		switch p.Outcome {
		case wire.OutcomeSignedUp, wire.OutcomeSignupUnclear, wire.OutcomeWrongSite, wire.OutcomeNoSignupForm,
			wire.OutcomeLoginMismatch, wire.OutcomePasswordRules, wire.OutcomeTargetGone, wire.OutcomeNotAccepted:
			s.end(st, r, p.Outcome, "", t)
			if _, ok := waitSignupDetail[p.Detail]; ok && p.Outcome == wire.OutcomeSignupUnclear {
				r.Detail = p.Detail // EF6: vault_wait tells the assistant what to do about it (form_reset, no_effect)
			}
		case wire.OutcomeEnvelopeInvalid, wire.OutcomeBackendUnavailable, wire.OutcomeTimeout:
			s.end(st, r, statusFailed, p.Outcome, t)
		default:
			s.end(st, r, statusFailed, failInternal, t) // a login's outcome for a sign-up
		}
	default:
		return
	}
	s.log.Info("sign-up reported", "request", r.ID, "outcome", p.Outcome, "detail", p.Detail)
}

// signupRecord decides what becomes of the record a sign-up's approval wrote, when the request ends (PROTOCOL §7.4):
// kept and marked by what the receiver saw, or deleted when nothing was sent. prev is the request's state before it
// ended. A record the person deleted meanwhile stays deleted.
func (s *Service) signupRecord(st *State, r *Request, prev, status, fail string, t int64) {
	rec := st.record(r.Record)
	if rec == nil || rec.Signup == nil {
		return
	}
	known := func() {
		if rc := st.receiver(r.Receiver); rc != nil && !slices.Contains(rc.Known, rec.ID) {
			rc.Known = append(rc.Known, rec.ID)
		}
	}
	switch {
	case status == statusSignedUp:
		// An earlier attempt of the same site and login that stayed unconfirmed stays too (SR-C L2): a site that took
		// that one may answer this one with a page that reads signed_up (an enumeration-safe "check your inbox", "that
		// e-mail has an account"), so only this record's first done login deletes them (unconfirmedGo).
		rec.Signup.State = signupNew
		known()
	case status == statusSignupUnclear:
		rec.Signup.State = signupUnclear
		known()
	case status == statusFailed && prev == stFilling && fail != failEnvelopeInvalid && fail != failBackend &&
		fail != failTimeout:
		// The receiver had the envelope and may have sent the form: the site may hold this password. A sign-up's
		// timeout says nothing was filled (PROTOCOL §9.7: after the upload every end is signed_up or signup_unclear).
		rec.Signup.State = signupUnclear
	default:
		// Nothing was sent: the password was never used.
		s.deleteRecord(st, rec.ID, t)
	}
}

// unconfirmedGo deletes the other sign-up records of the sign-up key key but the record id, at that record's first done
// login (SR-C L2): its password works, so another attempt of the same site and login holds none the site took, whether
// it stayed unconfirmed or read signed_up (SR-D L1: a site that took the earlier attempt may answer a later one with a
// page that reads signed_up, and that record would stay a working-looking login for good). A sign-up still open
// (pending) is never touched. An empty key (a record that was no sign-up's) deletes nothing. It deletes from
// st.Records: a pointer into it is stale afterwards.
func (s *Service) unconfirmedGo(st *State, id, key string, t int64) {
	if key == "" {
		return
	}
	var older []string
	for _, o := range st.Records {
		if o.ID != id && o.Signup != nil && (o.Signup.State == signupUnclear || o.Signup.State == signupNew) &&
			o.Signup.Key == key {
			older = append(older, o.ID)
		}
	}
	for _, id := range older {
		s.deleteRecord(st, id, t)
	}
}

// keptRecord reports whether a sign-up that ended kept its record: the activity and vault_wait name it.
func (st *State) keptRecord(r *Request) *Record {
	if r.Kind != kindSignup || r.Record == "" {
		return nil
	}
	return st.record(r.Record)
}

// genRule is what vault asks the phone to generate for a sign-up (PROTOCOL §7.4): the assistant's length and symbols
// within the sign-up form's rules (the field's minlength, maxlength and passwordrules; never its pattern). ok is false
// when no password of the phone can meet them (password_rules).
func genRule(w SignupWant, f *wire.Rules) (contract.GenerateRule, bool) {
	var field wire.Rules
	if f != nil {
		field = *f
	}
	pr := parsePasswordRules(field.PasswordRules)
	lo := max(field.MinLength, pr.min)
	hi := field.MaxLength
	if pr.max > 0 && (hi == 0 || pr.max < hi) {
		hi = pr.max
	}
	if hi > contract.GenerateMaxLength {
		hi = 0 // no cap within the generator's range
	}
	if hi > 0 && hi < contract.GenerateMinLength || lo > contract.GenerateMaxLength || hi > 0 && lo > hi {
		return contract.GenerateRule{}, false
	}
	// The allowed characters: every required and allowed class, or every character when the rules name none.
	allowed := classSet{all: len(pr.required) == 0 && len(pr.allowed) == 0}
	for _, c := range append(slices.Clone(pr.required), pr.allowed...) {
		allowed = allowed.union(c)
	}
	if !allowed.holdsAll(classLower) || !allowed.holdsAll(classUpper) || !allowed.holdsAll(classDigit) {
		return contract.GenerateRule{}, false
	}
	capSymbols := contract.SymbolsNone
	switch {
	case allowed.holdsAll(extendedSymbols):
		capSymbols = contract.SymbolsExtended
	case allowed.holdsAll("-"):
		capSymbols = contract.SymbolsBasic
	}
	symbols := w.Symbols
	if symbolRank(symbols) > symbolRank(capSymbols) {
		symbols = capSymbols
	}
	for _, c := range pr.required {
		if !guaranteed(c, symbols) {
			return contract.GenerateRule{}, false
		}
	}
	rule := contract.GenerateRule{Length: w.Length, Symbols: symbols, Min: lo, Max: hi}
	if pr.maxConsecutive > 0 {
		rule.MaxConsecutive = min(pr.maxConsecutive, 9)
	}
	// The field's pattern is page text: the phone's regex engine runs it with no time limit (SR-A L3), so it never goes
	// to the mint. The receiver checks it at the fill (password_rules, nothing sent).
	return rule, true
}

func symbolRank(s string) int {
	return slices.Index([]string{contract.SymbolsNone, contract.SymbolsBasic, contract.SymbolsExtended}, s)
}

// guaranteed reports whether every password of the phone with these symbols holds a character of c: a whole class of
// lower, upper or digit (each password has all three), a dash with basic (every basic password of 8 or more has one),
// or all the extended symbols with extended (each extended password has one of them).
func guaranteed(c classSet, symbols string) bool {
	switch {
	case c.holdsAll(classLower), c.holdsAll(classUpper), c.holdsAll(classDigit):
		return true
	case symbols == contract.SymbolsBasic:
		return c.holdsAll("-")
	case symbols == contract.SymbolsExtended:
		return c.holdsAll(extendedSymbols)
	}
	return false
}

// The character classes of the passwordrules attribute (Apple's Password Manager Resources).
const (
	classLower      = "abcdefghijklmnopqrstuvwxyz"
	classUpper      = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	classDigit      = "0123456789"
	classSpecial    = "-~!@#$%^&*_+=`|(){}[:;\"'<>,.? ]"
	extendedSymbols = "!#$%&*+-=?@^_" // the phone's extended symbols (contract.SymbolsExtended)
)

// classSet is a set of characters: all, or the characters of chars.
type classSet struct {
	all   bool
	chars string
}

func (c classSet) union(o classSet) classSet {
	return classSet{all: c.all || o.all, chars: c.chars + o.chars}
}

// holdsAll reports whether every character of s is in the set.
func (c classSet) holdsAll(s string) bool {
	if c.all {
		return true
	}
	for _, r := range s {
		if !strings.ContainsRune(c.chars, r) {
			return false
		}
	}
	return true
}

// passwordRules is what vault reads of a passwordrules attribute.
type passwordRules struct {
	min, max, maxConsecutive int
	required                 []classSet // one per required property: a password holds a character of each
	allowed                  []classSet
}

// parsePasswordRules reads the subset of Apple's passwordrules grammar vault uses (PROTOCOL §7.4): minlength,
// maxlength, max-consecutive, required and allowed; other properties are ignored. A part that does not parse makes
// the whole attribute ignored (the receiver still checks minlength, maxlength and pattern at fill).
func parsePasswordRules(s string) passwordRules {
	var pr passwordRules
	for part := range strings.SplitSeq(s, ";") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		name, value, ok := strings.Cut(part, ":")
		if !ok {
			return passwordRules{}
		}
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		switch name {
		case "minlength", "maxlength", "max-consecutive":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return passwordRules{}
			}
			switch name {
			case "minlength":
				pr.min = max(pr.min, n)
			case "maxlength":
				if n > 0 && (pr.max == 0 || n < pr.max) {
					pr.max = n
				}
			default:
				if n > 0 && (pr.maxConsecutive == 0 || n < pr.maxConsecutive) {
					pr.maxConsecutive = n
				}
				if n == 0 {
					pr.maxConsecutive = 1
				}
			}
		case "required", "allowed":
			c, ok := parseClasses(value)
			if !ok {
				return passwordRules{}
			}
			if name == "required" {
				pr.required = append(pr.required, c)
			} else {
				pr.allowed = append(pr.allowed, c)
			}
		}
	}
	return pr
}

// parseClasses reads a comma-separated list of classes: lower, upper, digit, special, ascii-printable, unicode, or a
// custom set in brackets ("[-().&@?'#,/+]"), whose closing bracket is the first "]" after its first character.
func parseClasses(v string) (classSet, bool) {
	var c classSet
	for {
		if v = strings.TrimSpace(v); v == "" {
			return classSet{}, false // an empty list, or a comma at its end
		}
		if v[0] == '[' {
			if len(v) < 3 {
				return classSet{}, false
			}
			end := strings.IndexByte(v[2:], ']')
			if end < 0 {
				return classSet{}, false
			}
			c.chars += v[1 : end+2]
			v = v[end+3:]
		} else {
			i := strings.IndexByte(v, ',')
			if i < 0 {
				i = len(v)
			}
			switch strings.ToLower(strings.TrimSpace(v[:i])) {
			case "lower":
				c.chars += classLower
			case "upper":
				c.chars += classUpper
			case "digit":
				c.chars += classDigit
			case "special":
				c.chars += classSpecial
			case "ascii-printable", "unicode":
				c.all = true
			default:
				return classSet{}, false
			}
			v = v[i:]
		}
		if v = strings.TrimSpace(v); v == "" {
			return c, true
		}
		if v[0] != ',' {
			return classSet{}, false
		}
		v = v[1:]
	}
}
