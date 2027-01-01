package core

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/wire"
)

// aliasRecent names the record the person marked last (R4); no record may take it as its alias.
const aliasRecent = "recent"

var (
	reAlias  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)
	reTarget = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}:[A-Za-z0-9._:/-]{1,200}$`)
)

// Limits of login requests and reveals (PROTOCOL §6.4, §6.5).
const (
	maxOpenPerson   = 3
	maxOpenReceiver = 2
	maxLogins       = 20 // vault_login calls per person in limitWindow
	maxShows        = 5  // reveals per person in limitWindow
	maxSiteArg      = 2048
	showSeconds     = 30
	// maxConfirms is how many confirmations vault writes for a person in confirmWindow: the hub's own limit per person
	// and module, past which it refuses them rate_limited.
	maxConfirms = contract.ConfirmMaxPer10Min
)

// takeConfirm counts a confirmation about to be written for the person at t, or reports that the budget is spent.
// The hub takes contract.ConfirmMaxPer10Min confirmations of a person and module in 10 minutes; vault counts each a
// minute longer (confirmWindow), for the time it waits in the outbox and for the two clocks, so that the hub does not
// refuse what vault wrote.
func (st *State) takeConfirm(t int64) bool {
	if len(st.Confirms) >= maxConfirms {
		return false
	}
	st.Confirms = append(st.Confirms, t)
	return true
}

// confirmRetry is how long until the person's budget has room for another confirmation.
func (st *State) confirmRetry(now time.Time) time.Duration {
	if len(st.Confirms) < maxConfirms {
		return 0
	}
	free := time.Unix(st.Confirms[len(st.Confirms)-maxConfirms], 0).Add(confirmWindow) // the oldest that counts leaves
	return max(free.Sub(now)+time.Second, time.Second)
}

// ToolResult is a tool's answer: the sentence the assistant reads and the structured content.
type ToolResult struct {
	Text string
	Data any
}

// LoginIn is vault_login's input.
type LoginIn struct {
	Alias    string
	Site     string
	Receiver string
	Target   string
}

func targetPrefix(t string) string {
	p, _, _ := strings.Cut(t, ":")
	return p
}

// Login asks for a login on a receiver's tab (PROTOCOL §6.2). The answer is the same whatever the alias or the site:
// every request starts with a probe of the receiver; a request that names exactly one record goes straight to the
// confirmation, anything else goes to the person as a pick.
func (s *Service) Login(ctx context.Context, c Caller, in LoginIn) (ToolResult, error) {
	var asked string
	switch {
	case (in.Alias == "") == (in.Site == ""):
		return ToolResult{}, toolErr(errInvalid, "give exactly one of alias and site")
	case in.Alias != "" && !reAlias.MatchString(in.Alias):
		return ToolResult{}, toolErr(errInvalid, "alias is not a login name")
	case !wire.ReceiverName.MatchString(in.Receiver):
		return ToolResult{}, toolErr(errInvalid, "receiver is not a receiver name")
	case !reTarget.MatchString(in.Target):
		return ToolResult{}, toolErr(errInvalid, "target is not a target")
	}
	if in.Site != "" {
		if len(in.Site) > maxSiteArg {
			return ToolResult{}, toolErr(errInvalid, "site is too long")
		}
		o, err := origin.One(in.Site)
		if err != nil {
			return ToolResult{}, toolErr(errInvalid, "site is not a web address")
		}
		asked = o
	}
	var req Request
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		t := now.Unix()
		rc, err := s.admit(st, in.Receiver, in.Target, now)
		if err != nil {
			return err
		}
		direct := st.direct(in.Alias, asked)
		if direct != nil && st.needsName(direct) {
			return toolErr(errNeedsName)
		}
		if len(st.Confirms) >= maxConfirms {
			return toolErr(errRateLimited, "confirms", int((st.confirmRetry(now)+time.Minute-1)/time.Minute))
		}
		st.Logins = append(st.Logins, t)
		req = Request{ID: newID("lr_"), Code: newCode(st.openCodes()), Receiver: rc.ID, Target: in.Target,
			Client: c.Client, Alias: in.Alias, Site: asked, State: stProbing, Round: 1, Created: t,
			KeyNA: t + int64(keyLife/time.Second), Deadline: t + int64(probeTimeout/time.Second)}
		// Direct only for a login the receiver already used; everything else is picked by the person.
		if direct != nil {
			req.Record = direct.ID
		} else {
			req.Pick = true
		}
		st.Requests = append(st.Requests, req)
		return nil
	})
	if err != nil {
		return ToolResult{}, err
	}
	s.log.Info("login requested", "request", req.ID, "receiver", req.Receiver)
	return ToolResult{
		Text: fmt.Sprintf("Tell the owner the code %s and ask them to approve on their phone. Then call vault_wait "+
			"with request_id %s.", req.Code, req.ID),
		Data: map[string]string{"request_id": req.ID, "code": req.Code, "status": statusWaiting},
	}, nil
}

// admit runs the checks a login and a sign-up share, in order (PROTOCOL §6.2, §6.7): the receiver is known, online
// and fills the target's backend; the target, the person and the receiver have room for an open request; the person
// has calls left in the window. It returns the receiver.
func (s *Service) admit(st *State, receiver, target string, now time.Time) (*Receiver, error) {
	rc := st.liveReceiver(receiver)
	if rc == nil {
		return nil, toolErr(errReceiverUnknown, receiver)
	}
	if !s.presence.online(rc.ID, now) {
		if targetPrefix(target) == wire.BackendBrowser && slices.Contains(rc.Backends, wire.BackendBrowser) {
			// A browser target on a receiver that fills browser targets: it restarts, or (older) no session runs.
			return nil, toolErr(errReceiverOffline, receiver, wire.BackendBrowser)
		}
		return nil, toolErr(errReceiverOffline, receiver)
	}
	if !slices.Contains(rc.Backends, targetPrefix(target)) {
		return nil, toolErr(errTargetInvalid, receiver)
	}
	var person, onReceiver int
	for _, r := range st.Requests {
		if !r.open() {
			continue
		}
		person++
		if r.Receiver == rc.ID {
			onReceiver++
		}
		if r.Target == target {
			return nil, toolErr(errBusy)
		}
	}
	if person >= maxOpenPerson || onReceiver >= maxOpenReceiver {
		return nil, toolErr(errBusy)
	}
	if len(st.Logins) >= maxLogins {
		return nil, toolErr(errRateLimited)
	}
	return rc, nil
}

// direct is the record a request goes straight to the confirmation with (D8): the alias, or "recent", names a record,
// or exactly one record has the site's origin. Whether this receiver used the record before does not matter: the
// confirmation shows the site, the alias and the receiver, and the person approves with Face ID. With nothing or
// several matches the person picks.
func (st *State) direct(alias, site string) *Record {
	if alias != "" {
		return st.recordByAlias(alias)
	}
	var match *Record
	for i := range st.Records {
		rec := &st.Records[i]
		if origin.Exact(site, rec.Origins) {
			if match != nil {
				return nil
			}
			match = rec
		}
	}
	return match
}

// maxCandidates is how many logins a pick offers: a form field takes contract.FormMaxOptions, and one declines.
const maxCandidates = contract.FormMaxOptions - 1

// candidates are the records a pick offers, in order (PROTOCOL §7.3): the record the alias names, exact site
// matches, loose ones, then the most recently used; at most maxCandidates.
func (st *State) candidates(r *Request) []*Record {
	var out []*Record
	add := func(rec *Record) {
		if rec != nil && len(out) < maxCandidates && !slices.Contains(out, rec) {
			out = append(out, rec)
		}
	}
	if r.Alias != "" {
		add(st.recordByAlias(r.Alias))
	}
	byAlias := st.sortedRecords()
	if r.Site != "" {
		for _, rec := range byAlias {
			if origin.Exact(r.Site, rec.Origins) {
				add(rec)
			}
		}
		for _, rec := range byAlias {
			if origin.Loose(r.Site, rec.Origins) {
				add(rec)
			}
		}
	}
	slices.SortStableFunc(byAlias, func(a, b *Record) int { return int(max(b.Used, b.Updated) - max(a.Used, a.Updated)) })
	for _, rec := range byAlias {
		add(rec)
	}
	return out
}

func (st *State) sortedRecords() []*Record {
	out := make([]*Record, len(st.Records))
	for i := range st.Records {
		out[i] = &st.Records[i]
	}
	slices.SortFunc(out, func(a, b *Record) int { return strings.Compare(a.Alias, b.Alias) })
	return out
}

// end makes a request final. A request that ends before its envelope was taken tells the receiver to destroy its keys;
// its confirmation and pick alert leave the outbox if the hub has not taken them yet.
func (s *Service) end(st *State, r *Request, state, fail string, t int64) {
	prev := r.State
	r.State, r.Fail, r.Ended, r.Deadline, r.Envelope = state, fail, t, 0, ""
	if prev != stFilling && len(r.Keys) > 0 {
		r.Cancel = []int{0}
	}
	st.dropOutbox(confirmID(r.ID), pickID(r.ID))
	if r.Kind == kindSignup {
		// The login goes with the request's end: the mint item holds it too (its values), and nothing reads the item of
		// a request that left confirming (Result).
		r.Login, r.Item = "", nil
		s.signupRecord(st, r, prev, state, fail, t)
	}
}

func confirmID(req string) string { return "vault:" + req }
func pickID(req string) string    { return "vault:pick:" + req }

// revoke ends a receiver (PROTOCOL §8.8). It keeps the capability's hash so that the next correctly signed call
// learns it is revoked, and, for a generation a re-pair replaced, the ticket until the new one has its capability.
func (s *Service) revoke(st *State, rc *Receiver, why string, t int64) {
	rc.Revoked, rc.Why, rc.Known, rc.Issue = t, why, nil, false
	if why != whySuperseded {
		rc.Ticket = ""
		if rc.Repair != nil {
			st.dropOutbox(rc.Repair.Item.ID)
			rc.Repair = nil
		}
	}
	for i := range st.Requests {
		if r := &st.Requests[i]; r.open() && r.Receiver == rc.ID {
			s.end(st, r, statusFailed, failReceiverRevoked, t)
		}
	}
	s.presence.kick(rc.ID)
	s.log.Info("receiver revoked", "receiver", rc.ID, "why", why)
}

// tripwire revokes a receiver that two copies use, and tells the person at once (PROTOCOL §8.9).
func (s *Service) tripwire(st *State, rc *Receiver, signal int, now time.Time) {
	if rc.Revoked == 0 {
		s.revoke(st, rc, whyTripwire, now.Unix())
	} else {
		rc.Why = whyTripwire
	}
	s.log.Warn("tripwire: two copies of a receiver", "receiver", rc.ID, "signal", signal)
	st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:trip:" + rc.ID, Account: st.acc, Person: st.person,
		Kind: contract.NotifyAlert, Title: fmt.Sprintf("Vault revoked “%s”", rc.Name),
		Body: "Two copies of it were running. Pair it again if this was you.", Urgent: true,
		CreatedAt: now.UTC().Format(time.RFC3339)})
}

// loginContext is the context vault puts in the confirmation; the phone carries it into the envelope unchanged and
// vaultd checks every field (PROTOCOL §7.2).
type loginContext struct {
	V      int    `json:"v"`
	Req    string `json:"req"`
	Rcv    string `json:"rcv"`
	Alias  string `json:"alias"`
	Target string `json:"target"`
	Exp    int64  `json:"exp"`
	// Mode is wire.ModeSignup for a sign-up; absent for a login, whose context is what it was before sign-ups.
	Mode string `json:"mode,omitempty"`
}

// confirmLogin writes the confirmation of a request with its record and the receiver's short-lived key, and moves
// the request to confirming. A confirmation the hub would refuse fails the request instead.
func (s *Service) confirmLogin(st *State, r *Request, rc *Receiver, pub string, keyExp int64, sig string, now time.Time) {
	t := now.Unix()
	rec := st.record(r.Record)
	if rec == nil {
		s.end(st, r, statusFailed, failRecordGone, t)
		return
	}
	if st.needsName(rec) {
		s.log.Info("a login fails before its confirmation: the record needs a short name", "request", r.ID)
		s.end(st, r, statusFailed, failNeedsName, t)
		return
	}
	expires := now.Add(confirmLife)
	ctxJSON, _ := json.Marshal(loginContext{V: 1, Req: r.ID, Rcv: rc.ID, Alias: rec.Alias, Target: r.Target,
		Exp: expires.Unix() + int64(envelopeLife/time.Second)})
	lang := st.language()
	lines := []string{cut(tr(lang, "confirm.site", rec.Origins[0]), contract.ConfirmMaxLine),
		cut(tr(lang, "confirm.receiver", st.receiverLabel(lang, rc, "")), contract.ConfirmMaxLine)}
	if r.Label != "" {
		lines = append(lines, cut(tr(lang, "confirm.agent", r.Label), contract.ConfirmMaxLine))
	}
	if rec.Hint != "" {
		lines = append(lines, tr(lang, "confirm.login", rec.Hint))
	}
	lines = append(lines, tr(lang, "confirm.asked", clientName(r.Client, lang)))
	item := contract.OutboxItem{ID: confirmID(r.ID), Account: st.acc, Person: st.person, Kind: contract.NotifyConfirm,
		Title: tr(lang, "confirm.login_title", rec.Alias), Lines: lines, Code: r.Code, Requires: contract.RequiresDevice,
		CreatedAt: now.UTC().Format(time.RFC3339), ExpiresAt: expires.UTC().Format(time.RFC3339),
		Bundle: &contract.ConfirmBundle{Form: rec.Form, Value: rec.Bundle, Expect: rec.expect(),
			Receiver: &contract.ConfirmReceiver{ID: rc.ID, Name: rc.Name, Identity: rc.Identity, Key: pub,
				KeyExp: keyExp, KeyNonce: r.ID, KeySig: sig},
			Context: string(ctxJSON)}}
	if err := confirm.CheckItem(item); err != nil {
		s.log.Error("a confirmation breaks the contract", "request", r.ID, "err", err)
		s.end(st, r, statusFailed, failInternal, t)
		return
	}
	if !st.takeConfirm(t) {
		s.log.Info("a login fails before its confirmation: the person's budget is spent", "request", r.ID)
		s.end(st, r, statusFailed, failConfirmLimit, t)
		return
	}
	r.Item = &item
	r.State, r.Deadline = stConfirming, expires.Add(confirmSlack).Unix()
	st.Outbox = append(st.Outbox, item)
}

// show writes a confirmation that shows a record on the phone that holds it, for 30 seconds (PROTOCOL §6.5). With the
// person's confirmation budget spent it writes nothing (the screen's Show checks the budget first). It returns the
// confirmation's id, "" when it wrote none.
func (s *Service) show(st *State, rec *Record, now time.Time) string {
	lang := st.language()
	lines := []string{cut(tr(lang, "confirm.site", rec.Origins[0]), contract.ConfirmMaxLine)}
	if rec.Hint != "" {
		lines = append(lines, tr(lang, "confirm.login", rec.Hint))
	}
	lines = append(lines, tr(lang, "confirm.shown"))
	item := contract.OutboxItem{ID: "vault:show:" + randomB64(16), Account: st.acc, Person: st.person,
		Kind: contract.NotifyConfirm, Title: tr(lang, "confirm.show_title", rec.Alias), Lines: lines, Code: newCode(nil),
		Requires: contract.RequiresDevice, CreatedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(confirmLife).UTC().Format(time.RFC3339),
		Bundle: &contract.ConfirmBundle{Form: rec.Form, Value: rec.Bundle, Expect: rec.expect(),
			Show: showSeconds}}
	if err := confirm.CheckItem(item); err != nil {
		s.log.Error("a show confirmation breaks the contract", "err", err)
		return ""
	}
	if !st.takeConfirm(now.Unix()) {
		s.log.Info("a reveal sends no confirmation: the person's budget is spent")
		return ""
	}
	st.Outbox = append(st.Outbox, item)
	return item.ID
}

// maxWaits is how many vault_wait calls of one person may be held at once (L4).
const maxWaits = 4

// Wait answers a request's status once it changes from the one it had when the call came, or after wait seconds
// (PROTOCOL §6.3). It sleeps until the person's state changes, the request's own deadline passes or the call ends;
// it never reloads the state on a clock.
func (s *Service) Wait(ctx context.Context, c Caller, id string, wait *int) (ToolResult, error) {
	w := 50
	if wait != nil {
		if *wait < 0 || *wait > 55 {
			return ToolResult{}, toolErr(errInvalid, "wait is 0 to 55 seconds")
		}
		w = *wait
	}
	if !wire.RequestID.MatchString(id) {
		return ToolResult{}, toolErr(errRequestUnknown)
	}
	release, ok := s.held.take("wait|"+personKey(c.Acc, c.Sub), maxWaits)
	if !ok {
		return ToolResult{}, toolErr(errRateLimited, "wait")
	}
	defer release()
	deadline := s.now().Add(time.Duration(w) * time.Second)
	first := ""
	for {
		ch := s.changed(c.Acc, c.Sub)
		st, err := s.view(ctx, c.Acc, c.Sub)
		if err != nil {
			return ToolResult{}, err
		}
		r := st.request(id)
		if r == nil {
			return ToolResult{}, toolErr(errRequestUnknown)
		}
		status := r.toolStatus()
		if first == "" {
			first = status
		}
		now := s.now()
		left := deadline.Sub(now)
		if status != first || !r.open() || left <= 0 {
			return waitResult(&st, r), nil
		}
		next := left
		if r.Deadline > 0 {
			// The request times out then: view applies it even before the sweep stores it.
			next = min(next, max(time.Unix(r.Deadline, 0).Sub(now)+time.Second, time.Second))
		}
		tick := time.NewTimer(next)
		select {
		case <-ctx.Done():
			tick.Stop()
			return ToolResult{}, ctx.Err()
		case <-ch:
		case <-tick.C:
		}
		tick.Stop()
	}
}

func waitResult(st *State, r *Request) ToolResult {
	if r.Kind == kindSignup {
		return waitSignup(st, r)
	}
	status := r.toolStatus()
	var text string
	switch status {
	case statusWaiting:
		text = fmt.Sprintf(waitText[status], r.Code)
	case statusFailed:
		text = fmt.Sprintf(waitText[status], r.Fail)
		switch r.Fail {
		case failConfirmLimit:
			text = txtConfirmFailed
		case failNeedsName:
			text = txtNeedsName
		}
	default:
		text = waitText[status]
		if t, ok := waitBrowserText[status]; ok && targetPrefix(r.Target) == wire.BackendBrowser {
			text = t // the browser module's own sentence (waitBrowserText)
		}
		key := status + "/" + r.Detail
		if t, ok := waitBrowserDetail[key]; ok && targetPrefix(r.Target) == wire.BackendBrowser {
			text = t // the browser module's own sentence for that detail (EF7)
		} else if t, ok := waitLoginDetail[key]; ok {
			text = t // a detail whose meaning differs from the status's sentence (SR-D I1)
		}
	}
	withTab := r.Tab != "" && (status == statusDone || status == statusNeedsCode || status == statusLoginSent ||
		status == statusCaptcha)
	if withTab {
		text = fmt.Sprintf(waitTabText[status], r.Tab)
		if t, ok := waitTabDetail[status+"/"+r.Detail]; ok {
			text = fmt.Sprintf(t, r.Tab) // EF7: captcha/password_form
		}
	}
	data := map[string]string{"request_id": r.ID, "status": status, "message": text}
	if withTab {
		data["tab"] = r.Tab
	}
	if status == statusDone {
		if rec := st.record(r.Record); rec != nil {
			data["alias"] = rec.Alias
		}
	}
	return ToolResult{Text: text, Data: data}
}

// waitSignup is vault_wait's answer for a sign-up (PROTOCOL §6.7): alias names the login it saved, once the person
// approved and a record is kept.
func waitSignup(st *State, r *Request) ToolResult {
	status := r.toolStatus()
	alias := ""
	if rec := st.keptRecord(r); rec != nil {
		alias = rec.Alias
	}
	text, ok := waitSignupText[status]
	switch {
	case status == statusWaiting:
		text = fmt.Sprintf(waitText[status], r.Code)
	case status == statusFailed && r.Fail == failConfirmLimit:
		text = txtConfirmFailed
	case status == statusFailed && r.Fail == failReceiverOutdated:
		text = txtSignupOutdated
	case status == statusFailed && r.Fail == failDeviceChanged:
		text = txtSignupDeviceChanged
	case status == statusFailed && alias != "":
		text = fmt.Sprintf(txtSignupKept, r.Fail, alias)
	case status == statusFailed:
		text = fmt.Sprintf(txtSignupFailed, r.Fail)
	case status == statusReceiverOffline && targetPrefix(r.Target) == wire.BackendBrowser:
		text = txtSignupBrowserOffline
	case status == statusSignedUp || status == statusSignupUnclear:
		name := alias
		if name == "" {
			name = r.NewAlias // the person deleted the login meanwhile
		}
		if d, ok := waitSignupDetail[r.Detail]; ok && status == statusSignupUnclear {
			text = d // EF6: a reading the assistant acts on differently
		}
		text = fmt.Sprintf(text, name)
	case !ok:
		text = waitText[status] // denied, expired: as for a login
	}
	data := map[string]string{"request_id": r.ID, "status": status, "message": text}
	if alias != "" && (status == statusSignedUp || status == statusSignupUnclear || status == statusFailed) {
		data["alias"] = alias
	}
	return ToolResult{Text: text, Data: data}
}

// Aliases lists the person's receivers, or the logins a receiver may use without a pick (PROTOCOL §6.1).
func (s *Service) Aliases(ctx context.Context, c Caller, receiver string) (ToolResult, error) {
	if receiver != "" && !wire.ReceiverName.MatchString(receiver) {
		return ToolResult{}, toolErr(errInvalid, "receiver is not a receiver name")
	}
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return ToolResult{}, err
	}
	now := s.now()
	if receiver == "" {
		type info struct {
			Name   string `json:"name"`
			Online bool   `json:"online"`
		}
		list := []info{}
		var words []string
		for _, rc := range st.Receivers {
			if rc.Revoked != 0 {
				continue
			}
			on := s.presence.online(rc.ID, now)
			list = append(list, info{rc.Name, on})
			words = append(words, fmt.Sprintf("%s (%s)", rc.Name, map[bool]string{true: "online", false: "offline"}[on]))
		}
		text := txtNoReceivers
		if len(list) > 0 {
			text = "Receivers: " + strings.Join(words, ", ") + ". Call vault_aliases with a receiver to see the logins it can use."
		}
		return ToolResult{Text: text, Data: map[string]any{"receivers": list}}, nil
	}
	rc := st.liveReceiver(receiver)
	if rc == nil {
		return ToolResult{}, toolErr(errReceiverUnknown, receiver)
	}
	aliases := []string{}
	for _, id := range rc.Known {
		if rec := st.record(id); rec != nil {
			aliases = append(aliases, rec.Alias)
		}
	}
	slices.Sort(aliases)
	list := "no login yet"
	if len(aliases) > 0 {
		list = strings.Join(aliases, ", ")
	}
	recent := st.record(st.Recent) != nil
	text := fmt.Sprintf("%s can use: %s.", rc.Name, list)
	if recent {
		text += ` "recent" is the login the owner marked last.`
	}
	text += " Other logins: call vault_login with the site's address; the owner picks the login on the phone when it is not clear which one."
	return ToolResult{Text: text, Data: map[string]any{"receiver": rc.Name, "online": s.presence.online(rc.ID, now),
		"aliases": aliases, "recent": recent}}, nil
}

// Reveal asks the person's phone to show a login there (PROTOCOL §6.5). The answer is the same whether or not the
// alias exists, and whether or not the limit let it through.
func (s *Service) Reveal(ctx context.Context, c Caller, alias string) (ToolResult, error) {
	if alias != aliasRecent && !reAlias.MatchString(alias) {
		return ToolResult{}, toolErr(errInvalid, "alias is not a login name")
	}
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		if len(st.Shows) >= maxShows {
			return errSkip
		}
		st.Shows = append(st.Shows, now.Unix())
		if rec := st.recordByAlias(alias); rec != nil {
			if st.needsName(rec) {
				// The assistant's answer stays the same (it must not tell whether a login exists); the person is told.
				st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:noshow:" + randomB64(16), Account: st.acc,
					Person: st.person, Kind: contract.NotifyAlert, Title: "Vault",
					Body: tr(st.language(), "ref.login_needs_name"), CreatedAt: now.UTC().Format(time.RFC3339)})
				return nil
			}
			s.show(st, rec, now)
			return nil
		}
		st.Outbox = append(st.Outbox, contract.OutboxItem{ID: "vault:noshow:" + randomB64(16), Account: st.acc,
			Person: st.person, Kind: contract.NotifyAlert, Title: "Vault",
			Body: fmt.Sprintf("No login named “%s” to show.", alias), CreatedAt: now.UTC().Format(time.RFC3339)})
		return nil
	})
	if err != nil {
		return ToolResult{}, err
	}
	return ToolResult{Text: fmt.Sprintf(txtRevealSent, alias), Data: map[string]string{"status": "sent"}}, nil
}

// phoneFailures are the phone's reasons a failed request names.
var phoneFailures = []string{contract.ReasonMismatch, contract.ReasonReceiverChanged, contract.ReasonReceiverKey,
	contract.ReasonOpen, contract.ReasonTooLarge}

// Result takes the hub's result of an outbox item (POST /hub/v1/notify/result). Results come at least once: a result
// for a request that is not waiting for one is ignored.
func (s *Service) Result(ctx context.Context, c Caller, res contract.NotifyResult) error {
	switch {
	case strings.HasPrefix(res.ID, "vault:lr_"):
		return s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
			r := st.request(strings.TrimPrefix(res.ID, "vault:"))
			if r == nil || r.State != stConfirming || r.Item == nil {
				return errSkip
			}
			if r.Kind == kindSignup {
				s.signupResult(st, r, res, now)
				return nil
			}
			s.loginResult(st, r, res, now)
			return nil
		})
	case strings.HasPrefix(res.ID, "vault:pair:"):
		return s.pairResult(ctx, c, res)
	case strings.HasPrefix(res.ID, "vault:rp:"):
		return s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
			for i := range st.Receivers {
				rc := &st.Receivers[i]
				if rc.Revoked == 0 && rc.Repair != nil && rc.Repair.Item.ID == res.ID && rc.Repair.State == repairPending {
					s.repairResult(st, rc, res, now)
					return nil
				}
			}
			return errSkip
		})
	}
	return nil
}

func (s *Service) loginResult(st *State, r *Request, res contract.NotifyResult, now time.Time) {
	t := now.Unix()
	switch res.State {
	case contract.ResultApproved:
		if err := confirm.VerifyAnswer(s.hub, wire.Module, *r.Item, res); err != nil {
			s.log.Error("an approval does not verify", "request", r.ID, "err", err)
			s.end(st, r, statusFailed, failInternal, t)
			return
		}
		r.State, r.Envelope, r.Deadline = stApproved, res.Confirm.Envelope, t+int64(envelopeLife/time.Second)
		if rc := st.receiver(r.Receiver); rc != nil {
			rc.Trusted = true
		}
		s.log.Info("login approved", "request", r.ID)
	case contract.ResultDenied:
		s.end(st, r, statusDenied, "", t)
	case contract.ResultExpired:
		s.end(st, r, statusExpired, "", t)
	case contract.ResultNoDevices:
		s.end(st, r, statusNoDevice, "", t)
	case contract.ResultFailed:
		fail := failInternal
		if slices.Contains(phoneFailures, res.Reason) {
			fail = res.Reason
		}
		s.end(st, r, statusFailed, fail, t)
	case contract.ResultRefused:
		s.end(st, r, statusFailed, s.refusedFail(r.ID, res.Reason), t)
	default:
		return
	}
	if !r.open() {
		s.log.Info("login ended", "request", r.ID, "status", r.State)
	}
}

// refusedFail is the failure code of a request whose confirmation the hub refused. rate_limited is the hub's limit of
// confirmations per person and module (open at once, or in 10 minutes), which vault's budget keeps it under unless
// the hub counts differently, e.g. after vault lost its state: the agent waits and tries again. Anything else is a
// fault of vault's: invalid is a confirmation that breaks the contract (a mint's forms against the manifest,
// CheckMintForms) or whose times are outside the hub's clock bound (vault's clock is wrong).
func (s *Service) refusedFail(req, reason string) string {
	switch reason {
	case contract.RefusedRateLimited:
		s.log.Warn("the hub refused a confirmation: too many for the person", "request", req)
		return failConfirmLimit
	case contract.RefusedInvalid:
		s.log.Error("the hub refused a confirmation as invalid: its times are outside the hub's clock bound (check "+
			"the module's clock, NTP) or it breaks the contract (a mint's forms against the manifest)", "request", req)
	default:
		s.log.Error("the hub refused a confirmation", "request", req, "reason", reason)
	}
	return failInternal
}

// keyRound handles a short-lived key that a receiver published for a request (PROTOCOL §8.6). It returns true when
// the key trips the wire.
func (s *Service) keyRound(st *State, rc *Receiver, k wire.Key, now time.Time) bool {
	t := now.Unix()
	r := st.request(k.Req)
	if r == nil || r.Receiver != rc.ID {
		return false
	}
	round := strconv.Itoa(k.Round)
	if prev, ok := r.Keys[round]; ok {
		return prev != k.Pub // the same key again is a retry
	}
	if r.Keys == nil {
		r.Keys = map[string]string{}
	}
	r.Keys[round] = k.Pub
	switch {
	case r.Kind == kindSignup && r.State == stKeying && k.Round == 2 && k.Mode != wire.ModeSignup:
		// A receiver that predates sign-ups: it would take the envelope for a login's (PROTOCOL §8.6).
		s.log.Info("a sign-up ends: the receiver is too old for sign-ups", "request", r.ID)
		s.end(st, r, statusFailed, failReceiverOutdated, t)
	case r.Kind != kindSignup && k.Mode != "" && (r.State == stProbing || r.State == stKeying):
		s.log.Error("a receiver published a sign-up's key for a login", "request", r.ID)
		s.end(st, r, statusFailed, failInternal, t)
	case r.Kind == kindSignup && r.State == stKeying && k.Round == 2 && k.NotAfter >= t+int64(keyMinLife/time.Second):
		if utf8.ValidString(k.Label) && wire.LabelSyntax.MatchString(k.Label) {
			r.Label = k.Label
		}
		rules := wire.Rules{}
		if k.Rules != nil {
			rules = *k.Rules
		}
		r.Rules = &rules
		s.confirmSignup(st, r, rc, k.Pub, k.NotAfter, k.Sig, now)
	case r.Kind == kindSignup:
		r.Cancel = append(r.Cancel, k.Round) // a late key, a key of another round, or one that would expire too soon
	case r.State == stProbing && k.Round == 1:
		r.Cancel = append(r.Cancel, 1)
		if r.Pick {
			r.State, r.Deadline = stPicking, t+int64(pickTimeout/time.Second)
			s.pickAlert(st, r, rc, now)
			return false
		}
		r.State, r.Round = stKeying, 2
		r.KeyNA, r.Deadline = t+int64(keyLife/time.Second), t+int64(probeTimeout/time.Second)
	case r.State == stKeying && k.Round == 2 && k.NotAfter >= t+int64(keyMinLife/time.Second):
		if utf8.ValidString(k.Label) && wire.LabelSyntax.MatchString(k.Label) {
			r.Label = k.Label
		}
		s.confirmLogin(st, r, rc, k.Pub, k.NotAfter, k.Sig, now)
	default:
		// A late key, a key of another round, or one that would expire before the phone uses it.
		r.Cancel = append(r.Cancel, k.Round)
	}
	return false
}

// pickAlert tells the person to pick a login. Only one pick at a time pushes urgently (L5): while another request
// of the person waits for a pick, a new one is a quiet alert and the screen.
func (s *Service) pickAlert(st *State, r *Request, rc *Receiver, now time.Time) {
	urgent := true
	for i := range st.Requests {
		if o := &st.Requests[i]; o.ID != r.ID && o.State == stPicking {
			urgent = false
		}
	}
	asked := r.Alias
	if asked == "" {
		asked = r.Site
	}
	st.Outbox = append(st.Outbox, contract.OutboxItem{ID: pickID(r.ID), Account: st.acc, Person: st.person,
		Kind: contract.NotifyAlert, Title: "Pick a login for " + rc.Name,
		Body: fmt.Sprintf("Asked for “%s”. Code %s.", cut(asked, 64), r.Code), Urgent: urgent,
		CreatedAt: now.UTC().Format(time.RFC3339), ExpiresAt: time.Unix(r.Deadline, 0).UTC().Format(time.RFC3339)})
}

// detailLoginOnly is the detail a v1.1.0 vaultd gave a done after a round that sent the login only.
const detailLoginOnly = "login_only"

// report takes a receiver's outcome of a fill (PROTOCOL §9.7).
func (s *Service) report(st *State, rc *Receiver, p wire.Report, now time.Time) {
	r := st.request(p.Req)
	if r == nil || r.Receiver != rc.ID {
		return
	}
	if r.Kind == kindSignup {
		s.signupReport(st, r, p, now)
		return
	}
	if r.State != stApproved && r.State != stFilling {
		return
	}
	t := now.Unix()
	outcome := p.Outcome
	if outcome == wire.OutcomeDone && p.Detail == detailLoginOnly {
		// A v1.1.0 vaultd's login-only round (SR4 L3): only the login went out. It is login_sent: the tab is kept, the
		// record's Known and Used stay as they were, and the agent is not told that a password was sent.
		outcome = wire.OutcomeLoginSent
	}
	switch outcome {
	case wire.OutcomeDone, wire.OutcomeNeedsCode:
		s.end(st, r, outcome, "", t)
		r.Tab = p.Tab // already checked against wire.TabSyntax by the API
		if outcome == wire.OutcomeDone && p.Detail == "left_origin" {
			r.Detail = p.Detail // the site moved to an origin the record does not name after the login: the screen says so
		}
		if rec := st.record(r.Record); rec != nil {
			rec.Used = t
			signKey := ""
			if outcome == wire.OutcomeDone && rec.Signup != nil {
				// The password works: a sign-up's record is a login like any other now, and the unconfirmed records of
				// its site and login go below (SR-C L2). needs_code may follow a login-only step (PROTOCOL §9.7), so it
				// proves nothing of the password and keeps the mark.
				signKey = rec.Signup.Key
				rec.Signup = nil
			}
			if !slices.Contains(rc.Known, rec.ID) {
				rc.Known = append(rc.Known, rec.ID)
			}
			s.unconfirmedGo(st, rec.ID, signKey, t) // last: it deletes from st.Records, which rec points into
		}
	case wire.OutcomeLoginSent, wire.OutcomeCaptcha:
		// login_sent: the login step went out and the site moved on without a password or a code; captcha: a step went
		// out and the site waits for a person to solve a challenge. The tab is handed over like after needs_code, but
		// nothing tells that the site took the password, so the record (Known, Used, a sign-up's mark) stays as it was.
		s.end(st, r, outcome, "", t)
		r.Tab = p.Tab // already checked against wire.TabSyntax by the API
		if _, ok := waitLoginDetail[outcome+"/"+p.Detail]; ok {
			r.Detail = p.Detail // vault_wait's own sentences for it (EF7: captcha/password_form)
		}
	case wire.OutcomeRejected, wire.OutcomeLoginRejected, wire.OutcomeNotAccepted, wire.OutcomeWrongSite,
		wire.OutcomeNoLoginForm, wire.OutcomeTargetGone:
		s.end(st, r, outcome, "", t)
		if _, ok := waitLoginDetail[outcome+"/"+p.Detail]; ok {
			r.Detail = p.Detail // vault_wait's own sentence for it (SR-D I1)
		}
	case wire.OutcomeSignedUp, wire.OutcomeSignupUnclear, wire.OutcomeNoSignupForm, wire.OutcomeLoginMismatch,
		wire.OutcomePasswordRules:
		s.end(st, r, statusFailed, failInternal, t) // a sign-up's outcome for a login
	default:
		s.end(st, r, statusFailed, outcome, t)
	}
	s.log.Info("login reported", "request", r.ID, "outcome", p.Outcome, "detail", p.Detail)
}
