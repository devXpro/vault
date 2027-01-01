package core

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/wire"
)

// Section, row and action ids of the screen (PROTOCOL §5).
const (
	secLogins    = "logins"
	secReceivers = "receivers"
	secRequests  = "requests"

	rowPair  = "pair"  // the receivers' call to action: connect a computer
	rowFirst = "first" // the logins' call to action while there is none

	actAdd     = "add"
	actPair    = "pair"
	actUseNext = "use_next"
	actShow    = "show"
	actEdit    = "edit"
	actDelete  = "delete"
	actForget  = "forget"
	actRevoke  = "revoke"
	actExport  = "export" // a login, or several, moved to another app on the iPhone (PROTOCOL §5)

	actPickPrefix = "pick:" // and the request's id: the form pick for it, from the attention card and its activity row
	pickNone      = "none"  // the form's option that declines

	exportLogin = "login" // the manifest's export of the logins (hub-module.yaml exports)

	recentShown     = 20               // merged activity rows
	activityAge     = 24 * time.Hour   // the activity shows the requests of the last day
	mergeGap        = 60 * time.Minute // a request merges with the next newer one of its kind within this
	loginsPreview   = 4                // the logins the list shows before "Show all"
	activityPreview = 3                // the activity rows the list shows before "Show all"
)

// Icons of the actions (contract.TabIcons), in menus, swipes and page buttons.
const (
	iconAdd     = "plus"
	iconPair    = "link"
	iconShow    = "faceid"
	iconUseNext = "pin"
	iconEdit    = "pencil"
	iconDelete  = "trash"
	iconForget  = "reset"
	iconRevoke  = "disconnect"
	iconPick    = "checkmark"
	iconExport  = "share"
)

// Tab is the person's screen (GET /hub/v1/tab).
func (s *Service) Tab(ctx context.Context, c Caller) (contract.TabDocument, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return contract.TabDocument{}, err
	}
	lang := languageOr(ctx, &st)
	if st.Lang != lang && !st.empty() {
		// The confirmations written later, away from any request, speak the language the person reads the hub in.
		_ = s.update(ctx, c.Acc, c.Sub, func(st *State, _ time.Time) error {
			if st.Lang == lang {
				return errSkip
			}
			st.Lang = lang
			return nil
		})
	}
	return *s.document(&st, s.now(), lang), nil
}

// document is the screen (PROTOCOL §5): what waits for the person, the connections, the logins by last use, and the
// activity of the last day.
func (s *Service) document(st *State, now time.Time, lang string) *contract.TabDocument {
	doc := &contract.TabDocument{Version: contract.TabDocumentVersion, Title: tr(lang, "tab.title"), RefreshAfter: 300,
		Sections: []contract.TabSection{},
		Actions:  []contract.TabAction{{ID: actAdd, Title: tr(lang, "act.add"), Icon: iconAdd, Form: formAdd}},
		Empty:    &contract.TabEmpty{Title: tr(lang, "tab.empty.title"), Text: tr(lang, "tab.empty.text")}}
	if len(st.Records) > 0 {
		doc.Actions = append(doc.Actions, contract.TabAction{ID: actExport, Title: tr(lang, "act.export_all"),
			Icon: iconExport, Export: exportLogin})
	}
	urgent := false
	addSection := func(sec contract.TabSection) {
		if len(sec.Rows) > 0 {
			doc.Sections = append(doc.Sections, sec)
		}
	}

	// What waits for the person is never a section that pushes the list down: a pick is the attention card (the first
	// asked; any other is on its activity row), a re-pair is on its connection's row.
	for i := range st.Requests {
		if r := &st.Requests[i]; st.picking(r) {
			urgent = true
			doc.Attention = &contract.TabAttention{Title: tr(lang, "tab.pick_title", r.asker(lang), cut(r.asked(), 64)),
				Subtitle: tr(lang, "tab.pick_request", r.Code, in(now, r.Deadline, lang)), Tone: contract.ToneWarning,
				Action: pickAction(r, lang)}
			break
		}
	}
	for i := range st.Receivers {
		rc := &st.Receivers[i]
		urgent = urgent || rc.Revoked == 0 && rc.repairing()
	}

	// Connections and the activity are drawn before the logins are cut to fit the row limit.
	receivers := s.receiversSection(st, now, lang)
	requests := st.activitySection(now, lang)

	logins := contract.TabSection{ID: secLogins, Title: tr(lang, "tab.logins"), Preview: loginsPreview}
	room := contract.TabMaxRows - len(receivers.Rows) - len(requests.Rows)
	sorted := st.recordsByUse()
	for _, rec := range sorted[:min(len(sorted), max(0, room))] {
		row := st.loginRow(rec, now, lang)
		row.Page = true
		row.Actions = st.loginActions(rec, lang)
		logins.Rows = append(logins.Rows, row)
	}
	if len(sorted) > len(logins.Rows) {
		logins.Footer = tr(lang, "tab.showing", len(logins.Rows), len(sorted))
	}
	if len(sorted) == 0 {
		logins.Rows = append(logins.Rows, contract.TabRow{ID: rowFirst, Title: tr(lang, "tab.first_login"),
			Subtitle: tr(lang, "tab.first_login_sub"), Lead: &contract.TabLead{Symbol: iconAdd, Tone: contract.ToneAccent},
			Tap:     actAdd,
			Actions: []contract.TabAction{{ID: actAdd, Title: tr(lang, "act.add"), Icon: iconAdd, Form: formAdd}}})
	}
	addSection(receivers)
	addSection(logins)
	addSection(requests)
	switch {
	case urgent:
		doc.RefreshAfter = 15
	case st.newestRequest() > now.Add(-time.Hour).Unix():
		doc.RefreshAfter = 60 // the activity's relative times move
	}
	return doc
}

// receiversSection is the connections: one row per live receiver (its actions are on its page), a receiver the
// tripwire revoked for a week, then always the call to action that connects a computer.
func (s *Service) receiversSection(st *State, now time.Time, lang string) contract.TabSection {
	t := now.Unix()
	sec := contract.TabSection{ID: secReceivers, Title: tr(lang, "tab.receivers")}
	live := 0
	for i := range st.Receivers {
		rc := &st.Receivers[i]
		switch {
		case rc.pairing():
			continue // the phone asks the person to pair it: it shows once approved
		case rc.Revoked == 0:
			live++
			row := contract.TabRow{ID: rc.ID, Title: st.receiverLabel(lang, rc, st.name), Page: true,
				Lead: &contract.TabLead{Symbol: receiverIcon(rc)}}
			if rc.repairing() {
				row.Lead.Tone = contract.ToneWarning
			}
			row.Subtitle, row.Badge = s.receiverState(rc, now, lang)
			sec.Rows = append(sec.Rows, row)
		case rc.Why == whyTripwire && t-rc.Revoked < int64(tripwireShown/time.Second):
			sec.Rows = append(sec.Rows, contract.TabRow{ID: rc.ID, Title: st.receiverLabel(lang, rc, st.name),
				Subtitle: tr(lang, "tab.tripwire"),
				Lead:     &contract.TabLead{Symbol: receiverIcon(rc), Tone: contract.ToneDanger},
				Badge:    &contract.TabBadge{Text: tr(lang, "tab.revoked"), Tone: contract.ToneDanger}})
		}
	}
	// The call to action: a tap opens the pair form; its accent lead draws the title in the accent colour.
	pair := contract.TabRow{ID: rowPair, Title: tr(lang, "act.pair"),
		Lead: &contract.TabLead{Symbol: iconPair, Tone: contract.ToneAccent}, Tap: actPair,
		Actions: []contract.TabAction{{ID: actPair, Title: tr(lang, "act.pair"), Icon: iconPair, Form: formPair}}}
	if live == 0 {
		pair.Subtitle = tr(lang, "tab.pair_sub")
	}
	sec.Rows = append(sec.Rows, pair)
	return sec
}

// receiverState is a live receiver's subtitle and badge, on its row and its page.
func (s *Service) receiverState(rc *Receiver, now time.Time, lang string) (string, *contract.TabBadge) {
	online := s.presence.online(rc.ID, now)
	sub := ""
	switch {
	case rc.repairing(): // it restarted with a new key, which the person approves on the phone
		return tr(lang, "tab.repair_sub", rc.Repair.Code),
			&contract.TabBadge{Text: tr(lang, "tab.untrusted"), Tone: contract.ToneWarning}
	case online:
	case rc.Seen > 0:
		sub = tr(lang, "tab.seen", ago(now, rc.Seen, lang))
	default:
		sub = tr(lang, "tab.never_seen")
	}
	switch {
	case !rc.Trusted:
		return sub, &contract.TabBadge{Text: tr(lang, "tab.untrusted"), Tone: contract.ToneWarning}
	case online || s.onlineBefore(rc, now):
		return sub, &contract.TabBadge{Text: tr(lang, "tab.online"), Tone: contract.ToneSuccess}
	}
	return sub, &contract.TabBadge{Text: tr(lang, "tab.offline"), Tone: contract.ToneNeutral}
}

// repairing reports whether the receiver restarted with a new key that waits for the person's yes.
func (rc *Receiver) repairing() bool { return rc.Repair != nil && rc.Repair.State == repairPending }

// seenBefore is how long before this process started a receiver may have been seen last and still count as online
// until then: a poll writes that time once a minute (seenEvery) and is held for up to 25 s, and a restart takes a
// while.
const seenBefore = 3 * time.Minute

// onlineBefore reports whether rc was online when the process before this one ended and has had no time to poll since:
// its state is not known yet, so the screen shows the last one, with when it was seen.
func (s *Service) onlineBefore(rc *Receiver, now time.Time) bool {
	return now.Sub(s.started) < onlineGrace && s.started.Sub(time.Unix(rc.Seen, 0)) < seenBefore
}

// picking reports whether r waits for the person to choose its login.
func (st *State) picking(r *Request) bool {
	return r.State == stPicking && st.receiver(r.Receiver) != nil
}

// pickAction opens the form pick for r.
func pickAction(r *Request, lang string) contract.TabAction {
	return contract.TabAction{ID: actPickPrefix + r.ID, Title: tr(lang, "act.choose"), Icon: iconPick, Form: formPick}
}

// loginRow is a login's row: its monogram, the alias, then "place · hint", and the badge that says it needs a short
// name, else a sign-up's (loginBadge).
func (st *State) loginRow(rec *Record, now time.Time, lang string) contract.TabRow {
	row := contract.TabRow{ID: rec.ID, Title: rec.Alias, Subtitle: cut(loginSubtitle(rec), contract.TabMaxSubtitle),
		Lead: monogram(rec), Badge: st.loginBadge(rec, now, lang)}
	return row
}

// loginBadge is a login's badge: it needs a short name; else, for a sign-up's login, new for a day after the site
// took it, unconfirmed until a login with it went through.
func (st *State) loginBadge(rec *Record, now time.Time, lang string) *contract.TabBadge {
	switch {
	case st.needsName(rec):
		return &contract.TabBadge{Text: tr(lang, "tab.needs_name"), Tone: contract.ToneWarning}
	case rec.Signup == nil:
		return nil
	case rec.Signup.State == signupNew:
		if now.Sub(time.Unix(rec.Signup.At, 0)) < signupNewFor {
			return &contract.TabBadge{Text: tr(lang, "badge.new"), Tone: contract.ToneSuccess}
		}
		return nil
	}
	return &contract.TabBadge{Text: tr(lang, "badge.unconfirmed"), Tone: contract.ToneWarning}
}

// loginActions are a login row's actions (swipe and menu): Use next unless it is next already, Show, Edit and
// Delete; a login that needs a short name has Edit and Delete only, nothing that would be refused.
func (st *State) loginActions(rec *Record, lang string) []contract.TabAction {
	edit := contract.TabAction{ID: actEdit, Title: tr(lang, "act.edit"), Icon: iconEdit, Form: formEdit}
	del := contract.TabAction{ID: actDelete, Title: tr(lang, "act.delete"), Icon: iconDelete,
		Style: contract.ActionDestructive, Confirm: tr(lang, "tab.delete_q")}
	if st.needsName(rec) {
		return []contract.TabAction{edit, del}
	}
	var acts []contract.TabAction
	if rec.ID != st.Recent {
		acts = append(acts, contract.TabAction{ID: actUseNext, Title: tr(lang, "act.use_next"), Icon: iconUseNext})
	}
	return append(acts, contract.TabAction{ID: actShow, Title: tr(lang, "act.show"), Icon: iconShow}, edit, del)
}

// monogram is a login's lead: the first letter of its alias, in the colour of the registrable domain of its first
// origin, so that two logins of one site share it.
func monogram(rec *Record) *contract.TabLead {
	for _, r := range rec.Alias {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			l := &contract.TabLead{Monogram: strings.ToUpper(string(r))}
			if len(rec.Origins) > 0 {
				l.Key = cut(origin.Registrable(rec.Origins[0]), contract.TabMaxLeadKey)
			}
			return l
		}
	}
	return nil
}

// receiverIcon is a receiver's symbol: a server for one in memory or sealed mode (a server's), else a laptop.
func receiverIcon(rc *Receiver) string {
	if rc.Mode == wire.ModeMemory || rc.Mode == wire.ModeSealed {
		return "server"
	}
	return "laptop"
}

// browserReceiverName is the name the browser module pairs its receiver with; a second one gets a suffix
// (freeName), e.g. "browser-2".
const browserReceiverName = "browser"

// sealedBrowser reports whether rc is a sealed receiver of the browser backend, the browser module's.
func (rc *Receiver) sealedBrowser() bool {
	return rc.Mode == wire.ModeSealed && slices.Contains(rc.Backends, wire.BackendBrowser)
}

// receiverLabel is how the screen names a receiver. A sealed receiver of the browser module is one per person and
// pairs with a slug ("browser"), so it reads "Browser (<person>)", or "Browser" without the person's name; every
// other receiver keeps the name it paired with. Mode and backends are the receiver's own claim at pair_start, so a
// receiver the person was tricked into pairing could claim them too: its name follows the label ("Browser (Alice) ·
// browser-2") when it is not the canonical one, or when the person has more than one such receiver.
func (st *State) receiverLabel(lang string, rc *Receiver, personName string) string {
	if !rc.sealedBrowser() {
		return rc.Name
	}
	label := tr(lang, "receiver.browser")
	if personName != "" {
		label = tr(lang, "receiver.browser_of", cut(personName, contract.TabMaxPersonName))
	}
	if rc.Name != browserReceiverName || st.sealedBrowsers() > 1 {
		label = joinDot(label, rc.Name)
	}
	return label
}

// sealedBrowsers counts the person's receivers that claim to be the browser module's and are not revoked.
func (st *State) sealedBrowsers() int {
	n := 0
	for i := range st.Receivers {
		if rc := &st.Receivers[i]; rc.Revoked == 0 && rc.sealedBrowser() {
			n++
		}
	}
	return n
}

// statusLeads is the symbol and tone of each status word of the activity: done in green, what needs the person or
// the assistant in yellow, a refused credential or a failure in red, nothing happened in grey.
var statusLeads = map[string]contract.TabLead{
	"status.waiting":          {Symbol: "waiting", Tone: contract.ToneAccent},
	"status.filling":          {Symbol: "waiting", Tone: contract.ToneAccent},
	"status.done":             {Symbol: "done", Tone: contract.ToneSuccess},
	"status.done_left":        {Symbol: "done", Tone: contract.ToneSuccess},
	"status.needs_code":       {Symbol: "attention", Tone: contract.ToneWarning},
	"status.login_sent":       {Symbol: "attention", Tone: contract.ToneWarning},
	"status.captcha":          {Symbol: "attention", Tone: contract.ToneWarning},
	"status.wrong_site":       {Symbol: "attention", Tone: contract.ToneWarning},
	"status.no_login_form":    {Symbol: "attention", Tone: contract.ToneWarning},
	"status.target_gone":      {Symbol: "attention", Tone: contract.ToneWarning},
	"status.receiver_offline": {Symbol: "attention", Tone: contract.ToneWarning},
	"status.no_device":        {Symbol: "attention", Tone: contract.ToneWarning},
	"status.rejected":         {Symbol: "failed", Tone: contract.ToneDanger},
	"status.login_rejected":   {Symbol: "failed", Tone: contract.ToneDanger},
	"status.not_accepted":     {Symbol: "failed", Tone: contract.ToneDanger},
	"status.failed":           {Symbol: "failed", Tone: contract.ToneDanger},
	"status.denied":           {Symbol: "skipped", Tone: contract.ToneNeutral},
	"status.expired":          {Symbol: "skipped", Tone: contract.ToneNeutral},
	"status.signed_up":        {Symbol: "done", Tone: contract.ToneSuccess},
	"status.signup_unclear":   {Symbol: "attention", Tone: contract.ToneWarning},
	"status.no_signup_form":   {Symbol: "attention", Tone: contract.ToneWarning},
	"status.login_mismatch":   {Symbol: "attention", Tone: contract.ToneWarning},
	"status.password_rules":   {Symbol: "attention", Tone: contract.ToneWarning},
}

// place is where a login is used, for its row: the first origin's host without a leading "www.", and " +N" for the
// others.
func place(origins []string) string {
	if len(origins) == 0 {
		return ""
	}
	h := strings.TrimPrefix(origin.Host(origins[0]), "www.")
	if len(origins) > 1 {
		h += fmt.Sprintf(" +%d", len(origins)-1)
	}
	return h
}

// loginSubtitle is "place · hint", without the place when it only repeats the alias, and without empty parts.
func loginSubtitle(rec *Record) string {
	p := place(rec.Origins)
	if p == rec.Alias {
		p = ""
	}
	return joinDot(p, rec.Hint)
}

// joinDot joins the non-empty parts with " · ".
func joinDot(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), " · ")
}

// recordsByUse are the person's records, the newest activity first: the latest of the last use and the creation, so
// a login just made by a sign-up or just used is on top; on a tie the last added comes first.
func (st *State) recordsByUse() []*Record {
	out := make([]*Record, len(st.Records))
	for i := range st.Records {
		out[i] = &st.Records[i]
	}
	slices.SortStableFunc(out, func(a, b *Record) int {
		if c := cmp.Compare(max(b.Used, b.Created), max(a.Used, a.Created)); c != 0 {
			return c
		}
		return cmp.Compare(b.Created, a.Created)
	})
	return out
}

// activityEntry is one row of the activity: the newest of consecutive requests of one kind, how many there were, and
// the id of the oldest, the row's: it stays while newer ones join.
type activityEntry struct {
	r     *Request
	count int
	id    string
}

// activity is the requests of the last day, newest first, consecutive ones with the same login, receiver, client and
// status merged when each came within mergeGap of the one after it.
func (st *State) activity(now time.Time) []activityEntry {
	var recent []*Request
	for i := range st.Requests {
		if r := &st.Requests[i]; r.open() || now.Sub(time.Unix(r.Created, 0)) < activityAge {
			recent = append(recent, r)
		}
	}
	slices.SortStableFunc(recent, func(a, b *Request) int { return cmp.Compare(b.Created, a.Created) })
	var out []activityEntry
	var prev *Request // the request before r in the list: the oldest one merged into the last entry
	for _, r := range recent {
		if prev != nil && st.sameKind(prev, r) && prev.Created-r.Created <= int64(mergeGap/time.Second) {
			out[len(out)-1].count++
			out[len(out)-1].id = r.ID
		} else {
			out = append(out, activityEntry{r: r, count: 1, id: r.ID})
		}
		prev = r
	}
	return out
}

// sameKind reports whether two requests read the same in the activity: a login and a sign-up never merge, and neither
// does one that waits for the person's choice (its row opens it).
func (st *State) sameKind(a, b *Request) bool {
	return !st.picking(a) && !st.picking(b) && a.Kind == b.Kind && a.target() == b.target() &&
		a.Receiver == b.Receiver && a.Client == b.Client && a.Label == b.Label && st.word(a) == st.word(b)
}

// target is what a request is about: its record once known, else the alias or the site it asked for.
func (r *Request) target() string {
	switch {
	case r.Record != "":
		return "rec:" + r.Record
	case r.Alias != "":
		return "alias:" + r.Alias
	}
	return "site:" + r.Site
}

// word is the key of the request's status word on the screen. A failed sign-up that kept its login reads "not
// confirmed": the form may have been sent.
func (st *State) word(r *Request) string {
	switch {
	case r.State == statusDone && r.Detail == "left_origin":
		return "status.done_left"
	case r.State == statusFailed && st.keptRecord(r) != nil:
		return "status.signup_unclear"
	}
	return "status." + r.status()
}

// asked is what the request asked for, for the person: the alias, or the host of the site.
func (r *Request) asked() string {
	if r.Alias != "" {
		return r.Alias
	}
	return strings.TrimPrefix(origin.Host(r.Site), "www.")
}

// asker is who asked: the assistant's name; for an assistant the vault does not know, the receiver's name for the
// agent when it gave one.
func (r *Request) asker(lang string) string {
	switch r.Client {
	case "chatgpt", "claude", "app":
	default:
		if r.Label != "" {
			return cut(r.Label, 32)
		}
	}
	return clientName(r.Client, lang)
}

// activitySection is the activity of the last day: what happened, to which login, for whom and when. No raw failure
// code shows here.
func (st *State) activitySection(now time.Time, lang string) contract.TabSection {
	sec := contract.TabSection{ID: secRequests, Title: tr(lang, "tab.recent"), Footer: tr(lang, "tab.recent_footer"),
		Preview: activityPreview}
	live := 0
	for _, rc := range st.Receivers {
		if rc.Revoked == 0 && !rc.pairing() {
			live++
		}
	}
	entries := st.activity(now)
	for _, e := range entries[:min(len(entries), recentShown)] {
		r := e.r
		title := r.asked()
		if rec := st.record(r.Record); rec != nil {
			title = rec.Alias
		}
		word := tr(lang, st.word(r))
		if e.count > 1 {
			word += fmt.Sprintf(" (%d)", e.count)
		}
		rcName := ""
		if rc := st.receiver(r.Receiver); rc != nil && live > 1 {
			rcName = st.receiverLabel(lang, rc, st.name)
		}
		lead, ok := statusLeads[st.word(r)]
		if !ok {
			lead = contract.TabLead{Symbol: "skipped"}
		}
		row := contract.TabRow{ID: e.id, Title: cut(title, 64), Lead: &lead,
			Subtitle: cut(joinDot(word, r.asker(lang), rcName), contract.TabMaxSubtitle),
			Detail:   cut(ago(now, r.Created, lang), contract.TabMaxDetail)}
		if st.picking(r) {
			row.Actions = []contract.TabAction{pickAction(r, lang)}
			row.Tap = row.Actions[0].ID
		}
		sec.Rows = append(sec.Rows, row)
	}
	return sec
}

// newestRequest is when the newest request was made, 0 without one.
func (st *State) newestRequest() int64 {
	var t int64
	for _, r := range st.Requests {
		t = max(t, r.Created)
	}
	return t
}

// TabAction runs an action of the screen (POST /hub/v1/tab/action) after checking that it is there for the person
// now.
func (s *Service) TabAction(ctx context.Context, c Caller, req contract.TabActionRequest) (contract.TabActionResult, error) {
	var res contract.TabActionResult
	lang := s.languageFor(ctx, c)
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		st.Lang, res = lang, contract.TabActionResult{} // an update may run this again
		toast, err := s.action(st, req, now, lang, &res.Confirm)
		if err != nil {
			return err
		}
		res.Document, res.Toast = s.document(st, now, lang), toast
		return nil
	})
	if err != nil {
		return contract.TabActionResult{}, localize(err, lang)
	}
	return res, nil
}

// action runs one action and returns its toast; an action that wrote a confirmation for the person puts its id in
// opened, so that the app opens it at once (old apps show the toast).
func (s *Service) action(st *State, q contract.TabActionRequest, now time.Time, lang string, opened *string) (string, error) {
	t := now.Unix()
	switch {
	case st.pickOf(q) != nil:
		return "", refUpdateApp // a form action posted by a client that predates forms
	case q.Section == "" && q.Row == "", q.Section == secReceivers && q.Row == rowPair,
		q.Section == secLogins && q.Row == rowFirst:
		switch q.Action {
		case actAdd, actPair:
			return "", refUpdateApp // a form action posted by a client that predates forms
		case actExport:
			if q.Section == "" && q.Row == "" && len(st.Records) > 0 {
				return "", refExportApp // an export posted by a client that runs no exports (an older app, the web)
			}
		}
	case q.Section == secLogins:
		rec := st.record(q.Row)
		if rec == nil {
			break
		}
		switch q.Action {
		case actUseNext:
			st.Recent = rec.ID
			return tr(lang, "toast.use_next", rec.Alias), nil
		case actShow:
			if st.needsName(rec) {
				return "", refNeedsName
			}
			if len(st.Shows) >= maxShows || len(st.Confirms) >= maxConfirms {
				return "", refShowLimit
			}
			st.Shows = append(st.Shows, t)
			*opened = s.show(st, rec, now)
			return tr(lang, "toast.show"), nil
		case actEdit:
			return "", refUpdateApp
		case actExport:
			return "", refExportApp
		case actDelete:
			s.deleteRecord(st, rec.ID, t)
			return tr(lang, "toast.deleted"), nil
		}
	case q.Section == secReceivers:
		rc := st.receiver(q.Row)
		if rc == nil || rc.Revoked != 0 || rc.pairing() {
			break
		}
		switch q.Action {
		case actForget:
			rc.Known = nil
			return tr(lang, "toast.forgotten"), nil
		case actRevoke:
			s.revoke(st, rc, whyPerson, t)
			return tr(lang, "toast.revoked"), nil
		}
	}
	return "", refGone
}

// pickOf is the request the form pick is opened for: by the attention card, or by the request's row in the activity.
func (st *State) pickOf(q contract.TabActionRequest) *Request {
	id, ok := strings.CutPrefix(q.Action, actPickPrefix)
	if !ok || (q.Section != "" || q.Row != "") && (q.Section != secRequests || q.Row != id) {
		return nil
	}
	if r := st.request(id); r != nil && st.picking(r) {
		return r
	}
	return nil
}

// pickState is the form pick for r: who asks for which site, the request's code, and the logins to choose from, then
// "None of these".
func (st *State) pickState(r *Request, now time.Time, lang string) contract.FormState {
	var opts []contract.FormOption
	for _, rec := range st.candidates(r) {
		label := joinDot(rec.Alias, loginSubtitle(rec))
		if st.needsName(rec) {
			label = joinDot(rec.Alias, tr(lang, "tab.needs_name"))
		}
		opts = append(opts, contract.FormOption{ID: rec.ID, Label: cut(label, contract.FormMaxLabel)})
	}
	opts = append(opts, contract.FormOption{ID: pickNone, Label: tr(lang, "tab.none")})
	return contract.FormState{Options: map[string][]contract.FormOption{fieldLogin: opts},
		Notice: cut(joinDot(tr(lang, "tab.pick_title", r.asker(lang), cut(r.asked(), 64)),
			tr(lang, "tab.pick_request", r.Code, in(now, r.Deadline, lang))), contract.FormMaxNotice)}
}

// pick takes the person's choice for r, and returns its toast; the id of the confirmation that follows goes in opened.
func (s *Service) pick(st *State, r *Request, choice string, now time.Time, lang string, opened *string) (string, error) {
	t := now.Unix()
	if choice == pickNone {
		s.end(st, r, statusDenied, "", t)
		return tr(lang, "toast.declined"), nil
	}
	for _, rec := range st.candidates(r) {
		if rec.ID != choice {
			continue
		}
		if st.needsName(rec) {
			return "", refNeedsName
		}
		r.Record, r.State, r.Round = rec.ID, stKeying, 2
		r.KeyNA, r.Deadline = t+int64(keyLife/time.Second), t+int64(probeTimeout/time.Second)
		st.dropOutbox(pickID(r.ID))
		// The receiver publishes its key next, and vault writes the confirmation under this id: the hub waits a
		// few seconds for it, else drops the id and the app shows the toast.
		*opened = confirmID(r.ID)
		return tr(lang, "toast.pick"), nil
	}
	return "", refGone
}
