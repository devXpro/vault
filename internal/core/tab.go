package core

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
)

// Section, row and action ids of the screen (PROTOCOL §5).
const (
	secPickPrefix = "pick:"
	secRepairs    = "repairs"
	secPairing    = "pairing"
	secLogins     = "logins"
	secReceivers  = "receivers"
	secRequests   = "requests"

	rowCode = "code"
	rowNone = "none"

	actAdd     = "add"
	actPair    = "pair"
	actCancel  = "cancel"
	actUseNext = "use_next"
	actShow    = "show"
	actEdit    = "edit"
	actDelete  = "delete"
	actForget  = "forget"
	actRevoke  = "revoke"
	actPick    = "pick"
	actDecline = "decline"

	recentShown = 20
)

// Tab is the person's screen (GET /hub/v1/tab).
func (s *Service) Tab(ctx context.Context, c Caller) (contract.TabDocument, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return contract.TabDocument{}, err
	}
	lang := languageOf(ctx)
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

func (s *Service) document(st *State, now time.Time, lang string) *contract.TabDocument {
	t := now.Unix()
	doc := &contract.TabDocument{Version: contract.TabDocumentVersion, Title: tr(lang, "tab.title"), RefreshAfter: 300,
		Sections: []contract.TabSection{},
		Actions: []contract.TabAction{{ID: actAdd, Title: tr(lang, "act.add"), Form: formAdd},
			{ID: actPair, Title: tr(lang, "act.pair")}},
		Empty: &contract.TabEmpty{Title: tr(lang, "tab.empty.title"), Text: tr(lang, "tab.empty.text")}}
	urgent := false
	rows := 0
	addSection := func(sec contract.TabSection) {
		if len(sec.Rows) > 0 && len(doc.Sections) < contract.TabMaxSections {
			rows += len(sec.Rows)
			doc.Sections = append(doc.Sections, sec)
		}
	}

	// Waiting for you: picks, then re-pairs.
	for i := range st.Requests {
		r := &st.Requests[i]
		if r.State != stPicking {
			continue
		}
		rc := st.receiver(r.Receiver)
		if rc == nil {
			continue
		}
		urgent = true
		asked := r.Alias
		if asked == "" {
			asked = r.Site
		}
		sec := contract.TabSection{ID: secPickPrefix + r.ID,
			Title:  tr(lang, "tab.pick_title", rc.Name, cut(asked, 64), r.Code),
			Footer: tr(lang, "tab.pick_footer", in(now, r.Deadline, lang))}
		for _, rec := range st.candidates(r) {
			row := contract.TabRow{ID: rec.ID, Title: rec.Alias, Subtitle: hosts(rec.Origins),
				Detail:  cut(rec.Hint, contract.TabMaxDetail),
				Actions: []contract.TabAction{{ID: actPick, Title: tr(lang, "act.use")}}}
			if st.needsName(rec) {
				row.Badge = &contract.TabBadge{Text: tr(lang, "tab.needs_name"), Tone: contract.ToneWarning}
			}
			sec.Rows = append(sec.Rows, row)
		}
		sec.Rows = append(sec.Rows, contract.TabRow{ID: rowNone, Title: tr(lang, "tab.none"),
			Actions: []contract.TabAction{{ID: actDecline, Title: tr(lang, "act.decline"), Style: contract.ActionDestructive}}})
		addSection(sec)
	}
	repairs := contract.TabSection{ID: secRepairs, Title: tr(lang, "tab.waiting")}
	for _, rc := range st.Receivers {
		if rc.Revoked == 0 && rc.Repair != nil && rc.Repair.State == repairPending {
			urgent = true
			pub, _ := confirm.DecodeKey(rc.Repair.Pub)
			repairs.Rows = append(repairs.Rows, contract.TabRow{ID: "repair:" + rc.ID,
				Title:    tr(lang, "tab.repair_title", rc.Name),
				Subtitle: tr(lang, "tab.repair_sub", confirm.Fingerprint(pub), rc.Repair.Code)})
		}
	}
	addSection(repairs)

	// Pairing.
	if p := st.Pairing; p != nil {
		urgent = true
		footer := tr(lang, "tab.pair_footer")
		if s.pairingPaused(now) > 0 {
			footer += " " + tr(lang, "tab.pair_paused")
		}
		addSection(contract.TabSection{ID: secPairing, Title: tr(lang, "tab.pairing"), Footer: footer,
			Rows: []contract.TabRow{{ID: rowCode, Title: p.Code[:5] + "-" + p.Code[5:],
				Subtitle: tr(lang, "tab.pair_sub", s.hub, in(now, p.Expires, lang)),
				Actions:  []contract.TabAction{{ID: actCancel, Title: tr(lang, "act.cancel")}}}}})
	}

	// Receivers and recent requests are drawn before the logins are cut to fit the row limit.
	receivers := contract.TabSection{ID: secReceivers, Title: tr(lang, "tab.receivers")}
	for _, rc := range st.Receivers {
		pub, _ := confirm.DecodeKey(rc.Identity)
		row := contract.TabRow{ID: rc.ID, Title: rc.Name}
		switch {
		case rc.Revoked == 0:
			seen := tr(lang, "tab.never_seen")
			if rc.Seen > 0 {
				seen = tr(lang, "tab.seen", ago(now, rc.Seen, lang))
			}
			row.Subtitle = tr(lang, "tab.receiver_sub", confirm.Fingerprint(pub), seen)
			switch {
			case !rc.Trusted:
				row.Badge = &contract.TabBadge{Text: tr(lang, "tab.untrusted"), Tone: contract.ToneWarning}
			case s.presence.online(rc.ID, now):
				row.Badge = &contract.TabBadge{Text: tr(lang, "tab.online"), Tone: contract.ToneSuccess}
			default:
				row.Badge = &contract.TabBadge{Text: tr(lang, "tab.offline"), Tone: contract.ToneNeutral}
			}
			row.Actions = []contract.TabAction{
				{ID: actForget, Title: tr(lang, "act.forget"), Confirm: tr(lang, "tab.forget_q", rc.Name)},
				{ID: actRevoke, Title: tr(lang, "act.revoke"), Style: contract.ActionDestructive,
					Confirm: tr(lang, "tab.revoke_q", rc.Name)}}
		case rc.Why == whyTripwire && t-rc.Revoked < int64(tripwireShown/time.Second):
			row.Subtitle = tr(lang, "tab.tripwire")
			row.Badge = &contract.TabBadge{Text: tr(lang, "tab.revoked"), Tone: contract.ToneDanger}
		default:
			continue
		}
		receivers.Rows = append(receivers.Rows, row)
	}
	requests := contract.TabSection{ID: secRequests, Title: tr(lang, "tab.recent")}
	recent := slices.Clone(st.Requests)
	slices.SortStableFunc(recent, func(a, b Request) int { return cmp.Compare(b.Created, a.Created) })
	for _, r := range recent[:min(len(recent), recentShown)] {
		name := r.Alias
		if rec := st.record(r.Record); rec != nil {
			name = rec.Alias
		} else if name == "" {
			name = r.Site
		}
		rcName := "?"
		if rc := st.receiver(r.Receiver); rc != nil {
			rcName = rc.Name
		}
		word := tr(lang, "status."+r.status())
		if r.State == statusDone && r.Detail == "left_origin" {
			word = tr(lang, "status.done_left")
		}
		if r.State == statusFailed && r.Fail != "" {
			word += " (" + r.Fail + ")"
		}
		requests.Rows = append(requests.Rows, contract.TabRow{ID: r.ID, Title: cut(name, 64) + " → " + rcName,
			Subtitle: word, Detail: ago(now, r.Created, lang)})
	}

	logins := contract.TabSection{ID: secLogins, Title: tr(lang, "tab.logins")}
	room := contract.TabMaxRows - rows - len(receivers.Rows) - len(requests.Rows)
	sorted := st.sortedRecords()
	for _, rec := range sorted[:min(len(sorted), max(0, room))] {
		edit := contract.TabAction{ID: actEdit, Title: tr(lang, "act.edit"), Form: formEdit}
		del := contract.TabAction{ID: actDelete, Title: tr(lang, "act.delete"), Style: contract.ActionDestructive,
			Confirm: tr(lang, "tab.delete_q")}
		row := contract.TabRow{ID: rec.ID, Title: rec.Alias, Subtitle: hosts(rec.Origins),
			Detail: cut(rec.Hint, contract.TabMaxDetail),
			Actions: []contract.TabAction{{ID: actUseNext, Title: tr(lang, "act.use_next")},
				{ID: actShow, Title: tr(lang, "act.show")}, edit, del}}
		switch {
		case st.needsName(rec):
			// It cannot be used until it is saved again with a short name: Edit first, nothing that would be refused.
			row.Subtitle = cut(tr(lang, "tab.needs_name_sub", hosts(rec.Origins)), contract.TabMaxSubtitle)
			row.Badge = &contract.TabBadge{Text: tr(lang, "tab.needs_name"), Tone: contract.ToneWarning}
			row.Actions = []contract.TabAction{edit, del}
		case rec.ID == st.Recent:
			row.Badge = &contract.TabBadge{Text: tr(lang, "tab.recent_badge"), Tone: contract.ToneAccent}
		}
		logins.Rows = append(logins.Rows, row)
	}
	if len(sorted) > len(logins.Rows) {
		logins.Footer = tr(lang, "tab.showing", len(logins.Rows), len(sorted))
	}
	addSection(logins)
	addSection(receivers)
	addSection(requests)
	if urgent {
		doc.RefreshAfter = 15
	}
	return doc
}

// hosts is the first origin's host, with "+N" for the others.
func hosts(origins []string) string {
	if len(origins) == 0 {
		return ""
	}
	h := origin.Host(origins[0])
	if len(origins) > 1 {
		h += fmt.Sprintf(" +%d", len(origins)-1)
	}
	return h
}

// TabAction runs an action of the screen (POST /hub/v1/tab/action) after checking that it is there for the person
// now.
func (s *Service) TabAction(ctx context.Context, c Caller, req contract.TabActionRequest) (contract.TabActionResult, error) {
	var res contract.TabActionResult
	lang := languageOf(ctx)
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		st.Lang = lang
		toast, err := s.action(st, req, now, lang)
		if err != nil {
			return err
		}
		res = contract.TabActionResult{Document: s.document(st, now, lang), Toast: toast}
		return nil
	})
	if err != nil {
		return contract.TabActionResult{}, localize(err, lang)
	}
	return res, nil
}

func (s *Service) action(st *State, q contract.TabActionRequest, now time.Time, lang string) (string, error) {
	t := now.Unix()
	switch {
	case q.Section == "" && q.Row == "":
		switch q.Action {
		case actPair:
			code := newPairingCode()
			st.Pairing = &Pairing{Code: code, Hash: hashHex(code), Expires: now.Add(pairingLife).Unix()}
			return tr(lang, "toast.pair_ready"), nil
		case actAdd:
			return "", refUpdateApp // a form action posted by a client that predates forms
		}
	case q.Section == secPairing && q.Row == rowCode && q.Action == actCancel && st.Pairing != nil:
		st.Pairing = nil
		return tr(lang, "toast.pair_cancel"), nil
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
			s.show(st, rec, now)
			return tr(lang, "toast.show"), nil
		case actEdit:
			return "", refUpdateApp
		case actDelete:
			s.deleteRecord(st, rec.ID, t)
			return tr(lang, "toast.deleted"), nil
		}
	case q.Section == secReceivers:
		rc := st.receiver(q.Row)
		if rc == nil || rc.Revoked != 0 {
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
	case strings.HasPrefix(q.Section, secPickPrefix):
		r := st.request(strings.TrimPrefix(q.Section, secPickPrefix))
		if r == nil || r.State != stPicking {
			break
		}
		switch {
		case q.Row == rowNone && q.Action == actDecline:
			s.end(st, r, statusDenied, "", t)
			return tr(lang, "toast.declined"), nil
		case q.Action == actPick:
			for _, rec := range st.candidates(r) {
				if rec.ID == q.Row {
					if st.needsName(rec) {
						return "", refNeedsName
					}
					r.Record, r.State, r.Round = rec.ID, stKeying, 2
					r.KeyNA, r.Deadline = t+int64(keyLife/time.Second), t+int64(probeTimeout/time.Second)
					st.dropOutbox(pickID(r.ID))
					return tr(lang, "toast.pick"), nil
				}
			}
		}
	}
	return "", refGone
}
