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
	return *s.document(&st, s.now()), nil
}

func (s *Service) document(st *State, now time.Time) *contract.TabDocument {
	t := now.Unix()
	doc := &contract.TabDocument{Version: contract.TabDocumentVersion, Title: tabTitle, RefreshAfter: 300,
		Sections: []contract.TabSection{},
		Actions:  []contract.TabAction{{ID: actAdd, Title: "Add", Form: formAdd}, {ID: actPair, Title: "Pair"}},
		Empty:    &contract.TabEmpty{Title: tabEmptyTitle, Text: tabEmptyText}}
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
			Title:  fmt.Sprintf("%s asks for “%s” · code %s", rc.Name, cut(asked, 64), r.Code),
			Footer: fmt.Sprintf("Expires %s. Use opens the approval on your phone.", in(now, r.Deadline))}
		for _, rec := range st.candidates(r) {
			sec.Rows = append(sec.Rows, contract.TabRow{ID: rec.ID, Title: rec.Alias, Subtitle: hosts(rec.Origins),
				Detail:  cut(rec.Hint, contract.TabMaxDetail),
				Actions: []contract.TabAction{{ID: actPick, Title: "Use"}}})
		}
		sec.Rows = append(sec.Rows, contract.TabRow{ID: rowNone, Title: tabNoneOfThese,
			Actions: []contract.TabAction{{ID: actDecline, Title: "Decline", Style: contract.ActionDestructive}}})
		addSection(sec)
	}
	repairs := contract.TabSection{ID: secRepairs, Title: tabWaiting}
	for _, rc := range st.Receivers {
		if rc.Revoked == 0 && rc.Repair != nil && rc.Repair.State == repairPending {
			urgent = true
			pub, _ := confirm.DecodeKey(rc.Repair.Pub)
			repairs.Rows = append(repairs.Rows, contract.TabRow{ID: "repair:" + rc.ID,
				Title:    fmt.Sprintf("Receiver “%s” restarted", rc.Name),
				Subtitle: fmt.Sprintf("New key %s. Approve on your phone (code %s).", confirm.Fingerprint(pub), rc.Repair.Code)})
		}
	}
	addSection(repairs)

	// Pairing.
	if p := st.Pairing; p != nil {
		urgent = true
		footer := tabPairFooter
		if s.pairingPaused(now) > 0 {
			footer += " " + tabPairPaused
		}
		addSection(contract.TabSection{ID: secPairing, Title: tabPairing, Footer: footer,
			Rows: []contract.TabRow{{ID: rowCode, Title: p.Code[:5] + "-" + p.Code[5:],
				Subtitle: fmt.Sprintf("Hub: %s · valid %s", s.hub, in(now, p.Expires)),
				Actions:  []contract.TabAction{{ID: actCancel, Title: "Cancel"}}}}})
	}

	// Receivers and recent requests are drawn before the logins are cut to fit the row limit.
	receivers := contract.TabSection{ID: secReceivers, Title: tabReceivers}
	for _, rc := range st.Receivers {
		pub, _ := confirm.DecodeKey(rc.Identity)
		row := contract.TabRow{ID: rc.ID, Title: rc.Name}
		switch {
		case rc.Revoked == 0:
			seen := "never seen"
			if rc.Seen > 0 {
				seen = "seen " + ago(now, rc.Seen)
			}
			row.Subtitle = fmt.Sprintf("Key %s · %s", confirm.Fingerprint(pub), seen)
			switch {
			case !rc.Trusted:
				row.Badge = &contract.TabBadge{Text: "not trusted yet", Tone: contract.ToneWarning}
			case s.presence.online(rc.ID, now):
				row.Badge = &contract.TabBadge{Text: "online", Tone: contract.ToneSuccess}
			default:
				row.Badge = &contract.TabBadge{Text: "offline", Tone: contract.ToneNeutral}
			}
			row.Actions = []contract.TabAction{
				{ID: actForget, Title: "Forget logins", Confirm: fmt.Sprintf(tabForgetQuestion, rc.Name)},
				{ID: actRevoke, Title: "Revoke", Style: contract.ActionDestructive,
					Confirm: fmt.Sprintf(tabRevokeQuestion, rc.Name)}}
		case rc.Why == whyTripwire && t-rc.Revoked < int64(tripwireShown/time.Second):
			row.Subtitle = tabTripwire
			row.Badge = &contract.TabBadge{Text: "revoked", Tone: contract.ToneDanger}
		default:
			continue
		}
		receivers.Rows = append(receivers.Rows, row)
	}
	requests := contract.TabSection{ID: secRequests, Title: tabRecent}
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
		word := statusWord[r.status()]
		if r.State == statusFailed && r.Fail != "" {
			word += " (" + r.Fail + ")"
		}
		requests.Rows = append(requests.Rows, contract.TabRow{ID: r.ID, Title: cut(name, 64) + " → " + rcName,
			Subtitle: word, Detail: ago(now, r.Created)})
	}

	logins := contract.TabSection{ID: secLogins, Title: tabLogins}
	room := contract.TabMaxRows - rows - len(receivers.Rows) - len(requests.Rows)
	sorted := st.sortedRecords()
	for _, rec := range sorted[:min(len(sorted), max(0, room))] {
		row := contract.TabRow{ID: rec.ID, Title: rec.Alias, Subtitle: hosts(rec.Origins),
			Detail: cut(rec.Hint, contract.TabMaxDetail),
			Actions: []contract.TabAction{{ID: actUseNext, Title: "Use next"}, {ID: actShow, Title: "Show"},
				{ID: actEdit, Title: "Edit", Form: formEdit},
				{ID: actDelete, Title: "Delete", Style: contract.ActionDestructive, Confirm: tabDeleteQuestion}}}
		if rec.ID == st.Recent {
			row.Badge = &contract.TabBadge{Text: "Recent", Tone: contract.ToneAccent}
		}
		logins.Rows = append(logins.Rows, row)
	}
	if len(sorted) > len(logins.Rows) {
		logins.Footer = fmt.Sprintf("Showing %d of %d logins.", len(logins.Rows), len(sorted))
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
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		toast, err := s.action(st, req, now)
		if err != nil {
			return err
		}
		res = contract.TabActionResult{Document: s.document(st, now), Toast: toast}
		return nil
	})
	if err != nil {
		return contract.TabActionResult{}, err
	}
	return res, nil
}

func (s *Service) action(st *State, q contract.TabActionRequest, now time.Time) (string, error) {
	t := now.Unix()
	switch {
	case q.Section == "" && q.Row == "":
		switch q.Action {
		case actPair:
			code := newPairingCode()
			st.Pairing = &Pairing{Code: code, Hash: hashHex(code), Expires: now.Add(pairingLife).Unix()}
			return "Pairing code ready", nil
		case actAdd:
			return "", refUpdateApp // a form action posted by a client that predates forms
		}
	case q.Section == secPairing && q.Row == rowCode && q.Action == actCancel && st.Pairing != nil:
		st.Pairing = nil
		return "Pairing cancelled", nil
	case q.Section == secLogins:
		rec := st.record(q.Row)
		if rec == nil {
			break
		}
		switch q.Action {
		case actUseNext:
			st.Recent = rec.ID
			return fmt.Sprintf("%s is used next", rec.Alias), nil
		case actShow:
			if len(st.Shows) >= maxShows {
				return "", &Refusal{429, "rate_limited", "Too many requests to show a login. Try again in a few minutes.", ""}
			}
			st.Shows = append(st.Shows, t)
			s.show(st, rec, now)
			return "Approve on your phone to see it", nil
		case actEdit:
			return "", refUpdateApp
		case actDelete:
			s.deleteRecord(st, rec.ID, t)
			return "Login deleted", nil
		}
	case q.Section == secReceivers:
		rc := st.receiver(q.Row)
		if rc == nil || rc.Revoked != 0 {
			break
		}
		switch q.Action {
		case actForget:
			rc.Known = nil
			return "Forgotten", nil
		case actRevoke:
			s.revoke(st, rc, whyPerson, t)
			return "Revoked", nil
		}
	case strings.HasPrefix(q.Section, secPickPrefix):
		r := st.request(strings.TrimPrefix(q.Section, secPickPrefix))
		if r == nil || r.State != stPicking {
			break
		}
		switch {
		case q.Row == rowNone && q.Action == actDecline:
			s.end(st, r, statusDenied, "", t)
			return "Declined", nil
		case q.Action == actPick:
			for _, rec := range st.candidates(r) {
				if rec.ID == q.Row {
					r.Record, r.State, r.Round = rec.ID, stKeying, 2
					r.KeyNA, r.Deadline = t+int64(keyLife/time.Second), t+int64(probeTimeout/time.Second)
					st.dropOutbox(pickID(r.ID))
					return "Approve on your phone", nil
				}
			}
		}
	}
	return "", refGone
}
