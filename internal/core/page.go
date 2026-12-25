package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/origin"
)

// TabPage is a row's own page (GET /hub/v1/tab/page): a login's or a live receiver's. Anything else, or a row that is
// gone, is refused gone.
func (s *Service) TabPage(ctx context.Context, c Caller, section, row string) (contract.TabPage, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return contract.TabPage{}, err
	}
	lang := languageOr(ctx, &st)
	now := s.now()
	switch section {
	case secLogins:
		if rec := st.record(row); rec != nil {
			return st.loginPage(rec, now, lang), nil
		}
	case secReceivers:
		if rc := st.receiver(row); rc != nil && rc.Revoked == 0 && !rc.pairing() {
			return s.receiverPage(&st, rc, now, lang), nil
		}
	}
	return contract.TabPage{}, localize(refGone, lang)
}

// loginPage is a login's page: Show on iPhone first (drawn filled), Use next unless it is next already, Move to
// 1Password, Edit at the top, Delete at the bottom, and what the list has no room for. A login that needs a short name
// says so instead of offering what would be refused. A sign-up's login says who created it, and, while the site did
// not show that it took it, what to check.
func (st *State) loginPage(rec *Record, now time.Time, lang string) contract.TabPage {
	p := contract.TabPage{Version: contract.TabDocumentVersion, Title: rec.Alias, Lead: monogram(rec),
		Edit: &contract.TabAction{ID: actEdit, Title: tr(lang, "act.edit"), Form: formEdit}}
	if len(rec.Origins) > 0 {
		p.Subtitle = origin.Host(rec.Origins[0])
	}
	p.Badge = st.loginBadge(rec, now, lang)
	if st.needsName(rec) {
		p.Blocks = append(p.Blocks, contract.TabBlock{Type: contract.BlockText, Text: tr(lang, "page.needs_name")})
	} else {
		p.Actions = append(p.Actions, contract.TabAction{ID: actShow, Title: tr(lang, "act.show"), Icon: iconShow})
		if rec.ID != st.Recent {
			p.Actions = append(p.Actions, contract.TabAction{ID: actUseNext, Title: tr(lang, "act.use_next"),
				Icon: iconUseNext})
		}
	}
	if rec.Signup != nil && rec.Signup.State == signupUnclear {
		p.Blocks = append(p.Blocks, contract.TabBlock{Type: contract.BlockText,
			Text: tr(lang, "page.signup_unclear", origin.Host(rec.Site))})
	}
	p.Actions = append(p.Actions, contract.TabAction{ID: actExport, Title: tr(lang, "act.export"), Icon: iconExport,
		Export: exportLogin})
	p.Actions = append(p.Actions, contract.TabAction{ID: actDelete, Title: tr(lang, "act.delete_login"), Icon: iconDelete,
		Style: contract.ActionDestructive, Confirm: tr(lang, "tab.delete_q")})

	last := tr(lang, "page.not_used")
	if r := st.lastDone(func(r *Request) bool { return r.Record == rec.ID }); r != nil {
		last = joinDot(ago(now, r.done(), lang), r.asker(lang))
	} else if rec.Used > 0 {
		last = ago(now, rec.Used, lang) // the request itself is gone after a day
	}
	facts := []contract.TabFact{{Label: tr(lang, "page.last_login"), Value: last}}
	if rec.ID == st.Recent {
		facts = append(facts, contract.TabFact{Label: tr(lang, "page.next"), Value: tr(lang, "page.yes")})
	}
	if len(rec.Origins) > 1 {
		h := make([]string, len(rec.Origins))
		for i, o := range rec.Origins {
			h[i] = origin.Host(o)
		}
		facts = append(facts, contract.TabFact{Label: tr(lang, "page.sites"),
			Value: cut(strings.Join(h, ", "), contract.TabMaxFactValue)})
	}
	if rec.Hint != "" {
		facts = append(facts, contract.TabFact{Label: tr(lang, "page.hint"), Value: rec.Hint})
	}
	if su := rec.Signup; su != nil {
		through := su.Name
		if rc := st.receiver(su.Receiver); rc != nil {
			through = st.receiverLabel(lang, rc, st.name)
		}
		facts = append(facts, contract.TabFact{Label: tr(lang, "fact.created"), Value: cut(tr(lang,
			"fact.created_value", clientName(su.Client, lang), through, date(now, su.At, lang)), contract.TabMaxFactValue)})
	}
	p.Blocks = append(p.Blocks, contract.TabBlock{Type: contract.BlockFacts, Facts: facts})
	return p
}

// receiverPage is a live receiver's page: its state, when it was connected, what it works through and its last
// login; Forget login choices, and Disconnect at the bottom. No key fingerprint: the confirmations carry it.
func (s *Service) receiverPage(st *State, rc *Receiver, now time.Time, lang string) contract.TabPage {
	label := st.receiverLabel(lang, rc, st.name)
	p := contract.TabPage{Version: contract.TabDocumentVersion, Title: label,
		Lead: &contract.TabLead{Symbol: receiverIcon(rc)}}
	p.Subtitle, p.Badge = s.receiverState(rc, now, lang)
	facts := []contract.TabFact{{Label: tr(lang, "page.connected"), Value: date(now, rc.Created, lang)}}
	if b := backendNames(rc.Backends); b != "" {
		facts = append(facts, contract.TabFact{Label: tr(lang, "page.works_through"), Value: b})
	}
	if r := st.lastDone(func(r *Request) bool { return r.Receiver == rc.ID }); r != nil {
		what := r.asked()
		if rec := st.record(r.Record); rec != nil {
			what = rec.Alias
		}
		facts = append(facts, contract.TabFact{Label: tr(lang, "page.last_login"),
			Value: cut(joinDot(ago(now, r.done(), lang), what), contract.TabMaxFactValue)})
	}
	p.Blocks = []contract.TabBlock{{Type: contract.BlockFacts, Facts: facts}}
	p.Actions = []contract.TabAction{
		{ID: actForget, Title: tr(lang, "act.forget"), Icon: iconForget, Confirm: tr(lang, "tab.forget_q", label)},
		{ID: actRevoke, Title: tr(lang, "act.revoke"), Icon: iconRevoke, Style: contract.ActionDestructive,
			Confirm: tr(lang, "tab.revoke_q", label)}}
	return p
}

// lastDone is the newest request that logged in and matches.
func (st *State) lastDone(match func(*Request) bool) *Request {
	var last *Request
	for i := range st.Requests {
		if r := &st.Requests[i]; r.State == statusDone && match(r) && (last == nil || r.done() > last.done()) {
			last = r
		}
	}
	return last
}

// done is when a request ended, or when it was made for one that has no end time.
func (r *Request) done() int64 {
	if r.Ended > 0 {
		return r.Ended
	}
	return r.Created
}

// date is the day of t: "12 Dec", with the year when it is not this year's. The module does not know the person's
// time zone, so the day is UTC's.
func date(now time.Time, t int64, lang string) string {
	d := time.Unix(t, 0).UTC()
	s := tr(lang, fmt.Sprintf("date.m%d", int(d.Month())), d.Day())
	if d.Year() != now.UTC().Year() {
		s = tr(lang, "date.year", s, d.Year())
	}
	return s
}
