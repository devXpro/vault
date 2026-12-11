package core

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/origin"
)

// Forms and limits of records (PROTOCOL §4).
const (
	formAdd    = "add"
	formEdit   = "edit"
	maxRecords = 500
	maxHint    = 40
	// maxSiteText: the site text travels as the confirmation's expected value, at most 512 bytes of clean text.
	maxSiteText = contract.ConfirmMaxExpectValue
)

// clean reports whether s is valid UTF-8 without control, format (but the zero-width joiners) or line separator
// characters: the rule of every text a confirmation carries (the hub refuses, never cleans them).
func clean(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return r == ' ' || r == ' ' || unicode.Is(unicode.Cc, r) ||
			unicode.Is(unicode.Cf, r) && r != '‌' && r != '‍'
	}) < 0
}

// checkSite checks a site text as the form sent it and returns its origins.
func checkSite(site string) ([]string, *Refusal) {
	if site == "" {
		return nil, refSiteRequired
	}
	if len(site) > maxSiteText || !clean(site) {
		return nil, refSiteInvalid
	}
	if parts := strings.FieldsFunc(site, func(r rune) bool { return r == ',' || r == ' ' }); len(parts) > origin.MaxParts {
		return nil, refTooManySites
	}
	o, err := origin.Parse(site)
	if err != nil {
		return nil, refSiteInvalid
	}
	return o, nil
}

func checkHint(h string) *Refusal {
	if utf8.RuneCountInString(h) > maxHint || !clean(h) {
		return refHintInvalid
	}
	return nil
}

// pickAlias is the alias a record gets: the one typed, else the registrable domain of its first origin; unique among
// the person's other records, both their aliases and the aliases their bundles carry bound in (Record.Bound), so no
// two bundles of a person name the same alias.
func (st *State) pickAlias(typed string, origins []string, self string) (string, *Refusal) {
	a := strings.TrimSpace(typed)
	if a == "" {
		a = origin.DefaultAlias(origins)
	}
	if a == aliasRecent || !reAlias.MatchString(a) {
		return "", refAliasInvalid
	}
	for _, r := range st.Records {
		if (r.Alias == a || strings.TrimSpace(r.Bound) == a) && r.ID != self {
			return "", refAliasTaken
		}
	}
	return a, nil
}

// boundAlias is the alias text a submission with a new bundle binds into it: the alias as the form sent it, which the
// app bound into the bundle with the other text fields (an empty one is left out of a bundle). A new bundle needs one:
// the confirmations expect it, so the phone refuses another of the person's bundles in its place.
func boundAlias(req contract.FormRequest) (string, *Refusal) {
	typed := req.Values["alias"]
	switch {
	case strings.TrimSpace(typed) == "":
		return "", refAliasNeeded
	case len(typed) > maxSiteText || !clean(typed):
		return "", refAliasInvalid
	}
	return typed, nil
}

// expect is what a confirmation of rec asks the phone to find bound in its bundle (PROTOCOL §7.2): the site text and
// the alias as the form sent them. Together they tell the person's records apart, so a bundle of another record (two
// logins of one site, of one form) fails with mismatch. A record saved before aliases were bound has only the site.
func (rec *Record) expect() map[string]string {
	m := map[string]string{"site": rec.Site}
	if rec.Bound != "" {
		m["alias"] = rec.Bound
	}
	return m
}

func checkBundle(b string) *Refusal {
	if b == "" || !confirm.ValidBundle(b) {
		return refPassRequired
	}
	return nil
}

// opener checks that the action which opened a form is one that opens it now, and returns the record an edit is of.
func (st *State) opener(form string, q contract.TabActionRequest) (*Record, *Refusal) {
	switch {
	case form == formAdd && q.Section == "" && q.Row == "" && q.Action == formAdd:
		return nil, nil
	case form == formEdit && q.Section == secLogins && q.Action == formEdit:
		if rec := st.record(q.Row); rec != nil {
			return rec, nil
		}
	}
	return nil, refGone
}

// FormGet answers what a form needs now (GET /hub/v1/forms/{form}): nothing for add, the record's alias and hint for
// an edit. No key: the login and the password are sealed to the person's phone.
func (s *Service) FormGet(ctx context.Context, c Caller, form string, q contract.TabActionRequest) (contract.FormState, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return contract.FormState{}, err
	}
	lang := languageOf(ctx)
	rec, ref := st.opener(form, q)
	if ref != nil {
		return contract.FormState{}, localize(ref, lang)
	}
	if form == formAdd {
		if len(st.Records) >= maxRecords {
			return contract.FormState{}, localize(refTooMany, lang)
		}
		return contract.FormState{}, nil
	}
	v := map[string]string{"alias": rec.Alias}
	if rec.Hint != "" {
		v["hint"] = rec.Hint
	}
	return contract.FormState{Values: v,
		Notice: tr(lang, "form.edit_notice")}, nil
}

// FormPost takes a submitted form (POST /hub/v1/forms/{form}). Records change only here, from the iPhone app (R5): the
// hub lets a form with fields sealed to the device be sent from the app only.
func (s *Service) FormPost(ctx context.Context, c Caller, form string, req contract.FormRequest) (contract.TabActionResult, error) {
	var res contract.TabActionResult
	lang := languageOf(ctx)
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		st.Lang = lang
		rec, ref := st.opener(form, contract.TabActionRequest{Section: req.Section, Row: req.Row, Action: req.Action})
		if ref != nil {
			return ref
		}
		var err error
		if form == formAdd {
			res.Toast, err = st.add(req, now, lang)
		} else {
			res.Toast, err = st.edit(rec, req, now, lang)
		}
		if err != nil {
			return err
		}
		res.Document = s.document(st, now, lang)
		return nil
	})
	if err != nil {
		return contract.TabActionResult{}, localize(err, lang)
	}
	return res, nil
}

func (st *State) add(req contract.FormRequest, now time.Time, lang string) (string, error) {
	if len(st.Records) >= maxRecords {
		return "", refTooMany
	}
	site := req.Values["site"]
	origins, ref := checkSite(site)
	if ref != nil {
		return "", ref
	}
	if ref := checkBundle(req.Bundle); ref != nil {
		return "", ref
	}
	bound, ref := boundAlias(req)
	if ref != nil {
		return "", ref
	}
	alias, ref := st.pickAlias(bound, origins, "")
	if ref != nil {
		return "", ref
	}
	hint := req.Values["hint"]
	if ref := checkHint(hint); ref != nil {
		return "", ref
	}
	t := now.Unix()
	rec := Record{ID: newID("rec_"), Alias: alias, Site: site, Origins: origins, Hint: hint, Form: formAdd,
		Bundle: req.Bundle, Bound: bound, Device: confirm.BundleKID(req.Bundle), Created: t, Updated: t}
	st.Records = append(st.Records, rec)
	st.Recent = rec.ID
	return tr(lang, "toast.added"), nil
}

// edit renames a record, or, with a new site and new login and password, replaces its bundle too. A new bundle makes
// every receiver forget the record: its first use asks the person to pick it again.
func (st *State) edit(rec *Record, req contract.FormRequest, now time.Time, lang string) (string, error) {
	site := req.Values["site"]
	replace := site != "" || req.Bundle != ""
	origins, bound := rec.Origins, rec.Bound
	if replace {
		var ref *Refusal
		if origins, ref = checkSite(site); ref != nil {
			return "", ref
		}
		if ref := checkBundle(req.Bundle); ref != nil {
			return "", ref
		}
		if bound, ref = boundAlias(req); ref != nil {
			return "", ref
		}
	}
	alias := rec.Alias
	if typed, ok := req.Values["alias"]; ok || replace {
		if !ok {
			typed = rec.Alias
		}
		var ref *Refusal
		if alias, ref = st.pickAlias(typed, origins, rec.ID); ref != nil {
			return "", ref
		}
	}
	hint, ok := req.Values["hint"]
	if !ok {
		hint = rec.Hint
	}
	if ref := checkHint(hint); ref != nil {
		return "", ref
	}
	rec.Alias, rec.Hint, rec.Updated = alias, hint, now.Unix()
	if replace {
		rec.Site, rec.Origins, rec.Form, rec.Bundle, rec.Bound = site, origins, formEdit, req.Bundle, bound
		rec.Device = confirm.BundleKID(req.Bundle)
		for i := range st.Receivers {
			st.Receivers[i].Known = slices.DeleteFunc(st.Receivers[i].Known, func(id string) bool { return id == rec.ID })
		}
	}
	return tr(lang, "toast.saved"), nil
}

// deleteRecord removes a record, makes every receiver forget it, clears recent when it named it, and fails the open
// requests that use it.
func (s *Service) deleteRecord(st *State, id string, t int64) {
	st.Records = slices.DeleteFunc(st.Records, func(r Record) bool { return r.ID == id })
	for i := range st.Receivers {
		st.Receivers[i].Known = slices.DeleteFunc(st.Receivers[i].Known, func(x string) bool { return x == id })
	}
	if st.Recent == id {
		st.Recent = ""
	}
	for i := range st.Requests {
		if r := &st.Requests[i]; r.open() && r.Record == id {
			s.end(st, r, statusFailed, failRecordGone, t)
		}
	}
}
