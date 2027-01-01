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
	formPick   = "pick" // the login of a request that waits for the person's choice (tab.go)
	fieldLogin = "login"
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
// two bundles of a person name the same alias. A domain that is already taken needs a typed alias (alias_needed).
func (st *State) pickAlias(typed string, origins []string, self string) (string, *Refusal) {
	a := strings.TrimSpace(typed)
	defaulted := a == ""
	if defaulted {
		a = origin.DefaultAlias(origins)
	}
	if a == aliasRecent || !reAlias.MatchString(a) {
		return "", refAliasInvalid
	}
	for _, r := range st.Records {
		if (r.Alias == a || strings.TrimSpace(r.Bound) == a) && r.ID != self {
			if defaulted {
				return "", refAliasNeeded
			}
			return "", refAliasTaken
		}
	}
	if st.reserved(a, self) {
		// An open sign-up binds it into the login the phone may be making now (PROTOCOL §4.3).
		if defaulted {
			return "", refAliasNeeded
		}
		return "", refAliasTaken
	}
	return a, nil
}

// sharesSite reports whether a record of the person other than self has an origin among origins: another login for
// the same site.
func (st *State) sharesSite(origins []string, self string) bool {
	for i := range st.Records {
		if r := &st.Records[i]; r.ID != self && slices.ContainsFunc(r.Origins, func(o string) bool { return slices.Contains(origins, o) }) {
			return true
		}
	}
	return false
}

// needsName reports whether a record must be saved again with an explicit alias before it is used: its bundle carries
// no alias (the person left it empty, or it was saved before aliases were bound), so its confirmations expect the site
// only, and another login exists for the same site, whose bundle a lying hub could hand over in its place. A sign-up's
// record counts only when its site text is rec's byte for byte: its bundle binds that text (the bare origin), and the
// phone compares expect's site the same way, so with any other text it can never pass rec's confirmations (SR-A L5:
// an unclear sign-up for an account the person has must not stop their working login).
func (st *State) needsName(rec *Record) bool {
	if rec.Bound != "" {
		return false
	}
	for i := range st.Records {
		o := &st.Records[i]
		if o.ID == rec.ID || o.Signup != nil && o.Site != rec.Site {
			continue
		}
		if slices.ContainsFunc(o.Origins, func(x string) bool { return slices.Contains(rec.Origins, x) }) {
			return true
		}
	}
	return false
}

// boundAlias is the alias text a submission binds into its bundle: the alias as the form sent it, which the app bound
// into the bundle with the other text fields (an empty one is left out of a bundle). Empty means no explicit alias:
// the record's alias is the site's domain and its confirmations expect the site only. A person's other login for
// the same site then needs the explicit alias, so the two bundles tell each other apart (needsName).
func boundAlias(req contract.FormRequest, st *State, origins []string, self string) (string, *Refusal) {
	typed := req.Values["alias"]
	switch {
	case len(typed) > maxSiteText || !clean(typed):
		return "", refAliasInvalid
	case strings.TrimSpace(typed) == "":
		if st.sharesSite(origins, self) {
			return "", refAliasNeeded
		}
		return "", nil
	}
	return typed, nil
}

// expect is what a confirmation of rec asks the phone to find bound in its bundle (PROTOCOL §7.2): the site text and,
// when the bundle carries one, the alias as the form sent them. Together they tell the person's records apart, so a
// bundle of another record (two logins of one site, of one form) fails with mismatch. A record without an explicit
// alias has the site only, and is used only while it is the person's one login for the site (needsName).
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
// Add opens from the header and from the logins' first row; pick from what waits (pickOf); pair from the connections' last row, and from the header
// for an app that still shows a document of v1.1 or older.
func (st *State) opener(form string, q contract.TabActionRequest) (*Record, *Refusal) {
	switch {
	case form == formAdd && q.Action == actAdd && (q.Section == "" && q.Row == "" ||
		q.Section == secLogins && q.Row == rowFirst):
		return nil, nil
	case form == formPair && pairOpener(q), form == formPick && st.pickOf(q) != nil:
		return nil, nil
	case form == formEdit && q.Section == secLogins && q.Action == formEdit:
		if rec := st.record(q.Row); rec != nil {
			return rec, nil
		}
	}
	return nil, refGone
}

// FormGet answers what a form needs now (GET /hub/v1/forms/{form}): nothing for add and pair; the logins for a pick
// (pickState); for an edit the record's
// site, alias and hint, and the stored bundle when the phone may prefill the login and the password from it
// (editPrefill). No key: they are sealed to the person's phone, which alone opens the bundle.
func (s *Service) FormGet(ctx context.Context, c Caller, form string, q contract.TabActionRequest) (contract.FormState, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return contract.FormState{}, err
	}
	lang := languageOr(ctx, &st)
	rec, ref := st.opener(form, q)
	if ref != nil {
		return contract.FormState{}, localize(ref, lang)
	}
	switch form {
	case formPair:
		return contract.FormState{}, nil
	case formPick:
		return st.pickState(st.pickOf(q), s.now(), lang), nil
	case formAdd:
		if len(st.Records) >= maxRecords {
			return contract.FormState{}, localize(refTooMany, lang)
		}
		return contract.FormState{}, nil
	}
	v, offer := st.editPrefill(rec)
	fs := contract.FormState{Values: v}
	if st.needsName(rec) {
		fs.Notice = tr(lang, "form.edit_notice_name")
	}
	if offer {
		// The bundle the module stores and names in every confirmation of the record: only the phone opens it.
		fs.Bundle = &contract.FormBundle{Form: rec.Form, Value: rec.Bundle}
	}
	return fs, nil
}

// editPrefill is what the edit form of rec shows, and whether its bundle goes with it (sealed prefill, family-hub
// docs/CONTRACT.md). The phone fills the login and the password from the bundle only when every text field of the
// form equals, byte for byte, the text the bundle carries bound in; so the values are exactly those texts: the site
// as it was sent, the alias as it was sent (Bound, empty for a default alias) and the hint. The bundle is offered
// only when that holds and nothing else stands in the way:
//   - not for a record that needs a name: two bundles of one site and no alias are the one swap the phone cannot see;
//   - not for a drifted record (a rename kept the bundle): the phone would refuse it after a wasted Face ID; such a
//     record shows its current alias, as before;
//   - not without a stored bundle.
func (st *State) editPrefill(rec *Record) (map[string]string, bool) {
	v := map[string]string{"site": rec.Site}
	offer := rec.Bundle != "" && rec.Form != ""
	switch {
	case st.needsName(rec):
		offer = false // the alias stays empty, to type
	case drifted(rec):
		v["alias"], offer = rec.Alias, false
	case rec.Bound != "":
		v["alias"] = rec.Bound
	}
	if rec.Hint != "" {
		v["hint"] = rec.Hint
	}
	return v, offer
}

// drifted reports whether a record's alias or hint may differ from the text its bundle carries bound in: a rename
// kept the bundle (Drift), or, for a record saved before Drift existed, its alias is not the one bound (or, with none
// bound, not the default). A hint renamed before Drift existed cannot be seen: it costs one refusal on the phone,
// and the next save mends it.
func drifted(rec *Record) bool {
	if rec.Drift {
		return true
	}
	if rec.Bound != "" {
		return rec.Alias != strings.TrimSpace(rec.Bound)
	}
	return rec.Alias != origin.DefaultAlias(rec.Origins)
}

// sameSite reports whether a site text an edit sent without a bundle names the stored site: the same text once both
// went through the app's normalization of a url field (trimmed, https:// in front of a text without a scheme). A
// record saved without a scheme (an older app) comes back with one, and must still be a rename.
func sameSite(sent, stored string) bool {
	return sent == stored || appURL(sent) == appURL(stored)
}

// appURL is the iPhone app's normalization of a url field (HubKit Autocomplete.normalized).
func appURL(s string) string {
	t := strings.TrimSpace(s)
	if t == "" || hasScheme(t) {
		return t
	}
	return "https://" + t
}

// hasScheme reports whether s starts with an RFC 3986 scheme and "://".
func hasScheme(s string) bool {
	i := strings.Index(s, "://")
	if i <= 0 || !asciiLetter(rune(s[0])) {
		return false
	}
	for _, r := range s[:i] {
		if !asciiLetter(r) && (r < '0' || r > '9') && r != '+' && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

func asciiLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// FormPost takes a submitted form (POST /hub/v1/forms/{form}). Records change only here, from the iPhone app (R5): the
// hub lets a form with fields sealed to the device be sent from the app only. The form pair binds a pairing (pairForm).
func (s *Service) FormPost(ctx context.Context, c Caller, form string, req contract.FormRequest) (contract.TabActionResult, error) {
	var res contract.TabActionResult
	lang := s.languageFor(ctx, c)
	if form == formPair {
		return s.pairForm(ctx, c, req, lang)
	}
	err := s.update(ctx, c.Acc, c.Sub, func(st *State, now time.Time) error {
		st.Lang, res = lang, contract.TabActionResult{} // an update may run this again
		q := contract.TabActionRequest{Section: req.Section, Row: req.Row, Action: req.Action}
		rec, ref := st.opener(form, q)
		if ref != nil {
			return ref
		}
		var err error
		switch form {
		case formAdd:
			res.Toast, err = st.add(req, now, lang)
		case formPick:
			res.Toast, err = s.pick(st, st.pickOf(q), req.Values[fieldLogin], now, lang, &res.Confirm)
		default:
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
	bound, ref := boundAlias(req, st, origins, "")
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

// edit renames a record, or, with a bundle, replaces it: the site, the login and the password the bundle carries. The
// form shows the site prefilled, so a submission without a bundle is a rename when its site is empty or the stored
// one (sameSite), and is refused when it names another site: a new site needs the login and the password sealed with
// it. A new bundle makes every receiver forget the record: its first use asks the person to pick it again. A record
// that needs a name (needsName) is only mended by a new bundle that carries one, so a rename alone is refused. A rename
// that changes the alias or the hint marks the record drifted (Drift); a new bundle clears it.
func (st *State) edit(rec *Record, req contract.FormRequest, now time.Time, lang string) (string, error) {
	site := req.Values["site"]
	replace := req.Bundle != ""
	switch {
	case replace:
	case site != "" && !sameSite(site, rec.Site):
		return "", refSiteNeedsLogin
	case st.needsName(rec) && strings.TrimSpace(req.Values["alias"]) != "":
		return "", refNameNeedsLogin
	case st.needsName(rec):
		return "", refAliasNeeded
	}
	origins, bound := rec.Origins, rec.Bound
	if replace {
		var ref *Refusal
		if origins, ref = checkSite(site); ref != nil {
			return "", ref
		}
		if ref := checkBundle(req.Bundle); ref != nil {
			return "", ref
		}
		if bound, ref = boundAlias(req, st, origins, rec.ID); ref != nil {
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
	if !replace && (alias != rec.Alias || hint != rec.Hint) {
		rec.Drift = true // the bundle keeps the old text bound in
	}
	rec.Alias, rec.Hint, rec.Updated = alias, hint, now.Unix()
	if replace {
		rec.Site, rec.Origins, rec.Form, rec.Bundle, rec.Bound = site, origins, formEdit, req.Bundle, bound
		rec.Drift, rec.Signup = false, nil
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
		// A sign-up whose receiver fills already ends as the receiver reports: the site may take the password.
		if r := &st.Requests[i]; r.open() && r.Record == id && (r.Kind != kindSignup || r.State != stFilling) {
			s.end(st, r, statusFailed, failRecordGone, t)
		}
	}
}
