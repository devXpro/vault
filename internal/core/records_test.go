package core

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

func TestAddRecord(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	res := e.addRecord(a, "https://www.example.co.uk/login https://login.example.co.uk", "example.co.uk", "u", "p")
	if res.Document == nil || res.Toast == "" {
		t.Fatal("no document after add")
	}
	rec := e.state(a).Records[0]
	if rec.Alias != "example.co.uk" || rec.Bound != "example.co.uk" ||
		!slices.Equal(rec.Origins, []string{"https://www.example.co.uk", "https://login.example.co.uk"}) ||
		rec.Site != "https://www.example.co.uk/login https://login.example.co.uk" || rec.Form != formAdd ||
		rec.Device != confirm.KID(e.phone.agree.PublicKey().Bytes()) {
		t.Fatalf("record %+v", rec)
	}
	if e.state(a).Recent != rec.ID {
		t.Fatal("a new record is not recent")
	}
	for name, c := range map[string]struct {
		site, alias, code, field string
	}{
		"domain taken":   {"https://shop.example.co.uk", "", "alias_needed", "alias"},
		"blank, taken":   {"https://shop.example.co.uk", "  ", "alias_needed", "alias"},
		"same site":      {"https://www.example.co.uk", "", "alias_needed", "alias"},
		"alias newline":  {"https://shop.example.co.uk", "shop\n", "alias_invalid", "alias"},
		"taken typed":    {"https://other.example", "example.co.uk", "alias_taken", "alias"},
		"recent":         {"https://other.example", "recent", "alias_invalid", "alias"},
		"upper case":     {"https://other.example", "Other", "alias_invalid", "alias"},
		"http":           {"http://other.example", "", "site_invalid", "site"},
		"empty site":     {"", "", "required", "site"},
		"six sites":      {"a.example b.example c.example d.example e.example f.example", "", "too_many_sites", "site"},
		"newline":        {"https://a.example\nhttps://b.example", "", "site_invalid", "site"},
		"zero width":     {"https://a.example\u200b", "", "site_invalid", "site"},
		"long site":      {"https://a.example/" + strings.Repeat("x", 600), "", "site_invalid", "site"},
		"ipv6 bad alias": {"http://[::1]:8080", "[::1]", "alias_invalid", "alias"},
	} {
		_, err := e.submitAdd(a, c.site, c.alias, "u", "p")
		var r *Refusal
		if refusalCode(err) != c.code || !asRefusal(err, &r) || r.Field != c.field {
			t.Errorf("%s: %v", name, err)
		}
	}
	// No bundle: the password is required.
	if _, err := e.svc.FormPost(e.ctx, a, formAdd, contract.FormRequest{Values: map[string]string{"site": "https://x.example"},
		Action: formAdd}); refusalCode(err) != "required" {
		t.Fatalf("no bundle: %v", err)
	}
	// A hint on two lines or too long.
	values := map[string]string{"site": "https://h.example", "alias": "h", "hint": strings.Repeat("h", 41)}
	if _, err := e.svc.FormPost(e.ctx, a, formAdd, contract.FormRequest{Values: values, Action: formAdd,
		Bundle: e.phone.bundle(a, formAdd, values, "u", "p")}); refusalCode(err) != "hint_invalid" {
		t.Fatalf("a long hint: %v", err)
	}
	// Opened by anything but the document's Add: gone.
	if _, err := e.svc.FormPost(e.ctx, a, formAdd, contract.FormRequest{Values: map[string]string{}, Section: secLogins,
		Row: rec.ID, Action: formAdd}); refusalCode(err) != "gone" {
		t.Fatalf("a wrong opener: %v", err)
	}
	if _, err := e.svc.FormGet(e.ctx, a, "other", contract.TabActionRequest{Action: "other"}); refusalCode(err) != "gone" {
		t.Fatal("an unknown form opened")
	}
	if st, err := e.svc.FormGet(e.ctx, a, formAdd, contract.TabActionRequest{Action: formAdd}); err != nil || st.Key != nil {
		t.Fatalf("form add: %+v %v", st, err)
	}
}

func asRefusal(err error, r **Refusal) bool {
	return errors.As(err, r)
}

func TestTooManyRecords(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		for i := range maxRecords {
			st.Records = append(st.Records, Record{ID: newID("rec_"), Alias: fmt.Sprintf("r%03d", i), Origins: []string{"https://x.example"}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.submitAdd(a, "https://y.example", "", "u", "p"); refusalCode(err) != "too_many_records" {
		t.Fatalf("record 501: %v", err)
	}
	if _, err := e.svc.FormGet(e.ctx, a, formAdd, contract.TabActionRequest{Action: formAdd}); refusalCode(err) != "too_many_records" {
		t.Fatal("the add form opens at the limit")
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contract.ParseTabDocument(mustBytes(doc)); err != nil {
		t.Fatalf("the screen with 500 logins breaks the tab rules: %v", err)
	}
}

func mustBytes(v any) []byte { return []byte(mustJSON(v)) }

func TestEditRecord(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	rec := e.state(a).Records[0]
	open := contract.TabActionRequest{Section: secLogins, Row: rec.ID, Action: actEdit}
	st, err := e.svc.FormGet(e.ctx, a, formEdit, open)
	if err != nil || st.Values["alias"] != "example.com" || st.Key != nil {
		t.Fatalf("edit form: %+v %v", st, err)
	}
	post := func(values map[string]string, bundle string) error {
		_, err := e.svc.FormPost(e.ctx, a, formEdit, contract.FormRequest{Values: values, Section: secLogins,
			Row: rec.ID, Action: actEdit, Bundle: bundle})
		return err
	}
	// Rename only: the bundle stays, the receiver still knows it.
	if err := post(map[string]string{"alias": "mail", "hint": "work", "site": ""}, ""); err != nil {
		t.Fatal(err)
	}
	got := e.state(a).Records[0]
	if got.Alias != "mail" || got.Hint != "work" || got.Bundle != rec.Bundle || !slices.Contains(e.state(a).receiver(mac.rcv).Known, rec.ID) {
		t.Fatalf("rename %+v", got)
	}
	// Another site without login and password is refused on the login; login and password without the site on the site.
	if err := post(map[string]string{"site": "https://new.example"}, ""); refusalCode(err) != "site_needs_login" {
		t.Fatalf("site alone: %v", err)
	}
	values := map[string]string{"site": "", "alias": "mail"}
	if err := post(values, e.phone.bundle(a, formEdit, values, "u2", "p2")); refusalCode(err) != "required" {
		t.Fatalf("login and password alone: %v", err)
	}
	// All three: a new bundle; the receiver forgets the record.
	values = map[string]string{"site": "https://mail.example", "alias": "mail"}
	if err := post(values, e.phone.bundle(a, formEdit, values, "u2", "p2")); err != nil {
		t.Fatal(err)
	}
	got = e.state(a).Records[0]
	if got.Site != "https://mail.example" || got.Form != formEdit || got.Bundle == rec.Bundle ||
		slices.Contains(e.state(a).receiver(mac.rcv).Known, rec.ID) {
		t.Fatalf("replace %+v", got)
	}
	// The confirmation names the edit form, so the phone opens the bundle under it.
	// The receiver forgot the record, yet the alias names it, so the login goes straight to the confirmation (D8).
	mac.poll()
	id, _ := e.login(a, LoginIn{Alias: "mail", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	mac.answer(mac.poll())
	it := e.item(confirmID(id))
	if it.Bundle.Form != formEdit {
		t.Fatal("the confirmation names another form")
	}
	e.phone.approve(it, e.clock.now()) // opens and checks expect
	if err := post(map[string]string{}, ""); err != nil {
		t.Fatal("an empty edit failed")
	}
	if _, err := e.svc.FormGet(e.ctx, a, formEdit, contract.TabActionRequest{Section: secLogins, Row: "rec_none", Action: actEdit}); refusalCode(err) != "gone" {
		t.Fatal("an edit of a missing record opened")
	}
}

// Every confirmation expects the alias the record's bundle carries bound in, with the site (FX-M1's open point): two
// authentic bundles of one person, form and site can no longer stand in for each other, because the phone finds
// another alias bound in the other one and fails with mismatch. A rename keeps the bundle and the alias it carries.
func TestAliasIsExpected(t *testing.T) {
	e, mac, _ := setup(t) // "example.com" on https://example.com, known to mac
	a := e.alice
	work := e.state(a).Records[0]
	e.addRecord(a, "https://example.com", "home", "u2", "p2") // a second login of the same site, through the same form
	home := e.state(a).Records[1]
	if work.Bound != "example.com" || home.Bound != "home" || work.Form != home.Form {
		t.Fatalf("bound aliases %q %q", work.Bound, home.Bound)
	}
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	it := confirmed(e, mac, id)
	if it.Bundle == nil || len(it.Bundle.Expect) != 2 || it.Bundle.Expect["site"] != "https://example.com" ||
		it.Bundle.Expect["alias"] != "example.com" {
		t.Fatalf("expect %+v", it.Bundle)
	}
	e.phone.approve(it, e.clock.now()) // its own bundle passes
	// The other login's bundle in its place (a lying hub handed it over when the record was saved): the phone refuses.
	b, err := confirm.OpenBundle(e.phone.agree, confirm.PublicKey(e.phone.bkey), home.Bundle, hub, wire.Module, a.Acc,
		a.Sub, it.Bundle.Form)
	if err != nil {
		t.Fatal(err)
	}
	if confirm.CheckExpect(b, it.Bundle.Expect) {
		t.Fatal("the phone would take another record's bundle")
	}
	if !confirm.CheckExpect(b, map[string]string{"site": work.Site}) {
		t.Fatal("the site alone should not tell the two apart: the test lost its point")
	}

	// A rename keeps the bundle, so the confirmations still expect the alias it carries, and that alias stays taken.
	edit := func(values map[string]string, bundle string) error {
		_, err := e.svc.FormPost(e.ctx, a, formEdit, contract.FormRequest{Values: values, Section: secLogins,
			Row: work.ID, Action: actEdit, Bundle: bundle})
		return err
	}
	if err := edit(map[string]string{"alias": "job"}, ""); err != nil {
		t.Fatal(err)
	}
	if got := e.state(a).Records[0]; got.Alias != "job" || got.Bound != "example.com" {
		t.Fatalf("rename %+v", got)
	}
	if _, err := e.submitAdd(a, "https://other.example", "example.com", "u", "p"); refusalCode(err) != "alias_taken" {
		t.Fatalf("an alias another bundle carries: %v", err)
	}
	if _, err := e.svc.Reveal(e.ctx, a, "job"); err != nil {
		t.Fatal(err)
	}
	var show *contract.OutboxItem
	for _, x := range e.outbox() {
		if strings.HasPrefix(x.ID, "vault:show:") {
			show = &x
		}
	}
	if show == nil || show.Bundle == nil || show.Bundle.Expect["alias"] != "example.com" {
		t.Fatalf("the reveal does not expect the bound alias: %+v", show)
	}

	// Another login exists for the site: a new bundle needs an alias to carry, and an edit that replaces it without
	// one is refused on the alias field.
	values := map[string]string{"site": "https://example.com"}
	var r *Refusal
	if err := edit(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); refusalCode(err) != "alias_needed" ||
		!asRefusal(err, &r) || r.Field != "alias" {
		t.Fatalf("a new bundle without an alias: %v", err)
	}
	values["alias"] = "job"
	if err := edit(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); err != nil {
		t.Fatal(err)
	}
	if got := e.state(a).Records[0]; got.Bound != "job" || got.Form != formEdit {
		t.Fatalf("replace %+v", got)
	}
	if _, err := e.submitAdd(a, "https://other.example", "example.com", "u", "p"); err != nil {
		t.Fatalf("the old alias is free once no bundle carries it: %v", err)
	}

	// A record saved before aliases were bound expects its site only.
	if got := (&Record{Site: "https://old.example"}).expect(); len(got) != 1 || got["site"] != "https://old.example" {
		t.Fatalf("legacy expect %v", got)
	}
}

func TestRecentAndScreenActions(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	first := e.state(a).Records[0].ID
	e.addRecord(a, "https://second.example", "second.example", "u", "p")
	second := e.state(a).Records[1].ID
	if e.state(a).Recent != second {
		t.Fatal("the last added is not recent")
	}
	act := func(section, row, action string) (contract.TabActionResult, error) {
		return e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: section, Row: row, Action: action})
	}
	if _, err := act(secLogins, first, actUseNext); err != nil {
		t.Fatal(err)
	}
	// recent never expires.
	e.clock.add(90 * 24 * time.Hour)
	mac.poll()
	if e.state(a).Recent != first {
		t.Fatal("recent moved by itself")
	}
	// "recent" names the marked record; mac knows first, so it goes direct.
	id, _ := e.login(a, LoginIn{Alias: aliasRecent, Receiver: "mac", Target: target})
	if r := e.state(a).request(id); r.Pick || r.Record != first {
		t.Fatal("recent did not name the marked record")
	}
	// The list marks nothing and offers no Use next on it; its page says assistants use it next.
	doc, _ := e.svc.Tab(e.ctx, a)
	for _, s := range doc.Sections {
		for _, r := range s.Rows {
			if r.ID == first && (r.Badge != nil || slices.ContainsFunc(r.Actions, func(x contract.TabAction) bool {
				return x.ID == actUseNext
			})) {
				t.Fatalf("the next login's row %+v", r)
			}
		}
	}
	page, err := e.svc.TabPage(e.ctx, a, secLogins, first)
	if err != nil || !slices.Contains(page.Blocks[0].Facts, contract.TabFact{Label: "Assistants use it next", Value: "Yes"}) {
		t.Fatalf("the next login's page %+v %v", page, err)
	}
	// Delete: forgotten by receivers, recent cleared, the open request fails.
	if _, err := act(secLogins, first, actDelete); err != nil {
		t.Fatal(err)
	}
	st := e.state(a)
	if st.Recent != "" || len(st.receiver(mac.rcv).Known) != 0 || st.request(id).Fail != failRecordGone {
		t.Fatal("delete left traces")
	}
	// Show from the screen writes a show confirmation.
	if _, err := act(secLogins, second, actShow); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(e.outbox(), func(it contract.OutboxItem) bool { return strings.HasPrefix(it.ID, "vault:show:") }) {
		t.Fatal("no show confirmation")
	}
	// Forms posted as plain actions by an old app: refused with "update the app".
	if _, err := act("", "", actAdd); refusalCode(err) != "update_app" {
		t.Fatal("add as an action")
	}
	if _, err := act(secLogins, second, actEdit); refusalCode(err) != "update_app" {
		t.Fatal("edit as an action")
	}
	if _, err := act("", "", actPair); refusalCode(err) != "update_app" {
		t.Fatal("pair as an action")
	}
	// Unknown rows and actions: gone.
	for _, q := range [][3]string{{secLogins, "rec_none", actDelete}, {secLogins, second, "nope"},
		{secReceivers, "rcv_none", actRevoke}, {secPickPrefix + "lr_none", second, actPick}, {"x", "y", "z"}} {
		if _, err := act(q[0], q[1], q[2]); refusalCode(err) != "gone" {
			t.Errorf("%v: %v", q, err)
		}
	}
	// Forget logins.
	if _, err := act(secReceivers, mac.rcv, actForget); err != nil {
		t.Fatal(err)
	}
}

// TestPickChoices: the candidates of a pick, the person's decline, and that only a candidate can be used.
func TestPickChoices(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	r := e.newReceiver()
	r.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://www.example.com", "web", "u", "p")
	e.addRecord(a, "https://login.example.com", "sso", "u", "p")
	e.addRecord(a, "https://unrelated.example", "zzz", "u", "p")
	r.poll()
	// Nothing matches the site exactly, so the person picks.
	id, _ := e.login(a, LoginIn{Site: "https://other.example.com/x", Receiver: "mac", Target: target})
	r.answer(r.poll())
	req := e.state(a).request(id)
	if req.State != stPicking || !req.Pick {
		t.Fatalf("state %s: no exact match must go to the person", req.State)
	}
	var order []string
	for _, rec := range e.state(a).candidates(req) {
		order = append(order, rec.Alias)
	}
	if !slices.Equal(order[:2], []string{"sso", "web"}) || len(order) != 3 {
		t.Fatalf("candidates %v: loose, then the rest", order)
	}
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + id, Row: "rec_other",
		Action: actPick}); refusalCode(err) != "gone" {
		t.Fatal("a record that is not a candidate was used")
	}
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + id, Row: rowNone,
		Action: actDecline}); err != nil {
		t.Fatal(err)
	}
	if e.wait(a, id)["status"] != statusDenied {
		t.Fatal("decline did not deny")
	}
	for _, it := range e.outbox() {
		if it.ID == pickID(id) {
			t.Fatal("the pick alert stays after the decline")
		}
	}
}

func TestScreenDocument(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	empty, err := e.svc.Tab(e.ctx, Caller{Acc: a.Acc, Sub: "per_new"})
	// The first run: the two calls to action, and one header button.
	if err != nil || len(empty.Sections) != 2 || len(empty.Actions) != 1 || empty.Actions[0].ID != actAdd ||
		empty.Sections[0].Rows[0].ID != rowPair || empty.Sections[1].Rows[0].ID != rowFirst {
		t.Fatalf("empty screen %+v %v", empty, err)
	}
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	// A receiver whose pairing waits for the phone is not listed.
	if _, err := e.submitPair(a, e.newReceiver().start("pending", wire.ModeKeychain)); err != nil {
		t.Fatal(err)
	}
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustBytes(doc)
	if _, err := contract.ParseTabDocument(raw); err != nil {
		t.Fatalf("the screen breaks the tab rules: %v", err)
	}
	m := contract.Manifest{Forms: map[string]contract.Form{formAdd: {}, formEdit: {}, formPair: {}}}
	if err := contract.CheckTabForms(doc, m.Forms); err != nil {
		t.Fatalf("the screen names an unknown form: %v", err)
	}
	var ids []string
	for _, s := range doc.Sections {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{secReceivers, secLogins, secRequests}) {
		t.Fatalf("sections %v", ids)
	}
	if strings.Contains(string(raw), "pending") {
		t.Fatal("a receiver waiting for the phone is listed")
	}
	if !strings.Contains(string(raw), mac.rcv) || !strings.Contains(string(raw), id) {
		t.Fatal("the receivers or the requests are missing")
	}
	if strings.Contains(string(raw), confirm.Fingerprint(confirm.PublicKey(mac.identity))) {
		t.Fatal("the list shows a key fingerprint")
	}
	if strings.Contains(string(raw), "dsealed") || strings.Contains(string(raw), mac.cap) {
		t.Fatal("the screen shows a bundle or a capability")
	}
}

// The owner's rule: the alias is optional and its default is the site's domain; only a second login for a taken
// domain must be given an explicit alias. A login with no alias of its own expects the site only.
func TestAliasDefaultsToDomain(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://www.example.com/login", "", "u", "p")
	rec := e.state(a).Records[0]
	if rec.Alias != "example.com" || rec.Bound != "" || !slices.Equal(rec.Origins, []string{"https://www.example.com"}) {
		t.Fatalf("record %+v", rec)
	}
	if got := rec.expect(); len(got) != 1 || got["site"] != "https://www.example.com/login" {
		t.Fatalf("expect %v", got)
	}
	// The same domain on another host is taken: the form wants an alias of its own, not alias_taken.
	if _, err := e.submitAdd(a, "https://login.example.com", "", "u", "p"); refusalCode(err) != "alias_needed" {
		t.Fatalf("a taken domain: %v", err)
	}
	if _, err := e.submitAdd(a, "https://login.example.com", "example.com", "u", "p"); refusalCode(err) != "alias_taken" {
		t.Fatalf("a typed alias that is taken: %v", err)
	}
	// A login for another domain has none of this.
	e.addRecord(a, "https://other.example", "", "u", "p")
	if got := e.state(a).Records[1]; got.Alias != "other.example" || got.Bound != "" {
		t.Fatalf("second record %+v", got)
	}
	if e.state(a).needsName(&rec) {
		t.Fatal("a lone login needs no name")
	}
}

// The swap gap: a login with no alias of its own cannot be used once another login exists for its site, until it is
// saved again with a short name.
func TestNeedsName(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	mac := e.newReceiver()
	mac.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "", "u", "p")
	work := e.state(a).Records[0]
	know := func(ids ...string) {
		t.Helper()
		if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
			st.receiver(mac.rcv).Known = ids
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		mac.poll()
	}
	know(work.ID)

	// Alone, it is used as before, expecting the site only.
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	it := confirmed(e, mac, id)
	if len(it.Bundle.Expect) != 1 || it.Bundle.Expect["site"] != "https://example.com" {
		t.Fatalf("expect %v", it.Bundle.Expect)
	}
	e.phone.approve(it, e.clock.now())
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
		e.svc.end(st, st.request(id), statusDenied, "", now.Unix()) // done with it: the tab is free again
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A second login for the site comes in a form that wants an alias; the first one now needs a name.
	if _, err := e.submitAdd(a, "https://example.com", "", "u2", "p2"); refusalCode(err) != "alias_needed" {
		t.Fatalf("a second login without an alias: %v", err)
	}
	e.addRecord(a, "https://example.com", "home", "u2", "p2")
	home := e.state(a).Records[1]
	if st := e.state(a); !st.needsName(&st.Records[0]) || st.needsName(&st.Records[1]) {
		t.Fatal("the login without an alias should need a name, the other not")
	}

	// The screen: a badge and Edit and Delete only; the sentence is on its page.
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	var row *contract.TabRow
	for _, sec := range doc.Sections {
		for i := range sec.Rows {
			if sec.ID == secLogins && sec.Rows[i].ID == work.ID {
				row = &sec.Rows[i]
			}
		}
	}
	if row == nil || row.Badge == nil || row.Badge.Text != textsEN["tab.needs_name"] ||
		row.Subtitle != "" || len(row.Actions) != 2 ||
		row.Actions[0].ID != actEdit || row.Actions[0].Form != formEdit || row.Actions[1].ID != actDelete {
		t.Fatalf("row %+v", row)
	}
	for _, sec := range doc.Sections {
		for _, r := range sec.Rows {
			// home is the login added last, so it is next: Show, Edit and Delete.
			if sec.ID == secLogins && r.ID == home.ID && (len(r.Actions) != 3 || r.Badge != nil) {
				t.Fatalf("the other row %+v", r)
			}
		}
	}
	page, err := e.svc.TabPage(e.ctx, a, secLogins, work.ID)
	if err != nil || page.Badge == nil || page.Blocks[0].Type != contract.BlockText ||
		page.Blocks[0].Text != textsEN["page.needs_name"] || len(page.Actions) != 2 || page.Actions[0].ID != actExport ||
		page.Actions[1].ID != actDelete ||
		page.Edit == nil || page.Edit.Form != formEdit {
		t.Fatalf("the page of a login that needs a name %+v %v", page, err)
	}

	// To the model: a login by the alias or by recent is refused with the sentence; nothing is counted.
	for _, in := range []LoginIn{{Alias: "example.com"}, {Alias: aliasRecent}} {
		in.Receiver, in.Target = "mac", target
		if in.Alias == aliasRecent {
			if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error { st.Recent = work.ID; return nil }); err != nil {
				t.Fatal(err)
			}
		}
		_, err := e.svc.Login(e.ctx, a, in)
		var te *ToolError
		if !errors.As(err, &te) || te.Code != errNeedsName || te.Text != txtNeedsName ||
			!strings.Contains(te.Text, "Give this login a short name: another login exists for this site") {
			t.Fatalf("login %+v: %v", in, err)
		}
	}
	if n := len(e.state(a).Logins); n != 1 {
		t.Fatalf("a refused login was counted: %d", n)
	}

	// Both logins match the site exactly, so a login by the site is a pick, not a refusal; the pick refuses the login
	// that needs a name (below).
	sid, _ := e.login(a, LoginIn{Site: "https://example.com", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	if r := e.state(a).request(sid); r.State != stPicking || !r.Pick {
		t.Fatalf("a site with two matches: %s", r.State)
	}

	// On the screen: Show is refused with the person's sentence, so is picking the login in the pick above.
	var ref *Refusal
	_, err = e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: work.ID, Action: actShow})
	if !asRefusal(err, &ref) || ref.Code != "login_needs_name" || ref.Message != textsEN["ref.login_needs_name"] {
		t.Fatalf("show: %v", err)
	}
	pid := sid
	_, err = e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + pid, Row: work.ID, Action: actPick})
	if refusalCode(err) != "login_needs_name" {
		t.Fatalf("pick: %v", err)
	}
	if got := e.state(a).request(pid).State; got != stPicking {
		t.Fatalf("a refused pick moved the request to %s", got)
	}
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + pid, Row: home.ID, Action: actPick}); err != nil {
		t.Fatal(err)
	}
	mac.answer(mac.poll())
	if it := e.item(confirmID(pid)); it.Bundle.Expect["alias"] != "home" || it.Bundle.Expect["site"] != "https://example.com" {
		t.Fatalf("home expect %v", it.Bundle.Expect)
	}
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, now time.Time) error {
		e.svc.end(st, st.request(pid), statusDenied, "", now.Unix())
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// A reveal answers as for any alias, and tells the person on the phone instead of showing the login.
	res, err := e.svc.Reveal(e.ctx, a, "example.com")
	if err != nil || res.Text != fmt.Sprintf(txtRevealSent, "example.com") {
		t.Fatalf("reveal: %+v %v", res, err)
	}
	var alert *contract.OutboxItem
	for _, x := range e.outbox() {
		if strings.HasPrefix(x.ID, "vault:show:") {
			t.Fatalf("a login that needs a name was shown: %+v", x)
		}
		if strings.HasPrefix(x.ID, "vault:noshow:") {
			alert = &x
		}
	}
	if alert == nil || alert.Kind != contract.NotifyAlert || alert.Body != textsEN["ref.login_needs_name"] {
		t.Fatalf("alert %+v", alert)
	}

	// The edit form opens with the alias empty and says why; a rename alone, or a new bundle without an alias, is refused.
	fs, err := e.svc.FormGet(e.ctx, a, formEdit, contract.TabActionRequest{Section: secLogins, Row: work.ID, Action: actEdit})
	if _, has := fs.Values["alias"]; err != nil || has || fs.Notice != textsEN["form.edit_notice_name"] {
		t.Fatalf("form: %+v %v", fs, err)
	}
	fs, err = e.svc.FormGet(e.ctx, a, formEdit, contract.TabActionRequest{Section: secLogins, Row: home.ID, Action: actEdit})
	if err != nil || fs.Values["alias"] != "home" || fs.Notice != textsEN["form.edit_notice"] {
		t.Fatalf("the other form: %+v %v", fs, err)
	}
	post := func(values map[string]string, bundle string) error {
		_, err := e.svc.FormPost(e.ctx, a, formEdit, contract.FormRequest{Values: values, Section: secLogins,
			Row: work.ID, Action: actEdit, Bundle: bundle})
		return err
	}
	if err := post(map[string]string{"alias": "work"}, ""); refusalCode(err) != "name_needs_login" {
		t.Fatalf("a rename alone: %v", err)
	}
	if err := post(map[string]string{}, ""); refusalCode(err) != "alias_needed" {
		t.Fatalf("an empty edit: %v", err)
	}
	values := map[string]string{"site": "https://example.com", "alias": ""}
	if err := post(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); refusalCode(err) != "alias_needed" {
		t.Fatalf("a new bundle with an empty alias: %v", err)
	}
	if err := post(map[string]string{"site": "https://example.com"}, e.phone.bundle(a, formEdit,
		map[string]string{"site": "https://example.com"}, "u3", "p3")); refusalCode(err) != "alias_needed" {
		t.Fatalf("a new bundle without the alias field: %v", err)
	}
	values["alias"] = "home"
	if err := post(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); refusalCode(err) != "alias_taken" {
		t.Fatalf("an alias another login has: %v", err)
	}
	values["alias"] = "work"
	if err := post(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); err != nil {
		t.Fatal(err)
	}
	if st := e.state(a); st.Records[0].Alias != "work" || st.Records[0].Bound != "work" || st.needsName(&st.Records[0]) {
		t.Fatalf("after the edit: %+v", st.Records[0])
	}
	know(work.ID, home.ID)
	id, _ = e.login(a, LoginIn{Alias: "work", Receiver: "mac", Target: target})
	if it := confirmed(e, mac, id); it.Bundle.Expect["alias"] != "work" || it.Bundle.Expect["site"] != "https://example.com" {
		t.Fatalf("expect after the edit %v", it.Bundle.Expect)
	}
}

// A request that was already on its way when the second login came in fails at its confirmation, unwritten.
func TestNeedsNameFailsAnOpenRequest(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	mac := e.newReceiver()
	mac.pair(a, "mac", wire.ModeKeychain)
	e.addRecord(a, "https://example.com", "", "u", "p")
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.receiver(mac.rcv).Known = []string{st.Records[0].ID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mac.poll()
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	e.addRecord(a, "https://example.com", "home", "u2", "p2")
	mac.answer(mac.poll())
	mac.answer(mac.poll())
	r := e.state(a).request(id)
	if r.State != statusFailed || r.Fail != failNeedsName || r.Item != nil {
		t.Fatalf("request %+v", r)
	}
	if res := e.wait(a, id); res["message"] != txtNeedsName || res["status"] != statusFailed {
		t.Fatalf("wait %v", res)
	}
	for _, x := range e.outbox() {
		if x.ID == confirmID(id) {
			t.Fatal("a confirmation was written")
		}
	}
}
