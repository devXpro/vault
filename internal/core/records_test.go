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
		"no alias":       {"https://shop.example.co.uk", "", "required", "alias"},
		"blank alias":    {"https://shop.example.co.uk", "  ", "required", "alias"},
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
	// A site without login and password, or the reverse, is refused at the empty side.
	if err := post(map[string]string{"site": "https://new.example"}, ""); refusalCode(err) != "required" {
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
	mac.poll()
	id, _ := e.login(a, LoginIn{Alias: "mail", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + id, Row: rec.ID, Action: actPick}); err != nil {
		t.Fatal(err)
	}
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

	// A new bundle needs an alias to carry: an edit that replaces it without one is refused on the alias field.
	values := map[string]string{"site": "https://example.com"}
	var r *Refusal
	if err := edit(values, e.phone.bundle(a, formEdit, values, "u3", "p3")); refusalCode(err) != "required" ||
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
	doc, _ := e.svc.Tab(e.ctx, a)
	var badge string
	for _, s := range doc.Sections {
		for _, r := range s.Rows {
			if r.ID == first && r.Badge != nil {
				badge = r.Badge.Text
			}
		}
	}
	if badge != "Recent" {
		t.Fatal("no Recent badge")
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
	// Pairing: a code, then cancel.
	if _, err := act("", "", actPair); err != nil || e.state(a).Pairing == nil {
		t.Fatal("pair")
	}
	if _, err := act(secPairing, rowCode, actCancel); err != nil || e.state(a).Pairing != nil {
		t.Fatal("cancel")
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
	id, _ := e.login(a, LoginIn{Site: "https://login.example.com/x", Receiver: "mac", Target: target})
	r.answer(r.poll())
	req := e.state(a).request(id)
	var order []string
	for _, rec := range e.state(a).candidates(req) {
		order = append(order, rec.Alias)
	}
	if !slices.Equal(order[:2], []string{"sso", "web"}) || len(order) != 3 {
		t.Fatalf("candidates %v: exact, then loose, then the rest", order)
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
	if err != nil || empty.Empty == nil || len(empty.Sections) != 0 || len(empty.Actions) != 2 {
		t.Fatalf("empty screen %+v %v", empty, err)
	}
	id, _ := e.login(a, LoginIn{Alias: "example.com", Receiver: "mac", Target: target})
	e.pairingCode(a)
	doc, err := e.svc.Tab(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustBytes(doc)
	if _, err := contract.ParseTabDocument(raw); err != nil {
		t.Fatalf("the screen breaks the tab rules: %v", err)
	}
	m := contract.Manifest{Forms: map[string]contract.Form{formAdd: {}, formEdit: {}}}
	if err := contract.CheckTabForms(doc, m.Forms); err != nil {
		t.Fatalf("the screen names an unknown form: %v", err)
	}
	var ids []string
	for _, s := range doc.Sections {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{secPairing, secLogins, secReceivers, secRequests}) {
		t.Fatalf("sections %v", ids)
	}
	if !strings.Contains(string(raw), confirm.Fingerprint(confirm.PublicKey(mac.identity))) || !strings.Contains(string(raw), id) {
		t.Fatal("the receivers or the requests are missing")
	}
	if strings.Contains(string(raw), "dsealed") || strings.Contains(string(raw), mac.cap) {
		t.Fatal("the screen shows a bundle or a capability")
	}
}
