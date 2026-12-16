package core

import (
	"maps"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/wire"
)

// editForm reads the edit form of a record and says whether it offers the bundle. An offered bundle is exactly the
// record's stored one, under the form it was sealed for, with every text value bound in it.
func editForm(t *testing.T, e *env, id string) (contract.FormState, bool) {
	t.Helper()
	fs, err := e.svc.FormGet(e.ctx, e.alice, formEdit, contract.TabActionRequest{Section: secLogins, Row: id, Action: actEdit})
	if err != nil {
		t.Fatal(err)
	}
	if fs.Bundle != nil {
		rec := e.state(e.alice).record(id)
		if *fs.Bundle != (contract.FormBundle{Form: rec.Form, Value: rec.Bundle}) || !confirm.ValidBundle(fs.Bundle.Value) {
			t.Fatalf("offered %+v, stored %s %s", fs.Bundle, rec.Form, rec.Bundle)
		}
		// Every text value is what the bundle carries bound in: the phone's text check passes.
		b, err := confirm.OpenBundle(e.phone.agree, confirm.PublicKey(e.phone.bkey), fs.Bundle.Value, hub, wire.Module,
			e.alice.Acc, e.alice.Sub, fs.Bundle.Form)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"site", "alias", "hint"} {
			if fs.Values[k] != b.Bound[k] {
				t.Fatalf("%s: prefilled %q, bound %q", k, fs.Values[k], b.Bound[k])
			}
		}
	}
	return fs, fs.Bundle != nil
}

// postEdit submits the edit form of a record.
func postEdit(e *env, id string, values map[string]string, bundle string) error {
	_, err := e.svc.FormPost(e.ctx, e.alice, formEdit, contract.FormRequest{Values: values, Section: secLogins, Row: id,
		Action: actEdit, Bundle: bundle})
	return err
}

// TestEditPrefill: the edit form's values are the texts the bundle carries bound in (the site as sent, the alias as
// sent or empty for a default one, the hint), and the bundle is offered only when the phone could fill from it.
func TestEditPrefill(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://login.example.com", "work", "u", "p")
	e.addRecord(a, "https://other.example/signin", "", "u", "p")
	recs := e.state(a).Records
	work, other := recs[0].ID, recs[1].ID

	for _, tc := range []struct {
		id    string
		want  map[string]string
		offer bool
	}{
		{work, map[string]string{"site": "https://login.example.com", "alias": "work"}, true},
		{other, map[string]string{"site": "https://other.example/signin"}, true}, // a default alias is shown empty
	} {
		fs, offer := editForm(t, e, tc.id)
		if !maps.Equal(fs.Values, tc.want) || offer != tc.offer || fs.Notice != "" {
			t.Errorf("%s: %+v %v, want %v %v", tc.id, fs, offer, tc.want, tc.offer)
		}
	}

	// A hint is bound text too: a save with a new bundle carries it, and the form offers that bundle with it.
	values := map[string]string{"site": "https://login.example.com", "alias": "work", "hint": "office"}
	if err := postEdit(e, work, values, e.phone.bundle(a, formEdit, values, "u2", "p2")); err != nil {
		t.Fatal(err)
	}
	if fs, offer := editForm(t, e, work); !maps.Equal(fs.Values, values) || !offer {
		t.Fatalf("after a save with a bundle: %+v %v", fs, offer)
	}

	// No bundle stored: the texts, no offer.
	st := e.state(a)
	nob := *st.record(work)
	nob.Bundle = ""
	if v, offer := st.editPrefill(&nob); offer || v["site"] != nob.Site {
		t.Fatalf("offered a bundle that is not there: %v %v", v, offer)
	}
}

// TestPrefillNeedsName (P-L1): a login that needs a name gets no bundle: two bundles of one site without an alias
// are the one swap the phone's text check cannot see. Its alias stays empty, to type.
func TestPrefillNeedsName(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://example.com", "", "u", "p")
	first := e.state(a).Records[0].ID
	e.addRecord(a, "https://example.com", "home", "u2", "p2")
	second := e.state(a).Records[1].ID
	fs, offer := editForm(t, e, first)
	if offer || fs.Values["site"] != "https://example.com" || fs.Notice != textsEN["form.edit_notice_name"] {
		t.Fatalf("needs a name: %+v %v", fs, offer)
	}
	if _, has := fs.Values["alias"]; has {
		t.Fatal("the alias of a login that needs a name is prefilled")
	}
	if _, offer := editForm(t, e, second); !offer {
		t.Fatal("the other login of the site, which has a name, gets no bundle")
	}
}

// TestDrift: a rename that keeps the bundle and changes the alias or the hint drifts the record: no bundle, its
// current alias shown; a save with a bundle clears it. Records saved before the flag are judged by their texts.
func TestDrift(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://login.example.com", "work", "u", "p")
	id := e.state(a).Records[0].ID

	// Saving the same texts without a bundle (an old app, or a fallback on the phone) keeps it clean.
	if err := postEdit(e, id, map[string]string{"site": "https://login.example.com", "alias": "work"}, ""); err != nil {
		t.Fatal(err)
	}
	if r := e.state(a).Records[0]; r.Drift {
		t.Fatal("an unchanged save drifted")
	}
	// A new alias without a bundle: drifted.
	if err := postEdit(e, id, map[string]string{"site": "https://login.example.com", "alias": "job"}, ""); err != nil {
		t.Fatal(err)
	}
	if fs, offer := editForm(t, e, id); !e.state(a).Records[0].Drift || offer || fs.Values["alias"] != "job" {
		t.Fatalf("renamed: %+v %v", fs, offer)
	}
	// A save with a bundle mends it.
	values := map[string]string{"site": "https://login.example.com", "alias": "job"}
	if err := postEdit(e, id, values, e.phone.bundle(a, formEdit, values, "u", "p")); err != nil {
		t.Fatal(err)
	}
	if fs, offer := editForm(t, e, id); e.state(a).Records[0].Drift || !offer || fs.Values["alias"] != "job" {
		t.Fatalf("re-saved: %+v %v", fs, offer)
	}
	// A new hint without a bundle drifts too.
	if err := postEdit(e, id, map[string]string{"hint": "office"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, offer := editForm(t, e, id); offer {
		t.Fatal("a renamed hint still offers the bundle")
	}

	// Legacy records (no flag): an alias that is not the one bound, or, with none bound, not the default.
	for _, tc := range []struct {
		rec   Record
		drift bool
	}{
		{Record{Alias: "work", Bound: "work", Origins: []string{"https://a.example.com"}}, false},
		{Record{Alias: "work", Bound: " work ", Origins: []string{"https://a.example.com"}}, false},
		{Record{Alias: "job", Bound: "work", Origins: []string{"https://a.example.com"}}, true},
		{Record{Alias: "example.com", Origins: []string{"https://a.example.com"}}, false},
		{Record{Alias: "mine", Origins: []string{"https://a.example.com"}}, true},
	} {
		if got := drifted(&tc.rec); got != tc.drift {
			t.Errorf("%+v: drifted %v", tc.rec, got)
		}
	}
}

// TestRenameRule: a bundle replaces; without one, an empty or unchanged site is a rename (also a site an older app
// stored without a scheme, which the app now sends back with https://), and another site is refused on the login.
func TestRenameRule(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.addRecord(a, "https://login.example.com", "work", "u", "p")
	id := e.state(a).Records[0].ID
	bundle := e.state(a).Records[0].Bundle

	// Keep-when-empty, as old apps send it: no site at all, or an empty one.
	for _, v := range []map[string]string{{"alias": "work"}, {"site": "", "alias": "work", "hint": "h1"}} {
		if err := postEdit(e, id, v, ""); err != nil {
			t.Fatalf("%v: %v", v, err)
		}
	}
	// The prefilled site sent back as it is, or with spaces around it.
	for _, s := range []string{"https://login.example.com", "  https://login.example.com "} {
		if err := postEdit(e, id, map[string]string{"site": s, "alias": "work"}, ""); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if r := e.state(a).Records[0]; r.Bundle != bundle || r.Site != "https://login.example.com" {
		t.Fatalf("a rename changed the login: %+v", r)
	}
	// Another site without a bundle: refused on the login, nothing changes.
	for _, s := range []string{"https://new.example.com", "login.example.org", "http://login.example.com"} {
		err := postEdit(e, id, map[string]string{"site": s, "alias": "work"}, "")
		var ref *Refusal
		if !asRefusal(err, &ref) || ref.Code != "site_needs_login" || ref.Field != "login" ||
			ref.Message != textsEN["ref.site_needs_login"] {
			t.Fatalf("%q: %v", s, err)
		}
	}

	// A legacy record stored without a scheme: the app sends it back normalized, still a rename.
	if err := e.svc.update(e.ctx, a.Acc, a.Sub, func(st *State, _ time.Time) error {
		st.Records[0].Site = "login.example.com"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := postEdit(e, id, map[string]string{"site": "https://login.example.com", "alias": "work"}, ""); err != nil {
		t.Fatalf("a legacy site sent back normalized: %v", err)
	}
	if r := e.state(a).Records[0]; r.Site != "login.example.com" || r.Bundle != bundle {
		t.Fatalf("the legacy site changed: %+v", r)
	}

	// With a bundle, the site and the login are replaced.
	values := map[string]string{"site": "https://new.example.com", "alias": "work"}
	if err := postEdit(e, id, values, e.phone.bundle(a, formEdit, values, "u2", "p2")); err != nil {
		t.Fatal(err)
	}
	if r := e.state(a).Records[0]; r.Site != "https://new.example.com" || r.Bundle == bundle || r.Form != formEdit {
		t.Fatalf("replace %+v", r)
	}
}

// TestSameSite: the app's url normalization, the one the comparison relies on.
func TestSameSite(t *testing.T) {
	for _, tc := range []struct {
		sent, stored string
		same         bool
	}{
		{"https://a.example", "https://a.example", true},
		{"https://a.example", "a.example", true},
		{" a.example ", "https://a.example", true},
		{"https://a.example/login", "a.example/login", true},
		{"http://a.example", "a.example", false},
		{"https://a.example/x", "https://a.example", false},
		{"https://b.example", "a.example", false},
		{"1http://a.example", "https://1http://a.example", true}, // no scheme by the app's rule
	} {
		if got := sameSite(tc.sent, tc.stored); got != tc.same {
			t.Errorf("%q vs %q: %v", tc.sent, tc.stored, got)
		}
	}
}
