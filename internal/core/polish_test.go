package core

import (
	"strings"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/wire"
)

// TestMonogram: the first letter of the alias, upper-cased, in the colour of the first origin's registrable domain, so
// two logins of one site share it.
func TestMonogram(t *testing.T) {
	for _, tc := range []struct {
		alias   string
		origins []string
		want    contract.TabLead
	}{
		{"idmsa", []string{"https://idmsa.example.com"}, contract.TabLead{Monogram: "I", Key: "example.com"}},
		{"example.com", []string{"https://www.example.com", "https://other.example"}, contract.TabLead{Monogram: "E", Key: "example.com"}},
		{"bank", []string{"https://ebank.example.co.uk"}, contract.TabLead{Monogram: "B", Key: "example.co.uk"}},
		{"7zip", []string{"https://www.7-zip.example"}, contract.TabLead{Monogram: "7", Key: "7-zip.example"}},
	} {
		got := monogram(&Record{Alias: tc.alias, Origins: tc.origins})
		if got == nil || *got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.alias, got, tc.want)
		}
	}
}

// TestPreviews: four logins and three activity rows before "Show all"; every login and activity row has a lead.
func TestPreviews(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.Requests = []Request{{ID: "req_1", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone,
		Created: now.Unix() - 60}}
	doc := e.svc.document(st, now, "en")
	if s := sectionOf(doc, secLogins); s.Preview != 4 {
		t.Fatalf("logins preview %d", s.Preview)
	}
	if s := sectionOf(doc, secRequests); s.Preview != 3 {
		t.Fatalf("activity preview %d", s.Preview)
	}
	if s := sectionOf(doc, secReceivers); s.Preview != 0 {
		t.Fatalf("connections preview %d", s.Preview)
	}
	for _, s := range doc.Sections {
		for _, r := range s.Rows {
			if r.Lead == nil {
				t.Errorf("%s/%s has no lead: titles would not align", s.ID, r.ID)
			}
		}
	}
	if l := rowsOf(doc, secLogins)[0].Lead; *l != (contract.TabLead{Monogram: "M", Key: "example.org"}) {
		t.Fatalf("login lead %+v", l)
	}
}

// TestStatusLeads: every status word has its symbol and tone; status symbols are drawn bare.
func TestStatusLeads(t *testing.T) {
	for key := range textsEN {
		if !strings.HasPrefix(key, "status.") {
			continue
		}
		l, ok := statusLeads[key]
		if !ok {
			t.Errorf("%s has no lead", key)
			continue
		}
		if ic, ok := contract.TabIcons[l.Symbol]; !ok || !ic.Status {
			t.Errorf("%s: %q is not a status symbol", key, l.Symbol)
		}
	}
	for st, want := range map[string]contract.TabLead{
		statusDone:            {Symbol: "done", Tone: contract.ToneSuccess},
		statusWaiting:         {Symbol: "waiting", Tone: contract.ToneAccent},
		statusReceiverOffline: {Symbol: "attention", Tone: contract.ToneWarning},
		statusRejected:        {Symbol: "failed", Tone: contract.ToneDanger},
		statusExpired:         {Symbol: "skipped", Tone: contract.ToneNeutral},
	} {
		if got := statusLeads["status."+st]; got != want {
			t.Errorf("%s: %+v", st, got)
		}
	}
}

// TestTapsAndIcons: the calls to action and a pick's rows run their action on a tap; every action that has an icon
// names one of TabIcons; a row with a tap has no page.
func TestTapsAndIcons(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.Requests = []Request{{ID: "req_2", Receiver: "rcv_1", Site: "https://mail.example.org", State: stPicking,
		Code: "4821", Client: "claude", Created: now.Unix(), Deadline: now.Unix() + 240}}
	st.Receivers[0].Repair = &Repair{State: repairPending, Code: "1234", Pub: "x"}
	doc := e.svc.document(st, now, "en")
	taps := map[string]string{}
	for _, s := range doc.Sections {
		for _, r := range s.Rows {
			if r.Tap != "" {
				taps[s.ID+"/"+r.ID] = r.Tap
				if r.Page || r.URL != "" {
					t.Errorf("%s/%s: a tap with a page", s.ID, r.ID)
				}
				var found bool
				for _, a := range r.Actions {
					found = found || a.ID == r.Tap
				}
				if !found {
					t.Errorf("%s/%s: tap %q is none of its actions", s.ID, r.ID, r.Tap)
				}
			}
			for _, a := range r.Actions {
				if _, ok := contract.TabIcons[a.Icon]; a.Icon != "" && !ok {
					t.Errorf("%s/%s/%s: icon %q", s.ID, r.ID, a.ID, a.Icon)
				}
			}
		}
	}
	pick := secPickPrefix + "req_2"
	for k, want := range map[string]string{secReceivers + "/" + rowPair: actPair, pick + "/rec_mail": actPick,
		pick + "/" + rowNone: actDecline} {
		if taps[k] != want {
			t.Errorf("%s: tap %q, want %q (%v)", k, taps[k], want, taps)
		}
	}
	if l := rowsOf(doc, pick); *l[len(l)-1].Lead != (contract.TabLead{Symbol: "skipped"}) {
		t.Fatalf("none of these %+v", l[len(l)-1].Lead)
	}
	if l := rowsOf(doc, secRepairs)[0].Lead; *l != (contract.TabLead{Symbol: "laptop", Tone: contract.ToneWarning}) {
		t.Fatalf("re-pair lead %+v", l)
	}
	// The login rows' actions carry icons; the header action too.
	if doc.Actions[0].Icon != "plus" {
		t.Fatal("header icon")
	}
	icons := map[string]string{}
	for _, a := range rowsOf(doc, secLogins)[1].Actions {
		icons[a.ID] = a.Icon
	}
	if icons[actUseNext] != "pin" || icons[actShow] != "faceid" || icons[actEdit] != "pencil" || icons[actDelete] != "trash" {
		t.Fatalf("login icons %v", icons)
	}
	// Pages: Show on iPhone (Face ID) first, Forget login choices and Disconnect with theirs.
	p := st.loginPage(st.record("rec_bank"), now, "en")
	if p.Actions[0].Icon != "faceid" || p.Actions[1].Icon != "pin" || p.Lead.Monogram != "B" {
		t.Fatalf("login page %+v", p)
	}
	rp := e.svc.receiverPage(st, &st.Receivers[0], now, "en")
	if rp.Actions[0].Icon != "reset" || rp.Actions[1].Icon != "disconnect" || rp.Lead.Symbol != "laptop" {
		t.Fatalf("computer page %+v", rp)
	}
}

// TestConfirmIDs: Show, a pick and the pair form name the confirmation they wrote (or, for a pick, are about to
// write), so the app opens it in place; the toast stays for old apps.
func TestConfirmIDs(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	rec := e.state(a).Records[0].ID

	res, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: rec, Action: actShow})
	if err != nil || !strings.HasPrefix(res.Confirm, "vault:show:") || res.Toast == "" {
		t.Fatalf("show: %+v %v", res, err)
	}
	if it := e.item(res.Confirm); it.Kind != contract.NotifyConfirm || it.Person != a.Sub {
		t.Fatalf("the show confirmation %+v", it)
	}
	if !contract.ValidTabID(res.Confirm) {
		t.Fatalf("%q is not an id", res.Confirm)
	}
	// Other actions name none.
	res, err = e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secLogins, Row: rec, Action: actUseNext})
	if err != nil || res.Confirm != "" {
		t.Fatalf("use next: %+v %v", res, err)
	}

	// A pick: the id of the login's confirmation, written once the receiver's key is in.
	e.addRecord(a, "https://login.example.com", "sso", "u", "p")
	mac.poll()
	id, _ := e.login(a, LoginIn{Site: "https://other.example.com/x", Receiver: "mac", Target: target})
	mac.answer(mac.poll())
	if e.state(a).request(id).State != stPicking {
		t.Fatal("no pick")
	}
	res, err = e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secPickPrefix + id, Row: rec, Action: actPick})
	if err != nil || res.Confirm != confirmID(id) || res.Toast == "" {
		t.Fatalf("pick: %+v %v", res, err)
	}
	mac.answer(mac.poll())
	if it := e.item(res.Confirm); it.Kind != contract.NotifyConfirm {
		t.Fatalf("the pick's confirmation %+v", it)
	}

	// The pair form: the trust confirmation.
	r := e.newReceiver()
	res, err = e.svc.FormPost(e.ctx, a, formPair, contract.FormRequest{Section: secReceivers, Row: rowPair,
		Action: actPair, Values: map[string]string{"code": r.start("box", wire.ModeKeychain)}})
	if err != nil || !strings.HasPrefix(res.Confirm, "vault:pair:rcv_") || res.Toast == "" {
		t.Fatalf("pair: %+v %v", res, err)
	}
	if it := e.item(res.Confirm); it.Trust == nil {
		t.Fatalf("the trust confirmation %+v", it)
	}
}
