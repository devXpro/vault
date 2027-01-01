package core

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/wire"
)

// screenFixture is a person's state with three logins, one computer and some activity, at now.
func screenFixture(now time.Time) *State {
	t := now.Unix()
	return &State{
		Records: []Record{
			{ID: "rec_shop", Alias: "shop.example", Origins: []string{"https://www.shop.example"}, Created: t - 900},
			{ID: "rec_bank", Alias: "bank", Origins: []string{"https://ebank.example.com", "https://app.example.com"},
				Hint: "work", Created: t - 800, Used: t - 600},
			{ID: "rec_mail", Alias: "mail", Origins: []string{"https://mail.example.org"}, Created: t - 700,
				Used: t - 60},
			{ID: "rec_new", Alias: "new.example", Origins: []string{"https://new.example"}, Created: t - 100},
		},
		Recent: "rec_mail",
		Receivers: []Receiver{{ID: "rcv_1", Name: "studio-mac", Mode: wire.ModeKeychain, Trusted: true,
			Backends: []string{wire.BackendPaseo}, Created: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC).Unix(),
			Seen: t - 7200}},
	}
}

func rowsOf(doc *contract.TabDocument, sec string) []contract.TabRow {
	for _, s := range doc.Sections {
		if s.ID == sec {
			return s.Rows
		}
	}
	return nil
}

func sectionOf(doc *contract.TabDocument, sec string) *contract.TabSection {
	for i := range doc.Sections {
		if doc.Sections[i].ID == sec {
			return &doc.Sections[i]
		}
	}
	return nil
}

// TestLoginsByUse: the logins come by the newest activity, the latest of the last use and the creation: a login
// added after the last use of another (rec_new) goes above it.
func TestLoginsByUse(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	doc := e.svc.document(screenFixture(now), now, "en")
	var ids []string
	for _, r := range rowsOf(doc, secLogins) {
		ids = append(ids, r.ID)
		if !r.Page || r.Detail != "" || r.Badge != nil {
			t.Fatalf("login row %+v", r)
		}
	}
	if !slices.Equal(ids, []string{"rec_mail", "rec_new", "rec_bank", "rec_shop"}) {
		t.Fatalf("order %v", ids)
	}
}

// TestRecordsByUse: a fresh sign-up goes above every login used before it, a just-used one goes on top, and on a
// tie of the activity the last added comes first.
func TestRecordsByUse(t *testing.T) {
	st := &State{Records: []Record{
		{ID: "old_used", Created: 100, Used: 500},
		{ID: "signup", Created: 600},
		{ID: "tie_old", Created: 200, Used: 400},
		{ID: "tie_new", Created: 400},
		{ID: "just_used", Created: 50, Used: 700},
		{ID: "never", Created: 10},
	}}
	var ids []string
	for _, r := range st.recordsByUse() {
		ids = append(ids, r.ID)
	}
	if want := []string{"just_used", "signup", "old_used", "tie_new", "tie_old", "never"}; !slices.Equal(ids, want) {
		t.Fatalf("order %v, want %v", ids, want)
	}
}

// TestLoginSubtitle: "place · hint": no leading www, no place that only repeats the alias, +N for more origins.
func TestLoginSubtitle(t *testing.T) {
	for _, tc := range []struct {
		alias, hint string
		origins     []string
		want        string
	}{
		{"shop.example", "", []string{"https://www.shop.example"}, ""},
		{"shop.example", "", []string{"https://www.shop.example", "https://m.shop.example"}, "shop.example +1"},
		{"bank", "work", []string{"https://ebank.example.com", "https://app.example.com"}, "ebank.example.com +1 · work"},
		{"mail", "", []string{"https://mail.example.org:8443"}, "mail.example.org"},
		{"mail.example.org", "home", []string{"https://mail.example.org"}, "home"},
	} {
		if got := loginSubtitle(&Record{Alias: tc.alias, Hint: tc.hint, Origins: tc.origins}); got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.alias, tc.origins, got, tc.want)
		}
	}
}

// TestActivity: the last day's requests, newest first, merged by login, receiver, client and status within an hour of
// each other, with lower-case words, the client's name and no failure code.
func TestActivity(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	at := func(ago time.Duration) int64 { return now.Add(-ago).Unix() }
	st.Requests = []Request{
		{ID: "req_1", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: at(16 * time.Minute)},
		{ID: "req_2", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusExpired, Created: at(20 * time.Minute)},
		{ID: "req_3", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: at(33 * time.Minute)},
		{ID: "req_4", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: at(80 * time.Minute)},
		{ID: "req_5", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: at(130 * time.Minute)},
		{ID: "req_6", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: at(300 * time.Minute)},
		{ID: "req_7", Receiver: "rcv_1", Site: "https://www.other.example", Client: "chatgpt", State: statusFailed,
			Fail: failBackend, Created: at(6 * time.Hour)},
		{ID: "req_8", Receiver: "rcv_1", Record: "rec_bank", Client: "", Label: "Pay the bill", State: statusRejected,
			Created: at(7 * time.Hour)},
		{ID: "req_old", Receiver: "rcv_1", Record: "rec_bank", Client: "claude", State: statusDone, Created: at(25 * time.Hour)},
	}
	sec := sectionOf(e.svc.document(st, now, "ru"), secRequests)
	if sec == nil || sec.Title != "Активность" || sec.Footer != "За последние 24 часа." {
		t.Fatalf("section %+v", sec)
	}
	type row struct{ id, title, detail, sub string }
	var got []row
	for _, r := range sec.Rows {
		got = append(got, row{r.ID, r.Title, r.Detail, r.Subtitle})
	}
	want := []row{
		{"req_1", "mail", "16 мин назад", "вход выполнен · Claude"},
		{"req_2", "mail", "20 мин назад", "время вышло · Claude"},
		{"req_5", "mail", "33 мин назад", "вход выполнен (3) · Claude"}, // 33, 80 and 130 min: each within the hour
		{"req_6", "mail", "5 ч назад", "вход выполнен · Claude"},
		{"req_7", "other.example", "6 ч назад", "не удалось · ChatGPT"},
		{"req_8", "bank", "7 ч назад", "пароль не подошёл · Pay the bill"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("activity\n got %v\nwant %v", got, want)
	}
	if strings.Contains(mustJSON(sec), failBackend) {
		t.Fatal("a failure code is on the screen")
	}

	// A second live computer: the rows name the computer too.
	st.Receivers = append(st.Receivers, Receiver{ID: "rcv_2", Name: "server", Mode: wire.ModeMemory, Trusted: true})
	if r := rowsOf(e.svc.document(st, now, "en"), secRequests)[0]; r.Subtitle != "logged in · Claude · studio-mac" {
		t.Fatalf("with two computers: %q", r.Subtitle)
	}
}

// TestStatusWords: every status reads in lower case in Russian and English, as the activity opens its subtitle with it.
func TestStatusWords(t *testing.T) {
	for _, lang := range []string{"en", "ru"} {
		for key, en := range textsEN {
			if !strings.HasPrefix(key, "status.") {
				continue
			}
			w := tr(lang, key)
			if first := []rune(w)[0]; strings.ToLower(string(first)) != string(first) {
				t.Errorf("%s %s: %q (%q) is not lower case", lang, key, w, en)
			}
		}
	}
	if tr("ru", "status.receiver_offline") != "не ответил" || tr("en", "status.denied") != "you declined" {
		t.Fatal("status words")
	}
}

// TestConnections: one row per live computer with its state and a page, no fingerprint and no actions; then the call
// to action, with its line only while no computer is connected.
func TestConnections(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	doc := e.svc.document(st, now, "ru")
	sec := sectionOf(doc, secReceivers)
	if doc.Sections[0].ID != secReceivers || sec.Title != "Подключения" || len(sec.Rows) != 2 {
		t.Fatalf("connections %+v", doc.Sections)
	}
	rc, pair := sec.Rows[0], sec.Rows[1]
	if rc.ID != "rcv_1" || rc.Title != "studio-mac" || !rc.Page || len(rc.Actions) != 0 ||
		rc.Subtitle != "был в сети 2 ч назад" || rc.Badge == nil || rc.Badge.Text != "не в сети" ||
		rc.Badge.Tone != contract.ToneNeutral || *rc.Lead != (contract.TabLead{Symbol: "laptop"}) || rc.Tap != "" {
		t.Fatalf("computer row %+v", rc)
	}
	// The call to action: a tap opens the pair form, the accent lead draws its title in the accent colour.
	if pair.ID != rowPair || pair.Title != "Новое подключение" || pair.Subtitle != "" || len(pair.Actions) != 1 ||
		pair.Actions[0] != (contract.TabAction{ID: actPair, Title: "Новое подключение", Icon: "link", Form: formPair}) ||
		pair.Tap != actPair || pair.Page || *pair.Lead != (contract.TabLead{Symbol: "link", Tone: contract.ToneAccent}) {
		t.Fatalf("pair row %+v", pair)
	}
	// A computer that keeps its keys in memory is a server.
	st.Receivers[0].Mode = wire.ModeMemory
	if r := rowsOf(e.svc.document(st, now, "ru"), secReceivers)[0]; r.Lead.Symbol != "server" {
		t.Fatalf("memory mode %+v", r.Lead)
	}
	st.Receivers[0].Mode = wire.ModeKeychain

	// Online, untrusted, never seen.
	e.svc.presence.start("rcv_1") // a poll is held
	if r := rowsOf(e.svc.document(st, now, "ru"), secReceivers)[0]; r.Subtitle != "" || r.Badge.Text != "на связи" ||
		r.Badge.Tone != contract.ToneSuccess {
		t.Fatalf("online %+v", r)
	}
	st.Receivers[0].Trusted, st.Receivers[0].Seen = false, 0
	e.svc.presence.end("rcv_1", now.Add(-time.Hour))
	if r := rowsOf(e.svc.document(st, now, "ru"), secReceivers)[0]; r.Subtitle != "ещё не выходил на связь" ||
		r.Badge.Text != "ждёт подтверждения" || r.Badge.Tone != contract.ToneWarning {
		t.Fatalf("untrusted %+v", r)
	}

	// None connected: the call to action says what it is for.
	st.Receivers = nil
	if r := rowsOf(e.svc.document(st, now, "ru"), secReceivers); len(r) != 1 || r[0].Subtitle != "Через него ассистенты входят на сайты" {
		t.Fatalf("first run %+v", r)
	}
}

// TestFirstRun: an empty vault shows the two calls to action and the one header button, and both forms open from
// their rows.
func TestFirstRun(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	doc, err := e.svc.Tab(WithLanguage(e.ctx, "ru"), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Actions) != 1 || doc.Actions[0] != (contract.TabAction{ID: actAdd, Title: "Добавить логин", Icon: "plus", Form: formAdd}) {
		t.Fatalf("header %+v", doc.Actions)
	}
	first := rowsOf(&doc, secLogins)
	if len(first) != 1 || first[0].ID != rowFirst || first[0].Title != "Добавить первый логин" ||
		first[0].Subtitle != "Хранится только на этом iPhone" || first[0].Actions[0].Form != formAdd {
		t.Fatalf("first login row %+v", first)
	}
	if _, err := e.svc.FormGet(e.ctx, a, formAdd, contract.TabActionRequest{Section: secLogins, Row: rowFirst, Action: actAdd}); err != nil {
		t.Fatalf("add from the first row: %v", err)
	}
	if _, err := e.svc.FormGet(e.ctx, a, formPair, contract.TabActionRequest{Section: secReceivers, Row: rowPair, Action: actPair}); err != nil {
		t.Fatalf("pair from its row: %v", err)
	}
	// The header pair of an old document still opens.
	if _, err := e.svc.FormGet(e.ctx, a, formPair, contract.TabActionRequest{Action: actPair}); err != nil {
		t.Fatalf("pair from the old header: %v", err)
	}
	if _, err := e.svc.FormGet(e.ctx, a, formAdd, contract.TabActionRequest{Section: secReceivers, Row: rowPair, Action: actAdd}); refusalCode(err) != "gone" {
		t.Fatalf("add from the pair row: %v", err)
	}
	// Posted as plain actions by an app that predates forms.
	for _, q := range []contract.TabActionRequest{{Section: secLogins, Row: rowFirst, Action: actAdd},
		{Section: secReceivers, Row: rowPair, Action: actPair}} {
		if _, err := e.svc.TabAction(e.ctx, a, q); refusalCode(err) != "update_app" {
			t.Fatalf("%+v: %v", q, err)
		}
	}
	// A pairing from the row is taken.
	r := e.newReceiver()
	if _, err := e.svc.FormPost(e.ctx, a, formPair, contract.FormRequest{Section: secReceivers, Row: rowPair,
		Action: actPair, Values: map[string]string{"code": r.start("mac", wire.ModeKeychain)}}); err != nil {
		t.Fatalf("pair from its row: %v", err)
	}
}

// TestRefresh: 15 s while something waits for the person, 60 s while the newest request is under an hour old, else 300.
func TestRefresh(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	if d := e.svc.document(st, now, "en"); d.RefreshAfter != 300 {
		t.Fatalf("idle %d", d.RefreshAfter)
	}
	st.Requests = []Request{{ID: "req_1", Receiver: "rcv_1", Record: "rec_mail", State: statusDone, Created: now.Unix() - 3000}}
	if d := e.svc.document(st, now, "en"); d.RefreshAfter != 60 {
		t.Fatalf("recent %d", d.RefreshAfter)
	}
	st.Requests[0].Created = now.Unix() - 3700
	if d := e.svc.document(st, now, "en"); d.RefreshAfter != 300 {
		t.Fatalf("over an hour %d", d.RefreshAfter)
	}
	st.Requests = append(st.Requests, Request{ID: "req_2", Receiver: "rcv_1", Site: "https://x.example", State: stPicking,
		Code: "4821", Client: "claude", Created: now.Unix(), Deadline: now.Unix() + 240})
	d := e.svc.document(st, now, "ru")
	if d.RefreshAfter != 15 {
		t.Fatalf("urgent %d", d.RefreshAfter)
	}
}

// TestAttention: a request that waits for the person's choice is the attention card, and no section comes in above the
// list for it: the sections are those of the same screen without it. The card's form offers the logins and "None of
// these"; a second one waits on its activity row.
func TestAttention(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	picking := func(id, code string) Request {
		return Request{ID: id, Receiver: "rcv_1", Site: "https://x.example", State: stPicking, Code: code, Client: "claude",
			Created: now.Unix(), Deadline: now.Unix() + 240}
	}
	st.Requests = []Request{{ID: "req_1", Receiver: "rcv_1", Record: "rec_mail", State: statusDone, Created: now.Unix() - 3000}}
	before := e.svc.document(st, now, "ru")
	st.Requests = append(st.Requests, picking("req_2", "4821"), picking("req_3", "1177"))
	d := e.svc.document(st, now, "ru")
	ids := func(d *contract.TabDocument) (out []string) {
		for _, s := range d.Sections {
			out = append(out, s.ID)
		}
		return out
	}
	if before.Attention != nil || !slices.Equal(ids(d), ids(before)) {
		t.Fatalf("sections %v, before the request %v", ids(d), ids(before))
	}
	want := contract.TabAttention{Title: "Claude просит войти в x.example",
		Subtitle: "Просьба ассистента · код 4821 · истекает через 4 мин", Tone: contract.ToneWarning,
		Action: contract.TabAction{ID: "pick:req_2", Title: "Выбрать логин", Icon: "checkmark", Form: formPick}}
	if d.Attention == nil || *d.Attention != want {
		t.Fatalf("attention %+v", d.Attention)
	}
	rows := rowsOf(d, secRequests)
	if len(rows) != 3 || rows[0].Tap == "" || rows[1].Tap == "" || rows[0].Tap == rows[1].Tap || rows[2].Tap != "" {
		t.Fatalf("each waiting request opens from its own row: %+v", rows)
	}
	if err := contract.CheckTabForms(*d, map[string]contract.Form{formAdd: {}, formEdit: {}, formPair: {}, formPick: {}}); err != nil {
		t.Fatal(err)
	}

	for _, q := range []contract.TabActionRequest{{Action: "pick:req_2"}, {Section: secRequests, Row: "req_2", Action: "pick:req_2"}} {
		if r := st.pickOf(q); r == nil || r.ID != "req_2" {
			t.Fatalf("%+v opens %+v", q, r)
		}
	}
	if st.pickOf(contract.TabActionRequest{Section: secRequests, Row: "req_3", Action: "pick:req_2"}) != nil ||
		st.pickOf(contract.TabActionRequest{Action: "pick:req_1"}) != nil {
		t.Fatal("a form for a request that does not wait, or from another's row")
	}
	fs := st.pickState(st.pickOf(contract.TabActionRequest{Action: "pick:req_2"}), now, "ru")
	opts := fs.Options[fieldLogin]
	if fs.Notice != "Claude просит войти в x.example · Просьба ассистента · код 4821 · истекает через 4 мин" ||
		len(opts) != 5 || opts[1] != (contract.FormOption{ID: "rec_bank", Label: "bank · ebank.example.com +1 · work"}) ||
		opts[4] != (contract.FormOption{ID: pickNone, Label: "Ни один из них"}) {
		t.Fatalf("form %+v", fs)
	}

	// More logins than a field takes: the nearest ones, and always the way to decline.
	for i := range 30 {
		st.Records = append(st.Records, Record{ID: fmt.Sprintf("rec_%d", i), Alias: fmt.Sprintf("site-%d", i),
			Origins: []string{fmt.Sprintf("https://s%d.example", i)}})
	}
	opts = st.pickState(&st.Requests[1], now, "en").Options[fieldLogin]
	if len(opts) != contract.FormMaxOptions || opts[len(opts)-1].ID != pickNone {
		t.Fatalf("%d options, the last %+v", len(opts), opts[len(opts)-1])
	}
}

// TestActivityKeepsItsRow: a login that joins a row of the activity leaves the row its id.
func TestActivityKeepsItsRow(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	done := func(id string, ago int64) Request {
		return Request{ID: id, Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone, Created: now.Unix() - ago}
	}
	st.Requests = []Request{done("req_1", 1200)}
	before := rowsOf(e.svc.document(st, now, "en"), secRequests)[0]
	st.Requests = append(st.Requests, done("req_2", 60))
	after := rowsOf(e.svc.document(st, now, "en"), secRequests)
	if len(after) != 1 || after[0].ID != before.ID || after[0].Subtitle != "logged in (2) · Claude" || after[0].Detail != "1 min ago" {
		t.Fatalf("before %+v, after %+v", before, after)
	}
}

// TestAfterARestart: until a receiver had the time to poll the new process, its row says what was last known.
func TestAfterARestart(t *testing.T) {
	e := newEnv(t)
	st := screenFixture(e.clock.now())
	state := func() (string, string) {
		r := rowsOf(e.svc.document(st, e.clock.now(), "en"), secReceivers)[0]
		return r.Badge.Text, r.Subtitle
	}
	st.Receivers[0].Seen = e.clock.now().Add(-70 * time.Second).Unix() // polled until the old process stopped
	if b, s := state(); b != "online" || s != "last seen 1 min ago" {
		t.Fatalf("just started: %q %q", b, s)
	}
	e.svc.presence.start("rcv_1")
	if b, s := state(); b != "online" || s != "" {
		t.Fatalf("polls again: %q %q", b, s)
	}
	e.svc.presence.m = map[string]*pres{}
	e.clock.add(onlineGrace)
	if b, _ := state(); b != "offline" {
		t.Fatalf("no poll for %s: %q", onlineGrace, b)
	}
	// One that was gone before the restart was offline, and still is.
	e.clock.add(seenBefore)
	e.svc.started = e.clock.now()
	if b, s := state(); b != "offline" || s != "last seen 4 min ago" {
		t.Fatalf("gone before: %q %q", b, s)
	}
}

// TestFormTitles: a form's sheet opens with the title of the action that opens it, in every language.
func TestFormTitles(t *testing.T) {
	raw, err := os.ReadFile("../../hub-module.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for form, key := range map[string]string{formAdd: "act.add", formEdit: "act.edit", formPair: "act.pair", formPick: "act.choose"} {
		for _, lang := range Languages {
			if got, want := m.Forms[form].Title[lang], tr(lang, key); got != want {
				t.Errorf("%s %s: the form %q, its action %q", form, lang, got, want)
			}
		}
	}
}

// TestRepairRow: a computer that restarted waits for the person on its own row, without its key on the list.
func TestRepairRow(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.Receivers[0].Repair = &Repair{State: repairPending, Code: "1234", Pub: "x"}
	d := e.svc.document(st, now, "ru")
	r := rowsOf(d, secReceivers)
	if d.Sections[0].ID != secReceivers || d.RefreshAfter != 15 || len(r) != 2 || r[0].ID != "rcv_1" || r[0].Title != "studio-mac" ||
		r[0].Badge == nil || r[0].Badge.Text != "ждёт подтверждения" || r[0].Subtitle != "Подтвердите на iPhone · код 1234" ||
		*r[0].Lead != (contract.TabLead{Symbol: receiverIcon(&st.Receivers[0]), Tone: contract.ToneWarning}) {
		t.Fatalf("re-pair %+v", r)
	}
}

// TestLoginPage: the header, the actions in order and the facts.
func TestLoginPage(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.Requests = []Request{
		{ID: "req_1", Receiver: "rcv_1", Record: "rec_bank", Client: "claude", State: statusDone,
			Created: now.Unix() - 17*60, Ended: now.Unix() - 16*60},
		{ID: "req_2", Receiver: "rcv_1", Record: "rec_bank", Client: "chatgpt", State: statusExpired, Created: now.Unix() - 60},
	}
	p := st.loginPage(st.record("rec_bank"), now, "ru")
	if p.Title != "bank" || p.Subtitle != "ebank.example.com" || p.Badge != nil || p.Edit == nil ||
		*p.Edit != (contract.TabAction{ID: actEdit, Title: "Изменить", Form: formEdit}) {
		t.Fatalf("header %+v", p)
	}
	var acts []string
	for _, a := range p.Actions {
		acts = append(acts, a.ID+":"+a.Title)
	}
	if !slices.Equal(acts, []string{"show:Показать на iPhone", "use_next:Взять следующим",
		"export:Перенести в 1Password", "delete:Удалить логин"}) || p.Actions[2].Export != exportLogin ||
		p.Actions[2].Icon != iconExport || p.Actions[3].Style != contract.ActionDestructive || p.Actions[3].Confirm == "" {
		t.Fatalf("actions %v", acts)
	}
	want := []contract.TabFact{{Label: "Последний вход", Value: "16 мин назад · Claude"},
		{Label: "Сайты", Value: "ebank.example.com, app.example.com"}, {Label: "Подсказка", Value: "work"}}
	if len(p.Blocks) != 1 || p.Blocks[0].Type != contract.BlockFacts || !slices.Equal(p.Blocks[0].Facts, want) {
		t.Fatalf("facts %+v", p.Blocks)
	}

	// The next one: no Use next, the fact says so; used long ago: the time only. Never used: says so.
	p = st.loginPage(st.record("rec_mail"), now, "ru")
	if len(p.Actions) != 3 || p.Actions[0].ID != actShow ||
		!slices.Equal(p.Blocks[0].Facts, []contract.TabFact{{Label: "Последний вход", Value: "1 мин назад"},
			{Label: "Ассистенты возьмут следующим", Value: "Да"}}) {
		t.Fatalf("next login %+v", p)
	}
	if p := st.loginPage(st.record("rec_shop"), now, "en"); p.Subtitle != "www.shop.example" ||
		!slices.Equal(p.Blocks[0].Facts, []contract.TabFact{{Label: "Last login", Value: "not used yet"}}) {
		t.Fatalf("unused login %+v", p)
	}
	for _, rec := range []string{"rec_bank", "rec_mail", "rec_shop"} {
		p := st.loginPage(st.record(rec), now, "de")
		if err := contract.ValidTabPage(&p); err != nil {
			t.Fatalf("%s: %v", rec, err)
		}
	}
}

// TestComputerPage: the state, when it was connected, through what and its last login; Forget and Disconnect; no
// fingerprint.
func TestComputerPage(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.Requests = []Request{{ID: "req_1", Receiver: "rcv_1", Record: "rec_mail", Client: "claude", State: statusDone,
		Created: now.Unix() - 17*60, Ended: now.Unix() - 16*60}}
	p := e.svc.receiverPage(st, &st.Receivers[0], now, "ru")
	if p.Title != "studio-mac" || p.Badge == nil || p.Badge.Text != "не в сети" || p.Subtitle != "был в сети 2 ч назад" || p.Edit != nil {
		t.Fatalf("header %+v", p)
	}
	want := []contract.TabFact{{Label: "Подключён", Value: "12 дек 2026"}, {Label: "Работает через", Value: "Paseo"},
		{Label: "Последний вход", Value: "16 мин назад · mail"}}
	if !slices.Equal(p.Blocks[0].Facts, want) {
		t.Fatalf("facts %+v", p.Blocks[0].Facts)
	}
	if len(p.Actions) != 2 || p.Actions[0].ID != actForget || p.Actions[0].Title != "Забыть выбор логинов" ||
		p.Actions[1].ID != actRevoke || p.Actions[1].Title != "Отключить" || p.Actions[1].Style != contract.ActionDestructive ||
		p.Actions[1].Confirm != "Отключить studio-mac? Ассистенты не смогут входить через него, пока вы не подключите его снова." {
		t.Fatalf("actions %+v", p.Actions)
	}
	if err := contract.ValidTabPage(&p); err != nil {
		t.Fatal(err)
	}
	// This year's day has no year; nothing known about the backends: no fact.
	st.Receivers[0].Created, st.Receivers[0].Backends = time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC).Unix(), nil
	if f := e.svc.receiverPage(st, &st.Receivers[0], now, "en").Blocks[0].Facts; f[0].Value != "Jan 3" || f[1].Label != "Last login" {
		t.Fatalf("facts %+v", f)
	}
}

// TestPages: pages through the service, for the person only, and gone for anything else; their actions run.
func TestPages(t *testing.T) {
	e, mac, _ := setup(t)
	a := e.alice
	rec := e.state(a).Records[0].ID
	for _, q := range [][2]string{{secLogins, rec}, {secReceivers, mac.rcv}} {
		p, err := e.svc.TabPage(e.ctx, a, q[0], q[1])
		if err != nil {
			t.Fatalf("%v: %v", q, err)
		}
		if err := contract.ValidTabPage(&p); err != nil {
			t.Fatal(err)
		}
		m := contract.Manifest{Forms: map[string]contract.Form{formAdd: {}, formEdit: {}, formPair: {}}}
		if err := contract.CheckTabPageForms(p, m.Forms); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range [][2]string{{secLogins, "rec_nope"}, {secReceivers, rowPair}, {secRequests, "x"}, {"", ""},
		{secReceivers, rec}} {
		if _, err := e.svc.TabPage(e.ctx, a, q[0], q[1]); refusalCode(err) != "gone" {
			t.Fatalf("%v: %v", q, err)
		}
	}
	if _, err := e.svc.TabPage(e.ctx, Caller{Acc: a.Acc, Sub: "per_bob"}, secLogins, rec); refusalCode(err) != "gone" {
		t.Fatalf("another person's login: %v", err)
	}
	// The page's actions post as row actions.
	if _, err := e.svc.TabAction(e.ctx, a, contract.TabActionRequest{Section: secReceivers, Row: mac.rcv, Action: actRevoke}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.TabPage(e.ctx, a, secReceivers, mac.rcv); refusalCode(err) != "gone" {
		t.Fatalf("a disconnected computer's page: %v", err)
	}
}

// TestReceiverLabel: a sealed receiver of the browser module reads "Browser (<person>)" in the person's language, or
// "Browser" with no name; every other receiver keeps its own name.
func TestReceiverLabel(t *testing.T) {
	browser := &Receiver{Name: "browser", Mode: wire.ModeSealed, Backends: []string{wire.BackendBrowser}}
	for _, tc := range []struct {
		lang string
		rc   *Receiver
		name string
		want string
	}{
		{"ru", browser, "Alice", "Браузер (Alice)"},
		{"en", browser, "Alice", "Browser (Alice)"},
		{"pl", browser, "Alice", "Przeglądarka (Alice)"},
		{"en", browser, "", "Browser"},
		{"ru", &Receiver{Name: "studio-mac", Mode: wire.ModeKeychain, Backends: []string{wire.BackendPaseo}}, "Alice",
			"studio-mac"},
		{"ru", &Receiver{Name: "server", Mode: wire.ModeMemory, Backends: []string{wire.BackendBrowser}}, "Alice",
			"server"},
		{"ru", &Receiver{Name: "box", Mode: wire.ModeSealed, Backends: []string{wire.BackendPaseo}}, "Alice", "box"},
		// Not the canonical name: the name follows, so a look-alike stands out.
		{"ru", &Receiver{Name: "browser-2", Mode: wire.ModeSealed, Backends: []string{wire.BackendBrowser}}, "Alice",
			"Браузер (Alice) · browser-2"},
		{"en", &Receiver{Name: "evil", Mode: wire.ModeSealed, Backends: []string{wire.BackendBrowser}}, "",
			"Browser · evil"},
	} {
		st := &State{Receivers: []Receiver{*tc.rc}}
		if got := st.receiverLabel(tc.lang, &st.Receivers[0], tc.name); got != tc.want {
			t.Errorf("%s %+v %q: %q, want %q", tc.lang, tc.rc, tc.name, got, tc.want)
		}
	}
}

// TestBrowserReceiverOnTheScreen: the person's name from the request reaches every place the tab names the browser
// module's receiver: its Connections row, its page and the page's questions, the re-pair row and the activity.
func TestBrowserReceiverOnTheScreen(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	if _, st, err := e.svc.load(WithPersonName(e.ctx, "Alice"), e.alice.Acc, e.alice.Sub, false); err != nil ||
		st.name != "Alice" {
		t.Fatalf("load: %q %v", st.name, err)
	}
	st := screenFixture(now)
	st.name = "Alice"
	st.Receivers = append(st.Receivers, Receiver{ID: "rcv_b", Name: "browser", Mode: wire.ModeSealed, Trusted: true,
		Backends: []string{wire.BackendBrowser}, Created: now.Unix() - 60, Seen: now.Unix()})
	st.Requests = []Request{{ID: "req_b", Alias: "mail", Record: "rec_mail", Receiver: "rcv_b", Client: "claude",
		State: statusDone, Created: now.Unix() - 30}}
	doc := e.svc.document(st, now, "ru")
	if r := rowsOf(doc, secReceivers); len(r) != 3 || r[1].ID != "rcv_b" || r[1].Title != "Браузер (Alice)" ||
		r[0].Title != "studio-mac" {
		t.Fatalf("connections %+v", r)
	}
	if r := rowsOf(doc, secRequests); len(r) != 1 || r[0].Subtitle != "вход выполнен · Claude · Браузер (Alice)" {
		t.Fatalf("activity %+v", r)
	}
	p := e.svc.receiverPage(st, &st.Receivers[1], now, "ru")
	if p.Title != "Браузер (Alice)" || !strings.Contains(p.Actions[0].Confirm, "Браузер (Alice)") ||
		!strings.Contains(p.Actions[1].Confirm, "Браузер (Alice)") {
		t.Fatalf("page %+v", p)
	}
	st.Receivers[1].Repair = &Repair{State: repairPending, Code: "1234", Pub: "x"}
	if r := rowsOf(e.svc.document(st, now, "en"), secReceivers)[1]; r.Title != "Browser (Alice)" ||
		r.Subtitle != "Approve on your iPhone · code 1234" {
		t.Fatalf("re-pair %+v", r)
	}
}

// TestTwoBrowserReceivers (SR3-module L5): with two receivers that claim to be the browser module's, every place that
// names them shows their names too, even the canonical one, so a rogue receiver the person was tricked into pairing
// never reads exactly like the module's; a revoked one does not count.
func TestTwoBrowserReceivers(t *testing.T) {
	e := newEnv(t)
	now := e.clock.now()
	st := screenFixture(now)
	st.name = "Alice"
	st.Receivers = append(st.Receivers,
		Receiver{ID: "rcv_b", Name: "browser", Mode: wire.ModeSealed, Trusted: true,
			Backends: []string{wire.BackendBrowser}, Created: now.Unix() - 120, Seen: now.Unix()},
		Receiver{ID: "rcv_x", Name: "browser-2", Mode: wire.ModeSealed, Trusted: true,
			Backends: []string{wire.BackendBrowser}, Created: now.Unix() - 60, Seen: now.Unix()})
	st.Requests = []Request{{ID: "req_x", Alias: "mail", Record: "rec_mail", Receiver: "rcv_x", Client: "claude",
		State: statusDone, Created: now.Unix() - 30}}
	doc := e.svc.document(st, now, "ru")
	r := rowsOf(doc, secReceivers)
	if len(r) != 4 || r[1].Title != "Браузер (Alice) · browser" || r[2].Title != "Браузер (Alice) · browser-2" {
		t.Fatalf("connections %+v", r)
	}
	if a := rowsOf(doc, secRequests); len(a) != 1 || a[0].Subtitle != "вход выполнен · Claude · Браузер (Alice) · browser-2" {
		t.Fatalf("activity %+v", a)
	}
	p := e.svc.receiverPage(st, &st.Receivers[2], now, "ru")
	if p.Title != "Браузер (Alice) · browser-2" || !strings.Contains(p.Actions[1].Confirm, "Браузер (Alice) · browser-2") {
		t.Fatalf("page %+v", p)
	}
	if got := st.receiverLabel("ru", &st.Receivers[1], ""); got != "Браузер · browser" {
		t.Fatalf("confirmation label %q", got)
	}

	// The second one revoked: the canonical one reads alone again.
	st.Receivers[2].Revoked = now.Unix()
	if got := st.receiverLabel("ru", &st.Receivers[1], "Alice"); got != "Браузер (Alice)" {
		t.Fatalf("after the revoke %q", got)
	}
}
