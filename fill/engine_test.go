package fill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/wire"
)

const (
	testLogin    = "bella-marker@example.com"
	testPassword = "MARKER-fill-9c2e-never-leak" //nolint:gosec // G101: a fake marker for the leak checks
	callerTab    = "tab-1"
	siteURL      = "https://shop.example/login"
)

var testOrigins = []string{"https://shop.example"}

// op is one Driver call as the fake saw it: every text argument but Upload's data.
type op struct {
	name, tab, text string
}

// fakeDriver is a Driver over a simulated page that answers the page functions as the real ones would on a one-step
// form (open.js: ready; arm.js: armed with a password field; the upload decrypted as arm.js does, the form sent; the
// probe: the form gone after the send).
type fakeDriver struct {
	tabs     map[string]string // id → URL
	order    []string
	opened   int
	ops      []op
	cfg      map[string]any // the armed round's constants
	slot     string
	sent     bool
	got      [][2]string // login, password the page decrypted
	uploads  [][]byte
	released int
	// refuseAt refuses the n-th call (1-based) and every later one; 0 never.
	refuseAt  int
	uploadErr error
	// precheck is arm.js's answer in check mode.
	precheck map[string]any
	// snapFails fails the first snapFails snapshots with snapErr (-1: every one).
	snapFails int
	snapErr   error
	snaps     int
	// slotAfter is what the page records once it read the upload, in place of "submitted" (EF4: "received", a page
	// function still at work; "late", one that stopped itself before sending).
	slotAfter string
	// armAt and clearAt: when the last fill-mode arm.js and the first clear.js ran.
	armAt, clearAt time.Time
}

func newFake() *fakeDriver {
	return &fakeDriver{tabs: map[string]string{callerTab: siteURL}, order: []string{callerTab}}
}

func (d *fakeDriver) step(name, tab, text string) error {
	d.ops = append(d.ops, op{name, tab, text})
	if d.refuseAt > 0 && len(d.ops) >= d.refuseAt {
		return &Error{Kind: KindRefused, Detail: "test_refused"}
	}
	if tab != "" {
		if _, ok := d.tabs[tab]; !ok {
			return &Error{Kind: KindGone}
		}
	}
	return nil
}

func (d *fakeDriver) Tabs(context.Context) ([]Tab, error) {
	if err := d.step("tabs", "", ""); err != nil {
		return nil, err
	}
	var out []Tab
	for _, id := range d.order {
		if u, ok := d.tabs[id]; ok {
			out = append(out, Tab{ID: id, URL: u})
		}
	}
	return out, nil
}

func (d *fakeDriver) NewTab(_ context.Context, url string) (string, error) {
	if err := d.step("new_tab", "", url); err != nil {
		return "", err
	}
	d.opened++
	id := "tab-own-" + strconv.Itoa(d.opened)
	d.tabs[id] = url
	d.order = append(d.order, id)
	return id, nil
}

func (d *fakeDriver) CloseTab(_ context.Context, tab string) error {
	if err := d.step("close_tab", "", tab); err != nil {
		return err
	}
	delete(d.tabs, tab) // a tab already gone is no error
	return nil
}

func (d *fakeDriver) Reload(_ context.Context, tab string) error {
	return d.step("reload", tab, "")
}

func (d *fakeDriver) Snapshot(_ context.Context, tab string) (Snapshot, error) {
	if err := d.step("snapshot", tab, ""); err != nil {
		return Snapshot{}, err
	}
	if d.snaps++; d.snapFails < 0 || d.snaps <= d.snapFails {
		return Snapshot{}, d.snapErr
	}
	text := "- document:\n"
	if d.cfg != nil && d.slot == "armed" {
		text += "  - textbox " + jsonText(d.cfg["l"]) + " [ref=@e9]\n"
	}
	if !d.sent {
		text += "  - textbox \"Email\" [ref=@e1]\n  - textbox \"Password\" [ref=@e2]\n"
	}
	return Snapshot{URL: d.tabs[tab], Text: text}, nil
}

func (d *fakeDriver) Evaluate(_ context.Context, tab, fn, ref string) (json.RawMessage, error) {
	if err := d.step("evaluate", tab, fn+"\x00"+ref); err != nil {
		return nil, err
	}
	cfg := cfgOf(fn)
	var ans any
	switch {
	case sameSource(fn, openJS):
		ans = "ready"
	case sameSource(fn, armJS) && cfg["x"] == true:
		ans = d.precheck
	case sameSource(fn, armJS):
		d.cfg, d.slot, d.armAt = cfg, "armed", time.Now()
		ans = "armed_password"
		if cfg["v"] == ModeSignup {
			ans = map[string]any{"a": "armed_signup", "d": ""}
		}
	case sameSource(fn, readJS):
		ans = map[string]any{"s": d.slot}
	case sameSource(fn, probeJS):
		ans = map[string]any{"o": true, "pw": !d.sent, "rs": true, "mv": d.sent}
	case sameSource(fn, clearJS):
		if d.clearAt.IsZero() {
			d.clearAt = time.Now()
		}
		ans = 1
	}
	return json.Marshal(ans)
}

func (d *fakeDriver) Upload(_ context.Context, tab, ref, name string, data []byte) error {
	if err := d.step("upload", tab, ref+"\x00"+name); err != nil {
		return err
	}
	d.uploads = append(d.uploads, bytes.Clone(data))
	if d.uploadErr != nil {
		return d.uploadErr
	}
	if d.cfg == nil || ref != "@e9" {
		return &Error{Kind: KindStale}
	}
	u, p, err := open(d.cfg, data)
	if err != nil {
		d.slot = "error"
		return nil //nolint:nilerr // the page's error, read from the slot
	}
	d.got = append(d.got, [2]string{u, p})
	if d.slotAfter != "" {
		d.slot = d.slotAfter
		return nil
	}
	d.slot, d.sent = "submitted", true
	return nil
}

func (d *fakeDriver) Release() { d.released++ }

// sameSource tells whether fn is the page function src with its constants written in.
func sameSource(fn, src string) bool {
	head, _, _ := strings.Cut(src, cfgSlot)
	return strings.HasPrefix(fn, head)
}

// cfgOf decodes the constants of a page function's text.
func cfgOf(fn string) map[string]any {
	i := strings.Index(fn, "const CFG = ")
	if i < 0 {
		return nil
	}
	var cfg map[string]any
	_ = json.NewDecoder(strings.NewReader(fn[i+len("const CFG = "):])).Decode(&cfg)
	return cfg
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// open decrypts an upload as arm.js does.
func open(cfg map[string]any, data []byte) (login, password string, err error) {
	var file struct{ IV, CT string }
	if err := json.Unmarshal(data, &file); err != nil {
		return "", "", err
	}
	k, _ := cfg["k"].(string)
	key, _ := base64.StdEncoding.DecodeString(k)
	iv, _ := base64.StdEncoding.DecodeString(file.IV)
	ct, _ := base64.StdEncoding.DecodeString(file.CT)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", "", err
	}
	pt, err := gcm.Open(nil, iv, ct, nil)
	if err != nil {
		return "", "", err
	}
	var c struct{ U, P string }
	if err := json.Unmarshal(pt, &c); err != nil {
		return "", "", err
	}
	u, _ := base64.StdEncoding.DecodeString(c.U)
	p, _ := base64.StdEncoding.DecodeString(c.P)
	return string(u), string(p), nil
}

func testEngine() *Engine {
	e := New(nil)
	e.PageWait, e.PageGrace, e.Watch, e.ResultWait = 300*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond,
		200*time.Millisecond
	e.Step, e.UploadWait, e.OpenWait = 5*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
	e.SignupResultWait = 250 * time.Millisecond
	return e
}

func fillWith(d Driver, mode string) Result {
	return fillBy(testEngine(), d, mode, time.Now().Add(10*time.Second))
}

func fillBy(e *Engine, d Driver, mode string, deadline time.Time) Result {
	fields := Fields{Login: []byte(testLogin), Password: []byte(testPassword)}
	defer fields.Wipe()
	return e.Fill(context.Background(), d, Request{Tab: callerTab, Origins: testOrigins, Fields: fields,
		Deadline: deadline, Mode: mode})
}

// noValue checks the Driver contract's side of the engine: no value in any argument, an upload of ciphertext only.
func noValue(t *testing.T, d *fakeDriver) {
	t.Helper()
	for _, o := range d.ops {
		if strings.Contains(o.text, testLogin) || strings.Contains(o.text, testPassword) {
			t.Fatalf("a value travelled in a %s argument", o.name)
		}
	}
	for _, u := range d.uploads {
		if bytes.Contains(u, []byte(testPassword)) || bytes.Contains(u, []byte(testLogin)) ||
			bytes.Contains(u, []byte(base64.StdEncoding.EncodeToString([]byte(testPassword)))) {
			t.Fatal("an upload holds a value in clear")
		}
	}
	calls := 0
	for _, o := range d.ops {
		if o.name == "upload" {
			calls++
		}
	}
	if calls != d.released {
		t.Fatalf("%d uploads, %d releases", calls, d.released)
	}
}

// A login over a Driver: in a tab of the engine's own, handed over after done; the caller's tab closed; only those
// two tabs touched; the values only in the ciphertext.
func TestLoginOverDriver(t *testing.T) {
	d := newFake()
	res := fillWith(d, ModeLogin)
	if res.Outcome != Done || res.Tab != "tab-own-1" {
		t.Fatalf("%+v", res)
	}
	if len(d.got) != 1 || d.got[0] != [2]string{testLogin, testPassword} {
		t.Fatalf("the page got %v", d.got)
	}
	if _, open := d.tabs[callerTab]; open {
		t.Fatal("the caller's login tab is still open after the hand-over")
	}
	cleared := 0
	for _, o := range d.ops {
		if o.tab != "" && o.tab != "tab-own-1" {
			t.Fatalf("%s in tab %s", o.name, o.tab)
		}
		if o.name == "evaluate" && sameSource(o.text, clearJS) {
			cleared++
		}
	}
	if cleared != 1 {
		t.Fatalf("cleared %d times", cleared)
	}
	noValue(t, d)
}

// A sign-up over a Driver: in the caller's own tab, which stays; no tab opened.
func TestSignupOverDriver(t *testing.T) {
	d := newFake()
	res := fillWith(d, ModeSignup)
	if res.Outcome != SignedUp || res.Tab != "" || d.opened != 0 {
		t.Fatalf("%+v, opened %d", res, d.opened)
	}
	if _, open := d.tabs[callerTab]; !open {
		t.Fatal("the caller's tab was closed")
	}
	for _, o := range d.ops {
		if o.tab != "" && o.tab != callerTab {
			t.Fatalf("%s in tab %s", o.name, o.tab)
		}
	}
	noValue(t, d)
}

// The wait for the login's tab takes a failed snapshot again within PageWait (the bench's F4: a browser that answers
// before the new tab has a document); a tab that is gone or a refusal ends it at once; failures until PageWait passed
// end it with the snapshot's failure.
func TestWaitPageRetriesSnapshot(t *testing.T) {
	d := newFake()
	d.snapFails, d.snapErr = 3, &Error{Kind: KindFailed}
	if res := fillWith(d, ModeLogin); res.Outcome != Done || d.snaps < 4 {
		t.Fatalf("%+v after %d snapshots", res, d.snaps)
	}
	noValue(t, d)

	for _, c := range []struct {
		err    error
		want   Outcome
		detail string
		snaps  int // the snapshots it took: exactly (> 0) or at least (< 0)
	}{
		{&Error{Kind: KindFailed}, BackendUnavailable, "snapshot", -3},
		{&Error{Kind: KindUnavailable}, BackendUnavailable, "snapshot", -3},
		{&Error{Kind: KindGone}, TargetGone, "snapshot", 1},
		{&Error{Kind: KindRefused, Detail: "test_refused"}, BackendUnavailable, "test_refused", 1},
	} {
		d := newFake()
		d.snapFails, d.snapErr = -1, c.err
		start := time.Now()
		res := fillWith(d, ModeLogin)
		if res.Outcome != c.want || res.Detail != c.detail || res.Tab != "" || len(d.uploads) != 0 {
			t.Fatalf("%v: %+v", c.err, res)
		}
		if c.snaps > 0 && d.snaps != c.snaps || c.snaps < 0 && (d.snaps < -c.snaps || time.Since(start) < 300*time.Millisecond) {
			t.Fatalf("%v: %d snapshots in %v", c.err, d.snaps, time.Since(start))
		}
		noValue(t, d)
	}
}

// A refusal before any value reached a page ends backend_unavailable with the refusal's detail, at any such step;
// after it, no tab is handed over.
func TestRefusedDriver(t *testing.T) {
	total := len(func() *fakeDriver { d := newFake(); fillWith(d, ModeLogin); return d }().ops)
	// The last call closes the caller's login tab: a failure there never takes the hand-over back.
	for n := 1; n < total; n++ {
		d := newFake()
		d.refuseAt = n
		res := fillWith(d, ModeLogin)
		if res.Tab != "" {
			t.Fatalf("refused at %d: a tab handed over", n)
		}
		if len(d.uploads) == 0 && (res.Outcome != BackendUnavailable || res.Detail != "test_refused") {
			t.Fatalf("refused at %d: %+v", n, res)
		}
		noValue(t, d)
	}
}

// An upload the driver failed before anything reached the browser (Unsent) leaves the page untouched: its detail, no
// clear, a release all the same.
func TestUnsentUpload(t *testing.T) {
	d := newFake()
	d.uploadErr = &Error{Kind: KindUnavailable, Detail: "drop_dir", Unsent: true}
	res := fillWith(d, ModeLogin)
	if res.Outcome != BackendUnavailable || res.Detail != "drop_dir" {
		t.Fatalf("%+v", res)
	}
	for _, o := range d.ops {
		if o.name == "evaluate" && sameSource(o.text, clearJS) {
			t.Fatal("cleared a page no value reached")
		}
	}
	noValue(t, d)

	// The same error without Unsent: the bytes may have reached the page, so it is cleared.
	d = newFake()
	d.uploadErr = &Error{Kind: KindUnavailable}
	if res := fillWith(d, ModeLogin); res.Outcome != BackendUnavailable || res.Detail != "upload" {
		t.Fatalf("%+v", res)
	}
	if last := d.ops[len(d.ops)-2]; last.name != "evaluate" || !sameSource(last.text, clearJS) {
		t.Fatalf("not cleared: %v", last.name)
	}
}

// The pre-check: one Tabs, one arm.js in check mode with the login's hash, never the login; the rules sanitised.
func TestPrecheckOverDriver(t *testing.T) {
	d := newFake()
	d.precheck = map[string]any{"a": "ok", "r": map[string]any{"min": 12, "max": 64.5, "pattern": "[a-z]+\n",
		"rules": "minlength: 12;"}}
	res := testEngine().Precheck(context.Background(), d, PrecheckRequest{Tab: callerTab, Origins: testOrigins,
		Login: testLogin})
	want := Rules{MinLength: 12}
	want.PasswordRules = "minlength: 12;"
	if !res.OK() || res.Rules != want {
		t.Fatalf("%+v", res)
	}
	if len(d.ops) != 2 || d.ops[0].name != "tabs" || d.ops[1].name != "evaluate" {
		t.Fatalf("ops %v", d.ops)
	}
	cfg := cfgOf(d.ops[1].text)
	if cfg["h"] != float64(loginHash(testLogin)) || cfg["e"] != true || cfg["k"] != nil {
		t.Fatalf("cfg %v", cfg)
	}
	noValue(t, d)

	d = newFake()
	d.tabs[callerTab] = "https://evil.example/register"
	if res := testEngine().Precheck(context.Background(), d, PrecheckRequest{Tab: callerTab, Origins: testOrigins}); res.Outcome != WrongSite || res.Detail != "tab_origin" {
		t.Fatalf("%+v", res)
	}
}

// Requests the engine refuses before any driver call.
func TestBadRequests(t *testing.T) {
	e := testEngine()
	for name, req := range map[string]Request{
		"bad tab":     {Tab: "a/b", Origins: testOrigins, Fields: Fields{Password: []byte("x")}},
		"bad mode":    {Tab: callerTab, Origins: testOrigins, Fields: Fields{Password: []byte("x")}, Mode: "other"},
		"no origins":  {Tab: callerTab, Fields: Fields{Password: []byte("x")}},
		"no password": {Tab: callerTab, Origins: testOrigins},
	} {
		d := newFake()
		if res := e.Fill(context.Background(), d, req); res.Outcome != TargetGone && res.Outcome != EnvelopeInvalid ||
			len(d.ops) != 0 {
			t.Errorf("%s: %+v after %d calls", name, res, len(d.ops))
		}
	}
}

// kindOf: an *Error by its kind, the context's errors as the deadline, anything else as unavailable.
func TestErrorKinds(t *testing.T) {
	for err, want := range map[error]ErrorKind{
		&Error{Kind: KindStale}:                   KindStale,
		context.DeadlineExceeded:                  kindDeadline,
		errors.New("other"):                       KindUnavailable,
		&Error{Kind: KindRefused, Detail: "Bad!"}: KindRefused,
	} {
		if got := kindOf(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
	if r := fail(&Error{Kind: KindRefused, Detail: "Bad!"}, "arm"); r.Detail != "refused" {
		t.Fatalf("a detail that is no code: %+v", r)
	}
}

// The detail codes are the receiver API's.
func TestDetailCodeIsWire(t *testing.T) {
	if detailCode.String() != wire.DetailCode.String() || TabSyntax.String() != wire.TabSyntax.String() {
		t.Fatal("fill's codes differ from wire's")
	}
}

// loginHash is arm.js's: the same vectors as pagetest's.
func TestLoginHash(t *testing.T) {
	for s, want := range map[string]uint32{"alice@example.com": 2493822278, "  Alice@Example.COM ": 2493822278,
		"Łucja.Żak@example.com": 3636427451, "": 2166136261} {
		if got := loginHash(s); got != want {
			t.Errorf("%q: %d, want %d", s, got, want)
		}
	}
}

// The pause after the pop-up opened is a random 300-700 ms.
func TestOpenPause(t *testing.T) {
	lo, hi := time.Hour, time.Duration(0)
	for range 2000 {
		d := openPause()
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo < 300*time.Millisecond || hi > 700*time.Millisecond || hi-lo < 300*time.Millisecond {
		t.Fatalf("pauses from %v to %v", lo, hi)
	}
}

// The word lists are a JSON object of strings with every list the page functions read.
func TestWordsFile(t *testing.T) {
	var w map[string]any
	if err := json.Unmarshal(wordsJSON, &w); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"_source", "triggerText", "triggerAttr", "stop", "loginField", "searchField",
		"signup", "signupPath", "signupStop", "currentPassword", "changePassword", "mailField", "userField",
		"forgotPassword", "logout"} {
		if v, ok := w[k].(string); !ok || v == "" {
			t.Fatalf("js/words.json: %s missing or not a string", k)
		}
	}
	for k, v := range w {
		if _, ok := v.(string); !ok {
			t.Fatalf("js/words.json: %s is not a string", k)
		}
	}
}

// A sign-up's watch never ends with a login's outcome, whatever the probe reads (EF2, the bench's F11): every
// reading, early or at the end, is signed_up, signup_unclear or "keep watching" (early only).
func TestSignupWatchOutcomes(t *testing.T) {
	const flags = 18
	for bits := range 1 << flags {
		b := func(i int) bool { return bits&(1<<i) != 0 }
		r := reading{O: b(0), Pw: b(1), Otp: b(2), Lg: b(3), Err: b(4), Kept: b(5), Rs: b(6), Mv: b(7), Cap: b(8),
			Li: b(9), Nx: b(10), Fe: b(11), Ac: b(12), Nq: b(13), St: b(14), Rz: b(15), Bd: b(16), Es: b(17)}
		for _, same := range []int{1, 2, sameDocDone} {
			for _, early := range []bool{true, false} {
				res, ok := decideSignup(r, same, early)
				// EF3: what decides a reading of a password field on the site's origin that is neither a field of the
				// fill's marked invalid, nor the site's login form, nor the account page.
				other := r.O && r.Pw && !r.Err && !r.Li && (!r.Ac || r.Cap)
				switch {
				case !ok && early:
				case !ok:
					t.Fatalf("%+v at the end: no decision", r)
				case res.Outcome != SignedUp && res.Outcome != SignupUnclear:
					t.Fatalf("%+v (same %d, early %v): %s", r, same, early, res.Outcome)
				case !detailCode.MatchString(res.Detail) && res.Detail != "":
					t.Fatalf("%+v: detail %q", r, res.Detail)
				case r.Cap && res.Outcome == SignedUp && r.O && !r.Otp:
					t.Fatalf("%+v: signed_up beside a challenge", r)
				case other && early && !r.Mv:
					// F15: never decided on the same document while it shows a password field.
					t.Fatalf("%+v (same %d): decided early on the same document: %+v", r, same, res)
				case other && r.Fe && res.Detail != "field_error":
					// F17: a field of the agent's part marked invalid beside the form wins over a challenge.
					t.Fatalf("%+v (early %v): %+v, want field_error", r, early, res)
				case r.O && r.Pw && r.Ac && !r.Cap && !r.Err && res != result(SignedUp, "account"):
					// F14: the account page with a password change form is signed_up.
					t.Fatalf("%+v: %+v, want signed_up/account", r, res)
				case res.Detail == "form_reset" && (!r.Rz || !r.Pw):
					// EF6 (F28): form_reset only for a form shown again with every field empty.
					t.Fatalf("%+v: form_reset", r)
				case res.Detail == "no_effect" && (early || !r.unanswered() || !r.Pw):
					// EF6 (F27): no_effect only at the end, and only when nothing answered the send.
					t.Fatalf("%+v (early %v): no_effect", r, early)
				case res.Outcome == SignupUnclear && res.Detail == "form_stays" && r.Rz:
					t.Fatalf("%+v: form_stays for a reset form", r)
				case res.Outcome == SignedUp && r.Es && r.O && !r.Otp && !r.Pw && !r.Ac:
					// EF8 (F33): an HTTP error status after the send is never signed_up (a code step or the account
					// page aside).
					t.Fatalf("%+v (early %v): signed_up on an HTTP error status", r, early)
				case res.Outcome == SignedUp && r.Bd && r.O && !r.Otp && !r.Pw:
					// EF7 (F36): a bare answer document (which holds no field) is never signed_up.
					t.Fatalf("%+v: signed_up on a bare answer", r)
				}
			}
		}
	}
}

// EF6: a login's watch never claims more than it saw, whatever the probe reads: rejected only when the password went
// out and a field still asks for it or one is marked invalid (never for the site's login step again, never when nothing
// answered the send; EF7: never with no request after the send, never beside a challenge that came up after it), done
// never for a page that offers a log-in without a session or shows the login step again,
// login_sent never for the login step drawn anew.
func TestLoginWatchHonest(t *testing.T) {
	const flags = 19
	for bits := range 1 << flags {
		b := func(i int) bool { return bits&(1<<i) != 0 }
		r := reading{O: b(0), Pw: b(1), Otp: b(2), Lg: b(3), Err: b(4), Kept: b(5), Rs: b(6), Mv: b(7), Cap: b(8),
			Fe: b(9), Nq: b(10), St: b(11), Ls: b(12), Lo: b(13), Ck: b(15), Em: b(16), Es: b(17), So: b(18)}
		afterPassword := b(14)
		for _, same := range []int{1, 2, sameDocDone} {
			for _, early := range []bool{true, false} {
				res, next, ok := decide(r, afterPassword, same, early)
				switch {
				case !ok && early:
				case !ok:
					t.Fatalf("%+v at the end: no decision", r)
				case next:
				case !detailCode.MatchString(res.Detail) && res.Detail != "":
					t.Fatalf("%+v: detail %q", r, res.Detail)
				case !afterPassword && (res.Outcome == Rejected || res.Outcome == Done):
					t.Fatalf("%+v: %s after a login-only round", r, res.Outcome)
				case res.Outcome == Rejected && r.Ls && !r.Pw && !r.Err:
					t.Fatalf("%+v (early %v): rejected for the login step again", r, early)
				case res.Outcome == Rejected && r.unanswered() && !r.Err && !early:
					t.Fatalf("%+v: rejected though nothing answered the send", r)
				case res.Outcome == Rejected && res.Detail == "asked_again" && !r.Mv:
					t.Fatalf("%+v: asked_again on the same document", r)
				case res.Outcome == Done && r.O && (r.Lo || r.Ls):
					t.Fatalf("%+v (early %v): done for a page that offers a log-in or the login step", r, early)
				case res.Outcome == LoginSent && r.Ls:
					t.Fatalf("%+v: login_sent for the login step drawn anew", r)
				case res.Detail == "no_effect" && (early || !r.unanswered()):
					t.Fatalf("%+v (early %v): no_effect", r, early)
				case res.Outcome == Rejected && r.Nq:
					// EF7 (SR-D I2, F34): with no request after the send, never rejected.
					t.Fatalf("%+v (early %v): rejected with no request after the send", r, early)
				case res.Outcome == Rejected && r.Cap && r.Ck && (r.Pw || r.Lg) && !r.Err && !r.Em && !early:
					t.Fatalf("%+v: rejected beside a challenge that came up after the send", r)
				case res.Outcome == Done && r.O && r.Es:
					// EF8 (F33): an interim answer (an HTTP error status) is never done.
					t.Fatalf("%+v (early %v): done on an HTTP error status", r, early)
				case res.Outcome == Done && r.O && !r.Rs && !r.So && !early:
					// EF8: a page still loading is done only beside a session sign (an early reading is always loaded:
					// the watch decides early only then).
					t.Fatalf("%+v (early %v): done on a page still loading without a session sign", r, early)
				case res.Detail == "password_form" && r.Em:
					// SR-D L1: the site's error message says it refused the password: never password_form.
					t.Fatalf("%+v: password_form beside the site's error message", r)
				}
			}
		}
	}
}

// EF4: every round's arm carries the page function's deadline (CFG.t, ms): UploadWait plus the result wait, the longer
// SignupResultWait for a sign-up. The engine waits for the slot until lateMargin past it (counted from the arm answer),
// so that a page function still at work when the engine reports can no longer fill or send; only then does it clear.
// A slot that says "late" (the page function stopped itself before sending) ends timeout/page_late, a sign-up too:
// nothing was sent, so never signup_unclear.
func TestPageDeadline(t *testing.T) {
	e := testEngine()
	for _, c := range []struct {
		mode string
		t    time.Duration
		res  Result
	}{
		{ModeLogin, e.UploadWait + e.ResultWait, result(Timeout, "page_result")},
		{ModeSignup, e.UploadWait + e.SignupResultWait, result(SignupUnclear, "page_result")},
	} {
		d := newFake()
		d.slotAfter = "received" // the page read the file and never said what came of it
		if res := fillWith(d, c.mode); res != c.res {
			t.Fatalf("%q: %+v", c.mode, res)
		}
		if got := d.cfg["t"]; got != float64(c.t.Milliseconds()) {
			t.Fatalf("%q: CFG.t %v, want %d", c.mode, got, c.t.Milliseconds())
		}
		if waited := d.clearAt.Sub(d.armAt); waited < c.t+lateMargin {
			t.Fatalf("%q: cleared %v after the arm, before the page's deadline and the margin (%v)", c.mode, waited,
				c.t+lateMargin)
		}
		noValue(t, d)

		d = newFake()
		d.slotAfter = "late"
		if res := fillWith(d, c.mode); res != result(Timeout, "page_late") || d.clearAt.IsZero() {
			t.Fatalf("%q: %+v, cleared %v", c.mode, res, !d.clearAt.IsZero())
		}
		noValue(t, d)
	}

	// Near the fill's deadline the page's time (450 ms here) is cut to end lateMargin before it.
	d := newFake()
	fillBy(e, d, ModeSignup, time.Now().Add(lateMargin+300*time.Millisecond))
	if got, _ := d.cfg["t"].(float64); got <= 0 || got > 300 {
		t.Fatalf("CFG.t %v ms", got)
	}
}
