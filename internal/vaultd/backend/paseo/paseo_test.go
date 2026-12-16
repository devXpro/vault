package paseo_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
	"github.com/devXpro/vault/internal/wire"
)

const (
	markerLogin    = "alice-marker-login@example.com"
	markerPassword = "MARKER-pw-7f3a9c-never-leak" //nolint:gosec // G101: a fake marker for the leak checks
)

var origins = []string{"https://bank.example"}

func newBackend(t *testing.T, f *paseotest.Fake) *paseo.Backend {
	t.Helper()
	b, err := paseo.New(f.Server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	shorten(b)
	return b
}

// shorten sets test timings: a probe every 10 ms, a watch of about 28 readings, 200 ms for a pop-up to open, 100 ms
// of grace for a page whose snapshot shows no text box.
func shorten(b *paseo.Backend) {
	b.PageWait, b.Watch, b.ResultWait, b.Step, b.UploadWait = 300*time.Millisecond, 300*time.Millisecond,
		200*time.Millisecond, 5*time.Millisecond, 200*time.Millisecond
	b.OpenWait = 200 * time.Millisecond
	b.PageGrace = 100 * time.Millisecond
}

func fill(t *testing.T, b *paseo.Backend, target string) backend.FillResult {
	t.Helper()
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	defer fields.Wipe()
	return b.Fill(context.Background(), backend.FillRequest{Target: target, Origins: origins, Fields: fields,
		Deadline: time.Now().Add(10 * time.Second)})
}

// noLeak checks that no tool argument carried a value, and that no drop file is left.
func noLeak(t *testing.T, f *paseotest.Fake) {
	t.Helper()
	f.Lock()
	defer f.Unlock()
	for _, c := range f.Calls {
		if strings.Contains(c.Raw, markerPassword) || strings.Contains(c.Raw, markerLogin) {
			t.Fatalf("a value travelled in a %s argument", c.Tool)
		}
	}
	if len(f.AgentTouched) > 0 {
		t.Fatalf("vaultd worked in the agent's own tab: %v", f.AgentTouched)
	}
	for _, p := range f.Uploaded {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("drop file left behind")
		}
	}
	_ = filepath.WalkDir(f.Cwd, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(path) //nolint:gosec // G304: the test's own temp dir
		if strings.Contains(string(data), markerPassword) || strings.Contains(string(data), markerLogin) {
			t.Fatalf("a value is in %s", filepath.Base(path))
		}
		return nil
	})
}

func check(t *testing.T, got backend.FillResult, want backend.Outcome, detail string) {
	t.Helper()
	if got.Outcome != want || detail != "*" && got.Detail != detail {
		t.Fatalf("got %s/%s, want %s/%s", got.Outcome, got.Detail, want, detail)
	}
}

// checkHandedOver checks that the result names vaultd's own open tab, which browser_list_tabs now lists as the only tab.
func checkHandedOver(t *testing.T, f *paseotest.Fake, res backend.FillResult) {
	t.Helper()
	ids := f.TabIDs()
	if res.Tab == "" || res.Tab == f.Browser || len(ids) != 1 || ids[0] != res.Tab {
		t.Fatalf("tab %q, listed %v", res.Tab, ids)
	}
	if !wire.TabSyntax.MatchString(res.Tab) {
		t.Fatalf("tab %q is not a valid report tab", res.Tab)
	}
}

func TestOneStepLogin(t *testing.T) {
	for _, sse := range []bool{false, true} {
		f := paseotest.New(t.TempDir())
		f.SSE = sse
		b := newBackend(t, f)
		res := fill(t, b, f.Target())
		check(t, res, backend.Done, "")
		if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
			t.Fatalf("the page did not get the values: %d", len(f.Got))
		}
		// The fill ran in a tab vaultd opened at the agent tab's page; it was emptied and handed to the agent, whose
		// login tab was closed (no reload: the session lives in the new tab).
		if len(f.Opened) != 1 || f.Opened[0] != f.URL || f.Closed != 0 || f.OpenTabs() != 1 || f.AgentReloads != 0 ||
			f.AgentCloses != 1 || f.AgentTabOpen() {
			t.Fatalf("tabs: opened %v closed %d reloads %d agent closes %d", f.Opened, f.Closed, f.AgentReloads,
				f.AgentCloses)
		}
		checkHandedOver(t, f, res)
		if f.Cleared == 0 || f.ClearMarks[0] == "" {
			t.Fatalf("not cleared after done: %d %v", f.Cleared, f.ClearMarks)
		}
		noLeak(t, f)
		dir := filepath.Join(f.Cwd, paseo.DropDir)
		fi, err := os.Stat(dir)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("drop dir mode: %v %v", fi, err)
		}
		gi, err := os.ReadFile(filepath.Join(dir, ".gitignore")) //nolint:gosec // G304: test temp dir
		if err != nil || string(gi) != "*\n" {
			t.Fatalf(".gitignore: %q %v", gi, err)
		}
		f.Close()
	}
}

func TestTwoStepLogin(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Forms = []paseotest.Form{{Login: true}, {Password: true}}
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
	if len(f.Got) != 2 || len(f.Uploaded) != 2 || f.Uploaded[0] == f.Uploaded[1] {
		t.Fatalf("want two rounds with two files, got %d/%d", len(f.Got), len(f.Uploaded))
	}
	// The login-only round's file carries the login only; the password round's both.
	if f.Got[0].Login != markerLogin || f.Got[0].Password != "" || f.Got[1].Login != markerLogin ||
		f.Got[1].Password != markerPassword {
		t.Fatal("the files did not carry what their rounds fill")
	}
	noLeak(t, f)
}

func TestOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		set    func(f *paseotest.Fake)
		target func(f *paseotest.Fake) string
		want   backend.Outcome
		detail string
	}{
		{"tab on another site", func(f *paseotest.Fake) { f.URL = "https://evil.example/login" }, nil,
			backend.WrongSite, "tab_origin"},
		{"lookalike subdomain", func(f *paseotest.Fake) { f.URL = "https://bank.example.evil.example/" }, nil,
			backend.WrongSite, "tab_origin"},
		{"unknown tab", nil, func(f *paseotest.Fake) string { return "paseo:" + f.Agent + "/1765480000000-ffff" },
			backend.TargetGone, "no_tab"},
		{"unknown agent", nil, func(f *paseotest.Fake) string { return "paseo:other-agent/" + f.Browser },
			backend.TargetGone, "list_tabs"},
		{"bad target", nil, func(*paseotest.Fake) string { return "paseo:no-slash" }, backend.TargetGone, "bad_target"},
		{"paseo down", func(f *paseotest.Fake) { f.Down = true }, nil, backend.BackendUnavailable, "list_tabs"},
		{"browser disabled", func(f *paseotest.Fake) { f.ToolErr["browser_list_tabs"] = "browser_disabled" }, nil,
			backend.BackendUnavailable, "list_tabs"},
		{"no tab of its own", func(f *paseotest.Fake) { f.ToolErr["browser_new_tab"] = "browser_host_ambiguous" },
			nil, backend.BackendUnavailable, "new_tab"},
		{"own tab refused", func(f *paseotest.Fake) { f.ToolErr["browser_new_tab"] = "browser_denied" },
			nil, backend.BackendUnavailable, "new_tab"},
		{"new tab is the agent's", func(f *paseotest.Fake) { f.NewTabID = f.Browser }, nil,
			backend.BackendUnavailable, "new_tab"},
		{"own tab lands elsewhere", func(f *paseotest.Fake) { f.LandOn = "https://evil.example/login" }, nil,
			backend.WrongSite, "page_origin"},
		{"page builtins replaced", func(f *paseotest.Fake) { f.ArmAnswer = "tampered" }, nil,
			backend.BackendUnavailable, "page_builtins"},
		{"a sign-up form", func(f *paseotest.Fake) { f.ArmAnswer = "signup" }, nil, backend.NoLoginForm, "signup"},
		{"form turned into sign-up after the arm", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "no_submit", "signup" },
			nil, backend.NoLoginForm, "signup"},
		{"form posts to another origin", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "wrong_site", "form_action" },
			nil, backend.WrongSite, "form_action"},
		{"form sends by GET", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "no_submit", "form_method" },
			nil, backend.NoLoginForm, "form_method"},
		{"no text field", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{}} }, nil,
			backend.NoLoginForm, "no_fields"},
		{"top is cross-origin", func(f *paseotest.Fake) { f.ArmAnswer = "wrong_site" }, nil,
			backend.WrongSite, "arm"},
		{"cannot send", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{Login: true, Password: true, NoSubmit: true}} },
			nil, backend.NoLoginForm, "no_submit"},
		{"wrong password", func(f *paseotest.Fake) { f.After.Password = true }, nil, backend.Rejected, ""},
		{"one-time code", func(f *paseotest.Fake) { f.After.OTP = true }, nil, backend.NeedsCode, ""},
		{"moved to the app's origin", func(f *paseotest.Fake) { f.After.OtherOrigin = true }, nil,
			backend.Done, "left_origin"},
		{"password step on another origin", func(f *paseotest.Fake) {
			f.Forms = []paseotest.Form{{Login: true}}
			f.After.OtherOrigin = true
		}, nil, backend.WrongSite, "next_step_origin"},
		{"page never reads the file", func(f *paseotest.Fake) { f.NoRead = true }, nil, backend.Timeout,
			"page_result"},
		{"field value reset", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "not_accepted", "value_reset" },
			nil, backend.NotAccepted, "value_reset"},
		{"submit stays disabled", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "not_accepted", "button_disabled" },
			nil, backend.NotAccepted, "button_disabled"},
		{"builtins replaced before the values pass an await", func(f *paseotest.Fake) {
			f.Refuse, f.RefuseCode = "error", "page_builtins"
		}, nil, backend.BackendUnavailable, "page_builtins"},
		{"login step, nothing asked", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{Login: true}} }, nil,
			backend.LoginSent, ""},
		{"login step, then a code", func(f *paseotest.Fake) {
			f.Forms = []paseotest.Form{{Login: true}}
			f.After.OTP = true
		}, nil, backend.NeedsCode, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			if c.set != nil {
				c.set(f)
			}
			target := f.Target()
			if c.target != nil {
				target = c.target(f)
			}
			check(t, fill(t, newBackend(t, f), target), c.want, c.detail)
			noLeak(t, f)
		})
	}
}

// Every outcome after a hand-over empties what vaultd filled (SR2 H1). After done, needs_code and login_sent vaultd's
// tab stays open for the agent and its login tab is closed; after every other outcome vaultd's tab is closed and the
// agent's stays.
func TestEveryOutcomeClears(t *testing.T) {
	cases := []struct {
		name     string
		set      func(f *paseotest.Fake)
		want     backend.Outcome
		keepsTab bool // vaultd's tab is handed to the agent
	}{
		{"done", nil, backend.Done, true},
		{"done, then another origin", func(f *paseotest.Fake) { f.After.OtherOrigin = true }, backend.Done, true},
		{"needs a code", func(f *paseotest.Fake) { f.After.OTP = true }, backend.NeedsCode, true},
		{"rejected", func(f *paseotest.Fake) { f.After.Password = true }, backend.Rejected, false},
		{"cannot send", func(f *paseotest.Fake) {
			f.Forms = []paseotest.Form{{Login: true, Password: true, NoSubmit: true}}
		}, backend.NoLoginForm, false},
		{"form posts elsewhere", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "wrong_site", "form_action" },
			backend.WrongSite, false},
		{"two steps", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{Login: true}, {Password: true}} },
			backend.Done, true},
		{"login sent", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{Login: true}} }, backend.LoginSent, true},
		{"login rejected", func(f *paseotest.Fake) {
			f.Forms = []paseotest.Form{{Login: true}}
			f.Script = [][]paseotest.Reading{{{O: true, Lg: true, Kept: true, Rs: true}}}
		}, backend.LoginRejected, false},
		{"not accepted", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "not_accepted", "value_reset" },
			backend.NotAccepted, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			if c.set != nil {
				c.set(f)
			}
			got := fill(t, newBackend(t, f), f.Target())
			if got.Outcome != c.want {
				t.Fatalf("outcome %s, want %s", got.Outcome, c.want)
			}
			if f.Cleared != 1 {
				t.Fatalf("cleared %d times, want once", f.Cleared)
			}
			if open := f.OpenTabs(); open != map[bool]int{true: 1, false: 0}[c.keepsTab] {
				t.Fatalf("vaultd's tabs left open: %d", open)
			}
			if f.AgentReloads != 0 {
				t.Fatalf("agent tab reloaded %d times", f.AgentReloads)
			}
			if c.keepsTab {
				checkHandedOver(t, f, got)
				if f.AgentCloses != 1 || f.AgentTabOpen() {
					t.Fatalf("agent's login tab closes: %d", f.AgentCloses)
				}
			} else if got.Tab != "" || f.AgentCloses != 0 || !f.AgentTabOpen() {
				t.Fatalf("tab %q handed over after %s, agent closes %d", got.Tab, c.want, f.AgentCloses)
			}
			noLeak(t, f)
		})
	}
}

// A failure to close the agent's login tab does not turn done into a failure: the tab is still reported.
func TestHandOverSurvivesCloseFailure(t *testing.T) {
	for _, code := range []string{"browser_timeout", "browser_denied", "browser_tab_not_found", "browser_unknown_error"} {
		f := paseotest.New(t.TempDir())
		f.AgentCloseErr = code
		var logs bytes.Buffer
		b, err := paseo.New(f.Server.URL, slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		shorten(b)
		res := fill(t, b, f.Target())
		check(t, res, backend.Done, "")
		if res.Tab == "" || f.OpenTabs() != 1 || f.Closed != 0 || f.AgentCloses != 0 {
			t.Fatalf("%s: tab %q open %d closed %d", code, res.Tab, f.OpenTabs(), f.Closed)
		}
		if gone := code == "browser_tab_not_found"; gone == strings.Contains(logs.String(), paseo.DetailAgentTabOpen) {
			t.Fatalf("%s: log detail missing or unexpected: %s", code, logs.String())
		}
		noLeak(t, f)
		f.Close()
	}
}

// When the field-clearing function cannot run (tried twice), the tab may still hold a value: it is not handed over
// and it is closed after every outcome, needs_code included (SR3 L2).
func TestNoHandOverWithoutClear(t *testing.T) {
	for _, want := range []backend.Outcome{backend.Done, backend.NeedsCode, backend.LoginSent} {
		f := paseotest.New(t.TempDir())
		f.ClearFails = true
		f.After.OTP = want == backend.NeedsCode
		if want == backend.LoginSent {
			f.Forms = []paseotest.Form{{Login: true}}
		}
		res := fill(t, newBackend(t, f), f.Target())
		if res.Outcome != want {
			t.Fatalf("outcome %s, want %s", res.Outcome, want)
		}
		if res.Tab != "" || f.AgentCloses != 0 || !f.AgentTabOpen() {
			t.Fatalf("%s: tab %q agent closes %d", want, res.Tab, f.AgentCloses)
		}
		// vaultd's tab closed; after done the agent's is reloaded, as before the hand-over.
		wantReloads := map[bool]int{true: 1, false: 0}[want == backend.Done]
		if f.OpenTabs() != 0 || f.Closed != 1 || f.AgentReloads != wantReloads || f.Cleared != 0 {
			t.Fatalf("%s: open %d closed %d reloads %d cleared %d", want, f.OpenTabs(), f.Closed, f.AgentReloads,
				f.Cleared)
		}
		noLeak(t, f)
		f.Close()
	}
}

// A clear that fails once is tried again: the tab is handed over all the same.
func TestClearRetried(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.ClearFailOnce = true
	f.After.OTP = true
	res := fill(t, newBackend(t, f), f.Target())
	check(t, res, backend.NeedsCode, "")
	if f.Cleared != 1 || res.Tab == "" || f.OpenTabs() != 1 || f.AgentCloses != 1 {
		t.Fatalf("cleared %d tab %q open %d agent closes %d", f.Cleared, res.Tab, f.OpenTabs(), f.AgentCloses)
	}
	noLeak(t, f)
}

// A failure before any value reached the page closes vaultd's tab without a clear.
func TestEarlyFailureClosesTab(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Forms = []paseotest.Form{{}}
	check(t, fill(t, newBackend(t, f), f.Target()), backend.NoLoginForm, "no_fields")
	if f.Cleared != 0 || f.OpenTabs() != 0 || f.Closed != 1 || f.AgentReloads != 0 {
		t.Fatalf("cleared %d open %d closed %d reloads %d", f.Cleared, f.OpenTabs(), f.Closed, f.AgentReloads)
	}
}

// The record's login page, when its site text names one, is where vaultd's tab opens.
func TestRecordLoginURL(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	b := newBackend(t, f)
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	defer fields.Wipe()
	res := b.Fill(context.Background(), backend.FillRequest{Target: f.Target(), Origins: origins, Fields: fields,
		URL: "https://bank.example/signin?step=1", Deadline: time.Now().Add(10 * time.Second)})
	check(t, res, backend.Done, "")
	if len(f.Opened) != 1 || f.Opened[0] != "https://bank.example/signin?step=1" {
		t.Fatalf("opened %v", f.Opened)
	}
	noLeak(t, f)
}

func TestDeadline(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Delay = 300 * time.Millisecond
	b := newBackend(t, f)
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	res := b.Fill(context.Background(), backend.FillRequest{Target: f.Target(), Origins: origins, Fields: fields,
		Deadline: time.Now().Add(100 * time.Millisecond)})
	check(t, res, backend.Timeout, "deadline")
}

func TestWorkspaceChecks(t *testing.T) {
	f := paseotest.New("relative/path")
	defer f.Close()
	check(t, fill(t, newBackend(t, f), f.Target()), backend.BackendUnavailable, "workspace")

	// A drop directory that is a link elsewhere is refused.
	cwd := t.TempDir()
	other := t.TempDir()
	if err := os.Symlink(other, filepath.Join(cwd, paseo.DropDir)); err != nil {
		t.Fatal(err)
	}
	f2 := paseotest.New(cwd)
	defer f2.Close()
	check(t, fill(t, newBackend(t, f2), f2.Target()), backend.BackendUnavailable, "drop_dir")
	entries, _ := os.ReadDir(other)
	if len(entries) != 0 {
		t.Fatal("wrote through the link")
	}
}

func TestOnlyLoopback(t *testing.T) {
	for _, u := range []string{"http://192.168.1.10:6767", "https://127.0.0.1:6767", "http://example.com:6767",
		"http://127.0.0.1:6767/mcp"} {
		if _, err := paseo.New(u, nil); err == nil {
			t.Errorf("accepted %s", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:6767", "http://localhost:6767", "http://[::1]:6767"} {
		if _, err := paseo.New(u, nil); err != nil {
			t.Errorf("refused %s", u)
		}
	}
}

func TestValidTarget(t *testing.T) {
	b, _ := paseo.New(paseo.DefaultBase, nil)
	for _, s := range []string{"paseo:ag_1/tab_2", "paseo:3f9a-11/1765480000000-abc"} {
		if !b.ValidTarget(s) {
			t.Errorf("refused %s", s)
		}
	}
	for _, s := range []string{"paseo:ag", "paseo:/x", "browser:a/b", "paseo:a/b/c", "paseo:a b/c", ""} {
		if b.ValidTarget(s) {
			t.Errorf("accepted %s", s)
		}
	}
}

// Readings for the watch tests: r(...) is a loaded page on an allowed origin with the named marks.
func r(marks ...string) paseotest.Reading {
	rd := paseotest.Reading{O: true, Rs: true}
	for _, m := range marks {
		switch m {
		case "pw":
			rd.Pw = true
		case "otp":
			rd.Otp = true
		case "lg":
			rd.Lg = true
		case "err":
			rd.Err = true
		case "kept":
			rd.Kept = true
		case "away":
			rd.O = false
		case "loading":
			rd.Rs = false
		case "mv":
			rd.Mv = true
		}
	}
	return rd
}

func times(n int, rd paseotest.Reading) []paseotest.Reading {
	out := make([]paseotest.Reading, n)
	for i := range out {
		out[i] = rd
	}
	return out
}

// alternate is n readings, a and b in turn.
func alternate(n int, a, b paseotest.Reading) []paseotest.Reading {
	out := make([]paseotest.Reading, n)
	for i := range out {
		out[i] = map[bool]paseotest.Reading{true: a, false: b}[i%2 == 0]
	}
	return out
}

// The watch after every round (spec C): readings → outcome, how many probes it took, and whether vaultd's tab was
// handed over. probes > 0 is the exact number of probes after the last round (an early decision); probes < 0 means at
// least -probes (the watch ran to its end: about 28 readings).
func TestWatch(t *testing.T) {
	loginStep := []paseotest.Form{{Login: true}}
	twoSteps := []paseotest.Form{{Login: true}, {Password: true}}
	cases := []struct {
		name   string
		forms  []paseotest.Form // nil: one step with login and password
		script [][]paseotest.Reading
		want   backend.Outcome
		detail string
		probes int
		rounds int  // rounds the page got
		handed bool // vaultd's tab handed over
	}{
		// The real-bank regression (v1.1.1): a login-only round whose page did not move on was reported done (login_only).
		{"login stays", loginStep, [][]paseotest.Reading{{r("lg", "kept")}},
			backend.LoginRejected, "login_stays", -10, 1, false},
		{"login error early", loginStep, [][]paseotest.Reading{{r("lg", "kept"), r("lg", "err", "kept")}},
			backend.LoginRejected, "login_error", 3, 1, false},
		{"password step after several readings", twoSteps,
			[][]paseotest.Reading{append(times(4, r("lg", "kept")), r("pw")), nil}, backend.Done, "", 2, 2, true},
		{"login step, nothing asked", loginStep, [][]paseotest.Reading{{r()}}, backend.LoginSent, "", -10, 1, true},
		// A login-only round ignores mv: the page moved, but nothing tells that a password step follows.
		{"login step, moved, nothing asked", loginStep, [][]paseotest.Reading{{r("mv")}}, backend.LoginSent, "", -10, 1,
			true},
		{"login step, code", loginStep, [][]paseotest.Reading{{r("lg", "kept"), r("otp")}},
			backend.NeedsCode, "", 3, 1, true},
		{"login step leaves the origin", loginStep, [][]paseotest.Reading{{r("away")}},
			backend.WrongSite, "next_step_origin", 2, 1, false},
		// Readings of a page still loading never decide early; the last one decides at the end: round 2.
		{"login step, still loading at the end", twoSteps, [][]paseotest.Reading{{r("pw", "loading")}, nil},
			backend.Done, "", 2, 2, true},
		{"login step, no second form after all", loginStep, [][]paseotest.Reading{{r("pw")}},
			backend.NoLoginForm, "no_fields", 2, 1, false},
		{"password still asked, form kept", nil, [][]paseotest.Reading{{r("pw", "kept")}},
			backend.Rejected, "", -10, 1, false},
		{"password asked again", nil, [][]paseotest.Reading{{r("pw")}}, backend.Rejected, "asked_again", 2, 1, false},
		{"password error", nil, [][]paseotest.Reading{{r("pw", "kept"), r("pw", "err", "kept")}},
			backend.Rejected, "password_error", 3, 1, false},
		// SR4 M1: a toggle turned the filled password field into text (lg) and nothing was sent: never done.
		{"filled field still shown as text", nil, [][]paseotest.Reading{{r("lg", "kept")}},
			backend.Rejected, "", -10, 1, false},
		{"password field gone, login still shown", nil, [][]paseotest.Reading{{r("lg", "kept", "mv")}},
			backend.Rejected, "", -10, 1, false},
		// SR4 M3: nothing asked decides done early after a navigation, else only after 10 equal readings (5 s).
		{"form gone, page moved", nil, [][]paseotest.Reading{{r("mv")}}, backend.Done, "", 2, 1, true},
		{"form gone, same document", nil, [][]paseotest.Reading{{r()}}, backend.Done, "", 10, 1, true},
		{"form hidden, same document", nil, [][]paseotest.Reading{{r("kept")}}, backend.Done, "", 10, 1, true},
		{"form hidden, route changed", nil, [][]paseotest.Reading{{r("kept", "mv")}}, backend.Done, "", 2, 1, true},
		// The SPA that unmounts its form while it signs in, then shows it again: no done on the empty screen.
		{"spinner, then the form again", nil, [][]paseotest.Reading{append(times(3, r()), r("pw", "kept"))},
			backend.Rejected, "", -10, 1, false},
		{"spinner, then the form with an error", nil,
			[][]paseotest.Reading{append(times(8, r()), r("pw", "err", "kept"))},
			backend.Rejected, "password_error", 10, 1, false},
		{"hidden form comes back with an error", nil,
			[][]paseotest.Reading{append(times(4, r("kept")), r("lg", "err", "kept"))},
			backend.Rejected, "password_error", 6, 1, false},
		{"password round, code", nil, [][]paseotest.Reading{{r("otp")}}, backend.NeedsCode, "", 2, 1, true},
		{"password round leaves the origin", nil, [][]paseotest.Reading{{r("away")}},
			backend.Done, "left_origin", 2, 1, true},
		// At the end, nothing asked: done only when the last reading is loaded or moved, else the watch could not tell.
		{"never loaded: timeout at the end", nil, [][]paseotest.Reading{{r("loading")}},
			backend.Timeout, "watch", -10, 1, false},
		{"still loading the next page at the end", nil, [][]paseotest.Reading{{r("loading", "mv")}},
			backend.Done, "", -10, 1, true},
		{"nothing asked, never settled: done at the end", nil,
			[][]paseotest.Reading{alternate(80, r(), r("kept"))},
			backend.Done, "", -10, 1, true},
		// A hidden form that flickers never reaches ten equal readings: no done while it does.
		{"readings that disagree, then the form stays", nil,
			[][]paseotest.Reading{{r("kept"), r("kept"), r("kept"), r("pw", "kept"), r("kept"), r("kept"), r("kept"),
				r("kept"), r("pw", "kept"), r("kept"), r("pw", "kept")}},
			backend.Rejected, "", -10, 1, false},
		{"failed probes give no reading", nil, [][]paseotest.Reading{{{Fail: true}, {Fail: true}, r("mv"), r("mv")}},
			backend.Done, "", 4, 1, true},
		{"no reading at all", nil, [][]paseotest.Reading{{{Fail: true}}}, backend.Timeout, "watch", -10, 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			if c.forms != nil {
				f.Forms = c.forms
			}
			f.Script = c.script
			res := fill(t, newBackend(t, f), f.Target())
			check(t, res, c.want, c.detail)
			if res.Outcome == backend.Done && len(f.Got) != c.rounds {
				t.Fatalf("done after %d rounds", len(f.Got))
			}
			if len(f.Got) != c.rounds || len(f.ProbesAfter) != c.rounds {
				t.Fatalf("rounds %d, probe rounds %d, want %d", len(f.Got), len(f.ProbesAfter), c.rounds)
			}
			n := f.ProbesAfter[len(f.ProbesAfter)-1]
			if c.probes > 0 && n != c.probes || c.probes < 0 && n < -c.probes {
				t.Fatalf("%d probes after the last round, want %d", n, c.probes)
			}
			if c.handed {
				checkHandedOver(t, f, res)
				if f.AgentCloses != 1 || f.AgentTabOpen() {
					t.Fatalf("agent's login tab closes: %d", f.AgentCloses)
				}
			} else if res.Tab != "" || f.OpenTabs() != 0 || f.AgentCloses != 0 || !f.AgentTabOpen() {
				t.Fatalf("tab %q, open %d, agent closes %d", res.Tab, f.OpenTabs(), f.AgentCloses)
			}
			if f.Cleared != 1 {
				t.Fatalf("cleared %d times", f.Cleared)
			}
			for _, m := range f.ProbeMarks {
				if m != f.ClearMarks[0] {
					t.Fatalf("a probe got mark %q, the fill's is %q", m, f.ClearMarks[0])
				}
			}
			noLeak(t, f)
		})
	}
}

// The value check failed in the page: nothing was sent, vaultd's tab is emptied and closed, nothing is watched or
// handed over.
func TestNotAccepted(t *testing.T) {
	for _, d := range []string{"value_reset", "button_disabled"} {
		f := paseotest.New(t.TempDir())
		f.Refuse, f.RefuseCode = "not_accepted", d
		res := fill(t, newBackend(t, f), f.Target())
		check(t, res, backend.NotAccepted, d)
		if res.Tab != "" || f.OpenTabs() != 0 || f.Closed != 1 || f.AgentCloses != 0 || !f.AgentTabOpen() ||
			f.Cleared != 1 || len(f.ProbesAfter) != 0 {
			t.Fatalf("%s: tab %q open %d closed %d agent closes %d cleared %d watched %v", d, res.Tab, f.OpenTabs(),
				f.Closed, f.AgentCloses, f.Cleared, f.ProbesAfter)
		}
		noLeak(t, f)
		f.Close()
	}
}

// Round 1 waits for the page to be loaded (rs), and goes on when it never is.
func TestReadiness(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Before = []paseotest.Reading{r("pw", "loading"), {Fail: true}, r("pw", "loading"), r("pw")}
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
	if f.ProbesBefore != 4 {
		t.Fatalf("%d probes before round 1, want 4", f.ProbesBefore)
	}

	f2 := paseotest.New(t.TempDir())
	defer f2.Close()
	f2.Before = []paseotest.Reading{r("pw", "loading")}
	start := time.Now()
	check(t, fill(t, newBackend(t, f2), f2.Target()), backend.Done, "")
	if f2.ProbesBefore < 5 || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("went on after %d probes, %v", f2.ProbesBefore, time.Since(start))
	}
}

// When the slot is gone with the page (the browser left the origin's session), a password went out only when the
// round was a password round by its arm answer: a login-only round that left the origin is not done, whatever the
// page showed before it (SR4 L1).
func TestSlotGone(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.SlotGone, f.After.OtherOrigin = true, true
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "left_origin")

	f2 := paseotest.New(t.TempDir())
	defer f2.Close()
	f2.SlotGone, f2.After.OtherOrigin = true, true
	f2.Forms = []paseotest.Form{{Login: true}}
	check(t, fill(t, newBackend(t, f2), f2.Target()), backend.WrongSite, "next_step_origin")

	// The page showed a password field before the round (every probe says pw), but arm.js found none it could fill:
	// a login-only round. The page left the origin on blur; nothing went out but the login.
	f3 := paseotest.New(t.TempDir())
	defer f3.Close()
	f3.SlotGone, f3.After.OtherOrigin, f3.ArmRound = true, true, "armed"
	check(t, fill(t, newBackend(t, f3), f3.Target()), backend.WrongSite, "next_step_origin")
	if len(f3.Got) != 1 || f3.Got[0].Password != "" {
		t.Fatal("a login-only round's file carried the password")
	}
	noLeak(t, f3)
}

// The round's type is the arm answer (SR4 L1, M4 fix 4): "armed" is a login-only round whose file carries no
// password, "armed_password" a password round; neither a reading nor the slot's p changes it, a login-only round 2
// is refused before its upload, and no round follows a password round.
func TestRoundType(t *testing.T) {
	t.Run("login-only file", func(t *testing.T) {
		f := paseotest.New(t.TempDir())
		defer f.Close()
		f.Forms = []paseotest.Form{{Login: true}}
		check(t, fill(t, newBackend(t, f), f.Target()), backend.LoginSent, "")
		if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != "" {
			t.Fatal("the login-only file did not carry the login only")
		}
		noLeak(t, f)
	})
	t.Run("the slot's p is not read", func(t *testing.T) {
		// arm.js said login-only; the page's slot claims a password was filled and the page then moved on with
		// nothing asked. The login-only rules hold: login_sent, never done.
		f := paseotest.New(t.TempDir())
		defer f.Close()
		f.ArmRound, f.ForceSlotP = "armed", true
		f.Script = [][]paseotest.Reading{{r("mv")}}
		check(t, fill(t, newBackend(t, f), f.Target()), backend.LoginSent, "")
		if len(f.Got) != 1 || f.Got[0].Password != "" {
			t.Fatal("a login-only round's file carried the password")
		}
		noLeak(t, f)
	})
	t.Run("password round", func(t *testing.T) {
		f := paseotest.New(t.TempDir())
		defer f.Close()
		f.Forms = []paseotest.Form{{Login: true}}
		f.ArmRound = "armed_password"
		f.Script = [][]paseotest.Reading{{r("mv")}}
		check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
		if len(f.Got) != 1 || f.Got[0].Password != markerPassword {
			t.Fatal("the password round's file did not carry the password")
		}
		noLeak(t, f)
	})
	t.Run("login-only round 2 refused", func(t *testing.T) {
		f := paseotest.New(t.TempDir())
		defer f.Close()
		f.Forms = []paseotest.Form{{Login: true}, {Login: true, Password: true}}
		f.ArmRound = "armed" // round 2's page shows no password field a fill can take
		check(t, fill(t, newBackend(t, f), f.Target()), backend.NoLoginForm, "no_fields")
		if len(f.Got) != 1 || len(f.Uploaded) != 1 {
			t.Fatalf("the login went out %d times", len(f.Got))
		}
		if f.Cleared != 1 || f.OpenTabs() != 0 || !f.AgentTabOpen() {
			t.Fatalf("cleared %d open %d", f.Cleared, f.OpenTabs())
		}
		noLeak(t, f)
	})
	t.Run("no round after a password round", func(t *testing.T) {
		// The page asks for a password again after the password round, and a further form is there to fill.
		f := paseotest.New(t.TempDir())
		defer f.Close()
		f.Forms = []paseotest.Form{{Login: true, Password: true}, {Password: true}}
		check(t, fill(t, newBackend(t, f), f.Target()), backend.Rejected, "asked_again")
		if len(f.Got) != 1 || len(f.ProbesAfter) != 1 {
			t.Fatalf("rounds %d", len(f.Got))
		}
		noLeak(t, f)
	})
}

// formEncode is a browser's application/x-www-form-urlencoded byte serializer: alphanumerics and *-._ stay, a space
// is '+', everything else %XX.
func formEncode(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("*-._", c) >= 0:
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SR4 L2: a tab whose URL carries the login or the password (a page's own form.submit() sent a GET) is never handed
// over: it is closed and the outcome is no_login_form/form_method. A URL that cannot be read is not handed over
// either; the outcome stands.
func TestURLBackstop(t *testing.T) {
	const login = "dana.marker@example.com"
	const password = "MARKER pw+7f/3a~9c*&=" //nolint:gosec // G101: a fake marker with characters every encoding treats differently
	if q, pe, fe := url.QueryEscape(password), url.PathEscape(password), formEncode(password); q == password ||
		pe == password || fe == password || q == pe || q == fe || pe == fe {
		t.Fatal("the marker does not tell the encodings apart")
	}
	cases := []struct {
		name     string
		forms    []paseotest.Form
		login    string
		url      string
		listFail bool
		want     backend.Outcome
		detail   string
		handed   bool
	}{
		{"clean URL", nil, login, "https://bank.example/home", false, backend.Done, "", true},
		{"password raw", nil, login, "https://bank.example/login?p=" + password, false, backend.NoLoginForm,
			"form_method", false},
		{"password query-escaped", nil, login, "https://bank.example/login?u=x&p=" + url.QueryEscape(password), false,
			backend.NoLoginForm, "form_method", false},
		{"password path-escaped", nil, login, "https://bank.example/login/" + url.PathEscape(password), false,
			backend.NoLoginForm, "form_method", false},
		{"password form-encoded", nil, login, "https://bank.example/login?p=" + formEncode(password), false,
			backend.NoLoginForm, "form_method", false},
		{"password lower-case hex", nil, login, "https://bank.example/login?p=" +
			regexp.MustCompile(`%[0-9A-F]{2}`).ReplaceAllStringFunc(url.QueryEscape(password), strings.ToLower), false,
			backend.NoLoginForm, "form_method", false},
		{"login in the URL is handed over", nil, login, "https://bank.example/home#u=" + url.QueryEscape(login), false,
			backend.Done, "", true},
		{"login raw after a login step is handed over", []paseotest.Form{{Login: true}}, login,
			"https://bank.example/check-mail?email=" + login, false, backend.LoginSent, "", true},
		{"URL not read", nil, login, "https://bank.example/home", true, backend.Done, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			if c.forms != nil {
				f.Forms = c.forms
				f.Script = [][]paseotest.Reading{{r("mv")}}
			}
			f.URLAfter, f.ListFailAfterSend = c.url, c.listFail
			var logs bytes.Buffer
			b, err := paseo.New(f.Server.URL, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			if err != nil {
				t.Fatal(err)
			}
			shorten(b)
			fields := backend.Fields{Login: []byte(c.login), Password: []byte(password)}
			defer fields.Wipe()
			res := b.Fill(context.Background(), backend.FillRequest{Target: f.Target(), Origins: origins, Fields: fields,
				Deadline: time.Now().Add(10 * time.Second)})
			check(t, res, c.want, c.detail)
			if f.Cleared != 1 {
				t.Fatalf("cleared %d", f.Cleared)
			}
			if c.handed {
				checkHandedOver(t, f, res)
			} else {
				reloads := map[bool]int{true: 1, false: 0}[res.Outcome == backend.Done]
				if res.Tab != "" || f.OpenTabs() != 0 || f.AgentCloses != 0 || !f.AgentTabOpen() ||
					f.AgentReloads != reloads {
					t.Fatalf("tab %q open %d agent closes %d reloads %d", res.Tab, f.OpenTabs(), f.AgentCloses,
						f.AgentReloads)
				}
			}
			for _, enc := range []func(string) string{func(v string) string { return v }, url.QueryEscape} {
				if strings.Contains(logs.String(), enc(password)) || strings.Contains(logs.String(), enc(login)) {
					t.Fatal("a value is in the log")
				}
			}
		})
	}
}

// The watch stops watchReserve (3 s) before the fill's deadline: the outcome is the watch's, not timeout.
func TestWatchCutByDeadline(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Script = [][]paseotest.Reading{{r("pw", "kept")}}
	b := newBackend(t, f)
	b.Watch = 20 * time.Second
	fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
	defer fields.Wipe()
	start := time.Now()
	res := b.Fill(context.Background(), backend.FillRequest{Target: f.Target(), Origins: origins, Fields: fields,
		Deadline: start.Add(4 * time.Second)})
	check(t, res, backend.Rejected, "")
	if el := time.Since(start); el < 900*time.Millisecond || el > 3*time.Second {
		t.Fatalf("the fill took %v", el)
	}
	noLeak(t, f)
}

// When the context ends during a watch, done, needs_code and login_sent stand (and hand the tab over); every other
// outcome becomes timeout/deadline.
func TestContextEndsDuringWatch(t *testing.T) {
	for _, c := range []struct {
		script []paseotest.Reading
		want   backend.Outcome
		detail string
	}{
		{[]paseotest.Reading{r()}, backend.LoginSent, ""},
		{[]paseotest.Reading{r("lg", "kept")}, backend.Timeout, "deadline"},
	} {
		f := paseotest.New(t.TempDir())
		f.Forms = []paseotest.Form{{Login: true}}
		f.Script = [][]paseotest.Reading{c.script}
		b := newBackend(t, f)
		b.Watch = 10 * time.Second
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for {
				f.Lock()
				n := len(f.ProbesAfter) > 0 && f.ProbesAfter[0] >= 3
				f.Unlock()
				if n {
					cancel()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		fields := backend.Fields{Login: []byte(markerLogin), Password: []byte(markerPassword)}
		res := b.Fill(ctx, backend.FillRequest{Target: f.Target(), Origins: origins, Fields: fields,
			Deadline: time.Now().Add(20 * time.Second)})
		fields.Wipe()
		cancel()
		check(t, res, c.want, c.detail)
		if handed := res.Tab != ""; handed != (c.want == backend.LoginSent) || f.Cleared != 1 {
			t.Fatalf("%s: tab %q cleared %d", c.want, res.Tab, f.Cleared)
		}
		noLeak(t, f)
		f.Close()
	}
}

// newCredential is a made-up local credential of Paseo's form: 32 random bytes, base64url, 43 characters.
func newCredential(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// writeCredential writes Paseo's local credential file into home with content, as Paseo writes it (0600).
func writeCredential(t *testing.T, home, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, paseo.CredentialFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// credentialBackend is a test backend for f with Paseo's home and a debug log captured in logs. It writes home's pid
// file as f's Paseo daemon would (listening on f's address).
func credentialBackend(t *testing.T, f *paseotest.Fake, home string, logs *bytes.Buffer) *paseo.Backend {
	t.Helper()
	b, err := paseo.New(f.Server.URL, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	shorten(b)
	b.Home = home
	if err := paseotest.WritePid(home, fakeListen(f)); err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeListen is the fake's address as Paseo writes it in its pid file: 127.0.0.1:<port>.
func fakeListen(f *paseotest.Fake) string { return strings.TrimPrefix(f.Server.URL, "http://") }

// fakePort is the fake's port.
func fakePort(f *paseotest.Fake) string {
	u, err := url.Parse(f.Server.URL)
	if err != nil {
		panic(err)
	}
	return u.Port()
}

// checkAuths checks that Paseo got requests and that every one carried the Authorization header want ("" for none).
func checkAuths(t *testing.T, f *paseotest.Fake, want string) {
	t.Helper()
	f.Lock()
	defer f.Unlock()
	if len(f.Auths) == 0 {
		t.Fatal("no request reached Paseo")
	}
	for i, a := range f.Auths {
		if a != want {
			t.Fatalf("request %d carried another Authorization header (%d bytes, want %d)", i, len(a), len(want))
		}
	}
}

// Paseo 0.21: vaultd reads the local credential from Paseo's home before each fill and sends it with every call; a
// missing, malformed or linked file sends none, and Paseo's refusal ends the fill backend_unavailable/paseo_auth.
// The credential never reaches the log, the detail or a tool argument.
func TestLocalCredential(t *testing.T) {
	tok := newCredential(t)
	stale := newCredential(t)
	cases := []struct {
		name   string
		set    func(t *testing.T, home string)
		want   backend.Outcome
		detail string
		header string // the Authorization header every call carries
	}{
		{"credential", func(t *testing.T, home string) { writeCredential(t, home, tok+"\n") },
			backend.Done, "", "Bearer " + tok},
		{"white space around it", func(t *testing.T, home string) { writeCredential(t, home, " \t"+tok+" \n\n") },
			backend.Done, "", "Bearer " + tok},
		{"no file", func(*testing.T, string) {}, backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"empty file", func(t *testing.T, home string) { writeCredential(t, home, "") },
			backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"too short", func(t *testing.T, home string) { writeCredential(t, home, tok[:42]+"\n") },
			backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"too long", func(t *testing.T, home string) { writeCredential(t, home, tok+"A\n") },
			backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"not base64url", func(t *testing.T, home string) { writeCredential(t, home, tok[:42]+"+\n") },
			backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"two lines", func(t *testing.T, home string) { writeCredential(t, home, tok+"\n"+tok+"\n") },
			backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"file over 128 bytes", func(t *testing.T, home string) {
			writeCredential(t, home, tok+"\n"+strings.Repeat(" ", 100))
		}, backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"symlink", func(t *testing.T, home string) {
			other := t.TempDir()
			writeCredential(t, other, tok+"\n")
			if err := os.Symlink(filepath.Join(other, paseo.CredentialFile),
				filepath.Join(home, paseo.CredentialFile)); err != nil {
				t.Fatal(err)
			}
		}, backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"directory", func(t *testing.T, home string) {
			if err := os.Mkdir(filepath.Join(home, paseo.CredentialFile), 0o700); err != nil {
				t.Fatal(err)
			}
		}, backend.BackendUnavailable, paseo.DetailAuth, ""},
		{"a stale credential", func(t *testing.T, home string) { writeCredential(t, home, stale+"\n") },
			backend.BackendUnavailable, paseo.DetailAuth, "Bearer " + stale},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Token = tok
			home := t.TempDir()
			c.set(t, home)
			var logs bytes.Buffer
			res := fill(t, credentialBackend(t, f, home, &logs), f.Target())
			check(t, res, c.want, c.detail)
			checkAuths(t, f, c.header)
			if c.want != backend.Done {
				f.Lock()
				calls, opened := len(f.Calls), len(f.Opened)
				f.Unlock()
				if calls != 0 || opened != 0 {
					t.Fatalf("a refused fill went on: %d calls, %d tabs", calls, opened)
				}
			}
			if !strings.Contains(logs.String(), "paseo fill ended") {
				t.Fatal("the log is not captured")
			}
			for _, s := range []string{tok, stale} {
				if strings.Contains(logs.String(), s) || strings.Contains(res.Detail, s) {
					t.Fatal("the credential leaked into the log or the detail")
				}
			}
			noLeak(t, f)
		})
	}
}

// Paseo 0.20 takes any local caller: with a credential file left in Paseo's home the calls carry it and the fill
// works; without one they go without a header, as before.
func TestPaseo020(t *testing.T) {
	tok := newCredential(t)
	for _, withFile := range []bool{true, false} {
		f := paseotest.New(t.TempDir())
		home := t.TempDir()
		want := ""
		if withFile {
			writeCredential(t, home, tok+"\n")
			want = "Bearer " + tok
		}
		var logs bytes.Buffer
		check(t, fill(t, credentialBackend(t, f, home, &logs), f.Target()), backend.Done, "")
		checkAuths(t, f, want)
		if strings.Contains(logs.String(), tok) {
			t.Fatal("the credential leaked into the log")
		}
		noLeak(t, f)
		f.Close()
	}
}

// Paseo restarted mid-fill with a new credential: a refusal at any step before the drop file reached the page ends the
// fill backend_unavailable/paseo_auth, whatever the step would have made of it; after that the page may have sent the
// values, and the fill ends as its watch makes it (here a timeout, or done from the last reading), with no hand-over.
// A 403 is a refusal too.
func TestRefusedAtAnyStep(t *testing.T) {
	tok := newCredential(t)
	home := t.TempDir()
	writeCredential(t, home, tok+"\n")
	var logs bytes.Buffer

	// A whole fill's requests: the steps before the outcome, then the clear, the URL check and the close of the
	// agent's login tab.
	f := paseotest.New(t.TempDir())
	f.Token = tok
	check(t, fill(t, credentialBackend(t, f, home, &logs), f.Target()), backend.Done, "")
	f.Lock()
	total := len(f.Auths)
	f.Unlock()
	f.Close()
	const finishing = 3
	if total <= finishing+1 {
		t.Fatalf("a fill of %d requests", total)
	}
	for n := 1; n < total-finishing; n++ {
		t.Run(fmt.Sprintf("after %d", n), func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Token, f.RefuseAfter = tok, n
			res := fill(t, credentialBackend(t, f, home, &logs), f.Target())
			f.Lock()
			uploaded, requests := len(f.Uploaded), len(f.Auths)
			f.Unlock()
			if requests != n+1 {
				t.Fatalf("%d requests after a refusal at request %d: a refused fill must stop calling Paseo",
					requests-n-1, n+1)
			}
			switch {
			case res.Tab != "":
				t.Fatalf("a tab Paseo stopped answering for was handed over: %s/%s", res.Outcome, res.Detail)
			case uploaded == 0:
				check(t, res, backend.BackendUnavailable, paseo.DetailAuth)
			case res.Outcome != backend.Timeout && res.Outcome != backend.Done:
				// The page may have sent the password: never an outcome that says nothing went out.
				t.Fatalf("after the upload: %s/%s", res.Outcome, res.Detail)
			}
			noLeak(t, f)
		})
	}

	// A 403, and a 429 (Paseo's limiter after too many failed password attempts), are refusals too: the fill ends
	// paseo_auth after the first request and sends no other.
	for _, refuse := range []func(*paseotest.Fake){
		func(f *paseotest.Fake) { f.Forbid = true },
		func(f *paseotest.Fake) { f.TooMany = true },
	} {
		f := paseotest.New(t.TempDir())
		refuse(f)
		check(t, fill(t, credentialBackend(t, f, home, &logs), f.Target()), backend.BackendUnavailable, paseo.DetailAuth)
		f.Lock()
		requests := len(f.Auths)
		f.Unlock()
		if requests != 1 {
			t.Fatalf("%d requests after a refusal of the first", requests-1)
		}
		f.Close()
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatal("the credential leaked into the log")
	}
}

// The local credential goes only to the Paseo daemon that wrote it (SR5 M1), as Paseo's own CLI does: Paseo's pid
// file in its home must say that the daemon listens on vaultd's --paseo address, after both are normalized (loopback
// hosts are localhost, a port alone is localhost:<port>). A pid file that names another address, a Unix socket, is
// missing, garbled, of another uid or a link, means no credential: the fill ends paseo_auth without the header. So
// does a credential file with a second link (a hard link to another file, SR5 L2), and a Paseo home that group or
// others may write.
func TestCredentialOnlyToItsPaseo(t *testing.T) {
	tok := newCredential(t)
	writePid := func(listen string) func(*testing.T, *paseotest.Fake, string) {
		return func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := paseotest.WritePid(home, listen); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeRaw := func(content string) func(*testing.T, *paseotest.Fake, string) {
		return func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := os.WriteFile(filepath.Join(home, paseo.PidFile), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	type credCase struct {
		name string
		set  func(*testing.T, *paseotest.Fake, string) // runs after the matching pid file and the credential are written
		sent bool                                      // the credential is sent (and the fill ends done)
	}
	ok := func(name string, set func(*testing.T, *paseotest.Fake, string)) credCase {
		return credCase{name, set, true}
	}
	no := func(name string, set func(*testing.T, *paseotest.Fake, string)) credCase {
		return credCase{name, set, false}
	}
	cases := []credCase{
		ok("the pid file matches", func(*testing.T, *paseotest.Fake, string) {}),
		ok("tcp:// form", func(t *testing.T, f *paseotest.Fake, home string) { writePid("tcp://"+fakeListen(f))(t, f, home) }),
		ok("localhost", func(t *testing.T, f *paseotest.Fake, home string) { writePid("localhost:"+fakePort(f))(t, f, home) }),
		ok("[::1]", func(t *testing.T, f *paseotest.Fake, home string) { writePid("[::1]:"+fakePort(f))(t, f, home) }),
		ok("a port alone", func(t *testing.T, f *paseotest.Fake, home string) { writePid(fakePort(f))(t, f, home) }),
		ok("other keys and no uid", func(t *testing.T, f *paseotest.Fake, home string) {
			writeRaw(`{"listen":"`+fakeListen(f)+`","pid":1,"extra":{"a":[1]}}`)(t, f, home)
		}),
		ok("the pid file met half-written (Paseo's heartbeat), whole 20 ms later", func(t *testing.T, f *paseotest.Fake,
			home string) {
			writeRaw("")(t, f, home)
			done := make(chan error, 1)
			go func() {
				time.Sleep(20 * time.Millisecond)
				done <- paseotest.WritePid(home, fakeListen(f))
			}()
			t.Cleanup(func() {
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		}),
		no("another port", writePid("127.0.0.1:1")),
		no("another host", writePid("192.0.2.7:6767")),
		no("a wildcard listen", func(t *testing.T, f *paseotest.Fake, home string) {
			writePid("0.0.0.0:"+fakePort(f))(t, f, home)
		}),
		no("a unix socket", writePid("unix:///tmp/paseo.sock")),
		no("a socket path", writePid("/tmp/paseo.sock")),
		no("no pid file", func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := os.Remove(filepath.Join(home, paseo.PidFile)); err != nil {
				t.Fatal(err)
			}
		}),
		no("a garbled pid file", writeRaw(`{"listen":`)),
		no("an empty pid file", writeRaw(``)),
		no("a JSON array", writeRaw(`["listen"]`)),
		no("listen is not a string", writeRaw(`{"listen":6767}`)),
		no("listen is null", writeRaw(`{"listen":null}`)),
		no("another uid", func(t *testing.T, f *paseotest.Fake, home string) {
			writeRaw(fmt.Sprintf(`{"listen":%q,"uid":%d}`, fakeListen(f), os.Getuid()+1))(t, f, home)
		}),
		no("a uid that is not a number", func(t *testing.T, f *paseotest.Fake, home string) {
			writeRaw(fmt.Sprintf(`{"listen":%q,"uid":"%d"}`, fakeListen(f), os.Getuid()))(t, f, home)
		}),
		no("a pid file over 4096 bytes", func(t *testing.T, f *paseotest.Fake, home string) {
			writeRaw(fmt.Sprintf(`{"listen":%q}`, fakeListen(f))+strings.Repeat(" ", 4096))(t, f, home)
		}),
		no("a linked pid file", func(t *testing.T, f *paseotest.Fake, home string) {
			other := t.TempDir()
			if err := paseotest.WritePid(other, fakeListen(f)); err != nil {
				t.Fatal(err)
			}
			pid := filepath.Join(home, paseo.PidFile)
			if err := os.Remove(pid); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(other, paseo.PidFile), pid); err != nil {
				t.Fatal(err)
			}
		}),
		no("a credential with two links", func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := os.Link(filepath.Join(home, paseo.CredentialFile), filepath.Join(t.TempDir(), "elsewhere")); err != nil {
				t.Fatal(err)
			}
		}),
		no("a home group may write", func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := os.Chmod(home, 0o770); err != nil { //nolint:gosec // G302: the case under test
				t.Fatal(err)
			}
		}),
		no("a home others may write", func(t *testing.T, _ *paseotest.Fake, home string) {
			if err := os.Chmod(home, 0o702); err != nil { //nolint:gosec // G302: the case under test
				t.Fatal(err)
			}
		}),
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Token = tok
			home := t.TempDir()
			var logs bytes.Buffer
			b := credentialBackend(t, f, home, &logs)
			writeCredential(t, home, tok+"\n")
			c.set(t, f, home)
			res := fill(t, b, f.Target())
			if c.sent {
				check(t, res, backend.Done, "")
				checkAuths(t, f, "Bearer "+tok)
			} else {
				check(t, res, backend.BackendUnavailable, paseo.DetailAuth)
				checkAuths(t, f, "")
			}
			if strings.Contains(logs.String(), tok) {
				t.Fatal("the credential leaked into the log")
			}
			noLeak(t, f)
		})
	}
}

// openerCalls are the indexes in f.Calls of the login opener's evaluations, and the index of the first arm.js call (-1
// when none).
func openerCalls(f *paseotest.Fake) (opener []int, firstArm int) {
	f.Lock()
	defer f.Unlock()
	firstArm = -1
	for i, c := range f.Calls {
		fn, _ := c.Args["function"].(string)
		switch p := paseotest.Purpose(fn); {
		case c.Tool != "browser_evaluate":
		case strings.HasPrefix(p, "vaultd's login opener"):
			opener = append(opener, i)
		case strings.HasPrefix(p, "vaultd's fill function") && firstArm < 0:
			firstArm = i
		}
	}
	return opener, firstArm
}

// embeddedWords is js/words.json as a JSON object.
func embeddedWords(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("js", "words.json"))
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	if err := json.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

// The word lists are a JSON object of strings with every list the page functions read.
func TestWordsFile(t *testing.T) {
	w := embeddedWords(t)
	for _, k := range []string{"_source", "triggerText", "triggerAttr", "stop", "loginField", "searchField"} {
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

// A page that shows its login form: the opener runs once with c:false, answers ready, nothing is clicked; open.js and
// arm.js get the word lists as w, unchanged.
func TestOpenerReady(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
	if f.OpenChecks != 1 || f.OpenClicks != 0 {
		t.Fatalf("opener: %d checks, %d clicks", f.OpenChecks, f.OpenClicks)
	}
	want := embeddedWords(t)
	cfg := f.OpenCfgs[0]
	if c, ok := cfg["c"].(bool); !ok || c {
		t.Fatalf("c: %v", cfg["c"])
	}
	if o, _ := cfg["o"].([]any); len(o) != 1 || o[0] != origins[0] {
		t.Fatalf("o: %v", cfg["o"])
	}
	if fmt.Sprint(cfg["w"]) != fmt.Sprint(want) {
		t.Fatal("open.js did not get the word lists as they are")
	}
	if len(f.ArmCfgs) == 0 || fmt.Sprint(f.ArmCfgs[0]["w"]) != fmt.Sprint(want) {
		t.Fatal("arm.js did not get the word lists as they are")
	}
	noLeak(t, f)
}

// The opener finds no login control, or several: no_login_form with its detail, one click attempt, nothing armed or
// uploaded, vaultd's tab closed; and a page off the allowed origins is wrong_site.
func TestOpenerNoForm(t *testing.T) {
	cases := []struct {
		name  string
		popup paseotest.Popup
		want  backend.Outcome
		det   string
		click int
	}{
		{"no trigger", paseotest.Popup{Closed: true, Click: "none", Polls: []string{"closed"}}, backend.NoLoginForm,
			"no_trigger", 1},
		{"many triggers", paseotest.Popup{Closed: true, Click: "many", Polls: []string{"closed"}}, backend.NoLoginForm,
			"many_triggers", 1},
		{"wrong site", paseotest.Popup{Closed: true, WrongSite: true}, backend.WrongSite, "page_origin", 0},
		{"leaves the origins", paseotest.Popup{Closed: true, Polls: []string{"closed", "wrong_site"}},
			backend.WrongSite, "page_origin", 1},
		{"Paseo stops answering", paseotest.Popup{Closed: true, Polls: []string{"fail"}},
			backend.BackendUnavailable, "opener", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Popup = tc.popup
			check(t, fill(t, newBackend(t, f), f.Target()), tc.want, tc.det)
			if f.OpenClicks != tc.click || len(f.ArmCfgs) != 0 || len(f.Uploaded) != 0 || len(f.Got) != 0 {
				t.Fatalf("clicks %d, armed %d, uploaded %d", f.OpenClicks, len(f.ArmCfgs), len(f.Uploaded))
			}
			if f.Closed != 1 || f.OpenTabs() != 0 || f.Cleared != 0 || !f.AgentTabOpen() {
				t.Fatalf("tabs: closed %d open %d cleared %d", f.Closed, f.OpenTabs(), f.Cleared)
			}
			noLeak(t, f)
		})
	}
}

// A pop-up login: the opener clicks once, polls until the login field shows (a navigation's failed evaluation is no
// reading), pauses 300-700 ms, then round 1 fills: done. The click is logged without labels or values.
func TestOpenerClicked(t *testing.T) {
	for _, polls := range [][]string{{"closed", "closed", "ready"}, {"fail", "closed", "ready"}} {
		t.Run(strings.Join(polls, ","), func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Popup = paseotest.Popup{Closed: true, Click: "clicked", Polls: polls}
			var logs bytes.Buffer
			b, err := paseo.New(f.Server.URL, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			shorten(b)
			res := fill(t, b, f.Target())
			check(t, res, backend.Done, "")
			checkHandedOver(t, f, res)
			if f.OpenClicks != 1 || f.OpenChecks != 4 {
				t.Fatalf("opener: %d checks, %d clicks", f.OpenChecks, f.OpenClicks)
			}
			if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
				t.Fatal("the page did not get the values")
			}
			opener, firstArm := openerCalls(f)
			last := opener[len(opener)-1]
			if firstArm < last {
				t.Fatal("arm.js ran before the pop-up opened")
			}
			f.Lock()
			pause := f.Calls[last+1].At.Sub(f.Calls[last].At)
			f.Unlock()
			if pause < 300*time.Millisecond || pause > 1500*time.Millisecond {
				t.Fatalf("pause after the pop-up opened: %v", pause)
			}
			if n := strings.Count(logs.String(), "opened the login pop-up"); n != 1 || !strings.Contains(logs.String(), "level=INFO") {
				t.Fatalf("log: %q", logs.String())
			}
			noLeak(t, f)
		})
	}
}

// A click after which no login field shows: no_login_form/trigger_no_form once OpenWait passed, nothing uploaded. No
// login control, or several (nothing clicked): the page is watched as long, then no_trigger / many_triggers.
func TestOpenerNeverReady(t *testing.T) {
	for _, tc := range []struct{ click, det string }{
		{"clicked", "trigger_no_form"}, {"none", "no_trigger"}, {"many", "many_triggers"},
	} {
		t.Run(tc.click, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.Popup = paseotest.Popup{Closed: true, Click: tc.click, Polls: []string{"closed"}}
			b := newBackend(t, f)
			start := time.Now()
			check(t, fill(t, b, f.Target()), backend.NoLoginForm, tc.det)
			opener, firstArm := openerCalls(f)
			f.Lock()
			clickToEnd := time.Since(f.Calls[opener[1]].At)
			f.Unlock()
			if clickToEnd < b.OpenWait || time.Since(start) > b.PageWait+b.OpenWait+2*time.Second {
				t.Fatalf("gave up %v after the c:true call (OpenWait %v)", clickToEnd, b.OpenWait)
			}
			if f.OpenClicks != 1 || firstArm != -1 || len(f.Uploaded) != 0 || f.Closed != 1 || f.OpenTabs() != 0 {
				t.Fatalf("clicks %d, arm %d, uploaded %d, closed %d", f.OpenClicks, firstArm, len(f.Uploaded), f.Closed)
			}
			noLeak(t, f)
		})
	}
}

// v1.1.5: a slow page whose form shows after the opener found no login control, or several (nothing clicked): the
// watch after the c:true call sees it, round 1 fills: done, with that one c:true call only.
func TestOpenerLateForm(t *testing.T) {
	for _, click := range []string{"none", "many"} {
		t.Run(click, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.NoTextbox = true
			f.Popup = paseotest.Popup{Closed: true, Click: click, Polls: []string{"closed", "closed", "ready"}}
			res := fill(t, newBackend(t, f), f.Target())
			check(t, res, backend.Done, "")
			checkHandedOver(t, f, res)
			if f.OpenClicks != 1 || f.OpenChecks != 4 {
				t.Fatalf("opener: %d checks, %d c:true calls", f.OpenChecks, f.OpenClicks)
			}
			if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
				t.Fatal("the page did not get the values")
			}
			noLeak(t, f)
		})
	}
}

// Round 2 never calls the opener: a two-step login behind a pop-up has one click and no opener call after round 1
// was armed; a second fill of the same backend has its own single click.
func TestOpenerOnlyBeforeRound1(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Forms = []paseotest.Form{{Login: true}, {Password: true}}
	f.Popup = paseotest.Popup{Closed: true}
	b := newBackend(t, f)
	check(t, fill(t, b, f.Target()), backend.Done, "")
	if len(f.Got) != 2 || f.OpenClicks != 1 {
		t.Fatalf("rounds %d, clicks %d", len(f.Got), f.OpenClicks)
	}
	opener, firstArm := openerCalls(f)
	if firstArm < 0 || opener[len(opener)-1] > firstArm {
		t.Fatal("the opener ran after round 1 was armed")
	}
	noLeak(t, f)

	f.ReopenAgentTab()
	f.Reset()
	check(t, fill(t, b, f.Target()), backend.Done, "")
	if f.OpenClicks != 1 {
		t.Fatalf("the second fill clicked %d times", f.OpenClicks)
	}
}

// The pause after the pop-up opened is a random 300-700 ms.
func TestOpenPause(t *testing.T) {
	lo, hi := time.Hour, time.Duration(0)
	for range 2000 {
		d := paseo.OpenPause()
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo < 300*time.Millisecond || hi > 700*time.Millisecond || hi-lo < 300*time.Millisecond {
		t.Fatalf("pauses from %v to %v", lo, hi)
	}
}

// pageWaited is how long waitPage took, from vaultd's first snapshot to the first probe (waitReady follows waitPage at
// once), and how many snapshots it read.
func pageWaited(t *testing.T, f *paseotest.Fake) (time.Duration, int) {
	t.Helper()
	f.Lock()
	defer f.Unlock()
	var first, probe time.Time
	snaps := 0
	for _, c := range f.Calls {
		fn, _ := c.Args["function"].(string)
		if c.Tool == "browser_evaluate" && strings.HasPrefix(paseotest.Purpose(fn), "Classifies the page") && snaps > 0 {
			probe = c.At
			break
		}
		if c.Tool == "browser_snapshot" {
			if snaps == 0 {
				first = c.At
			}
			snaps++
		}
	}
	if probe.IsZero() {
		t.Fatal("no probe after a snapshot")
	}
	return probe.Sub(first), snaps
}

// v1.1.5, a long pop-up login page: Paseo's snapshot shows no text box (the search box has opacity 0, the pop-up's
// fields are past the snapshot's cut). waitPage goes on PageGrace after the page reached the allowed origin, well
// before PageWait; the opener clicks the one login control once, and round 1 evaluates arm.js once without a ref (on
// the top document): done, and nothing ends no_textbox.
func TestNoTextboxPopup(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.NoTextbox = true
	f.Popup = paseotest.Popup{Closed: true, Click: "clicked"}
	var logs bytes.Buffer
	b, err := paseo.New(f.Server.URL, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	shorten(b)
	b.PageGrace, b.PageWait = 200*time.Millisecond, 2*time.Second
	res := fill(t, b, f.Target())
	check(t, res, backend.Done, "")
	checkHandedOver(t, f, res)
	if waited, snaps := pageWaited(t, f); waited < b.PageGrace || waited >= b.PageWait || snaps < 2 {
		t.Fatalf("waitPage went on after %v and %d snapshots (PageGrace %v, PageWait %v)", waited, snaps,
			b.PageGrace, b.PageWait)
	}
	if f.OpenClicks != 1 || !slices.Equal(f.ArmRefs, []string{""}) {
		t.Fatalf("clicks %d, arm refs %q", f.OpenClicks, f.ArmRefs)
	}
	if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
		t.Fatal("the page did not get the values")
	}
	if strings.Contains(logs.String(), "no_textbox") {
		t.Fatalf("log: %q", logs.String())
	}
	noLeak(t, f)
}

// v1.1.5: the login form is shown (open.js answers ready) but the snapshot has no text box: round 1 evaluates arm.js
// without a ref, and so does round 2 of a two-step form; the login-only round's file still carries no password.
func TestNoTextboxFormShown(t *testing.T) {
	for _, tc := range []struct {
		name  string
		forms []paseotest.Form
		refs  []string
		got   []paseotest.Received
	}{
		{"one step", []paseotest.Form{{Login: true, Password: true}}, []string{""},
			[]paseotest.Received{{Login: markerLogin, Password: markerPassword}}},
		{"two steps", []paseotest.Form{{Login: true}, {Password: true}}, []string{"", ""},
			[]paseotest.Received{{Login: markerLogin}, {Login: markerLogin, Password: markerPassword}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.NoTextbox, f.Forms = true, tc.forms
			res := fill(t, newBackend(t, f), f.Target())
			check(t, res, backend.Done, "")
			checkHandedOver(t, f, res)
			if f.OpenClicks != 0 || !slices.Equal(f.ArmRefs, tc.refs) {
				t.Fatalf("clicks %d, arm refs %q", f.OpenClicks, f.ArmRefs)
			}
			if !slices.Equal(f.Got, tc.got) {
				t.Fatalf("%d rounds did not get what they fill", len(f.Got))
			}
			noLeak(t, f)
		})
	}
}

// v1.1.5: no text box in the snapshot and no login control on the page: the opener's no_trigger (never no_textbox),
// nothing armed or uploaded, vaultd's tab closed.
func TestNoTextboxNoTrigger(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.NoTextbox = true
	f.Popup = paseotest.Popup{Closed: true, Click: "none", Polls: []string{"closed"}}
	check(t, fill(t, newBackend(t, f), f.Target()), backend.NoLoginForm, "no_trigger")
	if f.OpenClicks != 1 || len(f.ArmCfgs) != 0 || len(f.Uploaded) != 0 || len(f.Got) != 0 {
		t.Fatalf("clicks %d, armed %d, uploaded %d", f.OpenClicks, len(f.ArmCfgs), len(f.Uploaded))
	}
	if f.Closed != 1 || f.OpenTabs() != 0 || f.Cleared != 0 || !f.AgentTabOpen() {
		t.Fatalf("tabs: closed %d open %d cleared %d", f.Closed, f.OpenTabs(), f.Cleared)
	}
	noLeak(t, f)
}

// v1.1.5: no text box and a page that never reaches an allowed origin: the grace counts only on one, so the fill ends
// wrong_site/page_origin once PageWait passed, before the opener ever runs.
func TestNoTextboxOffOrigin(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.NoTextbox, f.LandOn = true, "https://evil.example/login"
	b := newBackend(t, f)
	start := time.Now()
	check(t, fill(t, b, f.Target()), backend.WrongSite, "page_origin")
	if el := time.Since(start); el < b.PageWait {
		t.Fatalf("gave up after %v (PageWait %v)", el, b.PageWait)
	}
	if f.ProbesBefore != 0 || f.OpenChecks != 0 || len(f.ArmCfgs) != 0 || len(f.Uploaded) != 0 {
		t.Fatalf("went on: probes %d, opener %d, armed %d", f.ProbesBefore, f.OpenChecks, len(f.ArmCfgs))
	}
	if f.Closed != 1 || f.OpenTabs() != 0 || f.Cleared != 0 || !f.AgentTabOpen() {
		t.Fatalf("tabs: closed %d open %d cleared %d", f.Closed, f.OpenTabs(), f.Cleared)
	}
	noLeak(t, f)
}

// With a text box in the snapshot nothing changes in v1.1.5: waitPage goes on at its first snapshot, well before
// PageGrace, and arm.js gets the text boxes' refs (a two-step form: the login field's, then the password field's).
func TestTextboxNoGrace(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.Forms = []paseotest.Form{{Login: true}, {Password: true}}
	b := newBackend(t, f)
	b.PageGrace, b.PageWait = 2*time.Second, 5*time.Second
	check(t, fill(t, b, f.Target()), backend.Done, "")
	if waited, snaps := pageWaited(t, f); snaps != 1 || waited >= b.PageGrace/4 {
		t.Fatalf("waitPage went on after %v and %d snapshots", waited, snaps)
	}
	if !slices.Equal(f.ArmRefs, []string{"@e1", "@e2"}) {
		t.Fatalf("arm refs %q", f.ArmRefs)
	}
	noLeak(t, f)
}

// v1.1.5: a wrong password on the long pop-up page, which logs in by XHR and changes nothing visible: the readings stay
// {o, pw, lg, kept, rs} to the end of the watch, and the password round ends rejected; vaultd's tab is emptied and
// closed, nothing handed over.
func TestNoTextboxPopupRejected(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.NoTextbox = true
	f.Popup = paseotest.Popup{Closed: true}
	f.Script = [][]paseotest.Reading{{r("pw", "lg", "kept")}}
	res := fill(t, newBackend(t, f), f.Target())
	check(t, res, backend.Rejected, "")
	if len(f.Got) != 1 || f.Got[0].Password != markerPassword || !slices.Equal(f.ArmRefs, []string{""}) {
		t.Fatalf("rounds %d, arm refs %q", len(f.Got), f.ArmRefs)
	}
	if len(f.ProbesAfter) != 1 || f.ProbesAfter[0] < 10 {
		t.Fatalf("the watch ended after %v probes", f.ProbesAfter)
	}
	if res.Tab != "" || f.Cleared != 1 || f.Closed != 1 || f.OpenTabs() != 0 || f.AgentCloses != 0 ||
		!f.AgentTabOpen() {
		t.Fatalf("tab %q cleared %d closed %d open %d agent closes %d", res.Tab, f.Cleared, f.Closed, f.OpenTabs(),
			f.AgentCloses)
	}
	noLeak(t, f)
}

// v1.1.6, a sign-in widget in a same-origin frame: the snapshot's text boxes are not the login form's (Paseo shows no
// element inside an iframe), so arm.js answers no_fields on every ref. Each round then runs arm.js once more without a
// ref, which finds the form in the frame: done, and a two-step form falls back in both rounds.
func TestArmFallbackWithoutRef(t *testing.T) {
	for _, tc := range []struct {
		name  string
		forms []paseotest.Form
		refs  []string
		got   []paseotest.Received
	}{
		{"one step", []paseotest.Form{{Login: true, Password: true}}, []string{"@e1", "@e2", ""},
			[]paseotest.Received{{Login: markerLogin, Password: markerPassword}}},
		{"two steps", []paseotest.Form{{Login: true}, {Password: true}}, []string{"@e1", "", "@e2", ""},
			[]paseotest.Received{{Login: markerLogin}, {Login: markerLogin, Password: markerPassword}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			f.ArmOnlyWithoutRef, f.Forms = true, tc.forms
			res := fill(t, newBackend(t, f), f.Target())
			check(t, res, backend.Done, "")
			checkHandedOver(t, f, res)
			if !slices.Equal(f.ArmRefs, tc.refs) {
				t.Fatalf("arm refs %q", f.ArmRefs)
			}
			if !slices.Equal(f.Got, tc.got) {
				t.Fatalf("%d rounds did not get what they fill", len(f.Got))
			}
			noLeak(t, f)
		})
	}
}

// v1.1.6: neither the snapshot's text boxes nor the call without a ref arm: no_login_form/no_fields after exactly one
// call without a ref; nothing uploaded, vaultd's tab closed, the agent's kept.
func TestArmFallbackNoFields(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.ArmAnswer = "no_fields"
	check(t, fill(t, newBackend(t, f), f.Target()), backend.NoLoginForm, "no_fields")
	if !slices.Equal(f.ArmRefs, []string{"@e1", "@e2", ""}) {
		t.Fatalf("arm refs %q", f.ArmRefs)
	}
	if len(f.Uploaded) != 0 || len(f.Got) != 0 {
		t.Fatalf("uploaded %d, got %d", len(f.Uploaded), len(f.Got))
	}
	if f.Closed != 1 || f.OpenTabs() != 0 || !f.AgentTabOpen() {
		t.Fatalf("tabs: closed %d open %d", f.Closed, f.OpenTabs())
	}
	noLeak(t, f)
}

// v1.1.6: wrong_site from arm.js on a text box's ref ends the round at once: no other ref, no call without one.
func TestArmFallbackNotAfterWrongSite(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.ArmAnswer = "wrong_site"
	check(t, fill(t, newBackend(t, f), f.Target()), backend.WrongSite, "arm")
	if !slices.Equal(f.ArmRefs, []string{"@e1"}) || len(f.Uploaded) != 0 {
		t.Fatalf("arm refs %q, uploaded %d", f.ArmRefs, len(f.Uploaded))
	}
	noLeak(t, f)
}

// v1.1.6 regression: with no text box in the snapshot the call without a ref is the only try, never made twice, also
// when the page arms only without a ref (two rounds: exactly one call each).
func TestArmFallbackNoTextboxOnce(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	f.NoTextbox, f.ArmOnlyWithoutRef = true, true
	f.Forms = []paseotest.Form{{Login: true}, {Password: true}}
	check(t, fill(t, newBackend(t, f), f.Target()), backend.Done, "")
	if !slices.Equal(f.ArmRefs, []string{"", ""}) || len(f.Got) != 2 {
		t.Fatalf("arm refs %q, rounds %d", f.ArmRefs, len(f.Got))
	}
	noLeak(t, f)
}
