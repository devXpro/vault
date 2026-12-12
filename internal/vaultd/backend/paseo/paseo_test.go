package paseo_test

import (
	"bytes"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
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
	b.PageWait, b.Settle, b.Step, b.UploadWait = 300*time.Millisecond, 200*time.Millisecond, 5*time.Millisecond,
		200*time.Millisecond
	return b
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
		{"form posts to another origin", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "wrong_site", "form_action" },
			nil, backend.WrongSite, "form_action"},
		{"form sends by GET", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "no_submit", "form_method" },
			nil, backend.NoLoginForm, "form_method"},
		{"no text field", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{}} }, nil,
			backend.NoLoginForm, "no_textbox"},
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

// Every outcome after a hand-over empties what vaultd filled (SR2 H1). After done and needs_code vaultd's tab stays
// open for the agent and its login tab is closed; after every other outcome vaultd's tab is closed and the agent's
// stays.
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
		b.PageWait, b.Settle, b.Step, b.UploadWait = 300*time.Millisecond, 200*time.Millisecond,
			5*time.Millisecond, 200*time.Millisecond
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
	for _, otp := range []bool{false, true} {
		f := paseotest.New(t.TempDir())
		f.ClearFails = true
		f.After.OTP = otp
		res := fill(t, newBackend(t, f), f.Target())
		if want := map[bool]backend.Outcome{false: backend.Done, true: backend.NeedsCode}[otp]; res.Outcome != want {
			t.Fatalf("outcome %s, want %s", res.Outcome, want)
		}
		if res.Tab != "" || f.AgentCloses != 0 || !f.AgentTabOpen() {
			t.Fatalf("otp=%v: tab %q agent closes %d", otp, res.Tab, f.AgentCloses)
		}
		// vaultd's tab closed; after done the agent's is reloaded, as before the hand-over.
		wantReloads := map[bool]int{false: 1, true: 0}[otp]
		if f.OpenTabs() != 0 || f.Closed != 1 || f.AgentReloads != wantReloads || f.Cleared != 0 {
			t.Fatalf("otp=%v: open %d closed %d reloads %d cleared %d", otp, f.OpenTabs(), f.Closed, f.AgentReloads,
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
	check(t, fill(t, newBackend(t, f), f.Target()), backend.NoLoginForm, "no_textbox")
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
