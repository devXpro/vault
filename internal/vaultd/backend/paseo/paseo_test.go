package paseo_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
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

func TestOneStepLogin(t *testing.T) {
	for _, sse := range []bool{false, true} {
		f := paseotest.New(t.TempDir())
		f.SSE = sse
		b := newBackend(t, f)
		check(t, fill(t, b, f.Target()), backend.Done, "")
		if len(f.Got) != 1 || f.Got[0].Login != markerLogin || f.Got[0].Password != markerPassword {
			t.Fatalf("the page did not get the values: %d", len(f.Got))
		}
		// The fill ran in a tab vaultd opened at the agent tab's page; it was emptied and closed, and the agent's
		// tab was reloaded to show the logged-in site.
		if len(f.Opened) != 1 || f.Opened[0] != f.URL || f.Closed != 1 || f.OpenTabs() != 0 || f.AgentReloads != 1 {
			t.Fatalf("tabs: opened %v closed %d reloads %d", f.Opened, f.Closed, f.AgentReloads)
		}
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

// Every outcome after a hand-over empties what vaultd filled (SR2 H1), and vaultd's tab is closed unless the site
// asks for a code in it.
func TestEveryOutcomeClears(t *testing.T) {
	cases := []struct {
		name     string
		set      func(f *paseotest.Fake)
		want     backend.Outcome
		keepsTab bool
	}{
		{"done", nil, backend.Done, false},
		{"done, then another origin", func(f *paseotest.Fake) { f.After.OtherOrigin = true }, backend.Done, false},
		{"needs a code", func(f *paseotest.Fake) { f.After.OTP = true }, backend.NeedsCode, true},
		{"rejected", func(f *paseotest.Fake) { f.After.Password = true }, backend.Rejected, false},
		{"cannot send", func(f *paseotest.Fake) {
			f.Forms = []paseotest.Form{{Login: true, Password: true, NoSubmit: true}}
		}, backend.NoLoginForm, false},
		{"form posts elsewhere", func(f *paseotest.Fake) { f.Refuse, f.RefuseCode = "wrong_site", "form_action" },
			backend.WrongSite, false},
		{"two steps", func(f *paseotest.Fake) { f.Forms = []paseotest.Form{{Login: true}, {Password: true}} },
			backend.Done, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := paseotest.New(t.TempDir())
			defer f.Close()
			if c.set != nil {
				c.set(f)
			}
			if got := fill(t, newBackend(t, f), f.Target()); got.Outcome != c.want {
				t.Fatalf("outcome %s, want %s", got.Outcome, c.want)
			}
			if f.Cleared != 1 {
				t.Fatalf("cleared %d times, want once", f.Cleared)
			}
			if open := f.OpenTabs(); open != map[bool]int{true: 1, false: 0}[c.keepsTab] {
				t.Fatalf("vaultd's tabs left open: %d", open)
			}
			if want := map[bool]int{true: 1, false: 0}[c.want == backend.Done]; f.AgentReloads != want {
				t.Fatalf("agent tab reloads %d, want %d", f.AgentReloads, want)
			}
			noLeak(t, f)
		})
	}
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
