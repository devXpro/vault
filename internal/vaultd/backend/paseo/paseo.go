// Package paseo is vaultd's fill backend for a Paseo browser tab (docs/PROTOCOL.md §9.6, "The Paseo backend"). It
// works through the Paseo daemon's agent MCP endpoint on its owner socket, as the agent the target names, with the method
// proven in the spike: a hidden file input added by a page function, an encrypted file in the agent's workspace
// uploaded into it, and a page function that decrypts, fills and sends. No login value ever travels in a tool
// argument; the file holds AES-GCM ciphertext whose key is only in the page function's text.
//
// The fill never happens in the agent's own tab: vaultd opens a tab of its own (browser_new_tab, a tab no window of
// the agent's pages holds a reference to), fills there, watches the page from outside after every round and empties
// every field it filled. After a login that went on (done, needs_code, login_sent) the tab is handed to the agent and
// the agent's login tab is closed, so that a site which keeps its session in one tab is not reloaded away from it;
// after every other outcome vaultd's tab is closed.
//
// A sign-up (FillRequest.Mode "signup", signup.go) is the exception: it fills the sign-up form in the agent's own tab,
// which stays the agent's (docs/THREATS.md 4.20).
package paseo

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	_ "embed" // the page functions
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/devXpro/vault/internal/origin"
	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/wire"
)

// DropDir is the directory in the agent's workspace that holds the encrypted file for the seconds of a hand-over.
const DropDir = ".vaultd-drop"

// DetailAgentTabOpen is the log detail code of a hand-over whose agent login tab could not be closed.
const DetailAgentTabOpen = "agent_tab_open"

// DetailAuth is the detail of a fill that ends backend_unavailable because Paseo refused vaultd's calls (HTTP 401, 403,
// 404 or 429): its agent endpoint is turned off or is not where this vaultd looks for it.
const DetailAuth = "paseo_auth"

// DetailSocket is the detail of a fill that ends backend_unavailable before any call: Paseo's owner socket is not
// there (Paseo is not running) or failed its checks (checkOwnerSocket).
const DetailSocket = "paseo_socket"

var (
	//go:embed js/arm.js
	armJS string
	//go:embed js/read.js
	readJS string
	//go:embed js/probe.js
	probeJS string
	//go:embed js/clear.js
	clearJS string
	//go:embed js/open.js
	openJS string
	//go:embed js/words.json
	wordsJSON []byte
)

// words are the shared word lists (js/words.json): regex sources the page functions compile with the flags "iu",
// passed as w in the CFG of open.js and arm.js. Read once; they marshal back to the same JSON object.
var words = mustWords(wordsJSON)

// wordKeys are the lists open.js and arm.js read (the last seven only arm.js, in sign-up mode).
var wordKeys = []string{"triggerText", "triggerAttr", "stop", "loginField", "searchField",
	"signup", "signupPath", "signupStop", "currentPassword", "changePassword", "mailField", "userField"}

// mustWords reads the embedded word lists: a JSON object of strings with every list of wordKeys non-empty.
func mustWords(data []byte) map[string]string {
	var w map[string]string
	if err := json.Unmarshal(data, &w); err != nil {
		panic("paseo: js/words.json: " + err.Error())
	}
	for _, k := range wordKeys {
		if w[k] == "" {
			panic("paseo: js/words.json: no " + k)
		}
	}
	return w
}

// cfgSlot is where a page function's constants go.
const cfgSlot = "__VAULTD_CFG__"

// targetRe is "paseo:<agentId>/<browserId>".
var targetRe = regexp.MustCompile(`^paseo:([A-Za-z0-9._:-]{1,96})/([A-Za-z0-9._:-]{1,96})$`)

// browserIDRe is a browser id Paseo hands out.
var browserIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,96}$`)

// lineRe is an element line of a snapshot with a ref: role, JSON name (optional), ref.
var lineRe = regexp.MustCompile(`^\s*- ([a-z]+)(?: ("(?:[^"\\]|\\.)*"))? \[(?:[^\]]* )?ref=(@?[A-Za-z0-9_-]{1,32})\]$`)

// Backend fills logins in Paseo browser tabs.
type Backend struct {
	socket string // the Paseo daemon's owner socket
	http   *http.Client
	log    *slog.Logger
	seq    atomic.Int64

	// Timings; New sets the protocol's, tests shorten them.
	PageWait time.Duration // the most to wait for vaultd's tab on an allowed origin, and then for the page to be loaded
	// PageGrace is how long a page on an allowed origin whose snapshot shows no text box is given before the fill goes
	// on without one: Paseo's snapshot leaves out a field with opacity 0 and cuts a long page after ~1500 nodes.
	PageGrace time.Duration
	Watch     time.Duration // the most to watch the page after a round (cut watchReserve before the deadline)
	// ResultWait is the most to wait for a round's slot to say what the page function did (it may take ~2.5 s: the
	// value check and a disabled submit control).
	ResultWait time.Duration
	// Step is the interval of polls; the probe runs every 2 Steps (500 ms), the page is given 2 Steps of quiet once
	// it is loaded, and the watch starts 4 Steps (1 s) after a round.
	Step       time.Duration
	UploadWait time.Duration // the most the drop file may exist
	// OpenWait is the most to wait for a login field after a click on the site's login control (ensureForm).
	OpenWait time.Duration
}

// watchReserve is the time a watch leaves before the fill's deadline: for the clear, the hand-over and the report.
const watchReserve = 3 * time.Second

// New is a Paseo backend that reaches the Paseo daemon through its owner socket at socket (OwnerSocket of Paseo's
// home), an absolute path.
func New(socket string, log *slog.Logger) (*Backend, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("paseo: no owner socket path: Paseo's home, TMPDIR or XDG_RUNTIME_DIR is not an absolute path")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Backend{
		socket:     filepath.Clean(socket),
		http:       socketClient(filepath.Clean(socket)),
		log:        log,
		PageWait:   10 * time.Second,
		PageGrace:  3 * time.Second,
		Watch:      15 * time.Second,
		ResultWait: 5 * time.Second,
		Step:       250 * time.Millisecond,
		UploadWait: 3 * time.Second,
		OpenWait:   6 * time.Second,
	}, nil
}

// Prefix is "paseo".
func (b *Backend) Prefix() string { return "paseo" }

// Socket is the owner socket the backend reaches Paseo through.
func (b *Backend) Socket() string { return b.socket }

// ValidTarget checks the syntax "paseo:<agentId>/<browserId>".
func (b *Backend) ValidTarget(target string) bool { return targetRe.MatchString(target) }

// result is a fill's end.
func result(o backend.Outcome, detail string) backend.FillResult {
	return backend.FillResult{Outcome: o, Detail: detail}
}

// Fill fills and sends the login form in a tab of its own for the target's agent (§9.6 steps 1-10), or, in sign-up
// mode, the sign-up form in the agent's own tab (§9.6 "Sign-up mode").
func (b *Backend) Fill(ctx context.Context, req backend.FillRequest) backend.FillResult {
	m := targetRe.FindStringSubmatch(req.Target)
	if m == nil {
		return result(backend.TargetGone, "bad_target")
	}
	if req.Mode != backend.ModeLogin && req.Mode != backend.ModeSignup {
		return result(backend.EnvelopeInvalid, "mode")
	}
	if len(req.Origins) == 0 || len(req.Fields.Password) == 0 {
		return result(backend.EnvelopeInvalid, "values")
	}
	deadline := req.Deadline
	if latest := time.Now().Add(backend.MaxFill); deadline.IsZero() || deadline.After(latest) {
		deadline = latest
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// Paseo 0.22 lets a caller name an agent only on its owner socket. The socket is checked here, before any work, and
	// again before every dial of the fill (socketClient), so that nothing of the fill goes to a socket another account
	// made (THREATS.md 4.19 has what is left: a socket directory under a parent others may write, without the sticky bit).
	if err := checkOwnerSocket(b.socket); err != nil {
		b.log.Warn("paseo: the owner socket failed its check", "check", err.Error())
		return result(backend.BackendUnavailable, DetailSocket)
	}
	c := &mcpClient{http: b.http, agent: m[1], seq: &b.seq}
	f := &fill{b: b, c: c, agentTab: m[2], signup: req.Mode == backend.ModeSignup,
		origins: req.Origins, fields: req.Fields, loginURL: req.URL, mark: "data-vd-" + randHex(6), deadline: deadline}
	var res backend.FillResult
	if f.signup {
		res = f.runSignup(ctx)
	} else {
		res = f.run(ctx)
	}
	switch {
	case c.refused && !f.touched && !f.stands(res.Outcome):
		// Paseo refused a call before any value could reach the page: whatever came of it, the cause is the access.
		// (A refused call after that ends as its step makes it: paseo_auth where Paseo's failure is
		// backend_unavailable, a timeout where a value may have gone out.)
		res = result(backend.BackendUnavailable, DetailAuth)
	case f.signup && f.touched && !f.stands(res.Outcome) && !nothingSent(res):
		// The values reached the page and nothing says the sign-up form stayed unsent: the site may hold the password,
		// so the record must stay (signup_unclear), never a "nothing sent" outcome.
		if ctx.Err() != nil {
			res.Detail = "deadline"
		}
		res.Outcome = backend.SignupUnclear
	case ctx.Err() != nil && !f.stands(res.Outcome):
		res = result(backend.Timeout, "deadline")
	}
	if f.signup {
		f.finishSignup(ctx, &res)
	} else {
		f.finish(ctx, &res)
	}
	b.log.Debug("paseo fill ended", "outcome", string(res.Outcome), "detail", res.Detail)
	return res
}

// stands tells the outcomes a deadline that passed afterwards does not change: those after which the site's session
// goes on (a login), or after which the sign-up form went out.
func (f *fill) stands(o backend.Outcome) bool {
	if f.signup {
		return o == backend.SignedUp || o == backend.SignupUnclear
	}
	return handsOver(o)
}

// handsOver tells the outcomes after which the site's session goes on in vaultd's tab: it is handed to the agent.
func handsOver(o backend.Outcome) bool {
	return o == backend.Done || o == backend.NeedsCode || o == backend.LoginSent
}

// finish runs after every fill, whatever its outcome: it empties every field vaultd filled in its tab. After done,
// needs_code and login_sent it then hands vaultd's tab (emptied) to the agent: it closes the agent's login tab and
// reports the tab's id in res.Tab, so that a site which keeps its session in one tab (a bank) is not reloaded away
// from it. After every other outcome it closes vaultd's tab and leaves the agent's. When the field-clearing page
// function fails twice, the tab may still hold a value: it is closed whatever the outcome, needs_code included,
// nothing is handed over (res.Tab stays empty), and after done the agent's tab is reloaded.
//
// Before a hand-over it reads the tab's URL as the agent would list it (SR4 L2): a URL that carries the password (a
// page sent the form by GET with its own script) is never handed over; the tab is closed and the outcome is
// no_login_form/form_method. The login is not compared: many sites put it in the URL of their next step (a
// "check your e-mail" page) and show it on the page anyway. A URL it cannot read is not handed over either (the outcome stands, as after a failed
// clear).
func (f *fill) finish(ctx context.Context, res *backend.FillResult) {
	if f.tab == "" {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	cleared := true
	if f.touched {
		cleared = f.clear(cctx)
		if !cleared {
			cleared = f.clear(cctx) // once more: a Paseo hiccup should not cost the hand-over
		}
	}
	if handsOver(res.Outcome) && cleared {
		switch carries, ok := f.urlCarriesValue(cctx); {
		case !ok:
			f.b.log.Warn("paseo: the URL of vaultd's tab not read; not handed over", "detail", "url_unread")
			cleared = false
		case carries:
			f.b.log.Warn("paseo: the URL of vaultd's tab carries a value; closed", "detail", "form_method")
			*res = result(backend.NoLoginForm, "form_method")
		}
	}
	if handsOver(res.Outcome) && cleared {
		// A failure to close the agent's tab never turns the outcome into a failure: the login went through, and the
		// agent gets the tab all the same.
		if _, err := f.c.call(cctx, "browser_close_tab", map[string]any{"browserId": f.agentTab}); err != nil &&
			!alreadyClosed(err) {
			f.b.log.Warn("paseo: the agent's login tab not closed", "detail", DetailAgentTabOpen, "kind", kindOf(err))
		}
		res.Tab = f.tab
		return
	}
	if _, err := f.c.call(cctx, "browser_close_tab", map[string]any{"browserId": f.tab}); err != nil {
		f.b.log.Warn("paseo: vaultd's tab not closed", "kind", kindOf(err))
	}
	if res.Outcome == backend.Done {
		if _, err := f.c.call(cctx, "browser_reload", map[string]any{"browserId": f.agentTab}); err != nil {
			f.b.log.Debug("paseo: the agent's tab not reloaded", "kind", kindOf(err))
		}
	}
}

// urlCarriesValue reads the URL of vaultd's tab from browser_list_tabs (what the agent sees) and tells whether it
// holds the password, as is or percent-encoded (query, path or form encoding). ok is false when the URL could not be
// read. Nothing of the URL or the value is logged.
func (f *fill) urlCarriesValue(ctx context.Context) (carries, ok bool) {
	tr, err := f.c.call(ctx, "browser_list_tabs", map[string]any{})
	if err != nil {
		return false, false
	}
	var lt struct {
		Tabs []tab `json:"tabs"`
	}
	if json.Unmarshal(tr.Result, &lt) != nil {
		return false, false
	}
	for _, t := range lt.Tabs {
		if t.BrowserID == f.tab {
			return holds(t.URL, f.fields.Password), true
		}
	}
	return false, false
}

// holds tells whether u contains v: as is, or after percent-decoding u, once with '+' read as a space (form and
// url.QueryEscape encoding) and once without (url.PathEscape, encodeURIComponent). An empty v is never held. The
// decoded copies are overwritten before it returns.
func holds(u string, v []byte) bool {
	if len(v) == 0 {
		return false
	}
	if bytes.Contains([]byte(u), v) { // the URL is copied, never the value
		return true
	}
	for _, plus := range []bool{true, false} {
		d := unescape(u, plus)
		found := bytes.Contains(d, v)
		clear(d)
		if found {
			return true
		}
	}
	return false
}

// unescape percent-decodes s leniently (a '%' not followed by two hex digits stays as it is); plus reads '+' as a
// space.
func unescape(s string, plus bool) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		case c == '+' && plus:
			out = append(out, ' ')
		default:
			out = append(out, c)
		}
	}
	return out
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// alreadyClosed is a tool error that says the tab is gone: nothing is left to close.
func alreadyClosed(err error) bool {
	var ce *callError
	return errors.As(err, &ce) && (ce.code == "browser_tab_not_found" || ce.code == "browser_tab_closed")
}

// fill is one fill's state.
type fill struct {
	b        *Backend
	c        *mcpClient
	agentTab string // the tab the target names: listed and reloaded, never filled
	tab      string // the tab vaultd opened for this fill, "" before it exists
	origins  []string
	fields   backend.Fields
	loginURL string
	mark     string // the attribute arm.js puts on every field it fills, clear.js empties
	cwd      string
	touched  bool      // a value may have reached the page
	deadline time.Time // the fill's end: a watch stops watchReserve before it
	// signup: a sign-up (§9.6 "Sign-up mode"): the fill works in the agent's own tab (tab is agentTab) and never
	// hands a tab over; armed: arm.js armed that tab (its pristine frame may still be in the page).
	signup, armed bool
}

// fail maps a tool call's error to an outcome.
func fail(err error, step string) backend.FillResult {
	switch kindOf(err) {
	case "gone":
		return result(backend.TargetGone, step)
	case "deadline":
		return result(backend.Timeout, step)
	case "stale":
		return result(backend.NoLoginForm, "stale_ref")
	case "auth":
		return result(backend.BackendUnavailable, DetailAuth)
	case "socket":
		return result(backend.BackendUnavailable, DetailSocket)
	default:
		return result(backend.BackendUnavailable, step)
	}
}

type tab struct {
	BrowserID   string `json:"browserId"`
	WorkspaceID string `json:"workspaceId"`
	URL         string `json:"url"`
}

type snapshot struct {
	URL      string `json:"url"`
	Snapshot string `json:"snapshot"`
}

// resolve is step 1: the target's tab is the agent's, in the workspace Paseo reports for it, on an allowed origin;
// the workspace directory comes from Paseo, never from vault (it sets f.cwd). It returns the agent's tab and the
// workspace's id.
func (f *fill) resolve(ctx context.Context) (t *tab, workspace string, res backend.FillResult, ok bool) {
	tr, err := f.c.call(ctx, "browser_list_tabs", map[string]any{})
	if err != nil {
		if ce := (*callError)(nil); errors.As(err, &ce) && ce.code == "text_error" {
			return nil, "", result(backend.TargetGone, "list_tabs"), false // Paseo knows no such agent: closed or archived
		}
		return nil, "", fail(err, "list_tabs"), false
	}
	var lt struct {
		Tabs []tab `json:"tabs"`
	}
	if json.Unmarshal(tr.Result, &lt) != nil {
		return nil, "", result(backend.BackendUnavailable, "list_tabs"), false
	}
	for i := range lt.Tabs {
		if lt.Tabs[i].BrowserID == f.agentTab {
			t = &lt.Tabs[i]
		}
	}
	if t == nil || t.WorkspaceID != "" && tr.Context.WorkspaceID != "" && t.WorkspaceID != tr.Context.WorkspaceID {
		return nil, "", result(backend.TargetGone, "no_tab"), false
	}
	if !origin.Allowed(t.URL, f.origins) {
		return nil, "", result(backend.WrongSite, "tab_origin"), false
	}
	if err := checkWorkspace(tr.Context.Cwd); err != nil {
		return nil, "", result(backend.BackendUnavailable, "workspace"), false
	}
	f.cwd = tr.Context.Cwd
	return t, tr.Context.WorkspaceID, backend.FillResult{}, true
}

func (f *fill) run(ctx context.Context) backend.FillResult {
	// 1. Resolve: the tab is the agent's, on an allowed origin; the workspace comes from Paseo, never from vault.
	t, workspace, r, ok := f.resolve(ctx)
	if !ok {
		return r
	}

	// 2. vaultd's own tab, at the record's login page (else the agent tab's page): no script of the agent's pages
	// ever ran in it, and none of them holds a reference to it.
	pageURL := f.loginURL
	if pageURL == "" {
		pageURL = t.URL
	}
	if r, ok := f.open(ctx, pageURL, workspace); !ok {
		return r
	}
	if r, ok := f.waitPage(ctx); !ok {
		return r
	}
	f.waitReady(ctx)
	if r, ok := f.ensureForm(ctx); !ok {
		return r
	}

	// 3-8, at most two rounds (a login step, then a password step), both in vaultd's tab, each followed by a watch.
	// One attempt: a round is never repeated.
	for round := 1; round <= 2; round++ {
		afterPassword, r, ok := f.round(ctx, round)
		if !ok {
			return r
		}
		res, next := f.watch(ctx, afterPassword)
		if !next || afterPassword {
			return res // decide never asks for a round after a password round: one attempt
		}
	}
	return result(backend.NoLoginForm, "rounds")
}

// open opens vaultd's tab at pageURL in the agent's workspace.
func (f *fill) open(ctx context.Context, pageURL, workspace string) (backend.FillResult, bool) {
	tr, err := f.c.call(ctx, "browser_new_tab", map[string]any{"url": pageURL})
	if err != nil {
		if kindOf(err) == "gone" {
			return result(backend.BackendUnavailable, "new_tab"), false
		}
		return fail(err, "new_tab"), false
	}
	var nt struct {
		BrowserID   string `json:"browserId"`
		WorkspaceID string `json:"workspaceId"`
	}
	if json.Unmarshal(tr.Result, &nt) != nil || !browserIDRe.MatchString(nt.BrowserID) {
		return result(backend.BackendUnavailable, "new_tab"), false
	}
	f.tab = nt.BrowserID
	if nt.BrowserID == f.agentTab || nt.WorkspaceID != "" && workspace != "" && nt.WorkspaceID != workspace {
		f.tab = ""
		return result(backend.BackendUnavailable, "new_tab"), false
	}
	return backend.FillResult{}, true
}

// waitPage waits for vaultd's tab on an allowed origin. It goes on at once when the snapshot shows a text box, else
// once the page has been on an allowed origin for PageGrace, counted from the first of the consecutive snapshots on
// one: a field with opacity 0 or a pop-up past the snapshot's cut never shows there, and ensureForm and arm.js decide
// from the page itself. When PageWait passed it goes on if the page is on an allowed origin, else it is wrong_site.
func (f *fill) waitPage(ctx context.Context) (backend.FillResult, bool) {
	until := time.Now().Add(f.b.PageWait)
	var since time.Time // the first of the consecutive snapshots on an allowed origin; zero while off them
	for {
		s, err := f.snapshot(ctx)
		if err != nil {
			return fail(err, "snapshot"), false
		}
		now, on := time.Now(), origin.Allowed(s.URL, f.origins)
		switch {
		case on && len(textboxRefs(s.Snapshot)) > 0:
			return backend.FillResult{}, true
		case !on:
			since = time.Time{} // a snapshot off the origins starts the grace again
		case since.IsZero():
			since = now
		}
		switch {
		case on && (now.Sub(since) >= f.b.PageGrace || now.After(until)):
			return backend.FillResult{}, true
		case now.After(until):
			return result(backend.WrongSite, "page_origin"), false
		}
		if !sleep(ctx, f.b.Step*2) {
			return result(backend.Timeout, "page_wait"), false
		}
	}
}

// waitReady waits, before round 1, until the probe says the top document is loaded (readyState complete), at most
// PageWait (it goes on without), then gives the page 2 Steps (500 ms) of quiet: a page still hydrating may reset a
// field filled too early.
func (f *fill) waitReady(ctx context.Context) {
	until := time.Now().Add(f.b.PageWait)
	for {
		if r, ok := f.probe(ctx); ok && r.Rs {
			break
		}
		if time.Now().After(until) || !sleep(ctx, 2*f.b.Step) {
			break
		}
	}
	sleep(ctx, 2*f.b.Step)
}

// ensureForm runs before round 1 only (§9.6 step 2): when the page shows no field a fill can take, it has the login
// opener click exactly one login control of the allowed site (a pop-up login), once per fill, and waits for the login
// field; with no control or several it clicks nothing and still waits as long (a slow page may draw its form late).
// Nothing is uploaded and no value exists in the page while it runs. An opener that gives no answer leaves the
// decision to round 1, as before v1.1.4.
func (f *fill) ensureForm(ctx context.Context) (backend.FillResult, bool) {
	ans, err := f.opener(ctx, false)
	switch {
	case err != nil:
		if k := kindOf(err); k == "gone" || k == "unavailable" || k == "deadline" || k == "auth" {
			return fail(err, "opener"), false
		}
		return backend.FillResult{}, true
	case ans == "wrong_site":
		return result(backend.WrongSite, "page_origin"), false
	case ans != "closed":
		return backend.FillResult{}, true // ready
	}
	// The one click of this fill. A click that errs may still have gone through (a link that navigates): wait.
	ans, err = f.opener(ctx, true)
	if err != nil {
		if k := kindOf(err); k == "gone" || k == "deadline" || k == "auth" {
			return fail(err, "opener"), false
		}
	}
	// Nothing clicked (no login control, or several): a slow page may still be drawing its form, so it is watched for
	// OpenWait as after a click, and only then ends with the opener's detail.
	detail := "trigger_no_form"
	switch ans {
	case "none":
		detail = "no_trigger"
	case "many":
		detail = "many_triggers"
	case "wrong_site":
		return result(backend.WrongSite, "page_origin"), false
	case "clicked":
		f.b.log.Info("paseo: opened the login pop-up")
	}
	until := time.Now().Add(f.b.OpenWait)
	var lastErr error // the last poll's error; nil once a poll gave a reading
	for {
		if !sleep(ctx, f.b.Step) {
			return result(backend.Timeout, "open_wait"), false
		}
		ans, err := f.opener(ctx, false)
		switch {
		case err != nil:
			// A navigation (a login link, a reload) makes an evaluation fail: no reading, keep polling.
			if k := kindOf(err); k == "gone" || k == "deadline" || k == "auth" {
				return fail(err, "opener"), false
			}
			lastErr = err
		case ans == "wrong_site":
			return result(backend.WrongSite, "page_origin"), false
		case ans == "ready":
			// A short random pause, as a person's eye takes the pop-up in, before round 1.
			sleep(ctx, openPause())
			return backend.FillResult{}, true
		default:
			lastErr = nil
		}
		if time.Now().After(until) {
			if lastErr != nil && kindOf(lastErr) == "unavailable" {
				return fail(lastErr, "opener"), false // Paseo stopped answering, not the page
			}
			return result(backend.NoLoginForm, detail), false
		}
	}
}

// opener runs open.js with c (may click) and returns its answer word.
func (f *fill) opener(ctx context.Context, click bool) (string, error) {
	raw, err := f.eval(ctx, openJS, map[string]any{"o": f.origins, "w": words, "c": click}, "")
	if err != nil {
		return "", err
	}
	var ans string
	_ = json.Unmarshal(raw, &ans)
	return ans, nil
}

// openPause is a random 300-700 ms (crypto/rand).
func openPause() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(401))
	if err != nil {
		return 500 * time.Millisecond
	}
	return 300*time.Millisecond + time.Duration(n.Int64())*time.Millisecond
}

// roundState is what the page function recorded: its state and detail code (its flags l and p are not read: the
// round's type comes from the arm answer).
type roundState struct {
	S string `json:"s"`
	D string `json:"d"`
}

// detail is the page's detail code when it has the form of one, else def.
func (st roundState) detail(def string) string {
	if wire.DetailCode.MatchString(st.D) {
		return st.D
	}
	return def
}

// round arms the page, hands the encrypted values over and reads what the page did. afterPassword is the round's
// type as arm.js decided it when it was armed (a fillable password field visible then: "armed_password"), never a
// reading or the slot's p: a login-only round's file carries no password and its page never fills one.
func (f *fill) round(ctx context.Context, round int) (afterPassword bool, res backend.FillResult, ok bool) {
	s, err := f.snapshot(ctx)
	if err != nil {
		return false, fail(err, "snapshot"), false
	}
	if !origin.Allowed(s.URL, f.origins) {
		return false, result(backend.WrongSite, "page_origin"), false
	}
	refs := textboxRefs(s.Snapshot)
	if len(refs) > 3 {
		refs = refs[:3]
	}
	// Last, arm.js runs once without a ref and finds the form itself (the top document first, then same-origin
	// frames): the only try when the snapshot shows no text box (a field with opacity 0, fields past its cut), the
	// fallback when none of the text boxes armed (a search box at the top, the login form in a frame).
	refs = append(refs, "")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return false, result(backend.BackendUnavailable, "rand"), false
	}
	defer clear(key)
	cfg := map[string]any{
		"o": f.origins,
		"k": base64.StdEncoding.EncodeToString(key),
		"r": round,
		"s": "__vd" + randHex(8),
		"l": "vault-drop-" + randHex(6),
		"m": f.mark,
		"w": words,
	}
	armed := false
	for _, ref := range refs {
		raw, err := f.eval(ctx, armJS, cfg, ref)
		if err != nil {
			if k := kindOf(err); k == "gone" || k == "unavailable" || k == "deadline" || k == "auth" {
				return false, fail(err, "arm"), false
			}
			continue
		}
		var ans string
		_ = json.Unmarshal(raw, &ans)
		switch ans {
		case "wrong_site":
			return false, result(backend.WrongSite, "arm"), false
		case "tampered":
			return false, result(backend.BackendUnavailable, "page_builtins"), false
		case "signup":
			// A sign-up or password-change form (an unknown login can bring one up): nothing is filled or uploaded.
			return false, result(backend.NoLoginForm, "signup"), false
		case "armed":
			armed = true
		case "armed_password":
			armed, afterPassword = true, true
		}
		if armed {
			break
		}
	}
	if !armed {
		return false, result(backend.NoLoginForm, "no_fields"), false
	}
	if round == 2 && !afterPassword {
		// The page asked for a password after the login step, but shows no field a fill can take (read-only, in a
		// frame): a second login-only round would send the login again. Nothing is uploaded.
		return false, result(backend.NoLoginForm, "no_fields"), false
	}
	s, err = f.snapshot(ctx)
	if err != nil {
		return false, fail(err, "snapshot"), false
	}
	drop := labelRef(s.Snapshot, cfg["l"].(string))
	if drop == "" {
		return false, result(backend.NoLoginForm, "no_drop"), false
	}
	if r, ok := f.handOver(ctx, key, drop, cfg, afterPassword); !ok {
		return false, r, false
	}
	// 7. The page's result.
	until := time.Now().Add(f.b.ResultWait)
	for {
		st := f.read(ctx, cfg, false)
		switch st.S {
		case "submitted", "none":
			// "none": the slot is gone with the page; the form was sent and the browser left this origin's session.
			// Either way, whether a password went out is the round's type from the arm answer.
			return afterPassword, backend.FillResult{}, true
		case "not_accepted":
			// The form did not take the values (a field empty again, a submit control that stayed disabled, a toggle
			// that was clicked, a form the browser found invalid): the page function emptied them and sent nothing.
			return false, result(backend.NotAccepted, st.detail("")), false
		case "wrong_site":
			return false, result(backend.WrongSite, st.detail("page")), false
		case "no_fields":
			return false, result(backend.NoLoginForm, "no_fields"), false
		case "no_submit":
			return false, result(backend.NoLoginForm, st.detail("no_submit")), false
		case "error":
			if st.D == "page_builtins" {
				// A check right before the values pass through an await found a replaced builtin: as the arm answer
				// "tampered".
				return false, result(backend.BackendUnavailable, "page_builtins"), false
			}
			return false, result(backend.NoLoginForm, st.detail("page_error")), false
		}
		if time.Now().After(until) || !sleep(ctx, f.b.Step) {
			return false, result(backend.Timeout, "page_result"), false
		}
	}
}

// handOver writes the encrypted file, uploads it into the drop input and deletes it once the page has read it. The
// file of a login-only round carries the login only (withPassword false: "p" is the empty string).
func (f *fill) handOver(ctx context.Context, key []byte, ref string, cfg map[string]any, withPassword bool) (backend.FillResult, bool) {
	dir, err := dropDir(f.cwd)
	if err != nil {
		return result(backend.BackendUnavailable, "drop_dir"), false
	}
	var password []byte
	if withPassword {
		password = f.fields.Password
	}
	path, err := writeDrop(dir, key, f.fields.Login, password)
	if err != nil {
		return result(backend.BackendUnavailable, "drop_file"), false
	}
	defer func() { _ = os.Remove(path) }()
	f.touched = true
	if _, err := f.c.call(ctx, "browser_upload", map[string]any{
		"browserId": f.tab, "ref": ref, "filePaths": []string{path},
	}); err != nil {
		return fail(err, "upload"), false
	}
	until := time.Now().Add(f.b.UploadWait)
	for time.Now().Before(until) {
		if s := f.read(ctx, cfg, true).S; s != "armed" && s != "unknown" {
			break
		}
		if !sleep(ctx, f.b.Step/2) {
			break
		}
	}
	return backend.FillResult{}, true
}

// reading is one answer of probe.js: booleans only.
type reading struct {
	O    bool // the top page is on an allowed origin
	Pw   bool // a visible password field
	Otp  bool // a visible one-time-code field
	Lg   bool // a visible marked input that is not a password field (the login vaultd filled is still shown)
	Err  bool // a visible marked input with aria-invalid="true"
	Kept bool // a marked input is still in a document, visible or not
	Rs   bool // the top document's readyState is complete
	Mv   bool // the top page moved since the submission: a new document, or another location (an SPA route)
}

// page is what of a reading the watch compares: everything but the readiness.
func (r reading) page() reading {
	r.Rs = false
	return r
}

// probe runs probe.js; false when it gave no reading.
func (f *fill) probe(ctx context.Context) (reading, bool) {
	raw, err := f.eval(ctx, probeJS, map[string]any{"o": f.origins, "m": f.mark}, "")
	if err != nil {
		return reading{}, false
	}
	var p struct {
		O    bool  `json:"o"`
		Pw   bool  `json:"pw"`
		Otp  bool  `json:"otp"`
		Lg   bool  `json:"lg"`
		Err  bool  `json:"err"`
		Kept bool  `json:"kept"`
		Rs   *bool `json:"rs"`
		Mv   bool  `json:"mv"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return reading{}, false
	}
	// A probe that does not tell the readiness (one from before v1.1.1) counts as loaded.
	return reading{O: p.O, Pw: p.Pw, Otp: p.Otp, Lg: p.Lg, Err: p.Err, Kept: p.Kept, Rs: p.Rs == nil || *p.Rs,
		Mv: p.Mv}, true
}

// watch follows the page from outside after a round (§9.6 step 8) and decides how the round ended; next is true when
// a login-only round led to a password step (round 2). It probes every 2 Steps until Watch passes (cut watchReserve
// before the deadline) and decides early once two readings in a row agree on a loaded page; else by the last reading.
// afterPassword is the round's type from the arm answer: done is possible only when a password went out.
func (f *fill) watch(ctx context.Context, afterPassword bool) (res backend.FillResult, next bool) {
	end := time.Now().Add(f.b.Watch)
	if cut := f.deadline.Add(-watchReserve); cut.Before(end) {
		end = cut
	}
	sleep(ctx, max(0, min(4*f.b.Step, f.b.Watch, time.Until(end))))
	var last *reading
	same := 0 // consecutive readings equal to the last on everything but the readiness, the last included
	for {
		if r, ok := f.probe(ctx); ok {
			if last != nil && last.page() == r.page() {
				same++
			} else {
				same = 1
			}
			last = &r
			if r.Rs && same >= 2 {
				if res, next, ok := f.decide(r, afterPassword, same, true); ok {
					return res, next
				}
			}
		}
		left := time.Until(end)
		if left <= 0 || !sleep(ctx, min(2*f.b.Step, left)) {
			break
		}
	}
	if last == nil {
		if f.signup {
			return result(backend.SignupUnclear, "watch"), false // the form went out: the record must stay
		}
		return result(backend.Timeout, "watch"), false
	}
	res, next, _ = f.decide(*last, afterPassword, same, false)
	return res, next
}

// decide is decideSignup for a sign-up, else decide.
func (f *fill) decide(r reading, afterPassword bool, same int, early bool) (res backend.FillResult, next, ok bool) {
	if f.signup {
		res, ok = decideSignup(r, same, early)
		return res, false, ok
	}
	return decide(r, afterPassword, same, early)
}

// sameDocDone is how many equal readings (5 s) a password round needs to end done early when the page asks for
// nothing but did not move: an SPA at work may unmount its form while it signs in and show it again with an error.
const sameDocDone = 10

// decide maps a reading to a round's end. early: two readings agree on a loaded page and the watch goes on unless the
// reading decides (ok false: keep watching); else it is the last reading at the end of the watch, which always
// decides.
func decide(r reading, afterPassword bool, same int, early bool) (res backend.FillResult, next, ok bool) {
	if !afterPassword {
		switch {
		case !r.O:
			// Only the login went out, and the next step is on an origin the record does not name.
			return result(backend.WrongSite, "next_step_origin"), false, true
		case r.Pw:
			return backend.FillResult{}, true, true // the login step went through; the password step follows
		case r.Otp:
			return result(backend.NeedsCode, ""), false, true
		case r.Err:
			return result(backend.LoginRejected, "login_error"), false, true
		case early:
			return backend.FillResult{}, false, false
		case r.Lg:
			return result(backend.LoginRejected, "login_stays"), false, true
		default:
			// The login field is gone and nothing is asked: an e-mail link, a confirmation in an app.
			return result(backend.LoginSent, ""), false, true
		}
	}
	switch {
	case !r.O:
		return result(backend.Done, "left_origin"), false, true
	case r.Otp:
		return result(backend.NeedsCode, ""), false, true
	case r.Err:
		return result(backend.Rejected, "password_error"), false, true
	case r.Pw && !r.Kept && early:
		return result(backend.Rejected, "asked_again"), false, true // a new page asks for the password again
	case (r.Pw || r.Lg) && early:
		// A filled field is still on the screen (lg also counts a password field a toggle turned into text): the
		// site may be at work.
		return backend.FillResult{}, false, false
	case r.Pw || r.Lg:
		return result(backend.Rejected, ""), false, true
	// Nothing is asked from here on.
	case early && (r.Mv || same >= sameDocDone):
		return result(backend.Done, ""), false, true
	case early:
		return backend.FillResult{}, false, false
	case r.Rs || r.Mv:
		return result(backend.Done, ""), false, true
	default:
		// The page never settled and never moved: the watch could not tell whether the site took the password.
		return result(backend.Timeout, "watch"), false, true
	}
}

// read reads the page's result slot ("none" when it has none, "unknown" when the page did not answer); peek leaves
// a final state in place.
func (f *fill) read(ctx context.Context, cfg map[string]any, peek bool) roundState {
	raw, err := f.eval(ctx, readJS, map[string]any{"s": cfg["s"], "peek": peek}, "")
	var st roundState
	if err != nil || json.Unmarshal(raw, &st) != nil || st.S == "" {
		return roundState{S: "unknown"}
	}
	return st
}

// clear empties every field vaultd filled and every password field of vaultd's tab (clear.js); false when it could
// not run.
func (f *fill) clear(ctx context.Context) bool {
	if _, err := f.eval(ctx, clearJS, map[string]any{"m": f.mark}, ""); err != nil {
		f.b.log.Debug("paseo clear failed", "kind", kindOf(err))
		return false
	}
	return true
}

// eval runs a page function with its constants and returns its result as JSON.
func (f *fill) eval(ctx context.Context, fn string, cfg map[string]any, ref string) (json.RawMessage, error) {
	if cfg != nil {
		c, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		fn = strings.Replace(fn, cfgSlot, string(c), 1)
	}
	args := map[string]any{"browserId": f.tab, "function": fn}
	if ref != "" {
		args["ref"] = ref
	}
	tr, err := f.c.call(ctx, "browser_evaluate", args)
	if err != nil {
		return nil, err
	}
	var ev struct {
		ResultJSON string `json:"resultJson"`
	}
	if json.Unmarshal(tr.Result, &ev) != nil {
		return nil, &callError{kind: "tool", code: "no_result"}
	}
	return json.RawMessage(ev.ResultJSON), nil
}

func (f *fill) snapshot(ctx context.Context) (snapshot, error) {
	var s snapshot
	tr, err := f.c.call(ctx, "browser_snapshot", map[string]any{"browserId": f.tab})
	if err != nil {
		return s, err
	}
	if json.Unmarshal(tr.Result, &s) != nil {
		return s, &callError{kind: "tool", code: "no_snapshot"}
	}
	return s, nil
}

// snapLine is one element line of a Paseo snapshot: `- <role> "<name>" [<attrs> ref=<ref>]`. Text lines
// (`- text: "..."`) never match, so page text cannot pose as an element.
type snapLine struct {
	role, name, ref string
}

func parseLines(snap string) []snapLine {
	var out []snapLine
	for line := range strings.SplitSeq(snap, "\n") {
		m := lineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var name string
		if m[2] != "" && json.Unmarshal([]byte(m[2]), &name) != nil {
			continue
		}
		out = append(out, snapLine{role: m[1], name: name, ref: m[3]})
	}
	return out
}

// textboxRefs are the refs of the snapshot's text boxes, in order.
func textboxRefs(snap string) []string {
	var out []string
	for _, l := range parseLines(snap) {
		if l.role == "textbox" {
			out = append(out, l.ref)
		}
	}
	return out
}

// labelRef is the ref of the last element named exactly label.
func labelRef(snap, label string) string {
	ref := ""
	for _, l := range parseLines(snap) {
		if l.name == label {
			ref = l.ref
		}
	}
	return ref
}

// checkWorkspace accepts the agent's workspace directory: an absolute path to a directory of this user.
func checkWorkspace(cwd string) error {
	if cwd == "" || !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd {
		return errors.New("paseo: no workspace")
	}
	fi, err := os.Stat(cwd)
	if err != nil || !fi.IsDir() {
		return errors.New("paseo: no workspace")
	}
	return ownedByMe(fi)
}

func ownedByMe(fi fs.FileInfo) error { return ownedBy(fi, os.Getuid()) }

// ownedBy tells whether a file belongs to the user uid.
func ownedBy(fi fs.FileInfo, uid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid {
		return errors.New("paseo: not owned by this user")
	}
	return nil
}

// dropDir creates <cwd>/.vaultd-drop (0700, a .gitignore of "*") or checks the existing one: a real directory of
// this user, not a link.
func dropDir(cwd string) (string, error) {
	d := filepath.Join(cwd, DropDir)
	if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return "", errors.New("paseo: the drop directory is not a directory")
	}
	if err := ownedByMe(fi); err != nil {
		return "", err
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // G302: a directory, owner only
			return "", err
		}
	}
	gi, err := os.OpenFile(filepath.Join(d, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: our own directory
	switch {
	case err == nil:
		_, werr := gi.WriteString("*\n")
		if cerr := gi.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return "", werr
		}
	case !errors.Is(err, fs.ErrExist):
		return "", err
	}
	return d, nil
}

// writeDrop writes {"iv","ct"}: AES-256-GCM under key of {"u": base64(login), "p": base64(password)} (password may
// be empty: "p" is then ""), into a new file (O_EXCL, O_NOFOLLOW, 0600) with a random name. The plaintext buffer is
// overwritten before it returns.
func writeDrop(dir string, key, login, password []byte) (string, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	enc := base64.StdEncoding
	plain := make([]byte, 0, 16+enc.EncodedLen(len(login))+enc.EncodedLen(len(password)))
	plain = append(plain, `{"u":"`...)
	plain = enc.AppendEncode(plain, login)
	plain = append(plain, `","p":"`...)
	plain = enc.AppendEncode(plain, password)
	plain = append(plain, `"}`...)
	defer clear(plain)
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, iv, plain, nil)
	body, err := json.Marshal(map[string]string{"iv": enc.EncodeToString(iv), "ct": enc.EncodeToString(ct)})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, randHex(16)+".json")
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: our own random name
	if err != nil {
		return "", err
	}
	_, werr := fh.Write(body)
	if cerr := fh.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("paseo: write the drop file: %w", werr)
	}
	return path, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sleep waits d or until ctx ends; false when ctx ended.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
