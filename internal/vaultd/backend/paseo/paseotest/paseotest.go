// Package paseotest is a fake of the Paseo daemon's agent MCP endpoint for vaultd's tests. It answers the browser
// tools the Paseo backend calls, simulates the agent's tab and the tab vaultd opens with browser_new_tab (a login
// page: forms in steps, what follows the last one), plays the page functions by their purpose (the probe's readings
// can be scripted as a sequence before the first round and after each round; the login opener's answers can be scripted
// with Popup; NoTextbox leaves the page's text boxes out of the snapshot), decrypts the uploaded drop file with
// the key of the armed function as the page would, and records every call so that tests can check that
// no value ever travels in a tool argument and that nothing but a list, a reload and the close of the agent's login
// tab (the hand-over after a login) touches the agent's tab. With Signup the agent's own tab is that page instead (a
// sign-up fills there, PROTOCOL §9.6 "Sign-up mode"). It serves, as Paseo 0.22 does, the agent endpoint
// /_internal/mcp/agents on an owner socket (Socket: mode 0600 in a 0700 directory of the user) and answers 401 to a
// request that carries an Authorization header.
package paseotest

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Form is one step of the login page: the fields it shows.
type Form struct {
	Login    bool
	Password bool
	NoSubmit bool // no form element and no button: the page cannot send it
}

// After is the page after the last form was sent.
type After struct {
	OtherOrigin bool // the site moved to an origin outside the record's
	Password    bool // a password field is still visible (a wrong password)
	OTP         bool // a one-time-code field is visible
}

// Reading is one answer of the probe function (probe.js), or a probe call that fails.
type Reading struct {
	O, Pw, Otp, Lg, Err, Kept, Rs, Mv bool
	Cap                               bool // a challenge shows (v1.4)
	Fe                                bool // a text field the fill did not fill marked invalid (v1.4, EF2)
	Li, Nx                            bool // the site's login form only; a further sign-up step (v1.4, EF2)
	Ac                                bool // the new account's page: a password change form, a log-out control (EF3)
	Nq, St                            bool // no request since the send; the filled fields as the fill left them (EF6)
	Ls, Lo                            bool // the login step again; logged out (EF6, a login's watch)
	Rz                                bool // the sign-up form reset, every field empty (EF6)
	Ck, Bd, Em                        bool // a challenge came up after the send; a bare answer; the site's error (EF7)
	Es, So                            bool // an HTTP error status; a log-out control (EF8)
	Fail                              bool // the call answers a Paseo error: no reading
}

// Popup scripts the login opener (open.js) in vaultd's tab. The zero value is a page whose login form is shown: every
// call answers "ready".
type Popup struct {
	// Closed hides the login form behind a control: open.js with c:false answers "closed" (the snapshot shows a search
	// box only and arm.js finds no fields) until a poll after the click answers "ready".
	Closed bool
	// Click is the answer to open.js with c:true: "clicked", "none" or "many" ("" is "clicked").
	Click string
	// Polls are the answers to open.js with c:false after the c:true call (whatever it answered: a page with no
	// control may still draw its form late), in order, the last repeating: "closed", "ready", "wrong_site", or "fail"
	// (a Paseo error, as during a navigation). nil: "ready".
	Polls []string
	// WrongSite makes the first open.js call answer "wrong_site".
	WrongSite bool
}

// Call is one recorded tool call.
type Call struct {
	Tool string
	Args map[string]any
	Raw  string
	At   time.Time // when the fake took it
}

// Received is what the simulated page got from the drop file.
type Received struct {
	Login, Password string
}

// Fake is the fake Paseo daemon with one agent, its tab, and the tabs vaultd opens.
type Fake struct {
	Server *httptest.Server
	// Socket is the owner socket the fake serves on, the only file in its directory SocketDir.
	Socket, SocketDir string

	mu          sync.Mutex
	Agent       string
	Browser     string // the agent's tab
	Cwd         string
	WorkspaceID string
	URL         string // the agent tab's URL
	Forms       []Form
	After       After
	ArmAnswer   string            // overrides the arm function's answer ("wrong_site", "tampered")
	Refuse      string            // the page function refuses at sending: the state it records ("not_accepted")
	RefuseCode  string            // and its detail ("form_action", "value_reset")
	LandOn      string            // vaultd's tab lands on this URL instead of the one asked for (a redirect)
	NewTabID    string            // the id browser_new_tab answers (default: a fresh one)
	ToolErr     map[string]string // tool -> Paseo browser error code
	Down        bool              // answer 503
	SSE         bool              // answer as an event stream
	Delay       time.Duration     // before every answer
	NoRead      bool              // the page never reads the uploaded file
	// AfterCancel is the slot a read with the cancel mark (SR-C I3) finds, when set: a page function that read the drop
	// file right before the mark. CancelReads records the mark each such read carried.
	AfterCancel   map[string]any
	CancelReads   []string
	ClearFails    bool   // the clear function cannot run (a tool error)
	ClearFailOnce bool   // only its first run fails
	AgentCloseErr string // browser_close_tab of the agent's own tab answers this Paseo error code
	SlotGone      bool   // the result slot is gone once the page sent (it left the origin's session)
	// Before scripts the probe's readings before the first round, in order (the last repeats); nil: the page as
	// Forms shows it, loaded.
	Before []Reading
	// Script scripts the probe's readings after each round the page sent (Script[0] after the first, in order, the
	// last repeats); a missing or empty entry: the page as Forms and After show it.
	Script [][]Reading
	// ArmRound overrides the round type an armed page answers ("armed", "armed_password"); by default it is
	// "armed_password" when the current form shows a password field, as arm.js decides it. (ArmAnswer overrides
	// the whole answer: nothing is armed.)
	ArmRound string
	// ForceSlotP makes the page's slot say it filled a password (p) whatever it got.
	ForceSlotP bool
	// URLAfter is the URL of vaultd's tab once the page sent (in browser_list_tabs and snapshots).
	URLAfter string
	// ListFailAfterSend makes browser_list_tabs answer a Paseo error once the page sent.
	ListFailAfterSend bool
	// Forbid answers every request 403 (Paseo's answer to a caller whose agent token names another agent).
	Forbid bool
	// RefuseAfter, when above 0, answers 401 to every request after that many (Paseo stopped taking the caller
	// mid-fill).
	RefuseAfter int
	// Disabled answers every request 404 {"error":"Agent MCP endpoint disabled"} (Paseo with the agent endpoint off).
	Disabled bool
	// TooMany answers every request 429 {"error":"Too many authentication attempts"} (Paseo's limiter of failed
	// password attempts).
	TooMany bool
	// Popup scripts the login opener; the zero value: the login form is shown (open.js answers "ready").
	Popup Popup
	// NoTextbox leaves the page's text boxes out of the snapshot of vaultd's tab (the search box of a closed pop-up and
	// the login and password fields: a field with opacity 0, fields past the snapshot's cut); the page still has them
	// for the opener and arm.js, and the drop input still shows once armed.
	NoTextbox bool
	// ArmOnlyWithoutRef makes arm.js answer "no_fields" for every text box ref and arm only when called without one
	// (the snapshot's text box is a search box at the top, the login form is in a same-origin frame).
	ArmOnlyWithoutRef bool
	// Signup makes the agent's own tab a page (Forms, After, the probe's readings) that vaultd may snapshot, evaluate
	// in and upload into: a sign-up fills there (PROTOCOL §9.6 "Sign-up mode"). The agent tab's URL in
	// browser_list_tabs then follows the page (URLAfter, After.OtherOrigin).
	Signup bool
	// PrecheckAnswer is arm.js's answer to the pre-check (CFG.x); nil: {"a":"ok","d":"","r":Rules}.
	PrecheckAnswer map[string]any
	// Rules are the pre-check's default rules ({"min","max","pattern","rules"}); nil: none.
	Rules map[string]any
	// SignupArm is arm.js's answer in sign-up mode when it is not "armed_signup" (nothing is armed); nil: armed.
	SignupArm map[string]any

	agentGone bool // the agent's tab was closed
	idx       int
	sent      int               // rounds the page sent in vaultd's current tab
	probePos  int               // probe calls since the last round was sent (or since the tab opened)
	tabs      map[string]string // vaultd's open tabs -> URL
	armed     map[string]any
	dropLabel string
	slots     map[string]map[string]any
	popupOpen bool // the scripted pop-up opened (a poll after the click answered "ready")
	polls     int  // open.js c:false calls after the click in vaultd's current tab

	Calls        []Call
	Auths        []string // the Authorization header of every request to /mcp/agents, refused ones included
	Got          []Received
	Cleared      int      // clear function runs
	ClearMarks   []string // the mark each clear run was given
	Uploaded     []string
	Opened       []string // the URLs vaultd's tabs were opened at
	Closed       int      // vaultd's tabs closed
	AgentReloads int      // reloads of the agent's tab
	AgentCloses  int      // successful closes of the agent's tab (the hand-over)
	AgentTouched []string // any other tool on the agent's tab (must stay empty)
	// Probe calls in vaultd's current tab: before the first round, and after each round the page sent.
	ProbesBefore int
	ProbesAfter  []int
	ProbeMarks   []string // the mark each probe call was given
	ProbeWords   []bool   // whether each probe call was given the word lists (every watch since EF6)
	ProbeLogin   []bool   // whether each probe call was given CFG.l (a login's watch, EF6)
	// The login opener in vaultd's current tab: open.js calls with c:false and with c:true, and every CFG it got.
	OpenChecks int
	OpenClicks int
	OpenCfgs   []map[string]any
	// ArmCfgs is the CFG of every arm.js call (its key k included: a test fake).
	ArmCfgs []map[string]any
	// ArmRefs is the ref of every arm.js call ("" for a call without one: arm.js on the top document).
	ArmRefs []string
}

// New is a fake with a one-step login form on https://bank.example/login and a workspace in cwd.
func New(cwd string) *Fake {
	f := &Fake{
		Agent:       "agent-1",
		Browser:     "1765480000000-abc123",
		Cwd:         cwd,
		WorkspaceID: "ws-1",
		URL:         "https://bank.example/login",
		Forms:       []Form{{Login: true, Password: true}},
		ToolErr:     map[string]string{},
		tabs:        map[string]string{},
		slots:       map[string]map[string]any{},
	}
	// A short directory: a Unix socket's path has at most 103 bytes on macOS, and t.TempDir's paths can be longer.
	dir, err := os.MkdirTemp("", "vdpt")
	if err != nil {
		panic("paseotest: " + err.Error())
	}
	f.SocketDir, f.Socket = dir, filepath.Join(dir, "owner.sock")
	f.listen()
	return f
}

// listen serves the fake on its socket, mode 0600 as Paseo makes its owner socket.
func (f *Fake) listen() {
	ln, err := net.Listen("unix", f.Socket)
	if err == nil {
		err = os.Chmod(f.Socket, 0o600)
	}
	if err != nil {
		_ = os.RemoveAll(f.SocketDir)
		panic("paseotest: " + err.Error())
	}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	_ = f.Server.Listener.Close()
	f.Server.Listener = ln
	f.Server.Start()
}

// Restart stops the fake and serves it again on a new socket at the same path, as a Paseo daemon that restarted: the
// connections to the old one are closed.
func (f *Fake) Restart() {
	f.Server.Close()
	_ = os.Remove(f.Socket)
	f.listen()
}

// AgentTabOpen tells whether the agent's own tab is still open.
func (f *Fake) AgentTabOpen() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.agentGone
}

// TabIDs are the browserIds browser_list_tabs would list now, the agent's own tab first when it is open.
func (f *Fake) TabIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for _, t := range f.listTabs() {
		ids = append(ids, t["browserId"].(string))
	}
	return ids
}

// Target is the vault target of the fake's tab.
func (f *Fake) Target() string { return "paseo:" + f.Agent + "/" + f.Browser }

// Close stops the server and removes its socket's directory.
func (f *Fake) Close() {
	f.Server.Close()
	_ = os.RemoveAll(f.SocketDir)
}

// Lock guards the fake's fields for tests that read them while a fill runs.
func (f *Fake) Lock() { f.mu.Lock() }

// Unlock releases Lock.
func (f *Fake) Unlock() { f.mu.Unlock() }

// OpenTabs is how many tabs vaultd opened and did not close.
func (f *Fake) OpenTabs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tabs)
}

type rpcReq struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	delay, down, sse := f.Delay, f.Down, f.SSE
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path != "/_internal/mcp/agents" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if status, msg := f.authenticate(r.Header.Get("Authorization")); status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"error\":%q}\n", msg)
		return
	}
	var req rpcReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "tools/call" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if agent := r.URL.Query().Get("callerAgentId"); agent != f.Agent {
		// Paseo 0.22's answer for an agent it does not know: a tool error with text only.
		data, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
			"content": []map[string]any{{"type": "text", "text": "Parent agent " + agent + " not found"}},
			"isError": true,
		}})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
		return
	}
	raw, _ := json.Marshal(req.Params.Arguments)
	f.mu.Lock()
	f.Calls = append(f.Calls, Call{Tool: req.Params.Name, Args: req.Params.Arguments, Raw: string(raw), At: time.Now()})
	result, errCode := f.tool(req.Params.Name, req.Params.Arguments)
	ctx := map[string]any{"agentId": f.Agent, "cwd": f.Cwd, "workspaceId": f.WorkspaceID}
	f.mu.Unlock()
	sc := map[string]any{"ok": errCode == "", "context": ctx}
	if errCode == "" {
		sc["result"] = result
	} else {
		sc["error"] = map[string]any{"code": errCode, "message": "simulated", "retryable": false}
	}
	msg := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
		"content":           []map[string]any{{"type": "text", "text": "ok"}},
		"structuredContent": sc,
		"isError":           errCode != "",
	}}
	data, _ := json.Marshal(msg)
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", data)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

// authenticate records a request's Authorization header and answers the status of a refusal (0 when the request
// may go on) and its error text. On the owner socket Paseo 0.22 takes a caller without the header as the owner; one
// with a bearer that is no agent token of it, on a daemon without a password, is unauthorized.
func (f *Fake) authenticate(header string) (int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Auths = append(f.Auths, header)
	switch {
	case f.Disabled:
		return http.StatusNotFound, "Agent MCP endpoint disabled"
	case f.TooMany:
		return http.StatusTooManyRequests, "Too many authentication attempts"
	case f.Forbid:
		return http.StatusForbidden, "callerAgentId does not match token"
	case f.RefuseAfter > 0 && len(f.Auths) > f.RefuseAfter, header != "":
		return http.StatusUnauthorized, "Unauthorized"
	}
	return 0, ""
}

// cfgOf decodes the JSON object that follows "const CFG = " (the word lists' regex sources may hold "};").
func cfgOf(fn string) map[string]any {
	i := strings.Index(fn, "const CFG = ")
	if i < 0 {
		return nil
	}
	var cfg map[string]any
	_ = json.NewDecoder(strings.NewReader(fn[i+len("const CFG = "):])).Decode(&cfg)
	return cfg
}

// Purpose is the text of a page function's first comment line: its opening phrase names it.
func Purpose(fn string) string {
	i := strings.Index(fn, "//")
	if i < 0 {
		return ""
	}
	line, _, _ := strings.Cut(fn[i+2:], "\n")
	return strings.TrimSpace(line)
}

// opener answers open.js as Popup scripts it; "fail" is a Paseo error.
func (f *Fake) opener(cfg map[string]any) string {
	f.OpenCfgs = append(f.OpenCfgs, cfg)
	if c, _ := cfg["c"].(bool); c {
		f.OpenClicks++
		if f.Popup.Click == "" {
			return "clicked"
		}
		return f.Popup.Click
	}
	f.OpenChecks++
	switch {
	case f.Popup.WrongSite && f.OpenChecks == 1:
		return "wrong_site"
	case !f.Popup.Closed || f.popupOpen:
		return "ready"
	case f.OpenClicks == 0:
		return "closed"
	}
	ans := "ready"
	if len(f.Popup.Polls) > 0 {
		ans = f.Popup.Polls[min(f.polls, len(f.Popup.Polls)-1)]
	}
	f.polls++
	if ans == "ready" {
		f.popupOpen = true
	}
	return ans
}

func (f *Fake) form() *Form {
	if f.Popup.Closed && !f.popupOpen {
		return &Form{} // the login form is behind a control: the page shows a search box
	}
	if f.idx < len(f.Forms) {
		return &f.Forms[f.idx]
	}
	return nil
}

func (f *Fake) pageURL(id string) string {
	if f.form() == nil && f.After.OtherOrigin {
		return "https://elsewhere.example/home"
	}
	if f.sent > 0 && f.URLAfter != "" {
		return f.URLAfter
	}
	if id == f.Browser {
		return f.URL
	}
	return f.tabs[id]
}

// tool runs one tool with the fake's lock held.
func (f *Fake) tool(name string, args map[string]any) (any, string) {
	if code := f.ToolErr[name]; code != "" {
		return nil, code
	}
	if name == "browser_list_tabs" && f.ListFailAfterSend && f.sent > 0 {
		return nil, "browser_timeout"
	}
	id, _ := args["browserId"].(string)
	switch name {
	case "browser_list_tabs":
		return map[string]any{"command": "list_tabs", "tabs": f.listTabs()}, ""
	case "browser_new_tab":
		u, _ := args["url"].(string)
		f.Opened = append(f.Opened, u)
		tid := f.NewTabID
		if tid == "" {
			tid = fmt.Sprintf("1765480000001-%x", len(f.Opened))
		}
		if f.LandOn != "" {
			u = f.LandOn
		}
		f.tabs[tid] = u
		f.idx, f.armed, f.dropLabel = 0, nil, ""
		f.sent, f.probePos, f.ProbesBefore, f.ProbesAfter, f.ProbeMarks, f.ProbeWords = 0, 0, 0, nil, nil, nil
		f.ProbeLogin = nil
		f.popupOpen, f.polls, f.OpenChecks, f.OpenClicks, f.OpenCfgs = false, 0, 0, 0, nil
		return map[string]any{"command": "new_tab", "browserId": tid, "workspaceId": f.WorkspaceID, "url": u}, ""
	}
	if id == f.Browser {
		if f.agentGone {
			return nil, "browser_tab_not_found"
		}
		switch name {
		case "browser_reload":
			f.AgentReloads++
			return map[string]any{"command": "reload", "browserId": id}, ""
		case "browser_close_tab":
			if f.AgentCloseErr != "" {
				return nil, f.AgentCloseErr
			}
			f.agentGone = true
			f.AgentCloses++
			return map[string]any{"command": "close_tab", "browserId": id}, ""
		}
		if !f.Signup || name != "browser_snapshot" && name != "browser_evaluate" && name != "browser_upload" {
			f.AgentTouched = append(f.AgentTouched, name)
			return nil, "browser_unsupported"
		}
	} else if _, ok := f.tabs[id]; !ok {
		return nil, "browser_tab_not_found"
	}
	switch name {
	case "browser_close_tab":
		delete(f.tabs, id)
		f.Closed++
		return map[string]any{"command": "close_tab", "browserId": id}, ""
	case "browser_snapshot":
		return map[string]any{"command": "snapshot", "browserId": id, "url": f.pageURL(id), "title": "Log in",
			"format": "aria-yaml", "snapshot": f.snapshot(), "truncated": false}, ""
	case "browser_evaluate":
		fn, _ := args["function"].(string)
		if (f.ClearFails || f.ClearFailOnce) && strings.HasPrefix(Purpose(fn), "Empties, in the page") {
			f.ClearFailOnce = false
			return nil, "browser_timeout"
		}
		var res any
		switch p := Purpose(fn); {
		case strings.HasPrefix(p, "vaultd's login opener"):
			ans := f.opener(cfgOf(fn))
			if ans == "fail" {
				return nil, "browser_timeout"
			}
			res = ans
		case strings.HasPrefix(p, "Classifies the page"):
			r := f.nextReading(cfgOf(fn))
			if r.Fail {
				return nil, "browser_timeout"
			}
			res = map[string]any{"o": r.O, "pw": r.Pw, "otp": r.Otp, "lg": r.Lg, "err": r.Err, "kept": r.Kept,
				"rs": r.Rs, "mv": r.Mv, "cap": r.Cap, "fe": r.Fe, "li": r.Li, "nx": r.Nx,
				"ac": r.Ac, "nq": r.Nq, "st": r.St, "ls": r.Ls, "lo": r.Lo, "rz": r.Rz, "ck": r.Ck, "bd": r.Bd, "em": r.Em, "es": r.Es, "so": r.So}
		default:
			ref, _ := args["ref"].(string)
			res = f.evaluate(fn, ref)
		}
		j, _ := json.Marshal(res)
		return map[string]any{"command": "evaluate", "browserId": id, "resultJson": string(j),
			"truncated": false}, ""
	case "browser_upload":
		return f.upload(id, args)
	default:
		return nil, "browser_unsupported"
	}
}

// listTabs is browser_list_tabs' answer: the agent's tab while it is open, then vaultd's open tabs by id.
func (f *Fake) listTabs() []map[string]any {
	var tabs []map[string]any
	if !f.agentGone {
		u := f.URL
		if f.Signup {
			u = f.pageURL(f.Browser)
		}
		tabs = append(tabs, map[string]any{"browserId": f.Browser, "workspaceId": f.WorkspaceID, "url": u,
			"title": "Log in"})
	}
	ids := make([]string, 0, len(f.tabs))
	for t := range f.tabs {
		ids = append(ids, t)
	}
	sort.Strings(ids)
	for _, t := range ids {
		tabs = append(tabs, map[string]any{"browserId": t, "workspaceId": f.WorkspaceID, "url": f.pageURL(t),
			"title": "Log in"})
	}
	return tabs
}

func (f *Fake) snapshot() string {
	var b strings.Builder
	b.WriteString("- document:\n")
	if f.dropLabel != "" {
		// arm.js inserts its drop input as the first child of the body: a snapshot cut on a long page still shows it.
		fmt.Fprintf(&b, "  - textbox %q [ref=@e9]\n", f.dropLabel)
	}
	textbox := func(name, ref string) {
		if !f.NoTextbox {
			fmt.Fprintf(&b, "  - textbox %q [ref=%s]\n", name, ref)
		}
	}
	if fm := f.form(); fm != nil {
		if f.Popup.Closed && !f.popupOpen {
			textbox("Search", "@e6")
		}
		if fm.Login {
			textbox("Email", "@e1")
		}
		if fm.Password {
			textbox("Password", "@e2")
		}
		b.WriteString("  - button \"Sign in\" [ref=@e3]\n")
	} else {
		b.WriteString("  - heading \"Welcome\" [ref=@e4]\n")
		if f.After.Password {
			textbox("Password", "@e2")
		}
		if f.After.OTP {
			textbox("Code", "@e5")
		}
	}
	return b.String()
}

func (f *Fake) evaluate(fn, ref string) any {
	cfg := cfgOf(fn)
	switch {
	case strings.HasPrefix(Purpose(fn), "vaultd's fill function"):
		f.ArmCfgs = append(f.ArmCfgs, cfg)
		f.ArmRefs = append(f.ArmRefs, ref)
		if cfg["v"] == "signup" {
			return f.armSignup(cfg)
		}
		if f.ArmAnswer != "" {
			return f.ArmAnswer
		}
		fm := f.form()
		if fm == nil || !fm.Login && !fm.Password || f.ArmOnlyWithoutRef && ref != "" {
			return "no_fields"
		}
		f.armed = cfg
		f.dropLabel, _ = cfg["l"].(string)
		s, _ := cfg["s"].(string)
		f.slots[s] = map[string]any{"s": "armed"}
		if f.ArmRound != "" {
			return f.ArmRound
		}
		if fm.Password {
			return "armed_password"
		}
		return "armed"
	case strings.HasPrefix(Purpose(fn), "Reads (and, once final"):
		s, _ := cfg["s"].(string)
		if c, _ := cfg["c"].(bool); c {
			// SR-C I3: the cancel mark, then the read; AfterCancel is the page function that read the drop just before.
			m, _ := cfg["m"].(string)
			f.CancelReads = append(f.CancelReads, m)
			if f.AfterCancel != nil && f.slots[s] != nil {
				f.slots[s] = f.AfterCancel
			}
		}
		v := f.slots[s]
		if v == nil {
			return map[string]any{"s": "none", "l": false, "p": false, "d": ""}
		}
		if peek, _ := cfg["peek"].(bool); !peek && v["s"] != "armed" && v["s"] != "received" {
			delete(f.slots, s)
		}
		return v
	case strings.HasPrefix(Purpose(fn), "Empties, in the page"):
		f.Cleared++
		m, _ := cfg["m"].(string)
		f.ClearMarks = append(f.ClearMarks, m)
		return 1
	default:
		return nil
	}
}

// armSignup answers arm.js in sign-up mode: the pre-check (CFG.x) with PrecheckAnswer, else arms the page (the
// default) or answers SignupArm.
func (f *Fake) armSignup(cfg map[string]any) any {
	if x, _ := cfg["x"].(bool); x {
		if f.PrecheckAnswer != nil {
			return f.PrecheckAnswer
		}
		r := f.Rules
		if r == nil {
			r = map[string]any{"min": 0, "max": 0, "pattern": "", "rules": ""}
		}
		return map[string]any{"a": "ok", "d": "", "r": r}
	}
	if f.SignupArm != nil {
		return f.SignupArm
	}
	fm := f.form()
	if fm == nil || !fm.Password {
		return map[string]any{"a": "no_signup_form", "d": "no_password"}
	}
	f.armed = cfg
	f.dropLabel, _ = cfg["l"].(string)
	s, _ := cfg["s"].(string)
	f.slots[s] = map[string]any{"s": "armed"}
	return map[string]any{"a": "armed_signup", "d": ""}
}

// nextReading is the probe's next answer: the script's, else the page as Forms and After show it.
func (f *Fake) nextReading(cfg map[string]any) Reading {
	m, _ := cfg["m"].(string)
	f.ProbeMarks = append(f.ProbeMarks, m)
	_, w := cfg["w"].(map[string]any)
	f.ProbeWords = append(f.ProbeWords, w)
	l, _ := cfg["l"].(bool)
	f.ProbeLogin = append(f.ProbeLogin, l)
	var script []Reading
	if f.sent == 0 {
		f.ProbesBefore++
		script = f.Before
	} else {
		f.ProbesAfter[f.sent-1]++
		if f.sent <= len(f.Script) {
			script = f.Script[f.sent-1]
		}
	}
	pos := f.probePos
	f.probePos++
	if len(script) > 0 {
		return script[min(pos, len(script)-1)]
	}
	if fm := f.form(); fm != nil {
		// A form step: after a round, the login vaultd filled is shown (and marked) when the step shows a login.
		marked := f.sent > 0 && fm.Login
		return Reading{O: true, Pw: fm.Password, Lg: marked, Kept: marked, Rs: true, Mv: f.sent > 0}
	}
	// After the last form (a new page): a password field still shown is the filled one (a wrong password).
	return Reading{O: !f.After.OtherOrigin, Pw: f.After.Password, Otp: f.After.OTP, Kept: f.After.Password, Rs: true,
		Mv: true}
}

func (f *Fake) upload(id string, args map[string]any) (any, string) {
	if args["ref"] != "@e9" || f.dropLabel == "" || f.armed == nil {
		return nil, "browser_stale_ref"
	}
	paths, _ := args["filePaths"].([]any)
	if len(paths) != 1 {
		return nil, "browser_unknown_error"
	}
	path, _ := paths[0].(string)
	if !strings.HasPrefix(path, f.Cwd+string(filepath.Separator)) {
		return nil, "browser_denied" // Paseo takes files inside the workspace only
	}
	f.Uploaded = append(f.Uploaded, path)
	f.dropLabel = ""
	s, _ := f.armed["s"].(string)
	ok := map[string]any{"command": "upload", "browserId": id, "ref": "@e9", "filePaths": paths}
	if f.NoRead {
		return ok, ""
	}
	got, err := decrypt(path, f.armed)
	if err != nil {
		f.slots[s] = map[string]any{"s": "error"}
		return ok, ""
	}
	f.Got = append(f.Got, got)
	fm := f.form()
	l := fm.Login && got.Login != ""
	p := fm.Password && got.Password != "" || f.ForceSlotP // the page never fills a password from an empty "p"
	switch {
	case f.Refuse != "":
		f.slots[s] = map[string]any{"s": f.Refuse, "d": f.RefuseCode, "l": l, "p": p}
	case fm.NoSubmit:
		f.slots[s] = map[string]any{"s": "no_submit", "l": l, "p": p}
	default:
		f.slots[s] = map[string]any{"s": "submitted", "l": l, "p": p}
		f.idx++
		f.sent++
		f.probePos = 0
		f.ProbesAfter = append(f.ProbesAfter, 0)
		if f.SlotGone {
			delete(f.slots, s)
		}
	}
	f.armed = nil
	return ok, ""
}

// decrypt reads the drop file as the page does.
func decrypt(path string, cfg map[string]any) (Received, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a test fake
	if err != nil {
		return Received{}, err
	}
	var file struct {
		IV string `json:"iv"`
		CT string `json:"ct"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return Received{}, err
	}
	k, _ := cfg["k"].(string)
	key, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		return Received{}, err
	}
	iv, err := base64.StdEncoding.DecodeString(file.IV)
	if err != nil {
		return Received{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(file.CT)
	if err != nil {
		return Received{}, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return Received{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return Received{}, err
	}
	pt, err := gcm.Open(nil, iv, ct, nil)
	if err != nil {
		return Received{}, err
	}
	var c struct {
		U string `json:"u"`
		P string `json:"p"`
	}
	if err := json.Unmarshal(pt, &c); err != nil {
		return Received{}, err
	}
	u, err := base64.StdEncoding.DecodeString(c.U)
	if err != nil {
		return Received{}, err
	}
	p, err := base64.StdEncoding.DecodeString(c.P)
	if err != nil {
		return Received{}, err
	}
	return Received{Login: string(u), Password: string(p)}, nil
}

// Reset shows the first form again (a new visit of the login page).
func (f *Fake) Reset() {
	f.mu.Lock()
	f.idx = 0
	f.mu.Unlock()
}

// ReopenAgentTab brings the agent's own tab back after a hand-over closed it (a new task of the same agent).
func (f *Fake) ReopenAgentTab() {
	f.mu.Lock()
	f.agentGone = false
	f.mu.Unlock()
}
