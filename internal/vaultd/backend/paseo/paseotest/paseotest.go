// Package paseotest is a fake of the Paseo daemon's agent MCP endpoint for vaultd's tests. It answers the browser
// tools the Paseo backend calls, simulates a login page (forms in steps, what follows the last one), plays the page
// functions by their purpose, decrypts the uploaded drop file with the key of the armed function as the page would,
// and records every call so that tests can check that no value ever travels in a tool argument.
package paseotest

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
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

// Call is one recorded tool call.
type Call struct {
	Tool string
	Args map[string]any
	Raw  string
}

// Received is what the simulated page got from the drop file.
type Received struct {
	Login, Password string
}

// Fake is the fake Paseo daemon with one agent and one tab.
type Fake struct {
	Server *httptest.Server

	mu          sync.Mutex
	Agent       string
	Browser     string
	Cwd         string
	WorkspaceID string
	URL         string // the tab's URL
	Forms       []Form
	After       After
	ArmAnswer   string            // overrides the arm function's answer ("wrong_site")
	ToolErr     map[string]string // tool -> Paseo browser error code
	Down        bool              // answer 503
	SSE         bool              // answer as an event stream
	Delay       time.Duration     // before every answer
	SameDoc     bool              // navigation keeps the document (a fragment URL)
	NoRead      bool              // the page never reads the uploaded file

	idx       int
	markers   map[string]bool
	armed     map[string]any
	dropLabel string
	slots     map[string]map[string]any

	Calls    []Call
	Got      []Received
	Cleared  int
	Uploaded []string
	Navs     int
	Reloads  int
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
		markers:     map[string]bool{},
		slots:       map[string]map[string]any{},
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Target is the vault target of the fake's tab.
func (f *Fake) Target() string { return "paseo:" + f.Agent + "/" + f.Browser }

// Close stops the server.
func (f *Fake) Close() { f.Server.Close() }

// Lock guards the fake's fields for tests that read them while a fill runs.
func (f *Fake) Lock() { f.mu.Lock() }

// Unlock releases Lock.
func (f *Fake) Unlock() { f.mu.Unlock() }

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
	if r.URL.Path != "/mcp/agents" || r.URL.Query().Get("callerAgentId") != f.Agent {
		http.Error(w, "no such agent", http.StatusNotFound)
		return
	}
	var req rpcReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "tools/call" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	raw, _ := json.Marshal(req.Params.Arguments)
	f.mu.Lock()
	f.Calls = append(f.Calls, Call{Tool: req.Params.Name, Args: req.Params.Arguments, Raw: string(raw)})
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

var cfgRe = regexp.MustCompile(`const CFG = (\{.*?\});`)

func cfgOf(fn string) map[string]any {
	m := cfgRe.FindStringSubmatch(fn)
	if m == nil {
		return nil
	}
	var cfg map[string]any
	_ = json.Unmarshal([]byte(m[1]), &cfg)
	return cfg
}

func (f *Fake) form() *Form {
	if f.idx < len(f.Forms) {
		return &f.Forms[f.idx]
	}
	return nil
}

func (f *Fake) pageURL() string {
	if f.form() == nil && f.After.OtherOrigin {
		return "https://elsewhere.example/home"
	}
	return f.URL
}

// tool runs one tool with the fake's lock held.
func (f *Fake) tool(name string, args map[string]any) (any, string) {
	if code := f.ToolErr[name]; code != "" {
		return nil, code
	}
	if name != "browser_list_tabs" && args["browserId"] != f.Browser {
		return nil, "browser_tab_not_found"
	}
	switch name {
	case "browser_list_tabs":
		return map[string]any{"command": "list_tabs", "tabs": []map[string]any{
			{"browserId": f.Browser, "workspaceId": f.WorkspaceID, "url": f.URL, "title": "Log in"},
		}}, ""
	case "browser_navigate":
		f.Navs++
		if !f.SameDoc {
			f.markers = map[string]bool{}
		}
		return map[string]any{"command": "navigate", "browserId": f.Browser, "url": args["url"]}, ""
	case "browser_reload":
		f.Reloads++
		f.markers = map[string]bool{}
		return map[string]any{"command": "reload", "browserId": f.Browser}, ""
	case "browser_snapshot":
		return map[string]any{"command": "snapshot", "browserId": f.Browser, "url": f.pageURL(), "title": "Log in",
			"format": "aria-yaml", "snapshot": f.snapshot(), "truncated": false}, ""
	case "browser_evaluate":
		fn, _ := args["function"].(string)
		res := f.evaluate(fn)
		j, _ := json.Marshal(res)
		return map[string]any{"command": "evaluate", "browserId": f.Browser, "resultJson": string(j),
			"truncated": false}, ""
	case "browser_upload":
		return f.upload(args)
	default:
		return nil, "browser_unsupported"
	}
}

func (f *Fake) snapshot() string {
	var b strings.Builder
	b.WriteString("- document:\n")
	if fm := f.form(); fm != nil {
		if fm.Login {
			b.WriteString("  - textbox \"Email\" [ref=@e1]\n")
		}
		if fm.Password {
			b.WriteString("  - textbox \"Password\" [ref=@e2]\n")
		}
		b.WriteString("  - button \"Sign in\" [ref=@e3]\n")
	} else {
		b.WriteString("  - heading \"Welcome\" [ref=@e4]\n")
		if f.After.Password {
			b.WriteString("  - textbox \"Password\" [ref=@e2]\n")
		}
		if f.After.OTP {
			b.WriteString("  - textbox \"Code\" [ref=@e5]\n")
		}
	}
	if f.dropLabel != "" {
		fmt.Fprintf(&b, "  - textbox %q [ref=@e9]\n", f.dropLabel)
	}
	return b.String()
}

func (f *Fake) evaluate(fn string) any {
	cfg := cfgOf(fn)
	switch {
	case strings.Contains(fn, "Marks the current document"):
		m, _ := cfg["m"].(string)
		if set, _ := cfg["set"].(bool); set {
			f.markers[m] = true
			return "set"
		}
		if f.markers[m] {
			return "same"
		}
		return "fresh"
	case strings.Contains(fn, "vaultd's fill function"):
		if f.ArmAnswer != "" {
			return f.ArmAnswer
		}
		fm := f.form()
		if fm == nil || !fm.Login && !fm.Password {
			return "no_fields"
		}
		f.armed = cfg
		f.dropLabel, _ = cfg["l"].(string)
		s, _ := cfg["s"].(string)
		f.slots[s] = map[string]any{"s": "armed"}
		return "armed"
	case strings.Contains(fn, "Reads (and, once final"):
		s, _ := cfg["s"].(string)
		v := f.slots[s]
		if v == nil {
			return map[string]any{"s": "none", "l": false, "p": false}
		}
		if peek, _ := cfg["peek"].(bool); !peek && v["s"] != "armed" && v["s"] != "received" {
			delete(f.slots, s)
		}
		return v
	case strings.Contains(fn, "Classifies the page"):
		fm := f.form()
		if fm != nil {
			return map[string]any{"o": true, "pw": fm.Password, "otp": false}
		}
		return map[string]any{"o": !f.After.OtherOrigin, "pw": f.After.Password, "otp": f.After.OTP}
	case strings.Contains(fn, "Empties every password field"):
		f.Cleared++
		return 1
	default:
		return nil
	}
}

func (f *Fake) upload(args map[string]any) (any, string) {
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
	if f.NoRead {
		return map[string]any{"command": "upload", "browserId": f.Browser, "ref": "@e9", "filePaths": paths}, ""
	}
	got, err := decrypt(path, f.armed)
	if err != nil {
		f.slots[s] = map[string]any{"s": "error"}
		return map[string]any{"command": "upload", "browserId": f.Browser, "ref": "@e9", "filePaths": paths}, ""
	}
	f.Got = append(f.Got, got)
	fm := f.form()
	l := fm.Login && got.Login != ""
	p := fm.Password
	switch {
	case fm.NoSubmit:
		f.slots[s] = map[string]any{"s": "no_submit", "l": l, "p": p}
	default:
		f.slots[s] = map[string]any{"s": "submitted", "l": l, "p": p}
		f.idx++
	}
	f.armed = nil
	return map[string]any{"command": "upload", "browserId": f.Browser, "ref": "@e9", "filePaths": paths}, ""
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
