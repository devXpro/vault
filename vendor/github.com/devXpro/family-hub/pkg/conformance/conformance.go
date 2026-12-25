// Package conformance checks a running module against the module contract (docs/CONTRACT.md): health, the
// identity refusals, MCP initialize and tools/list against the manifest, status, setup (with its steps and sealing
// key, when declared), person delete (when declared), the outbox and result endpoints (with notify), the request
// channel (with requests), the tab (with tab), the refusal of an unknown export (with exports), each form (with
// forms), the worker release (with workers) and delete,
// each hub-only endpoint with its own bad identities. It speaks raw
// JSON-RPC over HTTP, so it tests what goes over the wire and not what an SDK hides. hubctl and the deployer's
// sandbox run it.
package conformance

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/sealed"
)

// ProtocolVersion is the MCP revision the suite asks for; the module must answer with it or a later one.
const ProtocolVersion = "2025-06-18"

// Test identities the suite signs for. Delete runs for TestAccount, so a module must not hold real data there.
const (
	TestAccount = "acc_conformance"
	TestPerson  = "per_conformance"
	TestApp     = "conformance" // the native app of the app API checks
)

const (
	callTimeout   = 90 * time.Second  // the first byte of an answer must come within 90 s
	deleteTimeout = 120 * time.Second // DELETE /hub/v1/account finishes within 120 s
	maxAnswer     = 4 << 20
)

// Signer signs identity tokens with a key of the JWKS file the module under test reads. contract.Signer and the
// hub's own signer fit.
type Signer interface {
	Sign(c contract.IdentityClaims) (string, error)
}

// Config is what the suite needs to know about the module under test.
type Config struct {
	BaseURL  string // the module's main process, e.g. "http://10.231.4.2:8080"
	Manifest contract.Manifest
	Signer   Signer
	Issuer   string       // the module's $HUB_ISSUER
	Client   *http.Client // nil: a plain client that does not follow redirects
	Now      func() time.Time
}

// Check is the outcome of one check. Detail says what went wrong; it never holds module data beyond a status
// line and short excerpts.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	// Warn marks a passed check with advice in Detail: the module keeps the contract, but the hub's apps would draw it
	// better otherwise. It never fails the run.
	Warn bool `json:"warn,omitempty"`
}

// Report is the outcome of a run, in the order the checks ran.
type Report struct {
	Checks []Check `json:"checks"`
}

// OK reports whether every check passed.
func (r Report) OK() bool {
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return len(r.Checks) > 0
}

// String renders the report for a terminal or a job log, one line per check and a summary.
func (r Report) String() string {
	var b strings.Builder
	failed, warned := 0, 0
	for _, c := range r.Checks {
		switch {
		case c.OK && c.Warn:
			warned++
			fmt.Fprintf(&b, "WARN %s: %s\n", c.Name, c.Detail)
		case c.OK:
			fmt.Fprintf(&b, "PASS %s\n", c.Name)
		default:
			failed++
			fmt.Fprintf(&b, "FAIL %s: %s\n", c.Name, c.Detail)
		}
	}
	if warned > 0 {
		fmt.Fprintf(&b, "%d passed, %d failed, %d warnings\n", len(r.Checks)-failed, failed, warned)
	} else {
		fmt.Fprintf(&b, "%d passed, %d failed\n", len(r.Checks)-failed, failed)
	}
	return b.String()
}

// Run runs every check against the module and returns the report. It does not stop at the first failure.
func Run(ctx context.Context, cfg Config) Report {
	r := &runner{cfg: cfg, base: strings.TrimSuffix(cfg.BaseURL, "/")}
	if r.cfg.Client == nil {
		r.cfg.Client = defaultClient()
	}
	if r.cfg.Now == nil {
		r.cfg.Now = time.Now
	}
	if err := r.prepare(); err != nil {
		r.fail("setup", "%v", err)
		return r.report
	}
	if usesSetupKeys(cfg.Manifest) {
		r.manifestSetup()
	}
	r.health(ctx)
	r.refusals(ctx)
	if cfg.Manifest.HTTP.API != "" {
		r.apiRefusals(ctx)
	}
	r.mcp(ctx)
	r.status(ctx)
	if len(cfg.Manifest.Setup) > 0 {
		r.setup(ctx)
	}
	if cfg.Manifest.PersonDelete {
		r.personDelete(ctx)
	}
	if len(cfg.Manifest.Notify) > 0 {
		r.notify(ctx)
	}
	if cfg.Manifest.Requests {
		r.requests(ctx)
	}
	if cfg.Manifest.Usage {
		r.usage(ctx)
	}
	if cfg.Manifest.Tab != nil {
		r.tab(ctx)
		if len(cfg.Manifest.Forms) > 0 {
			r.forms(ctx)
		}
	}
	if len(cfg.Manifest.Workers) > 0 {
		r.workers(ctx)
	}
	r.delete(ctx)
	return r.report
}

// WaitHealthy polls the module's health path until it answers 200 or ctx ends.
func WaitHealthy(ctx context.Context, client *http.Client, baseURL string, m contract.Manifest) error {
	if client == nil {
		client = defaultClient()
	}
	target := strings.TrimSuffix(baseURL, "/") + m.HTTP.Health
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var last error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("health answered %d", resp.StatusCode)
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("not healthy: %w (last: %w)", ctx.Err(), last)
		case <-tick.C:
		}
	}
}

func defaultClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type runner struct {
	cfg    Config
	base   string
	report Report

	kid      string
	wrongKey ed25519.PrivateKey
	nextID   int

	tabDoc *contract.TabDocument // the tab document "tab: get" read, for the forms its actions open
}

func (r *runner) pass(name string) {
	r.report.Checks = append(r.report.Checks, Check{Name: name, OK: true})
}

// warn records a passed check with advice (Check.Warn).
func (r *runner) warn(name, format string, args ...any) {
	r.report.Checks = append(r.report.Checks, Check{Name: name, OK: true, Warn: true, Detail: fmt.Sprintf(format, args...)})
}

func (r *runner) fail(name, format string, args ...any) {
	r.report.Checks = append(r.report.Checks, Check{Name: name, Detail: fmt.Sprintf(format, args...)})
}

func (r *runner) result(name string, err error) {
	if err != nil {
		r.fail(name, "%v", err)
		return
	}
	r.pass(name)
}

// prepare learns the signer's kid from a token it signs and makes a key the module does not know.
func (r *runner) prepare() error {
	switch {
	case r.cfg.Signer == nil:
		return errors.New("no signer")
	case r.cfg.Issuer == "":
		return errors.New("no issuer")
	case r.base == "":
		return errors.New("no base URL")
	}
	tok, err := r.cfg.Signer.Sign(contract.IdentityClaims{})
	if err != nil {
		return fmt.Errorf("signer: %w", err)
	}
	head, _, _ := strings.Cut(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return fmt.Errorf("signer: header: %w", err)
	}
	var h struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &h); err != nil || h.Kid == "" {
		return errors.New("signer: the token header has no kid")
	}
	r.kid = h.Kid
	_, r.wrongKey, err = ed25519.GenerateKey(rand.Reader)
	return err
}

// claims returns valid claims for a request of method to target with body.
func (r *runner) claims(method, target string, body []byte, scope string) contract.IdentityClaims {
	now := r.cfg.Now().Unix()
	client, app := contract.ClientHub, ""
	switch scope {
	case contract.ScopeMCP:
		client = contract.ClientChatGPT
	case contract.ScopeApp:
		client, app = contract.ClientApp, TestApp
	}
	c := contract.IdentityClaims{
		Issuer: r.cfg.Issuer, Audience: r.cfg.Manifest.ID, Subject: TestPerson, Account: TestAccount,
		Name: "Conformance", Role: "owner", Client: client, Scope: scope,
		IssuedAt: now, ExpiresAt: now + contract.IdentityTTLSeconds, ID: rand.Text(),
		Method: method, Target: target, BodyHash: contract.BodyHash(body), App: app,
	}
	if scope == contract.ScopeOutbox || scope == contract.ScopeRequests || scope == contract.ScopeUsage {
		// An outbox call, one of the request channel or the usage report is about the module as a whole: its identity
		// names nobody.
		c.Subject, c.Account, c.Name, c.Role = "", "", "", ""
	}
	return c
}

// call is one HTTP request of the suite.
type call struct {
	method  string
	path    string
	body    []byte
	scope   string                                        // "" sends no identity
	mutate  func(c *contract.IdentityClaims)              // changes the claims before signing
	sign    func(contract.IdentityClaims) (string, error) // nil: the configured signer
	header  http.Header
	timeout time.Duration
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func (r *runner) do(ctx context.Context, c call) (answer, error) {
	timeout := c.timeout
	if timeout == 0 {
		timeout = callTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, c.method, r.base+c.path, bytes.NewReader(c.body))
	if err != nil {
		return answer{}, err
	}
	if c.body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for k, vs := range c.header {
		req.Header[k] = vs
	}
	if c.scope != "" {
		claims := r.claims(c.method, req.URL.RequestURI(), c.body, c.scope)
		if c.mutate != nil {
			c.mutate(&claims)
		}
		sign := c.sign
		if sign == nil {
			sign = r.cfg.Signer.Sign
		}
		tok, err := sign(claims)
		if err != nil {
			return answer{}, fmt.Errorf("signing: %w", err)
		}
		req.Header.Set(contract.IdentityHeader, tok)
	}
	resp, err := r.cfg.Client.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	a := answer{status: resp.StatusCode, header: resp.Header}
	// An SSE answer is read whole too: the module ends the stream after the answer to the request.
	if a.body, err = io.ReadAll(io.LimitReader(resp.Body, maxAnswer)); err != nil {
		return a, fmt.Errorf("reading the answer: %w", err)
	}
	return a, nil
}

func (r *runner) health(ctx context.Context) {
	a, err := r.do(ctx, call{method: http.MethodGet, path: r.cfg.Manifest.HTTP.Health})
	if err == nil && a.status != http.StatusOK {
		err = fmt.Errorf("GET %s answered %d, want 200", r.cfg.Manifest.HTTP.Health, a.status)
	}
	r.result("health", err)
}

func (r *runner) refusals(ctx context.Context) {
	ping := []byte(`{"jsonrpc":"2.0","id":0,"method":"ping"}`)
	mcpPost := func(c call) call {
		c.method, c.path, c.body = http.MethodPost, r.cfg.Manifest.HTTP.MCP, ping
		c.header = mcpHeader("")
		return c
	}
	status := func(c call) call {
		c.method, c.path = http.MethodGet, contract.PathStatus
		return c
	}
	wrongKey := func(c contract.IdentityClaims) (string, error) { return contract.SignWith(r.wrongKey, r.kid, c) }

	cases := []struct {
		name string
		c    call
	}{
		{"unsigned status", status(call{})},
		{"unsigned mcp", mcpPost(call{})},
		{"wrong key", status(call{scope: contract.ScopeStatus, sign: wrongKey})},
		{"wrong iss", status(call{scope: contract.ScopeStatus, mutate: func(c *contract.IdentityClaims) {
			c.Issuer += ".evil"
		}})},
		{"wrong aud", status(call{scope: contract.ScopeStatus, mutate: func(c *contract.IdentityClaims) {
			c.Audience = "x-" + c.Audience
		}})},
		{"expired", status(call{scope: contract.ScopeStatus, mutate: func(c *contract.IdentityClaims) {
			c.IssuedAt -= 300
			c.ExpiresAt -= 300
		}})},
		{"wrong htm", status(call{scope: contract.ScopeStatus, mutate: func(c *contract.IdentityClaims) {
			c.Method = http.MethodPost
		}})},
		{"wrong htu", status(call{scope: contract.ScopeStatus, mutate: func(c *contract.IdentityClaims) {
			c.Target += "?conformance=1"
		}})},
		{"wrong bh", mcpPost(call{scope: contract.ScopeMCP, mutate: func(c *contract.IdentityClaims) {
			c.BodyHash = contract.BodyHash([]byte(`{"jsonrpc":"2.0","id":0,"method":"tools/list"}`))
		}})},
		{"wrong scope on status", status(call{scope: contract.ScopeMCP})},
		{"wrong scope on mcp", mcpPost(call{scope: contract.ScopeStatus})},
	}
	for _, tc := range cases {
		a, err := r.do(ctx, tc.c)
		if err == nil && a.status != http.StatusUnauthorized {
			err = fmt.Errorf("%s %s answered %d, want 401", tc.c.method, tc.c.path, a.status)
		}
		r.result("refuse: "+tc.name, err)
	}

	// A replay: the same token twice. The first must pass, the second must not.
	tok, err := r.cfg.Signer.Sign(r.claims(http.MethodGet, contract.PathStatus, nil, contract.ScopeStatus))
	if err != nil {
		r.fail("refuse: replayed", "signing: %v", err)
		return
	}
	replay := func(contract.IdentityClaims) (string, error) { return tok, nil }
	first, err := r.do(ctx, status(call{scope: contract.ScopeStatus, sign: replay}))
	if err == nil && first.status != http.StatusOK {
		err = fmt.Errorf("the first use answered %d, want 200", first.status)
	}
	if err == nil {
		var second answer
		second, err = r.do(ctx, status(call{scope: contract.ScopeStatus, sign: replay}))
		if err == nil && second.status != http.StatusUnauthorized {
			err = fmt.Errorf("the second use answered %d, want 401", second.status)
		}
	}
	r.result("refuse: replayed", err)
}

// apiRefusals checks the app API of a module that declares http.api. The module checks before it routes: under
// <http.api> an identity of scope app, below <http.api>/public/ an X-Hub-Public token (or, for a module without a
// public sub-path, the app identity of the rest), so even a path it does not serve refuses a request without them
// with 401. An app's identity must not open the MCP door either.
func (r *runner) apiRefusals(ctx context.Context) {
	api := r.cfg.Manifest.HTTP.API
	get := func(path string, c call) call {
		c.method, c.path = http.MethodGet, path
		return c
	}
	ping := []byte(`{"jsonrpc":"2.0","id":0,"method":"ping"}`)
	cases := []struct {
		name string
		c    call
	}{
		{"unsigned api", get(api+"/", call{})},
		{"wrong scope on api", get(api+"/", call{scope: contract.ScopeMCP})},
		{"app without app claim", get(api+"/", call{scope: contract.ScopeApp, mutate: func(c *contract.IdentityClaims) {
			c.App = ""
		}})},
		{"app scope on mcp", call{method: http.MethodPost, path: r.cfg.Manifest.HTTP.MCP, body: ping,
			header: mcpHeader(""), scope: contract.ScopeApp}},
		{"unsigned public", get(api+"/public/", call{})},
	}
	for _, tc := range cases {
		a, err := r.do(ctx, tc.c)
		if err == nil && a.status != http.StatusUnauthorized {
			err = fmt.Errorf("%s %s answered %d, want 401", tc.c.method, tc.c.path, a.status)
		}
		r.result("refuse: "+tc.name, err)
	}
}

// rpcMessage is a JSON-RPC answer.
type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func mcpHeader(session string) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		h.Set("Mcp-Session-Id", session)
	}
	return h
}

// mcpSession is the state of the MCP conversation of the suite.
type mcpSession struct {
	id       string // Mcp-Session-Id, when the module uses sessions
	protocol string // the negotiated revision
}

// rpc sends one JSON-RPC request and returns its result.
func (r *runner) rpc(ctx context.Context, s *mcpSession, method string, params any) (json.RawMessage, error) {
	r.nextID++
	id := r.nextID
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	h := mcpHeader(s.id)
	if s.protocol != "" {
		h.Set("Mcp-Protocol-Version", s.protocol)
	}
	a, err := r.do(ctx, call{method: http.MethodPost, path: r.cfg.Manifest.HTTP.MCP, body: body,
		scope: contract.ScopeMCP, header: h})
	if err != nil {
		return nil, err
	}
	if a.status != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d: %s", method, a.status, excerpt(a.body))
	}
	if sid := a.header.Get("Mcp-Session-Id"); sid != "" {
		s.id = sid
	}
	msg, err := findAnswer(a, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	if msg.Error != nil {
		return nil, fmt.Errorf("%s answered JSON-RPC error %d: %s", method, msg.Error.Code, msg.Error.Message)
	}
	return msg.Result, nil
}

// findAnswer returns the JSON-RPC answer with the given id from a JSON or SSE body.
func findAnswer(a answer, id int) (rpcMessage, error) {
	want := []byte(fmt.Sprint(id))
	if !isSSE(a.header) {
		ct, _, _ := mime.ParseMediaType(a.header.Get("Content-Type"))
		if ct != "application/json" {
			return rpcMessage{}, fmt.Errorf("Content-Type %q is neither JSON nor SSE", a.header.Get("Content-Type"))
		}
		var m rpcMessage
		if err := json.Unmarshal(a.body, &m); err != nil {
			return m, fmt.Errorf("the answer is not a JSON-RPC message: %w", err)
		}
		if !bytes.Equal(m.ID, want) {
			return m, fmt.Errorf("the answer has id %s, want %s", m.ID, want)
		}
		return m, nil
	}
	sc := bufio.NewScanner(bytes.NewReader(a.body))
	sc.Buffer(make([]byte, 64<<10), maxAnswer)
	var data []string
	flush := func() (rpcMessage, bool) {
		defer func() { data = data[:0] }()
		if len(data) == 0 {
			return rpcMessage{}, false
		}
		var m rpcMessage
		if json.Unmarshal([]byte(strings.Join(data, "\n")), &m) == nil && bytes.Equal(m.ID, want) {
			return m, true
		}
		return rpcMessage{}, false
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if m, ok := flush(); ok {
				return m, nil
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	if m, ok := flush(); ok {
		return m, nil
	}
	return rpcMessage{}, fmt.Errorf("the event stream holds no answer with id %s", want)
}

func isSSE(h http.Header) bool {
	ct, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return ct == "text/event-stream"
}

func (r *runner) mcp(ctx context.Context) {
	s := &mcpSession{}
	res, err := r.rpc(ctx, s, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "family-hub-conformance", "version": "1"},
	})
	if err == nil {
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err = json.Unmarshal(res, &init); err == nil && init.ProtocolVersion < ProtocolVersion {
			err = fmt.Errorf("protocolVersion %q, want %s or later", init.ProtocolVersion, ProtocolVersion)
		}
		s.protocol = init.ProtocolVersion
	}
	r.result("mcp: initialize", err)
	if err != nil {
		r.fail("mcp: tools/list", "skipped: initialize failed")
		return
	}
	r.result("mcp: notifications/initialized", r.initialized(ctx, s))
	r.result("mcp: tools/list", r.toolsList(ctx, s))
}

func (r *runner) initialized(ctx context.Context, s *mcpSession) error {
	h := mcpHeader(s.id)
	h.Set("Mcp-Protocol-Version", s.protocol)
	a, err := r.do(ctx, call{method: http.MethodPost, path: r.cfg.Manifest.HTTP.MCP,
		body: []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), scope: contract.ScopeMCP, header: h})
	if err == nil && (a.status < 200 || a.status > 299) {
		err = fmt.Errorf("answered HTTP %d, want 202", a.status)
	}
	return err
}

func (r *runner) toolsList(ctx context.Context, s *mcpSession) error {
	type tool struct {
		Name        string `json:"name"`
		Annotations *struct {
			ReadOnlyHint *bool `json:"readOnlyHint"`
		} `json:"annotations"`
	}
	var tools []tool
	cursor := ""
	for page := 0; ; page++ {
		if page == 50 {
			return errors.New("more than 50 pages")
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		res, err := r.rpc(ctx, s, "tools/list", params)
		if err != nil {
			return err
		}
		var list struct {
			Tools      []tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &list); err != nil {
			return fmt.Errorf("the result is not a tool list: %w", err)
		}
		tools = append(tools, list.Tools...)
		if cursor = list.NextCursor; cursor == "" {
			break
		}
	}

	declared := map[string]string{}
	for _, t := range r.cfg.Manifest.Tools {
		declared[t.Name] = t.Access
	}
	var problems []string
	listed := map[string]bool{}
	for _, t := range tools {
		access, ok := declared[t.Name]
		switch {
		case listed[t.Name]:
			problems = append(problems, fmt.Sprintf("%s is listed twice", t.Name))
			continue
		case !ok:
			problems = append(problems, fmt.Sprintf("%s is not in the manifest", t.Name))
		}
		listed[t.Name] = true
		readOnly := t.Annotations != nil && t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
		switch {
		case access == contract.AccessRead && !readOnly:
			problems = append(problems, fmt.Sprintf("%s has access read but no readOnlyHint true", t.Name))
		case access == contract.AccessWrite && readOnly:
			problems = append(problems, fmt.Sprintf("%s has access write but readOnlyHint true", t.Name))
		}
	}
	for _, t := range r.cfg.Manifest.Tools {
		if !listed[t.Name] {
			problems = append(problems, fmt.Sprintf("%s is in the manifest but not listed", t.Name))
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (r *runner) status(ctx context.Context) {
	a, err := r.do(ctx, call{method: http.MethodGet, path: contract.PathStatus, scope: contract.ScopeStatus})
	if err == nil {
		var st contract.Status
		err = decodeJSON(a, &st)
	}
	r.result("status", err)
}

func (r *runner) setup(ctx context.Context) {
	a, err := r.do(ctx, call{method: http.MethodGet, path: contract.PathSetup, scope: contract.ScopeSetup})
	var st contract.SetupState
	if err == nil {
		st, err = r.checkSetupState(a)
	}
	r.result("setup: get", err)
	if len(r.cfg.Manifest.SetupSteps) > 0 {
		r.result("setup: step", r.checkStep(st, err))
	}
	if hasSealed(r.cfg.Manifest) {
		r.result("setup: key", r.checkKey(st, err))
	}

	// An empty PUT changes nothing and answers the current state.
	put := call{method: http.MethodPut, path: contract.PathSetup, body: []byte(`{"values":{}}`),
		scope: contract.ScopeSetup, header: http.Header{"Content-Type": {"application/json"}}}
	a, err = r.do(ctx, put)
	if err == nil {
		_, err = r.checkSetupState(a)
	}
	r.result("setup: empty put", err)

	r.identityRefusals(ctx, "refuse: bad identities on setup get",
		call{method: http.MethodGet, path: contract.PathSetup, scope: contract.ScopeSetup})
	r.identityRefusals(ctx, "refuse: bad identities on setup put", put)
}

func (r *runner) checkSetupState(a answer) (contract.SetupState, error) {
	var st contract.SetupState
	if err := decodeJSON(a, &st); err != nil {
		return st, err
	}
	var missing []string
	for _, f := range r.cfg.Manifest.Setup {
		if _, ok := st.Fields[f.Key]; !ok {
			missing = append(missing, f.Key)
		}
	}
	if len(missing) > 0 {
		return st, fmt.Errorf("fields lacks %s", strings.Join(missing, ", "))
	}
	return st, nil
}

// usesSetupKeys reports whether the manifest uses a setup key beyond the flat, account-scoped form: a setup scope,
// steps, error texts or a sealed field. Only then do the checks of those keys run.
func usesSetupKeys(m contract.Manifest) bool {
	return m.SetupScope != "" || len(m.SetupSteps) > 0 || len(m.SetupErrors) > 0 || hasSealed(m)
}

func hasSealed(m contract.Manifest) bool {
	return slices.ContainsFunc(m.Setup, func(f contract.SetupField) bool { return f.Type == contract.FieldSealed })
}

// manifestSetup checks the manifest's setup rules (contract.Validate, the problems of the setup keys): a person scope
// with person_delete, declared and unique steps, every field in a step, the texts of the notes and error codes.
func (r *runner) manifestSetup() {
	var problems []string
	for _, p := range contract.Validate(r.cfg.Manifest) {
		if strings.HasPrefix(p.Code, "setup.") {
			problems = append(problems, p.Field+": "+p.Message)
		}
	}
	if len(problems) > 0 {
		r.fail("manifest: setup", "%s", strings.Join(problems, "; "))
		return
	}
	r.pass("manifest: setup")
}

// currentStep is the step the module asks for, or the first one when it names none.
func (r *runner) currentStep(st contract.SetupState) string {
	if st.Step == "" && len(r.cfg.Manifest.SetupSteps) > 0 {
		return r.cfg.Manifest.SetupSteps[0].ID
	}
	return st.Step
}

// checkStep: the setup state names a step of the manifest, or none (the first); the hub refuses any other.
func (r *runner) checkStep(st contract.SetupState, getErr error) error {
	if getErr != nil {
		return errors.New("skipped: setup get failed")
	}
	if st.Step == "" || slices.ContainsFunc(r.cfg.Manifest.SetupSteps, func(s contract.SetupStep) bool {
		return s.ID == st.Step
	}) {
		return nil
	}
	return fmt.Errorf("step %s is not one of setup_steps", excerpt([]byte(st.Step)))
}

// checkKey: while the current step has a sealed field the setup state carries a key the browser may seal to
// (sealed.CheckKey: RSA-OAEP-256, a key id, an SPKI of RSA 3072 with e = 65537); a key sent at another step must be
// usable too.
func (r *runner) checkKey(st contract.SetupState, getErr error) error {
	if getErr != nil {
		return errors.New("skipped: setup get failed")
	}
	step := r.currentStep(st)
	needed := slices.ContainsFunc(r.cfg.Manifest.Setup, func(f contract.SetupField) bool {
		return f.Type == contract.FieldSealed && f.Step == step
	})
	switch {
	case st.Key == nil && needed:
		return fmt.Errorf("the step %q has a sealed field but the setup state carries no key", step)
	case st.Key == nil:
		return nil
	case sealed.CheckKey(*st.Key) != nil:
		return errors.New("the key is not usable: it must be RSA-OAEP-256 with a key id and an SPKI of RSA 3072, " +
			"e = 65537 (sealed.KeyPair.Public makes one)")
	}
	return nil
}

func (r *runner) delete(ctx context.Context) {
	del := call{method: http.MethodDelete, path: contract.PathAccount, scope: contract.ScopeDelete,
		timeout: deleteTimeout}
	for _, name := range []string{"delete: first", "delete: second"} {
		a, err := r.do(ctx, del)
		if err == nil && a.status != http.StatusNoContent {
			err = fmt.Errorf("DELETE %s answered %d, want 204", contract.PathAccount, a.status)
		}
		r.result(name, err)
	}
	r.identityRefusals(ctx, "refuse: bad identities on account delete", del)
}

// identityRefusals is one check that the endpoint of c, a call the hub signs with c.scope, refuses a bad identity
// with 401: none, one signed with a key the module does not know, of another issuer, for another module, expired,
// for another method, target or body, of another scope, and a token used a second time (its first use must get
// through). The detail names each bad identity that got through, with the status it got.
func (r *runner) identityRefusals(ctx context.Context, name string, c call) {
	with := func(f func(*call)) call {
		v := c
		f(&v)
		return v
	}
	claims := func(f func(*contract.IdentityClaims)) call { return with(func(v *call) { v.mutate = f }) }
	otherMethod, otherScope := http.MethodPost, contract.ScopeStatus
	if c.method == http.MethodPost {
		otherMethod = http.MethodGet
	}
	if c.scope == contract.ScopeStatus {
		otherScope = contract.ScopeMCP
	}
	cases := []struct {
		name string
		c    call
	}{
		{"unsigned", with(func(v *call) { v.scope = "" })},
		{"wrong key", with(func(v *call) {
			v.sign = func(cl contract.IdentityClaims) (string, error) { return contract.SignWith(r.wrongKey, r.kid, cl) }
		})},
		{"wrong iss", claims(func(cl *contract.IdentityClaims) { cl.Issuer += ".evil" })},
		{"wrong aud", claims(func(cl *contract.IdentityClaims) { cl.Audience = "x-" + cl.Audience })},
		{"expired", claims(func(cl *contract.IdentityClaims) {
			cl.IssuedAt -= 300
			cl.ExpiresAt -= 300
		})},
		{"wrong htm", claims(func(cl *contract.IdentityClaims) { cl.Method = otherMethod })},
		{"wrong htu", claims(func(cl *contract.IdentityClaims) { cl.Target += "?conformance=1" })},
		{"wrong bh", claims(func(cl *contract.IdentityClaims) { cl.BodyHash = contract.BodyHash([]byte("conformance")) })},
		{"wrong scope", with(func(v *call) { v.scope = otherScope })},
	}
	var through []string
	for _, tc := range cases {
		a, err := r.do(ctx, tc.c)
		if err != nil {
			r.fail(name, "%s: %v", tc.name, err)
			return
		}
		if a.status != http.StatusUnauthorized {
			through = append(through, fmt.Sprintf("%s (%d)", tc.name, a.status))
		}
	}

	tok, err := r.cfg.Signer.Sign(r.claims(c.method, c.path, c.body, c.scope))
	if err != nil {
		r.fail(name, "signing: %v", err)
		return
	}
	replay := with(func(v *call) { v.sign = func(contract.IdentityClaims) (string, error) { return tok, nil } })
	for _, use := range []string{"first", "second"} {
		a, err := r.do(ctx, replay)
		switch {
		case err != nil:
			r.fail(name, "replayed, %s use: %v", use, err)
			return
		case use == "first" && a.status == http.StatusUnauthorized:
			r.fail(name, "a valid identity answered 401 at %s %s", c.method, c.path)
			return
		case use == "second" && a.status != http.StatusUnauthorized:
			through = append(through, fmt.Sprintf("replayed (%d)", a.status))
		}
	}
	if len(through) > 0 {
		r.fail(name, "%s %s let through: %s", c.method, c.path, strings.Join(through, ", "))
		return
	}
	r.pass(name)
}

// personDelete checks DELETE /hub/v1/person/{person} of a module that declares person_delete: it refuses a
// request without an identity or with another scope, and erases TestPerson of TestAccount twice with 204 (the hub
// retries it). The identity names the person in sub, as the hub's does.
func (r *runner) personDelete(ctx context.Context) {
	path := contract.PersonPath(TestPerson)
	refusals := []struct {
		name string
		c    call
	}{
		{"refuse: unsigned person delete", call{method: http.MethodDelete, path: path}},
		{"refuse: wrong scope on person delete", call{method: http.MethodDelete, path: path, scope: contract.ScopeStatus}},
	}
	for _, tc := range refusals {
		a, err := r.do(ctx, tc.c)
		if err == nil && a.status != http.StatusUnauthorized {
			err = fmt.Errorf("DELETE %s answered %d, want 401", path, a.status)
		}
		r.result(tc.name, err)
	}
	for _, name := range []string{"person delete: first", "person delete: second"} {
		a, err := r.do(ctx, call{method: http.MethodDelete, path: path, scope: contract.ScopeDelete,
			timeout: deleteTimeout})
		if err == nil && a.status != http.StatusNoContent {
			err = fmt.Errorf("DELETE %s answered %d, want 204", path, a.status)
		}
		r.result(name, err)
	}
}

func decodeJSON(a answer, into any) error {
	if a.status != http.StatusOK {
		return fmt.Errorf("answered %d, want %d: %s", a.status, http.StatusOK, excerpt(a.body))
	}
	if ct, _, _ := mime.ParseMediaType(a.header.Get("Content-Type")); ct != "application/json" {
		return fmt.Errorf("Content-Type %q, want application/json", a.header.Get("Content-Type"))
	}
	if err := json.Unmarshal(a.body, into); err != nil {
		return fmt.Errorf("the answer does not decode: %w", err)
	}
	return nil
}

// excerpt returns the start of a body for an error message.
func excerpt(b []byte) string {
	const n = 120
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = s[:n] + "…"
	}
	return fmt.Sprintf("%q", s)
}
