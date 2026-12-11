package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/devXpro/family-hub/pkg/conformance"
	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"

	"github.com/devXpro/vault/internal/core"
	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/wire"
)

const issuer = "https://hub.example.com"

var logs bytes.Buffer

func start(t *testing.T) (*httptest.Server, *contract.Signer) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := contract.NewSigner(key)
	jwks := filepath.Join(t.TempDir(), "identity.jwks")
	if err := os.WriteFile(jwks, signer.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := contract.NewVerifier(contract.VerifierConfig{JWKSFile: jwks, Issuer: issuer, ModuleID: wire.Module})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	svc, err := core.New(core.Config{Store: store.NewMemory(), KEK: crypt.NewDataKey(), Hub: issuer, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(Config{Service: svc, Verifier: v, Log: log, Version: "test",
		OutboxPoll: 50 * time.Millisecond}))
	t.Cleanup(ts.Close)
	return ts, signer
}

func manifest(t *testing.T) contract.Manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", contract.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestManifestAndConformance runs the static checks of hubctl and the hub's conformance suite against the handler.
func TestManifestAndConformance(t *testing.T) {
	m := manifest(t)
	if ps := contract.Validate(m); len(ps) > 0 {
		t.Fatalf("manifest: %+v", ps)
	}
	df, err := os.ReadFile(filepath.Join("..", "..", contract.DockerfileName))
	if err != nil {
		t.Fatal(err)
	}
	if ps := contract.ValidateDockerfile(df, m); len(ps) > 0 {
		t.Fatalf("Dockerfile: %+v", ps)
	}
	icon, err := os.ReadFile(filepath.Join("..", "..", contract.IconFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.ValidateIcon(icon); err != nil {
		t.Fatalf("icon: %v", err)
	}
	ts, signer := start(t)
	r := conformance.Run(context.Background(), conformance.Config{BaseURL: ts.URL, Manifest: m, Signer: signer, Issuer: issuer})
	if !r.OK() {
		t.Fatal(r.String())
	}
}

// hubClient plays the hub's gateway: it signs every request with the identity of one person and scope.
type hubClient struct {
	t      *testing.T
	ts     *httptest.Server
	signer *contract.Signer
	acc    string
	sub    string
	client string
}

func (h hubClient) token(scope, method, target string, body []byte, public bool) string {
	now := time.Now().Unix()
	c := contract.IdentityClaims{Issuer: issuer, Audience: wire.Module, Client: h.client, Scope: scope,
		IssuedAt: now, ExpiresAt: now + 60, ID: rand.Text(), Method: method, Target: target,
		BodyHash: contract.BodyHash(body)}
	if public {
		c.Client, c.Scope = contract.ClientHub, contract.ScopePublic
	} else {
		c.Subject, c.Account, c.Name, c.Role = h.sub, h.acc, "Alice", "owner"
		if scope == contract.ScopeApp {
			c.App, c.Client = "memoapp", contract.ClientApp
		}
	}
	tok, err := h.signer.Sign(c)
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

// do sends a request signed for scope ("" for none, contract.ScopePublic for X-Hub-Public) and returns the status
// and the body.
func (h hubClient) do(scope, method, target string, body any) (int, []byte) {
	h.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(method, h.ts.URL+target, bytes.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	switch scope {
	case "":
	case contract.ScopePublic:
		req.Header.Set(contract.PublicHeader, h.token(scope, method, target, raw, true))
	default:
		req.Header.Set(contract.IdentityHeader, h.token(scope, method, target, raw, false))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func (h hubClient) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	r.Header.Set(contract.IdentityHeader, h.token(contract.ScopeMCP, r.Method, r.URL.RequestURI(), body, false))
	return http.DefaultTransport.RoundTrip(r)
}

func TestDoors(t *testing.T) {
	ts, signer := start(t)
	h := hubClient{t: t, ts: ts, signer: signer, acc: "acc_family", sub: "per_alice", client: contract.ClientHub}

	for _, c := range []struct {
		scope, method, path string
		want                int
	}{
		{"", http.MethodGet, contract.PathTab, http.StatusUnauthorized},
		{contract.ScopeForm, http.MethodGet, contract.PathTab, http.StatusUnauthorized},
		{contract.ScopeTab, http.MethodGet, "/hub/v1/forms/add?section=&row=&action=add", http.StatusUnauthorized},
		{"", http.MethodGet, "/hub/v1/forms/add?section=&row=&action=add", http.StatusUnauthorized},
		{contract.ScopeForm, http.MethodGet, "/hub/v1/forms/add?section=&row=&action=add", http.StatusOK},
		{contract.ScopeForm, http.MethodGet, "/hub/v1/forms/add?section=x&row=y&action=add", http.StatusNotFound},
		{contract.ScopeTab, http.MethodGet, contract.PathTab, http.StatusOK},
		{"", http.MethodPost, "/api/public/v1/poll", http.StatusUnauthorized},
		{contract.ScopeMCP, http.MethodPost, "/api/public/v1/poll", http.StatusUnauthorized},
		{contract.ScopePublic, http.MethodGet, "/api/public/v1/poll", http.StatusNotFound},
		{contract.ScopePublic, http.MethodPost, "/api/public/v1/nope", http.StatusNotFound},
		{"", http.MethodGet, "/api/anything", http.StatusUnauthorized},
		{contract.ScopeApp, http.MethodGet, "/api/anything", http.StatusNotFound},
	} {
		if got, body := h.do(c.scope, c.method, c.path, nil); got != c.want {
			t.Errorf("%s %s %s: %d %s, want %d", c.scope, c.method, c.path, got, body, c.want)
		}
	}
	// A tab action posted for a form by an old app is refused with a sentence.
	code, body := h.do(contract.ScopeTab, http.MethodPost, contract.PathTabAction,
		contract.TabActionRequest{Action: "add"})
	var ref contract.FormRefusal
	if code != http.StatusBadRequest || json.Unmarshal(body, &ref) != nil || ref.Error != "update_app" || ref.Message == "" {
		t.Fatalf("form action as a tab action: %d %s", code, body)
	}
	// A bad tab action shape.
	if code, _ := h.do(contract.ScopeTab, http.MethodPost, contract.PathTabAction,
		contract.TabActionRequest{Section: "x"}); code != http.StatusBadRequest {
		t.Fatalf("a half-empty action: %d", code)
	}
}

// TestPairOverHTTP: the screen makes a code, a receiver pairs through the public sub-path and polls; a wrong body is
// invalid, a wrong capability denied.
func TestPairOverHTTP(t *testing.T) {
	ts, signer := start(t)
	h := hubClient{t: t, ts: ts, signer: signer, acc: "acc_family", sub: "per_alice", client: contract.ClientHub}
	code, body := h.do(contract.ScopeTab, http.MethodPost, contract.PathTabAction, contract.TabActionRequest{Action: "pair"})
	if code != http.StatusOK {
		t.Fatalf("pair action: %d %s", code, body)
	}
	var res contract.TabActionResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	var pairing string
	for _, s := range res.Document.Sections {
		if s.ID == "pairing" {
			pairing = s.Rows[0].Title
		}
	}
	if len(pairing) != 11 {
		t.Fatalf("no pairing code on the screen: %s", body)
	}
	id, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := confirm.Encode(confirm.PublicKey(id))
	b, _ := wire.Sign(id, wire.OpPair, wire.Pair{Code: pairing, Name: "mac", Pub: pub, Backends: []string{"paseo"},
		Mode: wire.ModeKeychain, TS: time.Now().Unix(), N: wire.Nonce()})
	code, body = h.do(contract.ScopePublic, http.MethodPost, "/api/public/v1/pair", b)
	var pa wire.PairAnswer
	if code != http.StatusOK || json.Unmarshal(body, &pa) != nil || pa.Hub != issuer || pa.Cap == "" {
		t.Fatalf("pair: %d %s", code, body)
	}
	poll := func(capability string) (int, []byte) {
		b, _ := wire.Sign(id, wire.OpPoll, wire.Poll{Common: wire.Common{Rcv: pa.Rcv, Cap: capability,
			TS: time.Now().Unix(), N: wire.Nonce()}})
		return h.do(contract.ScopePublic, http.MethodPost, "/api/public/v1/poll", b)
	}
	if code, body := poll(pa.Cap); code != http.StatusOK || !strings.Contains(string(body), `"events":[]`) {
		t.Fatalf("poll: %d %s", code, body)
	}
	if code, body := poll(strings.Repeat("A", 43)); code != http.StatusForbidden || !strings.Contains(string(body), "denied") {
		t.Fatalf("a wrong capability: %d %s", code, body)
	}
	if code, _ := h.do(contract.ScopePublic, http.MethodPost, "/api/public/v1/poll", map[string]int{"p": 1}); code != http.StatusBadRequest {
		t.Fatalf("a bad body: %d", code)
	}

	// The MCP tools see the receiver.
	cs := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	h.client = contract.ClientClaude
	sess, err := cs.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp",
		HTTPClient: &http.Client{Transport: h}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	tools, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
		if !strings.Contains(tl.Description, "Never ask the owner to type a password") {
			t.Errorf("%s: the description lacks the rules", tl.Name)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"vault_aliases", "vault_login", "vault_reveal", "vault_wait"}) {
		t.Fatalf("tools %v", names)
	}
	out, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "vault_aliases"})
	if err != nil || out.IsError || !strings.Contains(out.Content[0].(*mcp.TextContent).Text, "mac (online)") {
		t.Fatalf("vault_aliases: %+v %v", out, err)
	}
	out, err = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "vault_login",
		Arguments: map[string]any{"alias": "x.example", "receiver": "pc", "target": "paseo:a/b"}})
	if err != nil || !out.IsError || out.Content[0].(*mcp.TextContent).Text != "No receiver named “pc”. Call vault_aliases to see the receivers." {
		t.Fatalf("vault_login error: %+v %v", out, err)
	}
	out, err = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "vault_login",
		Arguments: map[string]any{"alias": "x.example", "receiver": "mac", "target": "paseo:a/b"}})
	if err != nil || out.IsError || !strings.Contains(out.Content[0].(*mcp.TextContent).Text, "vault_wait") {
		t.Fatalf("vault_login: %+v %v", out, err)
	}
	if strings.Contains(logs.String(), pa.Cap) || strings.Contains(logs.String(), pairing) || strings.Contains(logs.String(), "x.example") {
		t.Fatal("the logs hold a capability, a pairing code or an alias")
	}
}
