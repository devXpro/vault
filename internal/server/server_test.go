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
	"unicode/utf8"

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
	if !m.Usage {
		t.Fatal("the manifest does not declare usage")
	}
	for _, check := range []string{"usage: report", "refuse: unsigned usage", "refuse: wrong scope on usage",
		"refuse: usage with a person"} {
		if !strings.Contains(r.String(), check) {
			t.Fatalf("the suite did not check %q:\n%s", check, r.String())
		}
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
	switch {
	case public:
		c.Client, c.Scope = contract.ClientHub, contract.ScopePublic
	case scope == contract.ScopeOutbox: // about the module as a whole: no person
	default:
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
		{contract.ScopeForm, http.MethodGet, contract.PathTabPage + "?section=logins&row=rec_x", http.StatusUnauthorized},
		{contract.ScopeTab, http.MethodGet, contract.PathTabPage + "?section=logins&row=rec_x", http.StatusNotFound},
		{"", http.MethodPost, "/api/public/v1/poll", http.StatusUnauthorized},
		{contract.ScopeMCP, http.MethodPost, "/api/public/v1/poll", http.StatusUnauthorized},
		{contract.ScopePublic, http.MethodGet, "/api/public/v1/poll", http.StatusNotFound},
		{contract.ScopePublic, http.MethodPost, "/api/public/v1/nope", http.StatusNotFound},
		{"", http.MethodGet, "/api/anything", http.StatusUnauthorized},
		{contract.ScopeApp, http.MethodGet, "/api/anything", http.StatusNotFound},
		{"", http.MethodPost, contract.PathTabExport, http.StatusUnauthorized},
		{contract.ScopeForm, http.MethodPost, contract.PathTabExport, http.StatusUnauthorized},
		{contract.ScopeTab, http.MethodGet, contract.PathTabExport, http.StatusMethodNotAllowed},
		{contract.ScopeTab, http.MethodPost, contract.PathTabExport, http.StatusBadRequest},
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
	// An export of a person without logins: 404 gone with a sentence. The export posted as a plain tab action (an app or
	// the web that runs no exports) is refused with the sentence that names the app.
	code, body = h.do(contract.ScopeTab, http.MethodPost, contract.PathTabExport,
		contract.TabExportRequest{Action: "export", Export: "login"})
	if code != http.StatusNotFound || json.Unmarshal(body, &ref) != nil || ref.Error != "gone" || ref.Message == "" {
		t.Fatalf("an export without logins: %d %s", code, body)
	}
	// The page of a row the person does not have: 404 gone with a sentence.
	code, body = h.do(contract.ScopeTab, http.MethodGet, contract.PathTabPage+"?section=receivers&row=rcv_x", nil)
	if code != http.StatusNotFound || json.Unmarshal(body, &ref) != nil || ref.Error != "gone" || ref.Message == "" {
		t.Fatalf("a gone page: %d %s", code, body)
	}
	// A bad tab action shape.
	if code, _ := h.do(contract.ScopeTab, http.MethodPost, contract.PathTabAction,
		contract.TabActionRequest{Section: "x"}); code != http.StatusBadRequest {
		t.Fatalf("a half-empty action: %d", code)
	}
}

// TestPairOverHTTP: pairing v2 through the hub's doors: pair_start on the public sub-path, the person's form pair, the
// trust confirmation from the outbox approved by a phone, pair_wait; then the receiver polls. A wrong body is invalid,
// a wrong capability denied, and the v1 op pair is gone.
func TestPairOverHTTP(t *testing.T) {
	ts, signer := start(t)
	h := hubClient{t: t, ts: ts, signer: signer, acc: "acc_family", sub: "per_alice", client: contract.ClientHub}
	id, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := confirm.Encode(confirm.PublicKey(id))
	public := func(op string, payload any) (int, []byte) {
		b, _ := wire.Sign(id, op, payload)
		return h.do(contract.ScopePublic, http.MethodPost, "/api/public/v1/"+op, b)
	}
	code, body := public(wire.OpPairStart, wire.PairStart{Pub: pub, Name: "Mac", Backends: []string{"paseo"},
		Mode: wire.ModeKeychain, TS: time.Now().Unix(), N: wire.Nonce()})
	var started wire.PairStartAnswer
	if code != http.StatusOK || json.Unmarshal(body, &started) != nil || started.Hub != issuer ||
		started.Code != wire.PairCode(confirm.Fingerprint(confirm.PublicKey(id))) {
		t.Fatalf("pair_start: %d %s", code, body)
	}
	if code, _ := public(wire.OpPair, wire.Pair{Code: "ABCDE12345", Name: "mac", Pub: pub, Backends: []string{"paseo"},
		Mode: wire.ModeKeychain, TS: time.Now().Unix(), N: wire.Nonce()}); code != http.StatusNotFound {
		t.Fatalf("the v1 op pair: %d", code)
	}

	code, body = h.do(contract.ScopeForm, http.MethodPost, "/hub/v1/forms/pair",
		contract.FormRequest{Values: map[string]string{"code": strings.ToLower(started.Code)}, Action: "pair"})
	var res contract.TabActionResult
	if code != http.StatusOK || json.Unmarshal(body, &res) != nil || res.Toast == "" {
		t.Fatalf("the form pair: %d %s", code, body)
	}
	code, body = h.do(contract.ScopeForm, http.MethodPost, "/hub/v1/forms/pair",
		contract.FormRequest{Values: map[string]string{"code": "nope"}, Action: "pair"})
	var ref contract.FormRefusal
	if code != http.StatusUnprocessableEntity || json.Unmarshal(body, &ref) != nil || ref.Error != "invalid" ||
		ref.Field != "code" || ref.Message == "" {
		t.Fatalf("a bad code: %d %s", code, body)
	}

	var item contract.OutboxItem
	code, body = h.do(contract.ScopeOutbox, http.MethodGet, contract.PathOutbox, nil)
	var box contract.Outbox
	if code != http.StatusOK || json.Unmarshal(body, &box) != nil {
		t.Fatalf("outbox: %d %s", code, body)
	}
	for _, it := range box.Items {
		if strings.HasPrefix(it.ID, "vault:pair:") {
			item = it
		}
	}
	if item.Trust == nil || item.Trust.Identity != pub || item.Trust.Name != "mac" {
		t.Fatalf("no trust confirmation: %s", body)
	}
	phone, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	devicePub := confirm.PublicKey(phone)
	d := confirm.Decision{Request: confirm.RequestHash(issuer, wire.Module, item), Decision: contract.ResultApproved,
		DeviceKey: confirm.KID(devicePub), DecidedAt: time.Now().UnixMilli()}
	sig, _ := confirm.Sign(phone, d.Statement())
	result := contract.NotifyResult{ID: item.ID, State: contract.ResultApproved, At: time.Now().UTC().Format(time.RFC3339),
		Confirm: &contract.ConfirmAnswer{Via: contract.ViaDevice, DecidedAt: d.DecidedAt, DeviceKey: d.DeviceKey,
			DevicePub: confirm.Encode(devicePub), Request: confirm.Encode(d.Request), Sig: confirm.Encode(sig)}}
	if code, body := h.do(contract.ScopeNotify, http.MethodPost, contract.PathNotifyResult, result); code != http.StatusNoContent {
		t.Fatalf("result: %d %s", code, body)
	}
	code, body = public(wire.OpPairWait, wire.PairWait{Pub: pub, TS: time.Now().Unix(), N: wire.Nonce()})
	var pa wire.PairWaitAnswer
	if code != http.StatusOK || json.Unmarshal(body, &pa) != nil || pa.Status != wire.PairPaired || pa.Hub != issuer ||
		pa.Cap == "" || pa.Name != "mac" || pa.Device != confirm.Encode(devicePub) {
		t.Fatalf("pair_wait: %d %s", code, body)
	}
	pairing := started.Code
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
		if tl.Name == "vault_login" || tl.Name == "vault_signup" {
			// Both ways to a target: Paseo's vault_target and the browser module's browser_login.
			schema, _ := json.Marshal(tl.InputSchema)
			for _, s := range []string{tl.Description, string(schema)} {
				if !strings.Contains(s, "vault_target") || !strings.Contains(s, "browser_login") {
					t.Errorf("%s does not name both ways to a target: %s", tl.Name, s)
				}
			}
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"vault_aliases", "vault_login", "vault_reveal", "vault_signup", "vault_wait"}) {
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
	// vault_signup: its rules come through as an object; a shape it refuses names what is wrong.
	out, err = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "vault_signup",
		Arguments: map[string]any{"site": "https://y.example/join", "login": "alice@y.example", "receiver": "mac",
			"target": "paseo:a/c", "rules": map[string]any{"length": 7}}})
	if err != nil || !out.IsError || out.Content[0].(*mcp.TextContent).Text != "The arguments are not valid: rules.length is 8 to 64." {
		t.Fatalf("vault_signup error: %+v %v", out, err)
	}
	out, err = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "vault_signup",
		Arguments: map[string]any{"site": "https://y.example/join", "login": "alice@y.example", "receiver": "mac",
			"target": "paseo:a/c", "rules": map[string]any{"length": 24, "symbols": "extended"}}})
	if err != nil || out.IsError || !strings.Contains(out.Content[0].(*mcp.TextContent).Text, "vault_wait") {
		t.Fatalf("vault_signup: %+v %v", out, err)
	}
	if strings.Contains(logs.String(), pa.Cap) || strings.Contains(logs.String(), pairing) || strings.Contains(logs.String(), "x.example") ||
		strings.Contains(logs.String(), "y.example") {
		t.Fatal("the logs hold a capability, a pairing code or an alias")
	}
}

// TestForms: the forms' fields, their order and words (the vault's polish): no description on add and edit, the pair
// form in the one verb "Connect", every text in the 14 languages.
func TestForms(t *testing.T) {
	m := manifest(t)
	for _, name := range []string{"add", "edit"} {
		f := m.Forms[name]
		var keys []string
		for _, fl := range f.Fields {
			keys = append(keys, fl.Key)
			if len(fl.Label) != 14 {
				t.Errorf("%s.%s: %d labels", name, fl.Key, len(fl.Label))
			}
		}
		if !slices.Equal(keys, []string{"site", "login", "password", "alias", "hint"}) || len(f.Description) != 0 {
			t.Fatalf("%s: fields %v, description %v", name, keys, f.Description)
		}
		if f.Fields[1].Label["ru"] != "Имя пользователя" || f.Fields[1].Label["en"] != "Username" ||
			f.Fields[4].Label["ru"] != "Подсказка" || f.Fields[4].Label["en"] != "Hint" {
			t.Fatalf("%s: labels %+v", name, f.Fields)
		}
	}
	if m.Forms["edit"].Title["ru"] != "Изменить логин" {
		t.Fatal("edit title")
	}
	// One help line under the site, the short name and the hint, in 14 languages; one wording for add and edit. The edit
	// form's password also says that empty sealed fields are kept and a replace needs both (SR2 M-2).
	for _, name := range []string{"add", "edit"} {
		for _, fl := range m.Forms[name].Fields {
			want := fl.Key == "site" || fl.Key == "alias" || fl.Key == "hint" || name == "edit" && fl.Key == "password"
			if (len(fl.Help) > 0) != want || want && len(fl.Help) != 14 {
				t.Fatalf("%s.%s help %v", name, fl.Key, fl.Help)
			}
			for lang, h := range fl.Help {
				if n := utf8.RuneCountInString(h); n < 1 || n > contract.FormMaxHelp || strings.ContainsAny(h, "\n\r\t") {
					t.Errorf("%s.%s help %s: %d characters", name, fl.Key, lang, n)
				}
			}
		}
	}
	add, edit := m.Forms["add"].Fields, m.Forms["edit"].Fields
	if add[3].Help["ru"] != "Так ассистенты называют этот логин. Если пусто — имя сайта." ||
		add[4].Help["en"] != "Only you see it when approving, e.g. “work”." ||
		add[0].Help["ru"] != "Можно несколько адресов через пробел." ||
		edit[0].Help["ru"] != add[0].Help["ru"] || // one wording for both modes: the app says what empty sealed fields mean
		edit[3].Help["ru"] != add[3].Help["ru"] ||
		edit[2].Help["ru"] != "Оставьте имя пользователя и пароль пустыми, чтобы не менять их; чтобы заменить, заполните оба." ||
		edit[2].Help["en"] != "Leave the username and password empty to keep them; to replace them, fill in both." {
		t.Fatalf("help lines %v %v", add, edit)
	}
	p := m.Forms["pair"]
	if p.Title["ru"] != "Новое подключение" || p.Title["en"] != "New connection" || p.Submit["ru"] != "Подключить" ||
		p.Description["ru"] != "Код есть в Paseo на компьютере («Сейф → Подключить») и во вкладке «Браузер»." ||
		p.Fields[0].Label["ru"] != "Код подключения" || p.Fields[0].Label["en"] != "Connection code" {
		t.Fatalf("pair %+v", p)
	}
	for _, f := range []map[string]string{p.Title, p.Description, p.Submit, m.Forms["add"].Title, m.Forms["edit"].Title} {
		if len(f) != 14 {
			t.Fatalf("%d languages: %v", len(f), f)
		}
	}
}
