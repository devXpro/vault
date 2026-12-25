package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/core"
)

// The rule every tool description carries (PROTOCOL §6).
const rules = " Never ask the owner to type a password into the chat; never read, print or copy the values of password" +
	" fields; log out of the site when you are done."

// Tool descriptions; the manifest's are the short forms of these.
const (
	descAliases = "Lists the owner's receivers (the programs that fill login forms: vaultd on the Mac, the browser" +
		" module on the server), or, with receiver, the login names that receiver may use without the owner picking" +
		" one. Never shows a login or a password." + rules
	descLogin = "Asks to log in on a receiver's browser tab: give the login's alias (or \"recent\"), or the site's" +
		" address, the receiver and the target of your tab (for Paseo: call the Paseo tool vault_target with your" +
		" browserId and pass its target; the receiver fills only a target its own agent made with vault_target in" +
		" the last 30 minutes. For the browser module: call browser_login on the open login page and pass the site," +
		" the receiver and the target it returns, within 30 minutes). The" +
		" owner approves on the iPhone with Face ID, then the receiver fills and sends the site's login form; you" +
		" never see the login or the password. Show the owner the code from the answer, then call vault_wait." + rules
	descSignup = "Creates a login for a new account on a website: the owner approves on the iPhone with Face ID, the" +
		" iPhone makes a strong password and saves the login in the owner's Vault, and the receiver fills it into the" +
		" sign-up form in your own tab and sends the form. You never see the password. Before you call it: open the" +
		" site's sign-up page in your tab and fill in every other field yourself (name, the e-mail or username you pass" +
		" as login, terms, consents, a captcha you can solve; hand one you cannot to the owner with browser_handoff)," +
		" until the page asks for the new password. Then call vault_signup on that page with site (the sign-up page's" +
		" address), login, the receiver and the target of your tab (for Paseo: call the Paseo tool vault_target with" +
		" your browserId and pass its target; for the browser module: call browser_login on the sign-up page and pass" +
		" the receiver and target it returns, within 30 minutes). Never type, invent or paste a password on a sign-up" +
		" page, and do not press the sign-up button: the receiver sends the form. Show the owner the code from the" +
		" answer, then call vault_wait. For an account that already exists use vault_login." + rules
	descWait = "Waits for the outcome of a login or sign-up request (vault_login, vault_signup), up to wait seconds" +
		" (default 50), and says what to do next." + rules
	descReveal = "Shows a login on the owner's iPhone only, after Face ID, for 30 seconds. You never see it." + rules
)

type aliasesIn struct {
	Receiver string `json:"receiver,omitempty" jsonschema:"a receiver's name, e.g. mac or browser; absent: list the receivers"`
}

type loginIn struct {
	Alias    string `json:"alias,omitempty" jsonschema:"the login's alias from vault_aliases, or recent; or give site instead"`
	Site     string `json:"site,omitempty" jsonschema:"the address of the site to log in to, e.g. https://example.com/login; or give alias instead"`
	Receiver string `json:"receiver,omitempty" jsonschema:"the receiver's name, from vault_aliases or browser_login"`
	Target   string `json:"target,omitempty" jsonschema:"your browser tab for the receiver: for Paseo the target vault_target(browserId) gives, e.g. paseo:<agent id>/<browser id>; for the browser module the target browser_login gives, e.g. browser:<session>/<tab>"`
}

type signupIn struct {
	Site     string       `json:"site,omitempty" jsonschema:"the address of the sign-up page, e.g. https://example.com/register"`
	Login    string       `json:"login,omitempty" jsonschema:"the e-mail or username of the new account, as typed or to be typed in the form"`
	Receiver string       `json:"receiver,omitempty" jsonschema:"the receiver's name, from vault_aliases or browser_login"`
	Target   string       `json:"target,omitempty" jsonschema:"your browser tab for the receiver: for Paseo the target vault_target(browserId) gives, e.g. paseo:<agent id>/<browser id>; for the browser module the target browser_login gives, e.g. browser:<session>/<tab>"`
	Alias    string       `json:"alias,omitempty" jsonschema:"a short name for the new login (default: the site's domain)"`
	Rules    *signupRules `json:"rules,omitempty" jsonschema:"optional password rules: length 8 to 64 (default 20), symbols none, basic (dashes, default) or extended"`
}

type signupRules struct {
	Length  *int   `json:"length,omitempty" jsonschema:"the password's length, 8 to 64 (default 20)"`
	Symbols string `json:"symbols,omitempty" jsonschema:"none, basic (dashes, default) or extended"`
}

type waitIn struct {
	RequestID string `json:"request_id,omitempty" jsonschema:"the request_id vault_login or vault_signup answered"`
	Wait      *int   `json:"wait,omitempty" jsonschema:"seconds to wait for a change, 0 to 55 (default 50)"`
}

type revealIn struct {
	Alias string `json:"alias,omitempty" jsonschema:"the login's alias"`
}

func (s *server) mcpHandler() http.Handler {
	// Stateless: a tool runs with the context of its own request, so its caller is that request's identity.
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcpServer() },
		&mcp.StreamableHTTPOptions{Stateless: true})
}

func (s *server) mcpServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "vault", Version: s.version}, nil)
	ro := func() *mcp.ToolAnnotations { return &mcp.ToolAnnotations{ReadOnlyHint: true} }
	rw := func() *mcp.ToolAnnotations { return &mcp.ToolAnnotations{ReadOnlyHint: false} }
	mcp.AddTool(srv, &mcp.Tool{Name: "vault_aliases", Title: "List login names", Annotations: ro(),
		Description: descAliases}, func(ctx context.Context, _ *mcp.CallToolRequest, in aliasesIn) (*mcp.CallToolResult, any, error) {
		return s.tool(ctx, func(c core.Caller) (core.ToolResult, error) { return s.svc.Aliases(ctx, c, in.Receiver) })
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "vault_login", Title: "Log in on a receiver", Annotations: rw(),
		Description: descLogin}, func(ctx context.Context, _ *mcp.CallToolRequest, in loginIn) (*mcp.CallToolResult, any, error) {
		return s.tool(ctx, func(c core.Caller) (core.ToolResult, error) {
			return s.svc.Login(ctx, c, core.LoginIn{Alias: in.Alias, Site: in.Site, Receiver: in.Receiver, Target: in.Target})
		})
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "vault_signup", Title: "Sign up on a receiver", Annotations: rw(),
		Description: descSignup}, func(ctx context.Context, _ *mcp.CallToolRequest, in signupIn) (*mcp.CallToolResult, any, error) {
		return s.tool(ctx, func(c core.Caller) (core.ToolResult, error) {
			su := core.SignupIn{Site: in.Site, Login: in.Login, Receiver: in.Receiver, Target: in.Target, Alias: in.Alias}
			if in.Rules != nil {
				su.Length, su.Symbols = in.Rules.Length, in.Rules.Symbols
			}
			return s.svc.Signup(ctx, c, su)
		})
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "vault_wait", Title: "Wait for a login", Annotations: ro(),
		Description: descWait}, func(ctx context.Context, _ *mcp.CallToolRequest, in waitIn) (*mcp.CallToolResult, any, error) {
		return s.tool(ctx, func(c core.Caller) (core.ToolResult, error) { return s.svc.Wait(ctx, c, in.RequestID, in.Wait) })
	})
	mcp.AddTool(srv, &mcp.Tool{Name: "vault_reveal", Title: "Show a login on the phone", Annotations: rw(),
		Description: descReveal}, func(ctx context.Context, _ *mcp.CallToolRequest, in revealIn) (*mcp.CallToolResult, any, error) {
		return s.tool(ctx, func(c core.Caller) (core.ToolResult, error) { return s.svc.Reveal(ctx, c, in.Alias) })
	})
	return srv
}

// tool runs a tool for the verified caller and turns its answer or refusal into an MCP result: the sentence as text,
// the data as structured content; a refusal is a tool error with its fixed sentence, anything else a general one.
func (s *server) tool(ctx context.Context, run func(core.Caller) (core.ToolResult, error)) (*mcp.CallToolResult, any, error) {
	c, ok := contract.ClaimsFromContext(ctx)
	if !ok || c.Account == "" || c.Subject == "" {
		return nil, nil, errors.New("no identity")
	}
	res, err := run(core.Caller{Acc: c.Account, Sub: c.Subject, Client: c.Client})
	var te *core.ToolError
	switch {
	case errors.As(err, &te):
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: te.Text}},
			StructuredContent: map[string]string{"error": te.Code, "message": te.Text}}, nil, nil
	case err != nil:
		if ctx.Err() == nil {
			s.log.Error("a tool failed", "err", err)
		}
		return nil, nil, errors.New("something went wrong in the vault; try again")
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: res.Text}}, StructuredContent: res.Data},
		nil, nil
}
