// Package paseo is vaultd's fill backend for a Paseo browser tab (docs/PROTOCOL.md §9.6, "The Paseo backend"): the
// fill engine (package fill) over a driver of Paseo's agent MCP endpoint, reached on the Paseo daemon's owner socket,
// as the agent the target names. The engine's upload is a file in the agent's workspace (Paseo uploads files from
// there only): an encrypted file uploaded into a hidden file input added by a page function, which decrypts, fills and
// sends. No login value ever travels in a tool argument; the file holds AES-GCM ciphertext whose key is only in the
// page function's text.
//
// A login never fills in the agent's own tab: the engine opens a tab of its own (browser_new_tab, a tab no window of
// the agent's pages holds a reference to), fills there, watches the page from outside after every round and empties
// every field it filled. After a login that went on (done, needs_code, login_sent) the tab is handed to the agent and
// the agent's login tab is closed, so that a site which keeps its session in one tab is not reloaded away from it;
// after every other outcome the engine's tab is closed.
//
// A sign-up (FillRequest.Mode "signup") is the exception: it fills the sign-up form in the agent's own tab, which
// stays the agent's (docs/THREATS.md 4.20).
package paseo

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"sync/atomic"

	"github.com/devXpro/vault/fill"
	"github.com/devXpro/vault/internal/vaultd/backend"
)

// DropDir is the directory in the agent's workspace that holds the encrypted file for the seconds of a hand-over.
const DropDir = ".vaultd-drop"

// DetailAgentTabOpen is the log detail code of a hand-over whose agent login tab could not be closed.
const DetailAgentTabOpen = fill.DetailAgentTabOpen

// DetailAuth is the detail of a fill that ends backend_unavailable because Paseo refused vaultd's calls (HTTP 401, 403,
// 404 or 429): its agent endpoint is turned off or is not where this vaultd looks for it.
const DetailAuth = "paseo_auth"

// DetailSocket is the detail of a fill that ends backend_unavailable before any call: Paseo's owner socket is not
// there (Paseo is not running) or failed its checks (checkOwnerSocket).
const DetailSocket = "paseo_socket"

// targetRe is "paseo:<agentId>/<browserId>".
var targetRe = regexp.MustCompile(`^paseo:([A-Za-z0-9._:-]{1,96})/([A-Za-z0-9._:-]{1,96})$`)

// Backend fills logins in Paseo browser tabs.
type Backend struct {
	// Timings are the engine's; New sets the protocol's, tests shorten them.
	fill.Timings

	socket string // the Paseo daemon's owner socket
	http   *http.Client
	log    *slog.Logger
	seq    atomic.Int64
}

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
		Timings: fill.DefaultTimings(),
		socket:  filepath.Clean(socket),
		http:    socketClient(filepath.Clean(socket)),
		log:     log,
	}, nil
}

// Prefix is "paseo".
func (b *Backend) Prefix() string { return "paseo" }

// Socket is the owner socket the backend reaches Paseo through.
func (b *Backend) Socket() string { return b.socket }

// ValidTarget checks the syntax "paseo:<agentId>/<browserId>".
func (b *Backend) ValidTarget(target string) bool { return targetRe.MatchString(target) }

// engine is the fill engine with the backend's timings and log.
func (b *Backend) engine() *fill.Engine {
	return &fill.Engine{Timings: b.Timings, Log: b.log}
}

// driver is a driver of one fill as the agent.
func (b *Backend) driver(agent string) *driver {
	return &driver{c: &mcpClient{http: b.http, agent: agent, seq: &b.seq}, socket: b.socket, log: b.log}
}

// Fill fills and sends the login form in a tab of its own for the target's agent (§9.6 steps 1-10), or, in sign-up
// mode, the sign-up form in the agent's own tab (§9.6 "Sign-up mode").
func (b *Backend) Fill(ctx context.Context, req backend.FillRequest) backend.FillResult {
	m := targetRe.FindStringSubmatch(req.Target)
	if m == nil {
		return backend.FillResult{Outcome: backend.TargetGone, Detail: "bad_target"}
	}
	d := b.driver(m[1])
	defer d.Release() // the engine releases every upload; this is the backstop
	res := b.engine().Fill(ctx, d, fill.Request{Tab: m[2], Origins: req.Origins, URL: req.URL, Fields: req.Fields,
		Deadline: req.Deadline, Mode: req.Mode})
	b.log.Debug("paseo fill ended", "outcome", string(res.Outcome), "detail", res.Detail)
	return res
}

// Precheck looks at a sign-up's tab before the phone is asked (§9.6 "Sign-up mode", the pre-check), within
// backend.MaxPrecheck: the tab is the agent's, on an allowed origin, in its workspace; it shows a sign-up form arm.js
// would fill (the same rule, run with no value in the page: nothing is added to it); the form's login field is empty
// or holds req.Login (compared by a hash, so the login travels in no tool argument); and it reads the password
// fields' rules. The answer's Outcome is "" when the tab passed.
func (b *Backend) Precheck(ctx context.Context, req backend.PrecheckRequest) backend.PrecheckResult {
	m := targetRe.FindStringSubmatch(req.Target)
	if m == nil {
		return backend.PrecheckResult{Outcome: backend.TargetGone, Detail: "bad_target"}
	}
	res := b.engine().Precheck(ctx, b.driver(m[1]), fill.PrecheckRequest{Tab: m[2], Origins: req.Origins,
		Login: req.Login})
	b.log.Debug("paseo sign-up pre-check ended", "outcome", string(res.Outcome), "detail", res.Detail)
	return res
}
