package paseo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
)

// maxAnswer bounds a tool answer (a snapshot of a large page).
const maxAnswer = 4 << 20

// callError is a failed tool call, by kind only: the text of Paseo's errors is never logged (it may hold page text).
type callError struct {
	// "unavailable", "gone", "stale", "tool", "auth" (Paseo refused the caller: HTTP 401, 403, 404 or 429), "socket"
	// (the owner socket failed its check when the call dialed it)
	kind string
	code string // Paseo's browser error code when it gave one
}

func (e *callError) Error() string {
	if e.code != "" {
		return "paseo " + e.kind + " (" + e.code + ")"
	}
	return "paseo " + e.kind
}

func kindOf(err error) string {
	var ce *callError
	if errors.As(err, &ce) {
		return ce.kind
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "deadline"
	}
	return "unavailable"
}

// toolResult is the part of a browser tool's MCP result vaultd reads.
type toolResult struct {
	OK      bool            `json:"ok"`
	Result  json.RawMessage `json:"result"`
	Error   *browserError   `json:"error"`
	Context toolContext     `json:"context"`
}

type browserError struct {
	Code string `json:"code"`
}

// toolContext is what Paseo adds to every browser tool result: the calling agent's workspace.
type toolContext struct {
	AgentID     string `json:"agentId"`
	Cwd         string `json:"cwd"`
	WorkspaceID string `json:"workspaceId"`
}

// EndpointPath is the Paseo daemon's agent MCP endpoint (Paseo 0.22 and later). On the daemon's owner socket a caller
// without an Authorization header is the owner, and ?callerAgentId= makes it act as that agent.
const EndpointPath = "/_internal/mcp/agents"

// mcpClient calls tools of Paseo's agent MCP endpoint as one agent, through the daemon's owner socket (the backend's
// http client dials it): stateless JSON-RPC tools/call over HTTP POST, the answer as JSON or as server-sent events.
// It lives for one fill.
type mcpClient struct {
	http  *http.Client
	agent string
	seq   *atomic.Int64
	// refused is set once Paseo refused a call (HTTP 401, 403, 404 or 429): every later call of the fill fails the same
	// way without a request (SR5 L1).
	refused bool
}

func (c *mcpClient) endpoint() string {
	return "http://127.0.0.1" + EndpointPath + "?callerAgentId=" + url.QueryEscape(c.agent)
}

type rpcRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      int64          `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

type rpcResponse struct {
	ID     json.RawMessage `json:"id"`
	Result *struct {
		IsError           bool            `json:"isError"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	} `json:"result"`
	Error *struct {
		Code int `json:"code"`
	} `json:"error"`
}

// call runs one browser tool and returns its structured result. Tool errors come back as *callError.
func (c *mcpClient) call(ctx context.Context, tool string, args map[string]any) (*toolResult, error) {
	if c.refused {
		return nil, &callError{kind: "auth", code: "refused"}
	}
	id := c.seq.Add(1)
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: "tools/call",
		Params: map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	// No Authorization header: on the owner socket Paseo takes a caller without one as the owner, and answers 401 to
	// one that carries a bearer it does not know.
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errSocketCheck) {
			return nil, &callError{kind: "socket"}
		}
		return nil, &callError{kind: "unavailable"}
	}
	defer func() { _ = resp.Body.Close() }()
	// Refusals: 401 and 403 (Paseo would not take the caller), 404 (the agent endpoint is turned off in Paseo, or is
	// not where this vaultd looks: a Paseo it does not know yet) and 429 (Paseo's limiter of failed authentications).
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests:
		c.refused = true
		return nil, &callError{kind: "auth", code: fmt.Sprintf("http_%d", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &callError{kind: "unavailable", code: fmt.Sprintf("http_%d", resp.StatusCode)}
	}
	msg, err := readRPC(resp, id)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &callError{kind: "unavailable", code: "bad_answer"}
	}
	if msg.Error != nil || msg.Result == nil {
		return nil, &callError{kind: "unavailable", code: "rpc_error"}
	}
	var tr toolResult
	if len(msg.Result.StructuredContent) == 0 && msg.Result.IsError {
		// A tool error of text only: Paseo 0.22's answer for an agent it does not know (closed or archived).
		return nil, &callError{kind: "tool", code: "text_error"}
	}
	if len(msg.Result.StructuredContent) == 0 || json.Unmarshal(msg.Result.StructuredContent, &tr) != nil {
		return nil, &callError{kind: "tool", code: "no_structured"}
	}
	if msg.Result.IsError || !tr.OK {
		code := ""
		if tr.Error != nil {
			code = tr.Error.Code
		}
		return &tr, &callError{kind: errorKind(code), code: safeCode(code)}
	}
	return &tr, nil
}

// errorKind maps Paseo's browser error codes.
func errorKind(code string) string {
	switch code {
	case "browser_tab_not_found", "browser_tab_closed", "browser_denied":
		return "gone"
	case "browser_stale_ref":
		return "stale"
	case "browser_disabled", "browser_no_host", "browser_timeout":
		return "unavailable"
	default:
		return "tool"
	}
}

// safeCode keeps a code only when it has the form of one.
func safeCode(code string) string {
	if len(code) > 40 {
		return ""
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && r != '_' && (r < '0' || r > '9') {
			return ""
		}
	}
	return code
}

// readRPC reads the JSON-RPC answer with id from a JSON or an event-stream body.
func readRPC(resp *http.Response, id int64) (*rpcResponse, error) {
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body := io.LimitReader(resp.Body, maxAnswer)
	want := fmt.Sprint(id)
	if ct != "text/event-stream" {
		var m rpcResponse
		if err := json.NewDecoder(body).Decode(&m); err != nil {
			return nil, err
		}
		return &m, nil
	}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), maxAnswer)
	var data strings.Builder
	flush := func() (*rpcResponse, bool) {
		defer data.Reset()
		if data.Len() == 0 {
			return nil, false
		}
		var m rpcResponse
		if json.Unmarshal([]byte(data.String()), &m) != nil || string(m.ID) != want {
			return nil, false
		}
		return &m, true
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if m, ok := flush(); ok {
				return m, nil
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if m, ok := flush(); ok {
		return m, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("no answer in the event stream")
}

// maxSocketPath is the longest Unix socket path Paseo binds where it would: sockaddr_un.sun_path is 104 bytes on
// macOS (103 path bytes and the NUL); a longer path moves to /tmp.
const maxSocketPath = 103

// OwnerSocket is the path of the owner socket of the Paseo daemon whose home is home, found as Paseo 0.22 finds it
// (resolveUnixOwnerSocketPath): the directory $XDG_RUNTIME_DIR/paseo when that is an absolute path, else
// <tmp>/paseo-<uid> (tmp as Node's os.tmpdir: $TMPDIR, $TMP, $TEMP, else /tmp), and in it the file
// owner-<the first 16 hex digits of the SHA-256 of home>.sock; a path over 103 bytes moves to /tmp/paseo-<uid>. ""
// when home is not an absolute path, or when the path would not be one (a relative temporary directory).
func OwnerSocket(home string) string {
	return ownerSocket(home, os.Getuid(), os.Getenv("XDG_RUNTIME_DIR"), nodeTmpDir())
}

// ownerSocket is OwnerSocket for a user id, an $XDG_RUNTIME_DIR and a temporary directory.
func ownerSocket(home string, uid int, xdg, tmp string) string {
	if !filepath.IsAbs(home) {
		return ""
	}
	sum := sha256.Sum256([]byte(filepath.Clean(home)))
	file := "owner-" + hex.EncodeToString(sum[:])[:16] + ".sock"
	dir := filepath.Join(tmp, "paseo-"+strconv.Itoa(uid))
	if x := strings.TrimSpace(xdg); filepath.IsAbs(x) {
		dir = filepath.Join(x, "paseo")
	}
	p := filepath.Join(dir, file)
	if len(p) > maxSocketPath {
		p = filepath.Join("/tmp", "paseo-"+strconv.Itoa(uid), file)
	}
	if !filepath.IsAbs(p) {
		return ""
	}
	return p
}

// nodeTmpDir is Node's os.tmpdir() on macOS and Linux: $TMPDIR, $TMP, $TEMP, else /tmp.
func nodeTmpDir() string {
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "/tmp"
}

// errSocketCheck marks a dial refused because the owner socket failed its check.
var errSocketCheck = errors.New("paseo: the owner socket failed its check")

// checkOwnerSocket checks the owner socket at path as Paseo makes it (startOwnerListener): a socket, not a link, of
// this user that group and others may not use, in a directory, not a link, of this user that group and others may
// not use either. Only a process of this user can have put it there, so the fill's calls (the drop file, the page
// functions that hold its key) reach the user's own Paseo daemon. The error names the failed check, never the path.
func checkOwnerSocket(path string) error { return checkOwnerSocketAs(path, os.Getuid()) }

// checkOwnerSocketAs is checkOwnerSocket for the user uid.
func checkOwnerSocketAs(path string, uid int) error {
	if !filepath.IsAbs(path) {
		return errors.New("no socket path")
	}
	di, err := os.Lstat(filepath.Dir(path))
	if err != nil || !di.IsDir() || ownedBy(di, uid) != nil || di.Mode().Perm()&0o077 != 0 {
		return errors.New("socket directory")
	}
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("no socket") // Paseo is not running
	case err != nil || fi.Mode().Type() != fs.ModeSocket || ownedBy(fi, uid) != nil || fi.Mode().Perm()&0o077 != 0:
		return errors.New("socket")
	}
	return nil
}

// socketClient is an HTTP client that dials the Unix socket at path, whatever the URL's host, and checks the socket
// (checkOwnerSocket) again before every dial: a connection opened later in a fill (after Paseo closed an idle one, or
// restarted) goes only to a socket that passes too. An idle connection a restarted Paseo daemon left dead is dialed
// again: a request written on none of it is retried (its body rewinds).
func socketClient(path string) *http.Client {
	var d net.Dialer
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if err := checkOwnerSocket(path); err != nil {
					return nil, errSocketCheck
				}
				return d.DialContext(ctx, "unix", path)
			},
			MaxIdleConnsPerHost: 2,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
