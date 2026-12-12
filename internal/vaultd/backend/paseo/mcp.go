package paseo

import (
	"bufio"
	"bytes"
	"context"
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
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// maxAnswer bounds a tool answer (a snapshot of a large page).
const maxAnswer = 4 << 20

// callError is a failed tool call, by kind only: the text of Paseo's errors is never logged (it may hold page text).
type callError struct {
	kind string // "unavailable", "gone", "stale", "tool", "auth" (Paseo refused the caller: HTTP 401, 403 or 429)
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

// mcpClient calls tools of Paseo's agent MCP endpoint as one agent: stateless JSON-RPC tools/call over HTTP POST,
// the answer as JSON or as server-sent events. It lives for one fill.
type mcpClient struct {
	base  string // http://127.0.0.1:6767
	http  *http.Client
	agent string
	seq   *atomic.Int64
	// token is Paseo's local credential read for this fill ("" when there is none): every call carries it as a bearer
	// token. It is never logged and never put in an error.
	token string
	// refused is set once Paseo refused a call (HTTP 401, 403, or 429 for too many failed attempts): every later call of
	// the fill fails the same way without a request, so a refused credential is not sent again and again (SR5 L1).
	refused bool
}

func (c *mcpClient) endpoint() string {
	return c.base + "/mcp/agents?callerAgentId=" + url.QueryEscape(c.agent)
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
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &callError{kind: "unavailable"}
	}
	defer func() { _ = resp.Body.Close() }()
	// 429: Paseo's limiter of failed authentications ("Too many authentication attempts"), a refusal too.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusTooManyRequests {
		c.refused = true
		return nil, &callError{kind: "auth", code: fmt.Sprintf("http_%d", resp.StatusCode)}
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, &callError{kind: "gone", code: "http_404"}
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

// CredentialFile is the file in Paseo's home where the Paseo daemon (0.21 and later) keeps its local credential while
// it runs: one line of 43 base64url characters, mode 0600, a new one at every start.
const CredentialFile = "local-credential" //nolint:gosec // G101: a file name, not a credential

// maxCredentialFile is the largest local credential file vaultd reads.
const maxCredentialFile = 128

var credentialRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// PidFile is the file in Paseo's home where the running Paseo daemon (0.21 writes it while it runs) records itself as
// JSON; its "listen" is the address the daemon holds.
const PidFile = "paseo.pid"

// maxPidFile is the largest pid file vaultd reads.
const maxPidFile = 4096

// pidTries and pidRetry: the running Paseo daemon rewrites its pid file in place every 30 s (its heartbeat), so a read
// can find it empty or cut; an unreadable pid file is read again, twice, before a fill goes without the credential.
const (
	pidTries = 3
	pidRetry = 50 * time.Millisecond
)

// localCredential reads Paseo's local credential from home for the Paseo daemon at target (vaultd's --paseo address,
// normalized by normalizeTarget); "" when there is none. As Paseo's own CLI does (readLocalCredentialForTarget), the
// credential goes only to the daemon that wrote it (SR5 M1): home's pid file must say that the daemon running from
// home listens on target. home must be a directory of this user that neither group nor others may write, and the
// credential file a regular file (not a link) of this user with one link (SR5 L2), at most maxCredentialFile bytes,
// whose content without surrounding white space has the credential's form. Nothing of it is logged.
func localCredential(home, target string) string {
	if home == "" || target == "" || !privateDir(home) {
		return ""
	}
	listen, ok := pidListen(home)
	for i := 1; !ok && i < pidTries; i++ {
		time.Sleep(pidRetry) // Paseo rewrites the pid file in place (its heartbeat): a read may meet it half-written
		listen, ok = pidListen(home)
	}
	if !ok || normalizeTarget(listen) != target {
		return ""
	}
	buf, ok := readOwnFile(filepath.Join(home, CredentialFile), maxCredentialFile, true)
	if !ok {
		return ""
	}
	defer clear(buf)
	token := strings.TrimSpace(string(buf))
	if !credentialRe.MatchString(token) {
		return ""
	}
	return token
}

// privateDir tells whether dir (followed when it is a link) is a directory of this user that neither group nor
// others may write: no one else can put a file or a link into it.
func privateDir(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir() && ownedByMe(fi) == nil && fi.Mode().Perm()&0o022 == 0
}

// pidListen reads the "listen" of Paseo's pid file in home: a regular file (not a link) of this user, at most
// maxPidFile bytes, a JSON object whose "listen" is a string and whose "uid", when it has one, is this user's. Other
// keys are ignored.
func pidListen(home string) (string, bool) {
	buf, ok := readOwnFile(filepath.Join(home, PidFile), maxPidFile, false)
	if !ok {
		return "", false
	}
	var lock struct {
		Listen *string          `json:"listen"`
		UID    *json.RawMessage `json:"uid"`
	}
	if json.Unmarshal(buf, &lock) != nil || lock.Listen == nil {
		return "", false
	}
	if lock.UID != nil {
		var uid int64
		if json.Unmarshal(*lock.UID, &uid) != nil || uid != int64(os.Getuid()) {
			return "", false
		}
	}
	return *lock.Listen, true
}

// readOwnFile reads a small file of this user: a regular file (not a link) owned by the user, at most limit bytes, with
// exactly one link when oneLink is set. Anything else, or an error, is false. The caller clears the bytes it gets.
func readOwnFile(path string, limit int, oneLink bool) ([]byte, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > int64(limit) || ownedByMe(fi) != nil {
		return nil, false
	}
	// O_NOFOLLOW and the same-file check: a link or another file put there after the Lstat is not read; O_NONBLOCK:
	// a pipe put there does not hang the fill.
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: Paseo's home, checked above
	if err != nil {
		return nil, false
	}
	defer func() { _ = fh.Close() }()
	gi, err := fh.Stat()
	if err != nil || !os.SameFile(fi, gi) || oneLink && !singleLink(gi) {
		return nil, false
	}
	buf := make([]byte, limit+1)
	n, _ := io.ReadFull(fh, buf)
	if n > limit {
		clear(buf)
		return nil, false
	}
	return buf[:n], true
}

// singleLink tells whether a file has exactly one link: a hard link to another file of the user has two.
func singleLink(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

// normalizeTarget is Paseo's normalizeTarget (local-credential.js) for TCP addresses: "tcp://host:port" and
// "host:port" give "host:port", a port alone "localhost:<port>", and the loopback hosts 127.0.0.1, ::1 and localhost
// become "localhost". A Unix socket or a pipe (unix://, pipe://, an absolute path), or anything that is not a host and
// a port, gives "": it never matches.
func normalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "tcp://"):
		s = strings.TrimPrefix(s, "tcp://")
	case strings.HasPrefix(s, "unix://"), strings.HasPrefix(s, "pipe://"), strings.HasPrefix(s, "/"),
		strings.HasPrefix(s, `\\.\pipe\`):
		return ""
	case validPort(s):
		return "localhost:" + s
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || !validPort(port) {
		return ""
	}
	switch host = strings.ToLower(host); host {
	case "127.0.0.1", "::1", "localhost":
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}

// validPort tells whether s is a port number in its plain decimal form (1-65535, no sign, no leading zero).
func validPort(s string) bool {
	p, err := strconv.Atoi(s)
	return err == nil && p >= 1 && p <= 65535 && strconv.Itoa(p) == s
}
