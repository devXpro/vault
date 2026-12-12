package paseo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
)

// maxAnswer bounds a tool answer (a snapshot of a large page).
const maxAnswer = 4 << 20

// callError is a failed tool call, by kind only: the text of Paseo's errors is never logged (it may hold page text).
type callError struct {
	kind string // "unavailable", "gone", "stale", "tool", "auth" (Paseo refused the caller: HTTP 401 or 403)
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
	// refused is set once Paseo refused a call as unauthorized or forbidden (HTTP 401 or 403).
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
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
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

// localCredential reads Paseo's local credential from home ("" when there is none): a regular file (not a link) of
// this user, at most maxCredentialFile bytes, whose content without surrounding white space has the credential's
// form. Nothing of it is logged.
func localCredential(home string) string {
	if home == "" {
		return ""
	}
	path := filepath.Join(home, CredentialFile)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCredentialFile || ownedByMe(fi) != nil {
		return ""
	}
	// O_NOFOLLOW and the same-file check: a link or another file put there after the Lstat is not read; O_NONBLOCK:
	// a pipe put there does not hang the fill.
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: Paseo's home, checked above
	if err != nil {
		return ""
	}
	defer func() { _ = fh.Close() }()
	if gi, err := fh.Stat(); err != nil || !os.SameFile(fi, gi) {
		return ""
	}
	buf := make([]byte, maxCredentialFile+1)
	defer clear(buf)
	n, _ := io.ReadFull(fh, buf)
	if n > maxCredentialFile {
		return ""
	}
	token := strings.TrimSpace(string(buf[:n]))
	if !credentialRe.MatchString(token) {
		return ""
	}
	return token
}
