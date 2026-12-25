package paseo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"

	"github.com/devXpro/vault/fill"
)

// driver is the fill engine's Driver over Paseo's agent MCP endpoint, as one agent, for one fill (or pre-check). Its
// first call checks Paseo's owner socket; Tabs reads the agent's workspace (its id and directory) from Paseo's answer,
// never from vault, and Upload writes the engine's bytes into a file in that directory, which Release deletes.
type driver struct {
	c      *mcpClient
	socket string
	log    *slog.Logger

	checked   bool  // the owner socket was checked
	socketErr error // the check's failure, then every call's

	workspace string // the workspace Paseo reports for the agent, "" before Tabs
	cwd       string // its directory, checked (checkWorkspace), "" before Tabs

	mu    sync.Mutex
	drops []string // the upload files not deleted yet
}

var _ fill.Driver = (*driver)(nil)
var _ fill.Releaser = (*driver)(nil)

// call runs one browser tool as the agent. Paseo 0.22 lets a caller name an agent only on its owner socket: the socket
// is checked before the first call, and again before every dial (socketClient), so that nothing of the fill goes to a
// socket another account made (THREATS.md 4.19 has what is left: a socket directory under a parent others may write,
// without the sticky bit).
func (d *driver) call(ctx context.Context, tool string, args map[string]any) (*toolResult, error) {
	tr, err := d.rawCall(ctx, tool, args)
	return tr, engineError(err)
}

// rawCall is call with Paseo's errors as they are (*callError).
func (d *driver) rawCall(ctx context.Context, tool string, args map[string]any) (*toolResult, error) {
	if !d.checked {
		d.checked = true
		if err := checkOwnerSocket(d.socket); err != nil {
			d.log.Warn("paseo: the owner socket failed its check", "check", err.Error())
			d.socketErr = &fill.Error{Kind: fill.KindUnavailable, Detail: DetailSocket}
		}
	}
	if d.socketErr != nil {
		return nil, d.socketErr
	}
	return d.c.call(ctx, tool, args)
}

// engineError maps a tool call's error to the engine's kinds. The context's errors pass as they are.
func engineError(err error) error {
	var ce *callError
	if err == nil || !errors.As(err, &ce) {
		return err
	}
	switch ce.kind {
	case "gone":
		return &fill.Error{Kind: fill.KindGone}
	case "stale":
		return &fill.Error{Kind: fill.KindStale}
	case "auth":
		return &fill.Error{Kind: fill.KindRefused, Detail: DetailAuth}
	case "socket":
		return &fill.Error{Kind: fill.KindUnavailable, Detail: DetailSocket}
	case "tool":
		if ce.code == "text_error" {
			// Paseo 0.22's answer for an agent it does not know (closed or archived).
			return &fill.Error{Kind: fill.KindGone}
		}
		return &fill.Error{Kind: fill.KindFailed}
	default:
		return &fill.Error{Kind: fill.KindUnavailable}
	}
}

type tab struct {
	BrowserID   string `json:"browserId"`
	WorkspaceID string `json:"workspaceId"`
	URL         string `json:"url"`
}

// Tabs lists the agent's tabs in the workspace Paseo reports for it, and keeps that workspace: its directory must be an
// existing directory of this user (else backend_unavailable/workspace).
func (d *driver) Tabs(ctx context.Context) ([]fill.Tab, error) {
	tr, err := d.call(ctx, "browser_list_tabs", map[string]any{})
	if err != nil {
		return nil, err
	}
	var lt struct {
		Tabs []tab `json:"tabs"`
	}
	if json.Unmarshal(tr.Result, &lt) != nil {
		return nil, &fill.Error{Kind: fill.KindUnavailable}
	}
	ws := tr.Context.WorkspaceID
	out := make([]fill.Tab, 0, len(lt.Tabs))
	for _, t := range lt.Tabs {
		if t.WorkspaceID != "" && ws != "" && t.WorkspaceID != ws {
			continue // another workspace's tab: not the agent's to fill
		}
		out = append(out, fill.Tab{ID: t.BrowserID, URL: t.URL})
	}
	if err := checkWorkspace(tr.Context.Cwd); err != nil {
		return nil, &fill.Error{Kind: fill.KindUnavailable, Detail: "workspace"}
	}
	d.workspace, d.cwd = ws, tr.Context.Cwd
	return out, nil
}

// NewTab opens a tab as the agent; it must land in the agent's workspace.
func (d *driver) NewTab(ctx context.Context, url string) (string, error) {
	tr, err := d.call(ctx, "browser_new_tab", map[string]any{"url": url})
	if err != nil {
		return "", err
	}
	var nt struct {
		BrowserID   string `json:"browserId"`
		WorkspaceID string `json:"workspaceId"`
	}
	if json.Unmarshal(tr.Result, &nt) != nil {
		return "", &fill.Error{Kind: fill.KindUnavailable}
	}
	if nt.WorkspaceID != "" && d.workspace != "" && nt.WorkspaceID != d.workspace {
		return "", &fill.Error{Kind: fill.KindUnavailable}
	}
	return nt.BrowserID, nil
}

// CloseTab closes a tab; one Paseo no longer knows is closed already.
func (d *driver) CloseTab(ctx context.Context, id string) error {
	_, err := d.rawCall(ctx, "browser_close_tab", map[string]any{"browserId": id})
	var ce *callError
	if errors.As(err, &ce) && (ce.code == "browser_tab_not_found" || ce.code == "browser_tab_closed") {
		return nil
	}
	return engineError(err)
}

// Evaluate runs browser_evaluate and returns its resultJson.
func (d *driver) Evaluate(ctx context.Context, id, fn, ref string) (json.RawMessage, error) {
	args := map[string]any{"browserId": id, "function": fn}
	if ref != "" {
		args["ref"] = ref
	}
	tr, err := d.call(ctx, "browser_evaluate", args)
	if err != nil {
		return nil, err
	}
	var ev struct {
		ResultJSON string `json:"resultJson"`
	}
	if json.Unmarshal(tr.Result, &ev) != nil {
		return nil, &fill.Error{Kind: fill.KindFailed}
	}
	return json.RawMessage(ev.ResultJSON), nil
}

// Reload runs browser_reload.
func (d *driver) Reload(ctx context.Context, id string) error {
	_, err := d.call(ctx, "browser_reload", map[string]any{"browserId": id})
	return err
}

// Snapshot runs browser_snapshot.
func (d *driver) Snapshot(ctx context.Context, id string) (fill.Snapshot, error) {
	tr, err := d.call(ctx, "browser_snapshot", map[string]any{"browserId": id})
	if err != nil {
		return fill.Snapshot{}, err
	}
	var s struct {
		URL      string `json:"url"`
		Snapshot string `json:"snapshot"`
	}
	if json.Unmarshal(tr.Result, &s) != nil {
		return fill.Snapshot{}, &fill.Error{Kind: fill.KindFailed}
	}
	return fill.Snapshot{URL: s.URL, Text: s.Snapshot}, nil
}

// dropName is the name of an upload file the engine gives: no path, no dot file.
var dropName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$`)

// Upload writes data into a new file of the agent's <workspace>/.vaultd-drop and uploads it with browser_upload (Paseo
// takes files inside the workspace only). The file stays until Release: the browser reads it when the page does.
func (d *driver) Upload(ctx context.Context, id, ref, name string, data []byte) error {
	if !dropName.MatchString(name) || d.cwd == "" {
		return &fill.Error{Kind: fill.KindUnavailable, Detail: "drop_file", Unsent: true}
	}
	dir, err := dropDir(d.cwd)
	if err != nil {
		return &fill.Error{Kind: fill.KindUnavailable, Detail: "drop_dir", Unsent: true}
	}
	path := filepath.Join(dir, name)
	if err := writeDrop(path, data); err != nil {
		return &fill.Error{Kind: fill.KindUnavailable, Detail: "drop_file", Unsent: true}
	}
	d.mu.Lock()
	d.drops = append(d.drops, path)
	d.mu.Unlock()
	_, err = d.call(ctx, "browser_upload", map[string]any{"browserId": id, "ref": ref, "filePaths": []string{path}})
	return err
}

// Release deletes every upload file.
func (d *driver) Release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.drops {
		_ = os.Remove(p)
	}
	d.drops = nil
}

// checkWorkspace accepts the agent's workspace directory: an absolute path to a directory of this user.
func checkWorkspace(cwd string) error {
	if cwd == "" || !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd {
		return errors.New("paseo: no workspace")
	}
	fi, err := os.Stat(cwd)
	if err != nil || !fi.IsDir() {
		return errors.New("paseo: no workspace")
	}
	return ownedByMe(fi)
}

func ownedByMe(fi fs.FileInfo) error { return ownedBy(fi, os.Getuid()) }

// ownedBy tells whether a file belongs to the user uid.
func ownedBy(fi fs.FileInfo, uid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != uid {
		return errors.New("paseo: not owned by this user")
	}
	return nil
}

// dropDir creates <cwd>/.vaultd-drop (0700, a .gitignore of "*") or checks the existing one: a real directory of
// this user, not a link.
func dropDir(cwd string) (string, error) {
	d := filepath.Join(cwd, DropDir)
	if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
		return "", errors.New("paseo: the drop directory is not a directory")
	}
	if err := ownedByMe(fi); err != nil {
		return "", err
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // G302: a directory, owner only
			return "", err
		}
	}
	gi, err := os.OpenFile(filepath.Join(d, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: our own directory
	switch {
	case err == nil:
		_, werr := gi.WriteString("*\n")
		if cerr := gi.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return "", werr
		}
	case !errors.Is(err, fs.ErrExist):
		return "", err
	}
	return d, nil
}

// writeDrop writes data into a new file at path (O_EXCL, O_NOFOLLOW, 0600).
func writeDrop(path string, data []byte) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: the engine's random name in our own directory
	if err != nil {
		return err
	}
	_, werr := fh.Write(data)
	if cerr := fh.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("paseo: write the drop file: %w", werr)
	}
	return nil
}
