// Package control is vaultd's local control socket (docs/PROTOCOL.md §9.2) for `vaultd status` and the Paseo
// plugin: a Unix socket in a 0700 directory, mode 0600, one JSON object per line each way. Nothing secret ever
// crosses it.
package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/vaultd/daemon"
)

// Ops of the socket.
const (
	OpStatus = "status"
	// OpPair starts a pairing with the hub named (pairing v2): the status then shows the code and its QR code.
	OpPair = "pair"
	// OpPairCancel ends a pairing in progress.
	OpPairCancel = "pair_cancel"
	OpUnpair     = "unpair"
	OpForget     = "forget"
	// OpTarget records a target the Paseo plugin's vault_target tool made for an agent, with the agent's title.
	OpTarget = "target"
)

// Request is one line from a client.
type Request struct {
	Op  string `json:"op"`
	Hub string `json:"hub,omitempty"`
	// Target and Label (target): a target and the title of the agent it belongs to.
	Target string `json:"target,omitempty"`
	Label  string `json:"label,omitempty"`
}

// Answer is the status, an empty object ({} for pair and pair_cancel), or an error code.
type Answer struct {
	*daemon.Status
	Error string `json:"error,omitempty"`
}

// Handler is what the socket drives (the daemon).
type Handler interface {
	Status() daemon.Status
	// StartPair starts a pairing that lives as long as ctx (the socket's server).
	StartPair(ctx context.Context, hub string) error
	CancelPair()
	BindTarget(target, label string) error
	Unpair(ctx context.Context) error
	Forget() error
}

// maxLine bounds a request line.
const maxLine = 4096

// Listen opens the socket at path: its directory is created 0700 (or must be a directory of this user), a stale
// socket file is replaced, the socket is 0600. Closing the listener removes the socket file only while it is still the
// one this listener made (SR3 L5): a vaultd that stops while its successor already listens leaves the successor's.
func Listen(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, errors.New("control: the socket's directory is not a directory")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return nil, errors.New("control: the socket's directory belongs to another user")
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory, owner only
			return nil, err
		}
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, errors.New("control: a file that is not a socket is in the way")
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = c.Close()
			return nil, errors.New("control: another vaultd is running")
		}
		_ = os.Remove(path)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false) // Close removes the file only after the check below
	sl := &socket{UnixListener: l, path: path}
	made, err := os.Lstat(path)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	sl.made = made
	if err := os.Chmod(path, 0o600); err != nil {
		_ = sl.Close()
		return nil, err
	}
	return sl, nil
}

// socket is the control socket's listener; it remembers the file it made.
type socket struct {
	*net.UnixListener
	path string
	made os.FileInfo
	once sync.Once
}

// Close stops listening and removes the socket file if it is still the one this listener made (same file, same
// modification time: a successor's socket is another file, even when the file system reuses the inode number).
func (s *socket) Close() error {
	err := s.UnixListener.Close()
	s.once.Do(func() {
		if fi, err := os.Lstat(s.path); err == nil && os.SameFile(fi, s.made) && fi.ModTime().Equal(s.made.ModTime()) {
			_ = os.Remove(s.path)
		}
	})
	return err
}

// Serve answers clients on l until ctx ends.
func Serve(ctx context.Context, l net.Listener, h Handler, log *slog.Logger) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("control socket accept failed")
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go serveConn(ctx, c, h)
	}
}

func serveConn(ctx context.Context, c net.Conn, h Handler) {
	defer func() { _ = c.Close() }()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 1024), maxLine)
	enc := json.NewEncoder(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		if !sc.Scan() {
			return
		}
		var req Request
		var ans Answer
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			ans.Error = "invalid"
		} else {
			ans = handle(ctx, h, req)
		}
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := enc.Encode(ans); err != nil {
			return
		}
	}
}

func handle(ctx context.Context, h Handler, req Request) Answer {
	var err error
	switch req.Op {
	case OpStatus:
	case OpPair:
		if err := h.StartPair(ctx, req.Hub); err != nil {
			return Answer{Error: ErrorCode(err)}
		}
		return Answer{}
	case OpPairCancel:
		h.CancelPair()
		return Answer{}
	case OpTarget:
		err = h.BindTarget(req.Target, req.Label)
	case OpUnpair:
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = h.Unpair(cctx)
		cancel()
	case OpForget:
		err = h.Forget()
	default:
		return Answer{Error: "unknown_op"}
	}
	if err != nil {
		return Answer{Error: ErrorCode(err)}
	}
	s := h.Status()
	return Answer{Status: &s}
}

// ErrorCode is the socket's code for an error of the daemon.
func ErrorCode(err error) string {
	for _, e := range []error{daemon.ErrAlreadyPaired, daemon.ErrInvalid, daemon.ErrNotPaired, daemon.ErrStore,
		daemon.ErrUnreachable, daemon.ErrRateLimited} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return apiCode(err)
}

// Call sends one request to the socket at path and reads the answer.
func Call(ctx context.Context, path string, req Request) (Answer, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return Answer{}, err
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Answer{}, err
	}
	var ans Answer
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&ans); err != nil {
		return Answer{}, err
	}
	return ans, nil
}

// apiCode is the code of a receiver API error: name_taken, denied, rate_limited, unreachable, ...
func apiCode(err error) string {
	code := api.Code(err)
	if code == "internal" && errors.Is(err, context.DeadlineExceeded) {
		return "unreachable"
	}
	return code
}
