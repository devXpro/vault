// Command vaultd is the vault receiver daemon (docs/PROTOCOL.md §9): it pairs with the vault module of a Family Hub,
// waits for logins the person approves on the phone, opens each envelope with a key that lives for one login, and
// fills the login form in the agent's own browser tab.
//
//	vaultd pair --hub https://hub.example.com
//	vaultd run [--parent-watch] [--backend paseo] [--paseo http://127.0.0.1:6767] [--paseo-home DIR]
//	vaultd status
//	vaultd unpair | vaultd forget
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/backend/browsermodule"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/control"
	"github.com/devXpro/vault/internal/vaultd/daemon"
	"github.com/devXpro/vault/internal/vaultd/qrcode"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `vaultd: the vault receiver daemon

Usage:
  vaultd pair --hub URL
                       pair with the vault of a hub: shows a code and its QR code to scan in the Family Hub app
                       (Vault, Pair), then waits for your iPhone
  vaultd run [--parent-watch] [--mode keychain|memory] [--state DIR] [--backend paseo|browser] [--paseo URL]
             [--paseo-home DIR]
                       the daemon; --parent-watch: exit when stdin closes (run by the Paseo plugin); --paseo-home:
                       Paseo's home, where it keeps its local credential (default $PASEO_HOME, else ~/.paseo);
                       memory mode: the first start pairs with VAULTD_HUB and logs the code
  vaultd status        the running daemon's state
  vaultd unpair        tell vault and forget the pairing
  vaultd forget        forget the pairing here only
  vaultd version

Common flags: --dir DIR (default ~/Library/Application Support/vaultd), --socket PATH (default DIR/control.sock),
--log-level info|debug.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// opts are the flags every command shares.
type opts struct {
	dir, socket, mode, state, logLevel string
	hub                                string
	backends                           string
	paseoURL                           string
	paseoHome                          string
	parentWatch                        bool
}

func (o *opts) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "dir", "", "the directory of the config and the control socket")
	fs.StringVar(&o.socket, "socket", "", "the control socket")
	fs.StringVar(&o.mode, "mode", wire.ModeKeychain, "keychain or memory")
	fs.StringVar(&o.state, "state", "", "memory mode: the directory of the state and the re-pair ticket")
	fs.StringVar(&o.logLevel, "log-level", "info", "info or debug")
	fs.StringVar(&o.hub, "hub", "", "the hub's address, e.g. https://hub.example.com")
	fs.StringVar(&o.backends, "backend", "paseo", "fill backends, comma-separated: paseo, browser")
	fs.StringVar(&o.paseoURL, "paseo", paseo.DefaultBase, "the Paseo daemon's address (loopback only)")
	fs.StringVar(&o.paseoHome, "paseo-home", "",
		"Paseo's home directory, an absolute path (default $PASEO_HOME when absolute, else ~/.paseo)")
	fs.BoolVar(&o.parentWatch, "parent-watch", false, "run: exit when stdin reaches its end (the parent is gone)")
}

func (o *opts) resolve() error {
	if o.dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		o.dir = filepath.Join(base, "vaultd")
	}
	if o.socket == "" {
		o.socket = filepath.Join(o.dir, "control.sock")
	}
	if o.state == "" {
		o.state = filepath.Join(o.dir, "state")
	}
	if o.mode != wire.ModeKeychain && o.mode != wire.ModeMemory {
		return errors.New("--mode is keychain or memory")
	}
	switch {
	case o.paseoHome == "":
		o.paseoHome = defaultPaseoHome()
	case !filepath.IsAbs(o.paseoHome):
		return errors.New("--paseo-home must be an absolute path")
	default:
		o.paseoHome = filepath.Clean(o.paseoHome)
	}
	return nil
}

// defaultPaseoHome is Paseo's home when --paseo-home is not given: $PASEO_HOME when it is an absolute path, else
// $HOME/.paseo ("" when there is no home: no local credential is read).
func defaultPaseoHome() string {
	if h := os.Getenv("PASEO_HOME"); filepath.IsAbs(h) {
		return filepath.Clean(h)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".paseo")
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("vaultd "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o opts
	o.register(fs)
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	}
	if cmd == "version" {
		_, _ = fmt.Fprintln(stdout, "vaultd", version)
		return 0
	}
	// Flags may come before or after the positional arguments ("vaultd pair CODE --name mac").
	var positional []string
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if err := o.resolve(); err != nil {
		_, _ = fmt.Fprintln(stderr, "vaultd:", err)
		return 2
	}
	log := newLogger(stderr, o.logLevel)
	var err error
	switch cmd {
	case "run":
		err = cmdRun(ctx, &o, stdin, log)
	case "pair":
		if len(positional) > 0 {
			err = errors.New("pair takes no code: it shows one (pairing v2); scan it with the Family Hub app")
			break
		}
		err = cmdPair(ctx, &o, stdout, log)
	case "status":
		err = cmdStatus(ctx, &o, stdout)
	case "unpair":
		err = cmdUnpair(ctx, &o, control.OpUnpair, stdout, log)
	case "forget":
		err = cmdUnpair(ctx, &o, control.OpForget, stdout, log)
	default:
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "vaultd:", err)
		return 1
	}
	return 0
}

func newLogger(w io.Writer, level string) *slog.Logger {
	l := slog.LevelInfo
	if level == "debug" {
		l = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

// newStore is the store of the mode.
func newStore(o *opts) (store.Store, error) {
	if o.mode == wire.ModeMemory {
		return store.NewMemory(o.state), nil
	}
	items, err := store.NewKeychainItems()
	if err != nil {
		return nil, err
	}
	return &store.Keychain{Dir: o.dir, Items: items}, nil
}

func newBackends(o *opts, log *slog.Logger) ([]backend.Backend, error) {
	var out []backend.Backend
	for name := range strings.SplitSeq(o.backends, ",") {
		switch strings.TrimSpace(name) {
		case "paseo":
			b, err := paseo.New(o.paseoURL, log)
			if err != nil {
				return nil, err
			}
			b.Home = o.paseoHome
			out = append(out, b)
		case "browser":
			out = append(out, browsermodule.Stub{})
		default:
			return nil, fmt.Errorf("unknown backend %q", name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no backend")
	}
	return out, nil
}

func newDaemon(o *opts, log *slog.Logger) (*daemon.Daemon, error) {
	st, err := newStore(o)
	if err != nil {
		return nil, err
	}
	bs, err := newBackends(o, log)
	if err != nil {
		return nil, err
	}
	return daemon.New(daemon.Config{Store: st, Backends: bs, Log: log, Version: version}),
		nil
}

func cmdRun(ctx context.Context, o *opts, stdin io.Reader, log *slog.Logger) error {
	if o.parentWatch {
		// Child mode: the Paseo plugin holds our stdin; its end means the plugin (or Paseo) is gone.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			_, _ = io.Copy(io.Discard, stdin)
			log.Info("stdin closed: the parent is gone, stopping")
			cancel()
		}()
	}
	d, err := newDaemon(o, log)
	if err != nil {
		return err
	}
	l, err := control.Listen(o.socket)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }() // removes the socket file unless a successor's replaced it (SR3 L5)
	go control.Serve(ctx, l, d, log)
	if o.mode == wire.ModeMemory {
		hub := os.Getenv("VAULTD_HUB")
		if _, _, err := store.NewMemory(o.state).Previous(); errors.Is(err, store.ErrNotPaired) && hub != "" {
			if err := d.StartPair(ctx, hub); err != nil {
				log.Error("first pairing failed", "error", control.ErrorCode(err))
			}
		}
	}
	log.Info("vaultd running", "version", version, "mode", o.mode)
	return d.Run(ctx)
}

// cmdPair starts a pairing (through the running daemon, or here when none runs), shows the code and its QR code, and
// waits until the phone approves, denies, or the code lapses. Ctrl-C cancels it.
func cmdPair(ctx context.Context, o *opts, stdout io.Writer, log *slog.Logger) error {
	if o.hub == "" {
		return errors.New("pair needs --hub")
	}
	var status func(context.Context) (daemon.Status, error)
	var cancelPair func()
	if ans, err := callSocket(ctx, o.socket, control.Request{Op: control.OpPair, Hub: o.hub}); err == nil {
		if ans.Error != "" {
			return pairError(ans.Error)
		}
		status = func(ctx context.Context) (daemon.Status, error) {
			a, err := callSocket(ctx, o.socket, control.Request{Op: control.OpStatus})
			if err != nil || a.Status == nil {
				return daemon.Status{}, errors.New("vaultd stopped")
			}
			return *a.Status, nil
		}
		cancelPair = func() {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = control.Call(cctx, o.socket, control.Request{Op: control.OpPairCancel})
		}
	} else {
		if o.mode == wire.ModeMemory {
			return errors.New("memory mode pairs inside vaultd run (VAULTD_HUB)")
		}
		d, err := newDaemon(o, log)
		if err != nil {
			return err
		}
		if err := d.StartPair(ctx, o.hub); err != nil {
			return pairError(control.ErrorCode(err))
		}
		status = func(context.Context) (daemon.Status, error) { return d.Status(), nil }
		cancelPair = d.CancelPair
	}
	return watchPair(ctx, status, cancelPair, stdout)
}

// watchPair prints the code once, the confirm phase once, and the end of the pairing.
func watchPair(ctx context.Context, status func(context.Context) (daemon.Status, error), cancelPair func(),
	stdout io.Writer) error {
	shown, confirming := false, false
	for {
		st, err := status(ctx)
		if err != nil {
			return err
		}
		switch {
		case st.State == daemon.StatePaired:
			_, _ = fmt.Fprintf(stdout, "Paired as %q with %s.\n", st.Name, st.Hub)
			return nil
		case st.State == daemon.StatePairing && st.Pairing != nil:
			if !shown {
				shown = true
				qr, err := qrcode.Text(wire.NormCode(st.Pairing.Code))
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintf(stdout, "In the Family Hub app open Vault, Pair, and scan this code:\n\n%s\n"+
					"or type %s. It is valid until %s.\n", qr, st.Pairing.Code,
					time.Unix(st.Pairing.ExpiresAt, 0).Format(time.TimeOnly))
			}
			if st.Pairing.Phase == daemon.PhaseConfirm && !confirming {
				confirming = true
				_, _ = fmt.Fprintf(stdout, "Confirm on your iPhone: pair %q.\n", st.Name)
			}
		case st.State != daemon.StatePairing:
			return pairError(st.LastError)
		}
		t := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			cancelPair()
			return errors.New("pairing cancelled")
		case <-t.C:
		}
	}
}

func pairError(code string) error {
	switch code {
	case "pair_denied":
		return errors.New("the pairing was denied on the phone")
	case "pair_expired", "":
		return errors.New("the code lapsed: run vaultd pair again")
	case "pair_invalid":
		return errors.New("vault's answer was not valid: not paired")
	case "rate_limited":
		return errors.New("the hub asks to slow down: try again in a minute")
	case "unreachable":
		return errors.New("the hub did not answer (or its vault is older than v1.1)")
	case "already_paired":
		return errors.New("already paired: run vaultd unpair first")
	case "invalid":
		return errors.New("the hub address is not valid: use https://hub.example.com")
	case "store", "keychain_denied":
		return errors.New("the pairing could not be kept in the Keychain")
	default:
		return fmt.Errorf("pairing failed (%s)", code)
	}
}

func callSocket(ctx context.Context, path string, req control.Request) (control.Answer, error) {
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return control.Call(cctx, path, req)
}

func cmdStatus(ctx context.Context, o *opts, stdout io.Writer) error {
	ans, err := callSocket(ctx, o.socket, control.Request{Op: control.OpStatus})
	if err != nil {
		return errors.New("vaultd is not running")
	}
	return printStatus(stdout, ans)
}

func printStatus(w io.Writer, ans control.Answer) error {
	if ans.Error != "" {
		return fmt.Errorf("refused (%s)", ans.Error)
	}
	if ans.Status == nil {
		return errors.New("no status")
	}
	s := ans.Status
	_, _ = fmt.Fprintf(w, "state:       %s (%s)\n", s.State, s.Mode)
	if s.Hub != "" {
		_, _ = fmt.Fprintf(w, "hub:         %s\n", s.Hub)
	}
	if s.Name != "" {
		_, _ = fmt.Fprintf(w, "name:        %s\nfingerprint: %s\nonline:      %t\n", s.Name, s.Fingerprint, s.Online)
	}
	if s.DeviceFingerprint != "" {
		_, _ = fmt.Fprintf(w, "phone:       %s\n", s.DeviceFingerprint)
	}
	if p := s.Pairing; p != nil {
		_, _ = fmt.Fprintf(w, "pairing:     %s (%s), until %s\n", p.Code, p.Phase,
			time.Unix(p.ExpiresAt, 0).Format(time.TimeOnly))
	}
	if s.LastError != "" {
		_, _ = fmt.Fprintf(w, "last error:  %s\n", s.LastError)
	}
	for _, f := range s.Recent {
		_, _ = fmt.Fprintf(w, "fill:        %s %s %s %s\n", time.Unix(f.At, 0).Format(time.DateTime), f.Req, f.Alias,
			f.Outcome)
	}
	_, _ = fmt.Fprintf(w, "version:     %s\n", s.Version)
	return nil
}

func cmdUnpair(ctx context.Context, o *opts, op string, stdout io.Writer, log *slog.Logger) error {
	if ans, err := callSocket(ctx, o.socket, control.Request{Op: op}); err == nil {
		return printStatus(stdout, ans)
	}
	d, err := newDaemon(o, log)
	if err != nil {
		return err
	}
	if op == control.OpForget {
		err = d.Forget()
	} else {
		err = d.Unpair(ctx)
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "Pairing forgotten.")
	return nil
}
