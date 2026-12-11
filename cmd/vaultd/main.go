// Command vaultd is the vault receiver daemon (docs/PROTOCOL.md §9): it pairs with the vault module of a Family Hub,
// waits for logins the person approves on the phone, opens each envelope with a key that lives for one login, and
// fills the login form in the agent's own browser tab.
//
//	vaultd pair --hub https://hub.example.com --name mac [--device "ABCD EFGH IJKL MNOP"] [CODE]
//	vaultd run [--backend paseo] [--paseo http://127.0.0.1:6767]
//	vaultd status
//	vaultd trust-device [--replace] "ABCD EFGH IJKL MNOP" | vaultd forget-device "ABCD EFGH IJKL MNOP"
//	vaultd unpair | vaultd forget
package main

import (
	"bufio"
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
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `vaultd: the vault receiver daemon

Usage:
  vaultd pair --hub URL --name NAME [--mode keychain] [--device FINGERPRINT]... [CODE]
                       pair with the vault of a hub; without CODE it is read from the terminal; --device names
                       the phone (its fingerprint in the app) that approves logins, so no other device is pinned
  vaultd run [--mode keychain|memory] [--state DIR] [--backend paseo|browser] [--paseo URL]
                       the daemon (memory mode: the first start reads VAULTD_HUB, VAULTD_NAME, VAULTD_PAIR_CODE)
  vaultd status        the running daemon's state
  vaultd trust-device [--replace] FINGERPRINT
                       trust the phone whose envelope was refused (compare the fingerprint with the app first;
                       --replace forgets every other pinned device), or confirm a device pinned on first use
  vaultd forget-device FINGERPRINT
                       forget a pinned device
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
	hub, name                          string
	backends                           string
	paseoURL                           string
	devices                            stringList
	replace                            bool
}

func (o *opts) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "dir", "", "the directory of the config and the control socket")
	fs.StringVar(&o.socket, "socket", "", "the control socket")
	fs.StringVar(&o.mode, "mode", wire.ModeKeychain, "keychain or memory")
	fs.StringVar(&o.state, "state", "", "memory mode: the directory of the state and the re-pair ticket")
	fs.StringVar(&o.logLevel, "log-level", "info", "info or debug")
	fs.StringVar(&o.hub, "hub", "", "the hub's address, e.g. https://hub.example.com")
	fs.StringVar(&o.name, "name", "", "this receiver's name, e.g. mac")
	fs.StringVar(&o.backends, "backend", "paseo", "fill backends, comma-separated: paseo, browser")
	fs.StringVar(&o.paseoURL, "paseo", paseo.DefaultBase, "the Paseo daemon's address (loopback only)")
	fs.Var(&o.devices, "device", "pair: the fingerprint of a phone that will approve logins (repeatable; from the app)")
	fs.BoolVar(&o.replace, "replace", false, "trust-device: the device replaces every pinned one")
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
	return nil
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
		err = cmdRun(ctx, &o, log)
	case "pair":
		err = cmdPair(ctx, &o, positional, stdin, stdout, log)
	case "status":
		err = cmdStatus(ctx, &o, stdout)
	case "trust-device":
		err = cmdSocket(ctx, &o, control.Request{Op: control.OpTrustDevice, Fingerprint: strings.Join(positional, " "),
			Replace: o.replace},
			stdout)
	case "forget-device":
		err = cmdSocket(ctx, &o, control.Request{Op: control.OpForgetDevice, Fingerprint: strings.Join(positional, " ")},
			stdout)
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

func cmdRun(ctx context.Context, o *opts, log *slog.Logger) error {
	d, err := newDaemon(o, log)
	if err != nil {
		return err
	}
	l, err := control.Listen(o.socket)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(o.socket) }()
	go control.Serve(ctx, l, d, log)
	if o.mode == wire.ModeMemory {
		code := os.Getenv("VAULTD_PAIR_CODE")
		_ = os.Unsetenv("VAULTD_PAIR_CODE")
		if _, _, err := store.NewMemory(o.state).Previous(); errors.Is(err, store.ErrNotPaired) && code != "" {
			if err := d.Pair(ctx, os.Getenv("VAULTD_HUB"), os.Getenv("VAULTD_NAME"), code); err != nil {
				log.Error("first pairing failed", "error", control.ErrorCode(err))
			}
		}
	}
	log.Info("vaultd running", "version", version, "mode", o.mode)
	return d.Run(ctx)
}

func cmdPair(ctx context.Context, o *opts, args []string, stdin io.Reader, stdout io.Writer, log *slog.Logger) error {
	if o.hub == "" || o.name == "" {
		return errors.New("pair needs --hub and --name")
	}
	if len(args) > 1 {
		return errors.New("pair takes at most one code")
	}
	code := ""
	if len(args) == 1 {
		code = args[0]
	} else {
		_, _ = fmt.Fprint(stdout, "Pairing code (from the Vault screen): ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("no code")
		}
		code = strings.TrimSpace(line)
	}
	var st daemon.Status
	if ans, err := callSocket(ctx, o.socket, control.Request{Op: control.OpPair, Hub: o.hub, Name: o.name,
		Devices: o.devices,
		Code:    code}); err == nil {
		if ans.Error != "" {
			return pairError(ans.Error)
		}
		st = *ans.Status
	} else {
		if o.mode == wire.ModeMemory {
			return errors.New("memory mode pairs inside vaultd run (VAULTD_PAIR_CODE)")
		}
		d, err := newDaemon(o, log)
		if err != nil {
			return err
		}
		if err := d.PairExpecting(ctx, o.hub, o.name, code, o.devices); err != nil {
			return pairError(control.ErrorCode(err))
		}
		st = d.Status()
	}
	_, _ = fmt.Fprintf(stdout, "Paired as %q. Key fingerprint %s.\n", st.Name, st.Fingerprint)
	_, _ = fmt.Fprintln(stdout, "Your phone asks to trust this receiver at its first login: approve only if it shows this fingerprint.")
	return nil
}

func pairError(code string) error {
	switch code {
	case "name_taken":
		return errors.New("that name is taken: revoke the old receiver on the Vault screen or choose another name")
	case "denied":
		return errors.New("the code was refused: create a new one on the Vault screen")
	case "rate_limited":
		return errors.New("pairing is paused after many wrong codes: try again in 15 minutes")
	case "unreachable":
		return errors.New("the hub did not answer")
	case "already_paired":
		return errors.New("already paired: run vaultd unpair first")
	case "invalid":
		return errors.New("the hub address, the name or the code is not valid")
	case "fingerprint_mismatch":
		return errors.New("vault answered with another key's fingerprint: not paired")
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
		return errors.New("vaultd is not running (start it with launchctl, see deploy/launchd)")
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
	if s.Name != "" {
		_, _ = fmt.Fprintf(w, "name:        %s\nhub:         %s\nfingerprint: %s\nonline:      %t\n", s.Name, s.Hub,
			s.Fingerprint, s.Online)
	}
	for _, d := range s.DeviceFingerprints {
		_, _ = fmt.Fprintf(w, "device:      %s\n", d)
	}
	if s.RefusedDevice != "" {
		_, _ = fmt.Fprintf(w, "refused:     %s (compare it with the iPhone app, then vaultd trust-device)\n", s.RefusedDevice)
		if s.PinsSuspect {
			_, _ = fmt.Fprintln(w, "             another device is pinned: if your phone did not change, that pin may be forged;"+
				" trust-device --replace keeps only this one")
		}
	}
	for _, u := range s.UnconfirmedDevices {
		_, _ = fmt.Fprintf(w, "unconfirmed: %s (pinned on first use: compare it with the app, then vaultd trust-device)\n", u)
	}
	for _, x := range s.ExpectedDevices {
		_, _ = fmt.Fprintf(w, "expected:    %s\n", x)
	}
	if s.LastError != "" {
		_, _ = fmt.Fprintf(w, "last error:  %s\n", s.LastError)
	}
	for _, f := range s.Recent {
		_, _ = fmt.Fprintf(w, "fill:        %s %s %s\n", time.Unix(f.At, 0).Format(time.DateTime), f.Req, f.Outcome)
	}
	_, _ = fmt.Fprintf(w, "version:     %s\n", s.Version)
	return nil
}

func cmdSocket(ctx context.Context, o *opts, req control.Request, stdout io.Writer) error {
	ans, err := callSocket(ctx, o.socket, req)
	if err != nil {
		return errors.New("vaultd is not running")
	}
	return printStatus(stdout, ans)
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

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}
