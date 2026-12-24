// Command vault is the Family Hub module "vault": logins for assistants, approved on the person's iPhone, filled by a
// receiver (vaultd) the person paired. It reads the environment the hub's deployer gives every module
// (family-hub docs/CONTRACT.md, "Runtime").
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault"
	"github.com/devXpro/vault/internal/core"
	"github.com/devXpro/vault/internal/crypt"
	"github.com/devXpro/vault/internal/server"
	"github.com/devXpro/vault/internal/store"
)

// version is the module's version: set at build time (-ldflags "-X main.version=…"), else version: of the embedded
// hub-module.yaml, the one place a release changes.
var version string

// moduleVersion is version, or the manifest's.
func moduleVersion() string {
	if version != "" {
		return version
	}
	if m, err := contract.Parse(vault.Manifest); err == nil && m.Version != "" {
		return m.Version
	}
	return "unknown"
}

const listenAddr = ":8080" // http.port in hub-module.yaml

func main() {
	version = moduleVersion()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("vault stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	kek, err := crypt.LoadKEK(os.Getenv(contract.EnvKEKFile))
	if err != nil {
		return err
	}
	dbURL, err := readSecretFile(os.Getenv(contract.EnvDBURLFile))
	if err != nil {
		return errors.New("the database URL file cannot be read")
	}
	openCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	st, err := store.OpenMongo(openCtx, dbURL, databaseName(dbURL))
	if err != nil {
		return err
	}
	defer func() { _ = st.Close(context.Background()) }()
	svc, err := core.New(core.Config{Store: st, KEK: kek, Hub: os.Getenv(contract.EnvIssuer), Log: log})
	if err != nil {
		return err
	}
	v, err := contract.NewVerifierFromEnv()
	if err != nil {
		return err
	}
	go svc.Run(ctx)
	h := server.New(server.Config{Service: svc, Verifier: v, Log: log, Version: version})
	srv := &http.Server{Addr: listenAddr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("vault listening", "addr", listenAddr, "version", version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShutdown()
	return srv.Shutdown(shutdown)
}

func readSecretFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("no path")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the deployer's secret files
	return strings.TrimSpace(string(raw)), err
}

// databaseName is the database the URL names, else store.DefaultDatabase.
func databaseName(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		if name := strings.Trim(u.Path, "/"); name != "" {
			return name
		}
	}
	return store.DefaultDatabase
}
