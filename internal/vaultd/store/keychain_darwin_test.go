//go:build darwin && cgo

package store_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/devXpro/vault/internal/vaultd/store"
)

// TestKeychainItems creates, reads, updates and deletes one item in the login keychain of the user running the test,
// under the service "vaultd-test", and checks that an item planted before with an "any application" access list is
// refused and then replaced (SR2 M3). It touches a real keychain, so it runs only with VAULTD_KEYCHAIN_TEST=1; macOS
// may ask to allow the test binary on the screen.
func TestKeychainItems(t *testing.T) {
	if os.Getenv("VAULTD_KEYCHAIN_TEST") != "1" {
		t.Skip("set VAULTD_KEYCHAIN_TEST=1 to use the real login keychain")
	}
	items, err := store.NewKeychainItems()
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	account := "test-" + hex.EncodeToString(b)
	const service = "vaultd-test"
	t.Cleanup(func() { _ = items.Delete(service, account) })
	if _, err := items.Get(service, account); !errors.Is(err, store.ErrNoItem) {
		t.Fatalf("missing item: %v", err)
	}
	if err := items.Update(service, account, []byte("zero")); !errors.Is(err, store.ErrNoItem) {
		t.Fatalf("update of a missing item: %v", err)
	}

	// An item another process planted, readable by any application without a prompt.
	plant := exec.Command("/usr/bin/security", "add-generic-password", "-A", "-s", service, "-a", account, "-w", "planted") //nolint:gosec // G204: fixed test arguments
	if out, err := plant.CombinedOutput(); err != nil {
		t.Fatalf("plant: %v %s", err, out)
	}
	if err := items.Check(service, account); !errors.Is(err, store.ErrForeignItem) {
		t.Fatalf("a planted item passed the check: %v", err)
	}
	if err := items.Update(service, account, []byte("one")); !errors.Is(err, store.ErrForeignItem) {
		t.Fatalf("wrote into a planted item: %v", err)
	}
	if err := items.Create(service, account, []byte("one")); err != nil {
		t.Fatalf("create over a planted item: %v", err)
	}
	if err := items.Check(service, account); err != nil {
		t.Fatalf("vaultd's own item: %v", err)
	}
	if err := items.Update(service, account, []byte("two")); err != nil {
		t.Fatal(err)
	}
	got, err := items.Get(service, account)
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q %v", got, err)
	}
	if err := items.Delete(service, account); err != nil {
		t.Fatal(err)
	}
	if _, err := items.Get(service, account); !errors.Is(err, store.ErrNoItem) {
		t.Fatalf("after delete: %v", err)
	}
}
