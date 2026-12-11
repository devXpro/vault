//go:build darwin && cgo

package store_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/devXpro/vault/internal/vaultd/store"
)

// TestKeychainItems writes, reads, replaces and deletes one item in the login keychain of the user running the test,
// under the service "vaultd-test". It touches a real keychain, so it runs only with VAULTD_KEYCHAIN_TEST=1; macOS may
// ask to allow the test binary on the screen.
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
	if err := items.Set(service, account, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := items.Set(service, account, []byte("two")); err != nil {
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
