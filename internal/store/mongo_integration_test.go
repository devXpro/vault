//go:build integration

package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/store/storetest"
	"github.com/devXpro/vault/internal/testmongo"
)

func TestMain(m *testing.M) { os.Exit(testmongo.Main(m)) }

func TestMongo(t *testing.T) {
	ctx := context.Background()
	m, err := store.OpenMongo(ctx, testmongo.URL(), "vault_store_test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.Drop(context.Background())
		_ = m.Close(context.Background())
	})
	_ = m.Drop(ctx)
	if _, err := store.OpenMongo(ctx, testmongo.URL(), "vault_store_test"); err != nil {
		t.Fatal("opening twice (the indexes exist) failed")
	}
	storetest.Run(t, m)
}
