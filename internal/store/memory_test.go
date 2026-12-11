package store_test

import (
	"testing"

	"github.com/devXpro/vault/internal/store"
	"github.com/devXpro/vault/internal/store/storetest"
)

func TestMemory(t *testing.T) { storetest.Run(t, store.NewMemory()) }
