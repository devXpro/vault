package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/devXpro/family-hub/pkg/contract"
)

// The binary says the version of hub-module.yaml, the one place a release changes it (L1: v1.3.0 ran and its log
// banner said 1.0.0); a build that sets main.version says that one.
func TestTheVersionIsTheManifests(t *testing.T) {
	data, err := os.ReadFile("../../" + contract.ManifestFile)
	if err != nil {
		t.Fatal(err)
	}
	m, err := contract.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	got := moduleVersion()
	if got != m.Version || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(got) {
		t.Fatalf("the binary says %q, hub-module.yaml %q", got, m.Version)
	}

	old := version
	t.Cleanup(func() { version = old })
	version = "9.8.7"
	if got := moduleVersion(); got != "9.8.7" {
		t.Fatalf("with -X main.version=9.8.7 the binary says %q", got)
	}
}
