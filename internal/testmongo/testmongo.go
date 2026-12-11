// Package testmongo starts one throwaway mongo:8.0 container for a package's integration tests (build tag
// integration) and removes it at the end. VAULT_TEST_MONGO, when set, names a running server instead.
package testmongo

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

var url string

// URL is the server the tests use.
func URL() string { return url }

// Main runs m with a server and returns the exit code.
func Main(m *testing.M) int {
	if u := os.Getenv("VAULT_TEST_MONGO"); u != "" {
		url = u
		return m.Run()
	}
	name := "vault-test-mongo-" + strings.ToLower(rand.Text()[:8])
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::27017", "mongo:8.0").CombinedOutput() //nolint:gosec // test helper, the name is made here
	if err != nil {
		fmt.Fprintf(os.Stderr, "testmongo: docker run: %v: %s\n", err, out)
		return 1
	}
	defer func() { _ = exec.Command("docker", "rm", "-f", name).Run() }()   //nolint:gosec // test helper
	port, err := exec.Command("docker", "port", name, "27017/tcp").Output() //nolint:gosec // test helper
	if err != nil {
		fmt.Fprintf(os.Stderr, "testmongo: docker port: %v\n", err)
		return 1
	}
	addr := strings.TrimSpace(strings.Split(string(port), "\n")[0])
	url = "mongodb://" + addr + "/?directConnection=true"
	return m.Run()
}
