package paseo_test

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/devXpro/vault/internal/vaultd/backend/paseo"
	"github.com/devXpro/vault/internal/vaultd/backend/paseo/paseotest"
)

// OwnerSocket finds Paseo's owner socket as Paseo 0.22 does (resolveUnixOwnerSocketPath): owner-<16 hex digits of
// the SHA-256 of the home>.sock in $XDG_RUNTIME_DIR/paseo when that is absolute, else in <tmp>/paseo-<uid>; a path over
// 103 bytes moves to /tmp/paseo-<uid>.
func TestOwnerSocketPath(t *testing.T) {
	const file = "owner-c95631e88739ebfc.sock" // sha256("/Users/alice/.paseo")
	long := "/var/folders/" + strings.Repeat("x", 80) + "/T"
	cases := []struct {
		name, home, xdg, tmp, want string
	}{
		{"tmp", "/Users/alice/.paseo", "", "/var/folders/ab/cd/T/", "/var/folders/ab/cd/T/paseo-501/" + file},
		{"a home with a trailing slash", "/Users/alice/.paseo/", "", "/var/folders/ab/cd/T", "/var/folders/ab/cd/T/paseo-501/" + file},
		{"XDG_RUNTIME_DIR", "/Users/alice/.paseo", " /run/user/501 ", "/tmp", "/run/user/501/paseo/" + file},
		{"a relative XDG_RUNTIME_DIR is ignored", "/Users/alice/.paseo", "run", "/tmp", "/tmp/paseo-501/" + file},
		{"too long for a socket", "/Users/alice/.paseo", "", long, "/tmp/paseo-501/" + file},
		{"Linux home", "/home/alice/.paseo", "", "/tmp", "/tmp/paseo-501/owner-fc8135f1d5905d00.sock"},
		{"a relative home", "alice/.paseo", "", "/tmp", ""},
		{"no home", "", "", "/tmp", ""},
	}
	for _, c := range cases {
		if got := paseo.OwnerSocketFor(c.home, 501, c.xdg, c.tmp); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A path of exactly 103 bytes stays where it is; one of 104 moves to /tmp/paseo-<uid>, and a relative temporary
// directory gives no path at all (Paseo would bind it under its own working directory).
func TestOwnerSocketPathLimits(t *testing.T) {
	const file = "owner-c95631e88739ebfc.sock"
	at := func(n int) string { return "/" + strings.Repeat("a", n-1) } // a temporary directory of n bytes
	if got := paseo.OwnerSocketFor("/Users/alice/.paseo", 501, "", at(65)); len(got) != 103 || !strings.HasSuffix(got, "/paseo-501/"+file) || strings.HasPrefix(got, "/tmp/") {
		t.Fatalf("103 bytes: %q", got)
	}
	if got := paseo.OwnerSocketFor("/Users/alice/.paseo", 501, "", at(66)); got != "/tmp/paseo-501/"+file {
		t.Fatalf("104 bytes: %q", got)
	}
	if got := paseo.OwnerSocketFor("/Users/alice/.paseo", 501, "", "rel/tmp"); got != "" {
		t.Fatalf("a relative temporary directory: %q", got)
	}
}

// The temporary directory is Node's: $TMPDIR, then $TMP, then $TEMP, then /tmp; an empty variable counts as unset.
func TestNodeTmpDirOrder(t *testing.T) {
	for _, c := range []struct{ tmpdir, tmp, temp, want string }{
		{"/a", "/b", "/c", "/a"},
		{"", "/b", "/c", "/b"},
		{"", "", "/c", "/c"},
		{"", "", "", "/tmp"},
	} {
		t.Setenv("TMPDIR", c.tmpdir)
		t.Setenv("TMP", c.tmp)
		t.Setenv("TEMP", c.temp)
		if got := paseo.NodeTmpDir(); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// A socket and directory that belong to another user fail the check, even with Paseo's modes (0600 in 0700).
func TestOwnerSocketOfAnotherUser(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	if err := paseo.CheckOwnerSocketAs(f.Socket, os.Getuid()); err != nil {
		t.Fatalf("the user's own socket: %v", err)
	}
	if err := paseo.CheckOwnerSocketAs(f.Socket, os.Getuid()+1); err == nil {
		t.Fatal("another user's socket passed")
	}
}

// Every dial checks the socket again: a connection opened later (after Paseo closed an idle one, or restarted) goes
// only to a socket that passes.
func TestDialChecksTheSocket(t *testing.T) {
	f := paseotest.New(t.TempDir())
	defer f.Close()
	get := func(c *http.Client) error {
		resp, err := c.Get("http://127.0.0.1/x")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(paseo.SocketClient(f.Socket)); err != nil {
		t.Fatalf("a socket as Paseo makes it: %v", err)
	}
	chmod(t, f.Socket, 0o666)
	if err := get(paseo.SocketClient(f.Socket)); !errors.Is(err, paseo.ErrSocketCheck) {
		t.Fatalf("a socket open to others was dialed: %v", err)
	}
}
