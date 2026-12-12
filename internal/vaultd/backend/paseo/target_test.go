package paseo

import "testing"

// normalizeTarget follows Paseo's normalizeTarget (local-credential.js) for TCP addresses and never matches a socket.
func TestNormalizeTarget(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:6767":         "localhost:6767",
		"tcp://127.0.0.1:6767":   "localhost:6767",
		"localhost:6767":         "localhost:6767",
		"LocalHost:6767":         "localhost:6767",
		"[::1]:6767":             "localhost:6767",
		"tcp://[::1]:6767":       "localhost:6767",
		"6767":                   "localhost:6767",
		"0.0.0.0:6767":           "0.0.0.0:6767",
		"192.0.2.7:6767":         "192.0.2.7:6767",
		"[2001:db8::1]:6767":     "[2001:db8::1]:6767",
		"unix:///tmp/paseo.sock": "",
		"pipe://paseo":           "",
		"/tmp/paseo.sock":        "",
		`\\.\pipe\paseo`:         "",
		"127.0.0.1":              "",
		"127.0.0.1:":             "",
		":6767":                  "",
		"127.0.0.1:0":            "",
		"127.0.0.1:65536":        "",
		"127.0.0.1:06767":        "",
		"127.0.0.1:+6767":        "",
		"tcp://127.0.0.1:6767/x": "",
		"":                       "",
	} {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
	// White space around the address, as Paseo trims it.
	if got := normalizeTarget(" 127.0.0.1:6767\n"); got != "localhost:6767" {
		t.Errorf("with white space: %q", got)
	}
}
