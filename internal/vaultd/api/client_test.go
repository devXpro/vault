package api_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/api"
	"github.com/devXpro/vault/internal/wire"
)

func TestNormalizeHub(t *testing.T) {
	ok := map[string]string{
		"https://hub.example.com":      "https://hub.example.com",
		"https://Hub.Example.com/":     "https://hub.example.com",
		"hub.example.com":              "https://hub.example.com",
		"https://hub.example.com:8443": "https://hub.example.com:8443",
		"http://127.0.0.1:8080":        "http://127.0.0.1:8080",
		"http://localhost:8080":        "http://localhost:8080",
	}
	for in, want := range ok {
		if got, err := api.NormalizeHub(in); err != nil || got != want {
			t.Errorf("NormalizeHub(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"http://hub.example.com", "https://hub.example.com/x", "https://u:p@hub.example.com",
		"https://hub.example.com?x=1", "ftp://hub.example.com", ""} {
		if _, err := api.NormalizeHub(in); err == nil {
			t.Errorf("NormalizeHub(%q) accepted", in)
		}
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		status int
		body   string
		retry  string
		code   string
		after  time.Duration
	}{
		{403, `{"error":"denied"}`, "", "denied", 0},
		{403, `{"error":"revoked"}`, "", "revoked", 0},
		{409, `{"error":"name_taken"}`, "", "name_taken", 0},
		{429, `{"error":"slow down"}`, "7", "rate_limited", 7 * time.Second},
		{502, `<html>bad gateway</html>`, "", "http_502", 0},
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/vault/public/v1/poll" || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if c.retry != "" {
				w.Header().Set("Retry-After", c.retry)
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		err := api.New(srv.URL).Call(context.Background(), k, wire.OpPoll, wire.Poll{}, nil)
		if api.Code(err) != c.code || api.RetryAfter(err) != c.after {
			t.Errorf("%d: got %q %v", c.status, api.Code(err), api.RetryAfter(err))
		}
		srv.Close()
	}
	// Nobody listening.
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if err := api.New(url).Call(context.Background(), k, wire.OpPoll, wire.Poll{}, nil); api.Code(err) != "unreachable" {
		t.Errorf("closed server: %v", err)
	}
}

func TestValidIssuer(t *testing.T) {
	for s, want := range map[string]bool{
		"https://hub.example.com":      true,
		"https://hub.example.com:8443": true,
		"http://localhost:8080":        true,
		"http://127.0.0.1:1":           true,
		"":                             false,
		"https://hub.example.com/":     false,
		"https://hub.example.com/x":    true,
		"http://hub.example.com":       false,
		"ftp://hub.example.com":        false,
		"hub.example.com":              false,
		"https://u@hub.example.com":    false,
		"https://hub.example.com?q":    false,
		"https://hub.example.com#f":    false,
		"https://hub .example.com":     false,
		"https://":                     false,
	} {
		if got := api.ValidIssuer(s); got != want {
			t.Errorf("ValidIssuer(%q) = %t, want %t", s, got, want)
		}
	}
}
