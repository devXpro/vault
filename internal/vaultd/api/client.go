// Package api is vaultd's client of vault's receiver API on the hub's public sub-path (docs/PROTOCOL.md §8): every
// call is a POST of a signed body to https://<hub>/api/vault/public/v1/<op>.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/devXpro/vault/internal/wire"
)

// maxAnswer is the most of an answer vaultd reads: 20 events with envelopes of 6 KiB fit.
const maxAnswer = 256 << 10

// Error is a refusal by vault (or the hub in front of it). Its text is the code only: no body, no value.
type Error struct {
	Status     int
	Code       string // wire.ErrDenied, wire.ErrRevoked, ... or "http_<status>"
	RetryAfter time.Duration
}

func (e *Error) Error() string { return "vault answered " + e.Code }

// ErrUnreachable wraps every transport failure: no answer, a cut connection, an answer that is not JSON.
var ErrUnreachable = errors.New("vault unreachable")

// Code is the error code of err: the refusal's code, "unreachable", or "internal".
func Code(err error) string {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &e):
		return e.Code
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	default:
		return "internal"
	}
}

// IsCode reports whether err is a refusal with code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// RetryAfter is the delay a refusal asked for, 0 when none.
func RetryAfter(err error) time.Duration {
	var e *Error
	if errors.As(err, &e) {
		return e.RetryAfter
	}
	return 0
}

// NormalizeHub checks the hub address typed at pairing and returns it as a URL to call: https (http only for a
// loopback host, for tests), no user info, path, query or fragment, no trailing slash. It only reaches the hub. What
// statements and envelopes are bound to is the issuer the pair answer names (ValidIssuer).
func NormalizeHub(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
		strings.Trim(u.Path, "/") != "" {
		return "", errors.New("not a hub address: use https://hub.example.com")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	switch scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return "", errors.New("a hub address must use https")
		}
	default:
		return "", errors.New("a hub address must use https")
	}
	return scheme + "://" + host, nil
}

// ValidIssuer checks the hub URL a pair answer names ($HUB_ISSUER): it is bound into statements and envelopes as
// given, so unlike NormalizeHub it is not rewritten, only refused when it is not a plain https URL (http only for a
// loopback host) without user info, query, fragment, trailing slash or white space.
func ValidIssuer(s string) bool {
	if s == "" || len(s) > 200 || strings.ContainsFunc(s, unicode.IsSpace) || strings.HasSuffix(s, "/") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

// Client calls one hub's vault.
type Client struct {
	Hub  string // NormalizeHub's form
	HTTP *http.Client
	// Limit, when set, spaces the calls (shared by every client of one vaultd).
	Limit *Limiter
}

// New is a client for hub with a transport of its own (no proxy from the environment, no cookies).
func New(hub string) *Client {
	return &Client{Hub: hub, HTTP: &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 2,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Call signs payload for op with priv and POSTs it; out (may be nil) receives the JSON answer. The context's deadline
// bounds the call.
func (c *Client) Call(ctx context.Context, priv *ecdsa.PrivateKey, op string, payload, out any) error {
	if c.Limit != nil {
		if err := c.Limit.Wait(ctx); err != nil {
			return err
		}
	}
	body, err := wire.Sign(priv, op, payload)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Hub+"/api/vault/public/v1/"+op, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vaultd")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %s", ErrUnreachable, transportCode(err))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(data) > maxAnswer {
		return fmt.Errorf("%w: read", ErrUnreachable)
	}
	if resp.StatusCode != http.StatusOK {
		e := &Error{Status: resp.StatusCode, Code: "http_" + strconv.Itoa(resp.StatusCode)}
		var ea wire.ErrorAnswer
		if json.Unmarshal(data, &ea) == nil && ea.Error != "" && wire.DetailCode.MatchString(ea.Error) {
			e.Code = ea.Error
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			e.Code = wire.ErrRateLimited
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 3600 {
			e.RetryAfter = time.Duration(s) * time.Second
		}
		if e.Code == wire.ErrRateLimited && c.Limit != nil {
			c.Limit.Pause(e.RetryAfter)
		}
		return e
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: answer is not JSON", ErrUnreachable)
	}
	return nil
}

// transportCode names a transport failure without its text (which may hold a URL).
func transportCode(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return "timeout"
	}
	return "network"
}
