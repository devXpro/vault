// Package origin turns the site text of a record into the origins a login may be filled on, and matches a page's
// origin against them (docs/PROTOCOL.md §4.4). vault and vaultd must run the same function: this copy is vaultd's,
// and it pins the same vectors as the module's (testdata/vectors.json).
package origin

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// Limits of §4.4.
const (
	MaxParts   = 5
	MaxPartLen = 2048
)

// ErrInvalid is any site text that does not give 1..MaxParts origins.
var ErrInvalid = errors.New("origin: not a valid site")

// localHosts may use plain http (local and test sites).
var localHosts = []string{"localhost", "127.0.0.1", "[::1]"}

// Parse splits site on whitespace and commas and returns its origins, deduplicated, in order.
func Parse(site string) ([]string, error) {
	parts := strings.FieldsFunc(site, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
	})
	if len(parts) == 0 || len(parts) > MaxParts {
		return nil, ErrInvalid
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		o, err := One(p)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out, nil
}

// One is the origin of a single address (steps 2-5 of §4.4): the scheme, the host and a non-default port.
func One(part string) (string, error) {
	if part == "" || len(part) > MaxPartLen {
		return "", ErrInvalid
	}
	if !strings.Contains(part, "://") {
		part = "https://" + part
	}
	u, err := url.Parse(part)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", ErrInvalid
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := u.Hostname()
	if hostname == "" {
		return "", ErrInvalid
	}
	host, err := normHost(hostname)
	if err != nil {
		return "", err
	}
	switch scheme {
	case "https":
	case "http":
		if !slices.Contains(localHosts, host) {
			return "", ErrInvalid
		}
	default:
		return "", ErrInvalid
	}
	port := u.Port()
	if !defaultPort(scheme, port) {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

// normHost lower-cases a host and turns an IDN into punycode; an IPv6 address comes back in brackets.
func normHost(h string) (string, error) {
	if ip := net.ParseIP(h); ip != nil {
		if ip.To4() == nil {
			return "[" + ip.String() + "]", nil
		}
		return ip.String(), nil
	}
	a, err := idna.Lookup.ToASCII(strings.ToLower(h))
	if err != nil || a == "" {
		return "", ErrInvalid
	}
	return a, nil
}

// Of is the origin of a page URL as a browser reports it (http and https only, any host), "" when it has none.
func Of(pageURL string) string {
	u, err := url.Parse(pageURL)
	if err != nil || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	if u.Hostname() == "" {
		return ""
	}
	host, err := normHost(u.Hostname())
	if err != nil {
		return ""
	}
	port := u.Port()
	if !defaultPort(scheme, port) {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// Allowed reports whether the origin of pageURL is exactly one of origins.
func Allowed(pageURL string, origins []string) bool {
	o := Of(pageURL)
	return o != "" && slices.Contains(origins, o)
}

// defaultPort reports whether port is empty or the scheme's default.
func defaultPort(scheme, port string) bool {
	return port == "" || scheme == "https" && port == "443" || scheme == "http" && port == "80"
}
