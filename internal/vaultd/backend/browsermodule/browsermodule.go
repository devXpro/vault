// Package browsermodule is the fill backend of the server receiver (stage 4): it will send a fill to a browser
// module's internal fill API. Only the interface exists today; every fill answers backend_unavailable.
package browsermodule

import (
	"context"
	"regexp"

	"github.com/devXpro/vault/internal/vaultd/backend"
)

// targetRe is "browser:<session>/<tab>".
var targetRe = regexp.MustCompile(`^browser:[A-Za-z0-9._:-]{1,96}/[A-Za-z0-9._:-]{1,96}$`)

// Stub is the browser-module backend before stage 4.
type Stub struct{}

// Prefix is "browser".
func (Stub) Prefix() string { return "browser" }

// ValidTarget checks the syntax "browser:<session>/<tab>".
func (Stub) ValidTarget(target string) bool {
	return len(target) <= 217 && targetRe.MatchString(target)
}

// Fill answers backend_unavailable.
func (Stub) Fill(context.Context, backend.FillRequest) backend.FillResult {
	return backend.FillResult{Outcome: backend.BackendUnavailable, Detail: "not_implemented"}
}
