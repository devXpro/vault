package server

import (
	"net/http"
	"slices"
	"strings"
)

// The hub's usage door (manifest usage: true, family-hub docs/CONTRACT.md "Usage"). Its names and answer are kept
// here rather than taken from the hub's package: they are the wire, and the pinned hub version predates them.
const (
	scopeUsage = "usage"
	pathUsage  = "/hub/v1/usage"
)

// usage is the answer of GET /hub/v1/usage: the bytes kept per account and for no one. Sizes only, never content.
type usage struct {
	Accounts []accountUsage `json:"accounts"`
	Shared   int64          `json:"shared"`
}

type accountUsage struct {
	Account string `json:"account"`
	Bytes   int64  `json:"bytes"`
}

// usage answers the hub's GET /hub/v1/usage from a scan at most 5 minutes old (core.UsageTTL).
func (s *server) usage(w http.ResponseWriter, r *http.Request) {
	u, err := s.svc.Usage(r.Context())
	if err != nil {
		s.log.Error("usage: the scan failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	out := usage{Accounts: make([]accountUsage, 0, len(u.Accounts)), Shared: u.Shared}
	for acc, n := range u.Accounts {
		out.Accounts = append(out.Accounts, accountUsage{Account: acc, Bytes: n})
	}
	slices.SortFunc(out.Accounts, func(a, b accountUsage) int { return strings.Compare(a.Account, b.Account) })
	writeJSON(w, http.StatusOK, out)
}
