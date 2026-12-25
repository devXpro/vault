package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/devXpro/family-hub/pkg/contract"
)

// usage answers the hub's GET /hub/v1/usage (manifest usage: true, family-hub docs/CONTRACT.md "Usage"): the bytes
// kept per account and for no one, from a scan at most 5 minutes old (core.UsageTTL). Sizes only, never content.
func (s *server) usage(w http.ResponseWriter, r *http.Request) {
	u, err := s.svc.Usage(r.Context())
	if err != nil {
		s.log.Error("usage: the scan failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	out := contract.Usage{Accounts: make([]contract.AccountUsage, 0, len(u.Accounts)), Shared: u.Shared}
	for acc, n := range u.Accounts {
		out.Accounts = append(out.Accounts, contract.AccountUsage{Account: acc, Bytes: n})
	}
	slices.SortFunc(out.Accounts, func(a, b contract.AccountUsage) int { return strings.Compare(a.Account, b.Account) })
	writeJSON(w, http.StatusOK, out)
}
