package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/devXpro/family-hub/pkg/contract"
)

// usage checks GET /hub/v1/usage of a module that declares usage (docs/CONTRACT.md, "Usage"): it refuses other
// identities, and answers a well-formed report: accounts, never null, each once with its id, and no negative size.
func (r *runner) usage(ctx context.Context) {
	get := call{method: http.MethodGet, path: contract.PathUsage}
	r.expectRefused(ctx, "refuse: unsigned usage", get)
	r.expectRefused(ctx, "refuse: wrong scope on usage", withScope(get, contract.ScopeOutbox))
	r.expectRefused(ctx, "refuse: usage with a person", withClaims(withScope(get, contract.ScopeUsage),
		func(c *contract.IdentityClaims) {
			c.Account, c.Subject, c.Name, c.Role = TestAccount, TestPerson, "Conformance", "owner"
		}))

	a, err := r.do(ctx, withScope(get, contract.ScopeUsage))
	if err == nil {
		err = checkUsage(a)
	}
	r.result("usage: report", err)
}

// checkUsage checks an answer of GET /hub/v1/usage. The error names fields, never their values.
func checkUsage(a answer) error {
	var raw struct {
		Accounts json.RawMessage `json:"accounts"`
	}
	if err := decodeJSON(a, &raw); err != nil {
		return err
	}
	if len(raw.Accounts) == 0 || string(raw.Accounts) == "null" {
		return errors.New(`accounts is missing or null; a module that keeps nothing answers {"accounts":[],"shared":0}`)
	}
	var u contract.Usage
	if err := json.Unmarshal(a.body, &u); err != nil {
		return fmt.Errorf("the answer does not decode: %w", err)
	}
	if u.Shared < 0 {
		return errors.New("shared is negative")
	}
	seen := map[string]bool{}
	for i, acc := range u.Accounts {
		switch {
		case acc.Account == "":
			return fmt.Errorf("accounts[%d]: account is required", i)
		case seen[acc.Account]:
			return fmt.Errorf("accounts[%d]: the account is twice in one answer", i)
		case acc.Bytes < 0:
			return fmt.Errorf("accounts[%d]: bytes is negative", i)
		}
		seen[acc.Account] = true
	}
	return nil
}
