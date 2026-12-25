package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/devXpro/family-hub/pkg/contract"
)

// requestUnknownID is an id the suite posts a result for: a module must answer 2xx for an id it does not know.
const requestUnknownID = "r-0000000000000000"

// requestsPath is the path of GET /hub/v1/requests that the suite asks for: it must answer at once.
const requestsPath = contract.PathRequests + "?wait_s=0"

// requests checks the request channel of a module that declares requests (docs/CONTRACT.md, "Module requests"): both
// endpoints refuse other identities, the poll answers at once with wait_s=0 and well-formed requests, and a result
// for an id the module does not know is 2xx.
func (r *runner) requests(ctx context.Context) {
	get := call{method: http.MethodGet, path: requestsPath}
	r.expectRefused(ctx, "refuse: unsigned requests", get)
	r.expectRefused(ctx, "refuse: wrong scope on requests", withScope(get, contract.ScopeOutbox))
	r.expectRefused(ctx, "refuse: requests with a person", withClaims(withScope(get, contract.ScopeRequests),
		func(c *contract.IdentityClaims) {
			c.Account, c.Subject, c.Name, c.Role = TestAccount, TestPerson, "Conformance", "owner"
		}))

	a, err := r.do(ctx, withScope(get, contract.ScopeRequests))
	if err == nil {
		var batch contract.Requests
		if err = decodeJSON(a, &batch); err == nil {
			err = checkRequests(batch)
		}
	}
	r.result("requests: poll", err)

	res, jerr := jsonBody(contract.RequestResult{Status: http.StatusNoContent})
	if jerr != nil {
		r.fail("requests: result", "%v", jerr)
		return
	}
	post := call{method: http.MethodPost, path: contract.RequestResultPath(requestUnknownID), body: res,
		header: jsonHeader()}
	r.expectRefused(ctx, "refuse: unsigned request result", post)
	a, err = r.do(ctx, withScope(post, contract.ScopeRequests))
	if err == nil && (a.status < 200 || a.status > 299) {
		err = fmt.Errorf("POST %s answered %d, want 2xx for an id the module does not know",
			contract.RequestResultPath(requestUnknownID), a.status)
	}
	r.result("requests: result", err)
}

// checkRequests checks an answer of GET /hub/v1/requests: a list (never null) of at most contract.RequestsMaxBatch
// requests, each with an id of contract.RequestIDPattern, an op, and args that are absent or one JSON object of at
// most contract.RequestMaxArgs bytes. The error names fields, never their values.
func checkRequests(b contract.Requests) error {
	if b.Requests == nil {
		return fmt.Errorf(`requests is missing or null; an empty answer is {"requests":[]}`)
	}
	if len(b.Requests) > contract.RequestsMaxBatch {
		return fmt.Errorf("%d requests, at most %d", len(b.Requests), contract.RequestsMaxBatch)
	}
	seen := map[string]bool{}
	for i, q := range b.Requests {
		switch {
		case !contract.RequestIDPattern.MatchString(q.ID):
			return fmt.Errorf("requests[%d]: id does not match %s", i, contract.RequestIDPattern)
		case seen[q.ID]:
			return fmt.Errorf("requests[%d]: the id is twice in one answer", i)
		case q.Op == "":
			return fmt.Errorf("requests[%d]: op is required", i)
		case len(q.Args) > contract.RequestMaxArgs:
			return fmt.Errorf("requests[%d]: args have %d bytes, at most %d", i, len(q.Args), contract.RequestMaxArgs)
		}
		if len(q.Args) > 0 {
			var obj map[string]json.RawMessage
			if json.Unmarshal(q.Args, &obj) != nil || obj == nil {
				return fmt.Errorf("requests[%d]: args is not a JSON object", i)
			}
		}
		seen[q.ID] = true
	}
	return nil
}
