package conformance

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/devXpro/family-hub/pkg/contract"
)

// TestWorker is the worker id the suite releases: one the module never had, which it must accept all the same.
const TestWorker = "w-c0f0c0f0c0f0c0f0"

// workers checks a module that declares workers (docs/CONTRACT.md, "Workers"): its manifest declares requests as well
// (it asks for its workers over the request channel), a release (POST /hub/v1/workers/{id}/release) without the hub's
// identity or with another scope is refused, and the hub's release of a worker the module does not know (any more) is
// accepted at once, 202, or answered 404. The suite never starts a worker.
func (r *runner) workers(ctx context.Context) {
	var problems []string
	for _, p := range contract.Validate(r.cfg.Manifest) {
		if p.Code == "workers.requests" {
			problems = append(problems, p.Field+": "+p.Message)
		}
	}
	if len(problems) > 0 {
		r.fail("manifest: workers", "%s", strings.Join(problems, "; "))
	} else {
		r.pass("manifest: workers")
	}
	path := contract.WorkerReleasePath(TestWorker)
	body := []byte(`{"reason":"` + contract.ReleaseAdmin + `"}`)
	header := http.Header{"Content-Type": {"application/json"}}
	refusals := []struct {
		name string
		c    call
	}{
		{"refuse: unsigned worker release", call{method: http.MethodPost, path: path, body: body, header: header}},
		{"refuse: wrong scope on worker release", call{method: http.MethodPost, path: path, body: body, header: header,
			scope: contract.ScopeStatus}},
	}
	for _, tc := range refusals {
		a, err := r.do(ctx, tc.c)
		if err == nil && a.status != http.StatusUnauthorized {
			err = fmt.Errorf("POST %s answered %d, want 401", path, a.status)
		}
		r.result(tc.name, err)
	}
	a, err := r.do(ctx, call{method: http.MethodPost, path: path, body: body, header: header,
		scope: contract.ScopeWorkers})
	if err == nil && a.status != http.StatusAccepted && a.status != http.StatusNotFound {
		err = fmt.Errorf("POST %s answered %d, want 202 (or 404 for a worker it does not know)", path, a.status)
	}
	r.result("worker release", err)
}
