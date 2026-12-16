package conformance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"
	"github.com/devXpro/family-hub/pkg/contract/sealed"
)

// formAction is the action id the suite opens a form with when the tab it read has no action that opens it.
const formAction = "conformance"

// forms checks GET /hub/v1/forms/{form} of a module that declares forms (docs/CONTRACT.md, "Forms"): the identity
// refusals on the first form, the form scope kept off the tab, and each form's answer. The suite opens a form with an
// action of the tab document "tab: get" read that names it, else with a document action it made up; the module may
// answer a refusal to that (a 4xx but 401 with a message), or a FormState that follows the rules: a key the apps may
// seal to while the form has a field sealed to the module. It posts nothing a module should take: its one POST has the
// wrong scope and must be refused.
func (r *runner) forms(ctx context.Context) {
	ids := slices.Sorted(maps.Keys(r.cfg.Manifest.Forms))
	first := call{method: http.MethodGet, path: r.formTarget(ids[0]), header: http.Header{"Accept-Language": {"en"}}}
	r.expectRefused(ctx, "refuse: unsigned form", first)
	r.expectRefused(ctx, "refuse: wrong scope on form", withScope(first, contract.ScopeTab))
	// The write checks its scope too: a tab identity must not submit a form. The body fills nothing in, so a module
	// that fails to refuse it has nothing to write.
	if body, err := jsonBody(contract.FormRequest{Values: map[string]string{}}); err == nil {
		post := call{method: http.MethodPost, path: first.path, body: body, header: jsonHeader()}
		r.expectRefused(ctx, "refuse: wrong scope on form post", withScope(post, contract.ScopeTab))
	}
	r.expectRefused(ctx, "refuse: form scope on tab", call{method: http.MethodGet, path: contract.PathTab,
		header: http.Header{"Accept-Language": {"en"}}, scope: contract.ScopeForm})
	for _, id := range ids {
		r.result("form: get "+id, r.formGet(ctx, id))
	}
}

// formTarget is the path and query of GET /hub/v1/forms/{id}, opened by an action of the tab document that names the
// form, or by the made-up document action formAction.
func (r *runner) formTarget(id string) string {
	opener := contract.TabActionRequest{Action: formAction}
	if r.tabDoc != nil {
		opener = openerOf(*r.tabDoc, id, opener)
	}
	return contract.FormPath(id) + "?section=" + opener.Section + "&row=" + opener.Row + "&action=" + opener.Action
}

// openerOf finds an action of doc that opens form id (the document's own first, then the rows'), or returns def.
func openerOf(doc contract.TabDocument, id string, def contract.TabActionRequest) contract.TabActionRequest {
	for _, a := range doc.Actions {
		if a.Form == id {
			return contract.TabActionRequest{Action: a.ID}
		}
	}
	for _, s := range doc.Sections {
		for _, row := range s.Rows {
			for _, a := range row.Actions {
				if a.Form == id {
					return contract.TabActionRequest{Section: s.ID, Row: row.ID, Action: a.ID}
				}
			}
		}
	}
	return def
}

// formGet asks for form id and checks the answer: a FormState by contract.ParseFormState with a usable key while the
// form has a field sealed to the module (one sealed to the device needs none), or a refusal with a message.
func (r *runner) formGet(ctx context.Context, id string) error {
	form := r.cfg.Manifest.Forms[id]
	a, err := r.do(ctx, call{method: http.MethodGet, path: r.formTarget(id), scope: contract.ScopeForm,
		header: http.Header{"Accept-Language": {"en"}}})
	if err != nil {
		return err
	}
	if a.status >= 400 && a.status < 500 && a.status != http.StatusUnauthorized {
		if _, ok := contract.ParseFormRefusal(a.body, form); !ok {
			return fmt.Errorf("answered %d without a refusal {\"error\",\"message\"}: %s", a.status, excerpt(a.body))
		}
		return nil
	}
	if err := decodeJSON(a, &struct{}{}); err != nil {
		return err
	}
	st, err := contract.ParseFormState(a.body, form)
	if err != nil {
		return fmt.Errorf("the form state breaks a rule: %w", err)
	}
	for _, f := range form.Fields {
		if f.Pins != "" && st.Values[f.Key] != "" {
			return fmt.Errorf("the form state prefills %q, a field with pins: a module never prefills it (the hub drops "+
				"the value; the phone keeps only what the person entered)", f.Key)
		}
	}
	if b := st.Bundle; b != nil {
		if rule := confirm.PrefillProblem(r.cfg.Manifest.Forms, form, st.Values, *b); rule != "" {
			return fmt.Errorf("the form state offers a bundle the hub drops (rule %s): only with a form that has a field "+
				"sealed to the device and no pins field, naming such a form of the manifest, a bundle string "+
				"(confirm.ValidBundle) with room for the text the state prefills (docs/CONTRACT.md, \"Sealed prefill\")", rule)
		}
	}
	needed := slices.ContainsFunc(form.Fields, func(f contract.SetupField) bool {
		return f.Type == contract.FieldSealed && f.Seal != contract.SealDevice
	})
	switch {
	case st.Key == nil && needed:
		return errors.New("the form has a field sealed to the module but its state carries no key")
	case st.Key != nil && sealed.CheckKey(*st.Key) != nil:
		return errors.New("the key is not usable: it must be RSA-OAEP-256 with a key id and an SPKI of RSA 3072, " +
			"e = 65537 (sealed.KeyPair.Public makes one)")
	}
	return nil
}
