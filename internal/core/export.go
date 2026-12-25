package core

import (
	"context"
	"slices"

	"github.com/devXpro/family-hub/pkg/contract"

	"github.com/devXpro/vault/internal/origin"
)

// maxExportList is the most logins the list of an export names (contract.TabExportList).
const maxExportList = 500

// TabExport answers the hub's call for an export action (POST /hub/v1/tab/export, PROTOCOL §5): the list of the
// person's logins to tick, or, with ids, their bundles. Only the person's iPhone opens a bundle, after Face ID; the
// hub hands them to the app's session only. The action must be on the screen for the person now: the document's
// "Move to 1Password…" while there is a login, or a login page's "Move to 1Password", which exports that login only.
func (s *Service) TabExport(ctx context.Context, c Caller, req contract.TabExportRequest) (any, error) {
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return nil, err
	}
	lang := languageOr(ctx, &st)
	var only string // a page's action exports its own login
	switch {
	case req.Export != exportLogin || req.Action != actExport:
		return nil, localize(refGone, lang)
	case req.Section == "" && req.Row == "" && len(st.Records) > 0:
	case req.Section == secLogins && st.record(req.Row) != nil:
		only = req.Row
	default:
		return nil, localize(refGone, lang)
	}
	if len(req.IDs) == 0 {
		list := contract.TabExportList{Items: []contract.TabExportListItem{}}
		for _, rec := range st.recordsByUse() {
			if only != "" && rec.ID != only || len(list.Items) == maxExportList {
				continue
			}
			list.Items = append(list.Items, contract.TabExportListItem{ID: rec.ID, Title: rec.Alias,
				Subtitle: cut(origin.Host(rec.Origins[0]), contract.TabMaxSubtitle)})
		}
		return list, nil
	}
	out := contract.TabExportBundles{Items: []contract.TabExportBundle{}}
	for _, rec := range st.recordsByUse() {
		if !slices.Contains(req.IDs, rec.ID) || only != "" && rec.ID != only {
			continue
		}
		out.Items = append(out.Items, contract.TabExportBundle{ID: rec.ID, Title: rec.Alias,
			Note: tr(lang, "export.note"), Bundle: contract.FormBundle{Form: rec.Form, Value: rec.Bundle},
			Expect: rec.expect()})
	}
	return out, nil
}
