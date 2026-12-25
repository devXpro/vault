package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/confirm"
)

// itemUnknownID is an id the suite acknowledges and reports a result for: a module must take both for an id it does
// not know.
const itemUnknownID = "conformance-unknown-item"

var reItemID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// outboxPath is the path of GET /hub/v1/outbox that the suite asks for: it must answer at once.
const outboxPath = contract.PathOutbox + "?wait=0"

// notify checks the outbox and result endpoints of a module that declares notify (docs/CONTRACT.md, "Notifications").
func (r *runner) notify(ctx context.Context) {
	get := call{method: http.MethodGet, path: outboxPath}
	cases := []struct {
		name string
		c    call
	}{
		{"refuse: unsigned outbox", get},
		{"refuse: wrong scope on outbox", withScope(get, contract.ScopeStatus)},
		{"refuse: outbox with a person", withClaims(withScope(get, contract.ScopeOutbox), func(c *contract.IdentityClaims) {
			c.Account, c.Subject, c.Name, c.Role = TestAccount, TestPerson, "Conformance", "owner"
		})},
	}
	for _, tc := range cases {
		r.expectRefused(ctx, tc.name, tc.c)
	}

	a, err := r.do(ctx, withScope(get, contract.ScopeOutbox))
	if err == nil {
		var box contract.Outbox
		if err = decodeJSON(a, &box); err == nil {
			err = checkOutbox(box, r.cfg.Manifest, r.cfg.Now())
		}
	}
	r.result("outbox: get", err)

	ack, jerr := jsonBody(contract.OutboxAck{IDs: []string{itemUnknownID}})
	if jerr != nil {
		r.fail("outbox: ack", "%v", jerr)
	} else {
		a, err = r.do(ctx, call{method: http.MethodPost, path: contract.PathOutboxAck, body: ack, scope: contract.ScopeOutbox,
			header: jsonHeader()})
		if err == nil && a.status != http.StatusNoContent {
			err = fmt.Errorf("POST %s answered %d, want 204 for an id the module does not know", contract.PathOutboxAck, a.status)
		}
		r.result("outbox: ack", err)
	}

	res, jerr := jsonBody(contract.NotifyResult{ID: itemUnknownID, State: contract.ResultDelivered,
		At: r.cfg.Now().UTC().Format(time.RFC3339)})
	post := call{method: http.MethodPost, path: contract.PathNotifyResult, body: res, header: jsonHeader()}
	if jerr != nil {
		r.fail("notify: result", "%v", jerr)
		return
	}
	r.expectRefused(ctx, "refuse: unsigned result", post)
	a, err = r.do(ctx, withScope(post, contract.ScopeNotify))
	if err == nil && (a.status < 200 || a.status > 299) {
		err = fmt.Errorf("POST %s answered %d, want 2xx for an id the module does not know", contract.PathNotifyResult, a.status)
	}
	r.result("notify: result", err)
}

// tab checks GET /hub/v1/tab of a module that declares tab (docs/CONTRACT.md, "Tabs").
func (r *runner) tab(ctx context.Context) {
	get := call{method: http.MethodGet, path: contract.PathTab, header: http.Header{"Accept-Language": {"en"}}}
	r.expectRefused(ctx, "refuse: unsigned tab", get)
	r.expectRefused(ctx, "refuse: wrong scope on tab", withScope(get, contract.ScopeStatus))
	a, err := r.do(ctx, withScope(get, contract.ScopeTab))
	if err == nil {
		err = decodeJSON(a, &struct{}{})
	}
	if err == nil {
		// The module must answer in 10 s; the suite's call timeout is the looser bound of the first byte.
		doc, perr := contract.ParseTabDocument(a.body)
		if perr == nil {
			perr = contract.CheckTabForms(doc, r.cfg.Manifest.Forms)
		}
		if perr == nil {
			perr = contract.CheckTabExports(doc, r.cfg.Manifest.Exports)
		}
		if perr != nil {
			err = fmt.Errorf("the document breaks a rule: %w", perr)
		} else {
			r.tabDoc = &doc
		}
	}
	r.result("tab: get", err)
	if r.tabDoc != nil {
		r.actionIcons(*r.tabDoc)
		r.attentionWords(*r.tabDoc)
		r.tabPage(ctx, *r.tabDoc)
	}
	if len(r.cfg.Manifest.Exports) > 0 {
		r.tabExport(ctx)
	}
}

// exportUnknownAction is an action id the suite asks an export of: a module must refuse it.
const exportUnknownAction = "conformance-unknown-action"

// tabExport checks POST /hub/v1/tab/export of a module that declares exports (docs/CONTRACT.md, "Exports"): the
// identity refusals, and a refusal of an export the person was never shown (an action the module does not have): any
// 4xx but 401 with {"error","message"}, as for a tab action. No bundle is asked for.
func (r *runner) tabExport(ctx context.Context) {
	export := slices.Sorted(maps.Keys(r.cfg.Manifest.Exports))[0]
	body, err := jsonBody(contract.TabExportRequest{Action: exportUnknownAction, Export: export})
	if err != nil {
		r.fail("tab: export of an unknown action", "%v", err)
		return
	}
	header := jsonHeader()
	header.Set("Accept-Language", "en")
	post := call{method: http.MethodPost, path: contract.PathTabExport, body: body, header: header}
	r.expectRefused(ctx, "refuse: unsigned tab export", post)
	r.expectRefused(ctx, "refuse: wrong scope on tab export", withScope(post, contract.ScopeStatus))
	a, err := r.do(ctx, withScope(post, contract.ScopeTab))
	if err == nil {
		var refusal struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if a.status < 400 || a.status > 499 || a.status == http.StatusUnauthorized ||
			json.Unmarshal(a.body, &refusal) != nil || refusal.Error == "" || strings.TrimSpace(refusal.Message) == "" {
			err = fmt.Errorf("an export of an action the module does not have answered %d, want a 4xx (not 401) with "+
				"{\"error\",\"message\"}", a.status)
		}
	}
	r.result("tab: export of an unknown action", err)
}

// attentionWords warns of an attention card without a subtitle: when its title quotes words that are not the module's
// own (an assistant's request), the subtitle must say whose they are, or the person reads them as the hub's.
func (r *runner) attentionWords(doc contract.TabDocument) {
	if a := doc.Attention; a != nil && strings.TrimSpace(a.Subtitle) == "" {
		r.warn("tab: attention words", "the attention card has no subtitle; when its title quotes someone else's words "+
			"(an assistant's request), the subtitle must say whose they are (docs/CONTRACT.md, \"The attention card\")")
	}
}

// actionIcons warns of the document actions without an icon: the apps draw a document action with an icon as a round
// glyph button in the header, and one without as a text button.
func (r *runner) actionIcons(doc contract.TabDocument) {
	var ids []string
	for _, a := range doc.Actions {
		if a.Icon == "" {
			ids = append(ids, strconv.Quote(a.ID))
		}
	}
	if len(ids) > 0 {
		r.warn("tab: document action icons", "the document action(s) %s have no icon; name one of contract.TabIcons "+
			"(docs/CONTRACT.md, \"Tabs\")", strings.Join(ids, ", "))
	}
}

// pageUnknownRow is a row id the suite asks the page of: a module must answer 404 "gone" for a row it does not have.
const pageUnknownRow = "conformance-unknown-row"

// tabPage checks GET /hub/v1/tab/page of a module whose tab document has a row with page: true (docs/CONTRACT.md, "Row
// pages"): the identity refusals, the page of that row by contract.ParseTabPage, and the 404 "gone" of a row it does
// not have. A module whose tab shows no row with a page is not asked.
func (r *runner) tabPage(ctx context.Context, doc contract.TabDocument) {
	var section, row string
	for _, s := range doc.Sections {
		for _, rw := range s.Rows {
			if rw.Page && row == "" {
				section, row = s.ID, rw.ID
			}
		}
	}
	if row == "" {
		return
	}
	target := func(section, row string) call {
		return call{method: http.MethodGet, path: contract.PathTabPage + "?section=" + url.QueryEscape(section) +
			"&row=" + url.QueryEscape(row), header: http.Header{"Accept-Language": {"en"}}}
	}
	get := target(section, row)
	r.expectRefused(ctx, "refuse: unsigned tab page", get)
	r.expectRefused(ctx, "refuse: wrong scope on tab page", withScope(get, contract.ScopeStatus))
	a, err := r.do(ctx, withScope(get, contract.ScopeTab))
	if err == nil {
		err = decodeJSON(a, &struct{}{})
	}
	if err == nil {
		page, perr := contract.ParseTabPage(a.body)
		if perr == nil {
			perr = contract.CheckTabPageForms(page, r.cfg.Manifest.Forms)
		}
		if perr == nil {
			perr = contract.CheckTabPageExports(page, r.cfg.Manifest.Exports)
		}
		if perr != nil {
			err = fmt.Errorf("the page breaks a rule: %w", perr)
		}
	}
	r.result("tab: page", err)

	a, err = r.do(ctx, withScope(target(section, pageUnknownRow), contract.ScopeTab))
	if err == nil {
		var gone struct {
			Error string `json:"error"`
		}
		if a.status != http.StatusNotFound || json.Unmarshal(a.body, &gone) != nil || gone.Error != "gone" {
			err = fmt.Errorf("a row the module does not have answered %d, want 404 {\"error\":\"gone\",\"message\":...}", a.status)
		}
	}
	r.result("tab: page of an unknown row", err)
}

// expectRefused checks that c, which carries the identity c.scope names (none: no identity), is answered 401.
func (r *runner) expectRefused(ctx context.Context, name string, c call) {
	a, err := r.do(ctx, c)
	if err == nil && a.status != http.StatusUnauthorized {
		err = fmt.Errorf("%s %s answered %d, want 401", c.method, c.path, a.status)
	}
	r.result(name, err)
}

func withScope(c call, scope string) call {
	c.scope = scope
	return c
}

func withClaims(c call, f func(*contract.IdentityClaims)) call {
	c.mutate = f
	return c
}

func jsonBody(v any) ([]byte, error) { return json.Marshal(v) }

func jsonHeader() http.Header { return http.Header{"Content-Type": {"application/json"}} }

// checkOutbox checks the answer of GET /hub/v1/outbox against the rules of contract.OutboxItem: at most
// contract.OutboxMaxItems items, oldest first, each well formed and of a kind the manifest m declares. A confirmation
// also lives within the hub's clock (confirm.CheckClock at now), and a mint makes a bundle of one of m's forms
// (confirm.CheckMintForms), as the hub checks when it takes it.
func checkOutbox(box contract.Outbox, m contract.Manifest, now time.Time) error {
	if len(box.Items) > contract.OutboxMaxItems {
		return fmt.Errorf("%d items, at most %d", len(box.Items), contract.OutboxMaxItems)
	}
	var last time.Time
	for i, it := range box.Items {
		if err := checkItem(it, m.Notify); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
		if it.Kind == contract.NotifyConfirm {
			if err := confirm.CheckClock(it, now); err != nil {
				return fmt.Errorf("items[%d]: %w", i, err)
			}
			if it.Mint != nil {
				if err := confirm.CheckMintForms(*it.Mint, m.Forms); err != nil {
					return fmt.Errorf("items[%d]: %w", i, err)
				}
			}
		}
		created, _ := time.Parse(time.RFC3339, it.CreatedAt)
		if created.Before(last) {
			return fmt.Errorf("items[%d]: not oldest first by created_at", i)
		}
		last = created
	}
	return nil
}

// checkItem reports the first rule of contract.OutboxItem that it breaks. The error names fields, never their values.
func checkItem(it contract.OutboxItem, kinds []string) error {
	chars := func(field, s string, limit int) error {
		if n := utf8.RuneCountInString(s); n > limit {
			return fmt.Errorf("%s has %d characters, at most %d", field, n, limit)
		}
		return nil
	}
	switch {
	case !reItemID.MatchString(it.ID):
		return fmt.Errorf("id does not match %s", reItemID)
	case it.Account == "" || it.Person == "":
		return fmt.Errorf("acc and person are required")
	case !slices.Contains(kinds, it.Kind):
		return fmt.Errorf("kind is not one of the manifest's notify")
	case strings.TrimSpace(it.Title) == "":
		return fmt.Errorf("title is required")
	case it.Kind == contract.NotifyConfirm:
		return confirm.CheckItem(it)
	}
	for _, f := range []struct {
		field, s string
		limit    int
	}{
		{"title", it.Title, contract.ItemMaxTitle}, {"subtitle", it.Subtitle, contract.ItemMaxSubtitle},
		{"body", it.Body, contract.ItemMaxBody}, {"speech", it.Speech, contract.ItemMaxSpeech},
	} {
		if err := chars(f.field, f.s, f.limit); err != nil {
			return err
		}
	}
	if _, err := time.Parse(time.RFC3339, it.CreatedAt); err != nil {
		return fmt.Errorf("created_at is not RFC 3339")
	}
	if it.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, it.ExpiresAt); err != nil {
			return fmt.Errorf("expires_at is not RFC 3339")
		}
	}
	if err := checkLive(it); err != nil {
		return err
	}
	switch it.Kind {
	case contract.NotifyAlert:
		if it.Speech != "" || it.RingFor != 0 {
			return fmt.Errorf("speech and ring_for are for calls only")
		}
		if it.URL != "" {
			if u, err := url.Parse(it.URL); err != nil || u.Scheme != "https" || u.Hostname() == "" || len(it.URL) > contract.ItemMaxURLBytes {
				return fmt.Errorf("url must be an https URL of at most %d bytes", contract.ItemMaxURLBytes)
			}
		}
	case contract.NotifyCall:
		if it.URL != "" || it.Urgent {
			return fmt.Errorf("url and urgent are for alerts only")
		}
		if it.RingFor != 0 && (it.RingFor < contract.ItemRingMin || it.RingFor > contract.ItemRingMax) {
			return fmt.Errorf("ring_for must be 0 or %d..%d", contract.ItemRingMin, contract.ItemRingMax)
		}
	}
	return nil
}

// checkLive reports the rule of OutboxItem.Live that it breaks: live is an alert's, never with a url, and names a
// session id of the contract's form.
func checkLive(it contract.OutboxItem) error {
	switch {
	case it.Live == nil:
		return nil
	case it.Kind != contract.NotifyAlert:
		return fmt.Errorf("live is for alerts only")
	case it.URL != "":
		return fmt.Errorf("an alert has a url or live, not both")
	case !contract.LiveSessionPattern.MatchString(it.Live.Session):
		return fmt.Errorf("live.session does not match %s", contract.LiveSessionPattern)
	}
	return nil
}
