package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Rules of a TabDocument and a TabActionResult that a module's answer can break. TabError.Rule is one of these; the hub
// logs it (never the content of the answer) when it turns an answer into an error.
const (
	TabRuleSize         = "size"          // the answer is above TabMaxDocumentBytes
	TabRuleJSON         = "json"          // not one JSON value of the right shape
	TabRuleVersion      = "version"       // TabDocument.Version is not TabDocumentVersion
	TabRuleCount        = "count"         // too many sections, rows or actions
	TabRuleID           = "id"            // an id breaks ^[A-Za-z0-9._:-]{1,128}$
	TabRuleDuplicate    = "duplicate"     // an id repeats within its scope
	TabRuleLength       = "length"        // a text is too long, or empty where it is required
	TabRuleTone         = "tone"          // a badge's tone is not one of the Tone* values
	TabRuleStyle        = "style"         // an action's style is not one of the Action* values
	TabRuleURL          = "url"           // a URL is not https, too long or malformed
	TabRuleEmoji        = "emoji"         // an emoji is too long or holds ASCII
	TabRuleRefreshAfter = "refresh_after" // neither 0 nor TabRefreshMin..TabRefreshMax
	TabRuleForm         = "form"          // an action's form is no form id, comes with a confirm, or is not declared
)

// TabError is the first rule a module's tab answer breaks. It names the rule and where, and never repeats the content:
// it is safe to log.
type TabError struct {
	Rule string // a TabRule*
	Path string // e.g. "sections[1].rows[0].title"; empty for the whole answer
	Msg  string
}

func (e *TabError) Error() string {
	if e.Path == "" {
		return "tab: " + e.Rule + ": " + e.Msg
	}
	return "tab: " + e.Rule + ": " + e.Path + ": " + e.Msg
}

var reTabID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// maxEmojiBytes is the longest emoji a row may carry: a family of four with skin tones and a flag still fit.
const maxEmojiBytes = 16

// ParseTabDocument parses and checks the answer of GET /hub/v1/tab against every rule of docs/CONTRACT.md ("Tabs").
// Unknown fields are ignored. Control and format characters other than "\n" are removed from every text (CleanTabText),
// so the returned document is the one to show, and lengths count the characters that remain. The error is a *TabError.
func ParseTabDocument(raw []byte) (TabDocument, error) {
	var doc TabDocument
	if err := decodeTab(raw, &doc); err != nil {
		return TabDocument{}, err
	}
	if err := checkTabDocument(&doc, ""); err != nil {
		return TabDocument{}, err
	}
	return doc, nil
}

// ParseTabActionResult parses and checks the 200 answer of POST /hub/v1/tab/action with the rules of ParseTabDocument;
// the toast is a text of at most TabMaxToast characters and the document, when there is one, follows every rule of a
// document.
func ParseTabActionResult(raw []byte) (TabActionResult, error) {
	var res TabActionResult
	if err := decodeTab(raw, &res); err != nil {
		return TabActionResult{}, err
	}
	var err error
	if res.Toast, err = tabText(res.Toast, "toast", TabMaxToast, false); err != nil {
		return TabActionResult{}, err
	}
	if res.Document != nil {
		if err := checkTabDocument(res.Document, "document."); err != nil {
			return TabActionResult{}, err
		}
	}
	return res, nil
}

func decodeTab(raw []byte, into any) error {
	if len(raw) > TabMaxDocumentBytes {
		return &TabError{Rule: TabRuleSize, Msg: fmt.Sprintf("must be at most %d bytes, got %d", TabMaxDocumentBytes, len(raw))}
	}
	if err := json.Unmarshal(raw, into); err != nil {
		// The text of a json.SyntaxError can quote a byte of the answer, so only the shape is reported.
		var typ *json.UnmarshalTypeError
		if errors.As(err, &typ) && typ.Field != "" {
			return &TabError{Rule: TabRuleJSON, Msg: "the field " + typ.Field + " has the wrong type"}
		}
		return &TabError{Rule: TabRuleJSON, Msg: "not a JSON object of the right shape"}
	}
	return nil
}

// checkTabDocument checks doc and replaces its texts by their cleaned form. prefix is put before every path.
func checkTabDocument(doc *TabDocument, prefix string) error {
	if doc.Version != TabDocumentVersion {
		return &TabError{Rule: TabRuleVersion, Path: prefix + "version", Msg: fmt.Sprintf("must be %d", TabDocumentVersion)}
	}
	if len(doc.Sections) > TabMaxSections {
		return &TabError{Rule: TabRuleCount, Path: prefix + "sections",
			Msg: fmt.Sprintf("at most %d sections, got %d", TabMaxSections, len(doc.Sections))}
	}
	var err error
	if doc.Title, err = tabText(doc.Title, prefix+"title", TabMaxText, false); err != nil {
		return err
	}
	if doc.RefreshAfter != 0 && (doc.RefreshAfter < TabRefreshMin || doc.RefreshAfter > TabRefreshMax) {
		return &TabError{Rule: TabRuleRefreshAfter, Path: prefix + "refresh_after",
			Msg: fmt.Sprintf("must be 0 or %d..%d", TabRefreshMin, TabRefreshMax)}
	}
	if err := checkTabActions(doc.Actions, prefix+"actions", TabMaxDocActions); err != nil {
		return err
	}
	if e := doc.Empty; e != nil {
		if e.Title, err = tabText(e.Title, prefix+"empty.title", TabMaxText, true); err != nil {
			return err
		}
		if e.Text, err = tabText(e.Text, prefix+"empty.text", TabMaxSubtitle, false); err != nil {
			return err
		}
	}
	rows := 0
	sections := make(map[string]bool, len(doc.Sections))
	for i := range doc.Sections {
		s := &doc.Sections[i]
		path := fmt.Sprintf("%ssections[%d]", prefix, i)
		if err := tabID(s.ID, path+".id", sections); err != nil {
			return err
		}
		if s.Title, err = tabText(s.Title, path+".title", TabMaxText, false); err != nil {
			return err
		}
		if s.Footer, err = tabText(s.Footer, path+".footer", TabMaxFooter, false); err != nil {
			return err
		}
		if rows += len(s.Rows); rows > TabMaxRows {
			return &TabError{Rule: TabRuleCount, Path: path + ".rows", Msg: fmt.Sprintf("at most %d rows in all, got more", TabMaxRows)}
		}
		ids := make(map[string]bool, len(s.Rows))
		for j := range s.Rows {
			if err := checkTabRow(&s.Rows[j], fmt.Sprintf("%s.rows[%d]", path, j), ids); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkTabRow(r *TabRow, path string, ids map[string]bool) error {
	if err := tabID(r.ID, path+".id", ids); err != nil {
		return err
	}
	var err error
	if r.Title, err = tabText(r.Title, path+".title", TabMaxText, true); err != nil {
		return err
	}
	if r.Subtitle, err = tabText(r.Subtitle, path+".subtitle", TabMaxSubtitle, false); err != nil {
		return err
	}
	if r.Detail, err = tabText(r.Detail, path+".detail", TabMaxDetail, false); err != nil {
		return err
	}
	if r.Emoji != "" {
		if len(r.Emoji) > maxEmojiBytes {
			return &TabError{Rule: TabRuleEmoji, Path: path + ".emoji", Msg: fmt.Sprintf("at most %d bytes", maxEmojiBytes)}
		}
		if i := strings.IndexFunc(r.Emoji, func(c rune) bool { return c < utf8.RuneSelf }); i >= 0 {
			return &TabError{Rule: TabRuleEmoji, Path: path + ".emoji", Msg: "must not hold ASCII characters"}
		}
		// C1 controls and the replacement character are not ASCII, but are not an emoji either.
		if i := strings.IndexFunc(r.Emoji, func(c rune) bool { return unicode.IsControl(c) || c == utf8.RuneError }); i >= 0 {
			return &TabError{Rule: TabRuleEmoji, Path: path + ".emoji", Msg: "must not hold control or invalid characters"}
		}
		// A ZWJ or a tag belongs to an emoji sequence; a bidirectional control does not, and would reorder its neighbours.
		if i := strings.IndexFunc(r.Emoji, isBidiControl); i >= 0 {
			return &TabError{Rule: TabRuleEmoji, Path: path + ".emoji", Msg: "must not hold bidirectional controls"}
		}
	}
	if b := r.Badge; b != nil {
		if b.Text, err = tabText(b.Text, path+".badge.text", TabMaxBadge, true); err != nil {
			return err
		}
		switch b.Tone {
		case "", ToneNeutral, ToneAccent, ToneSuccess, ToneWarning, ToneDanger:
		default:
			return &TabError{Rule: TabRuleTone, Path: path + ".badge.tone", Msg: "not one of the tones of the contract"}
		}
	}
	if r.URL != "" {
		if err := tabURL(r.URL, path+".url"); err != nil {
			return err
		}
	}
	return checkTabActions(r.Actions, path+".actions", TabMaxActions)
}

// checkTabActions checks the actions of a row or of the document (at most limit) and cleans their texts. path names
// the list, e.g. "sections[0].rows[1].actions".
func checkTabActions(list []TabAction, path string, limit int) error {
	if len(list) > limit {
		return &TabError{Rule: TabRuleCount, Path: path, Msg: fmt.Sprintf("at most %d actions, got %d", limit, len(list))}
	}
	ids := make(map[string]bool, len(list))
	for k := range list {
		a, apath := &list[k], fmt.Sprintf("%s[%d]", path, k)
		if err := tabID(a.ID, apath+".id", ids); err != nil {
			return err
		}
		var err error
		if a.Title, err = tabText(a.Title, apath+".title", TabMaxActionTitle, true); err != nil {
			return err
		}
		if a.Confirm, err = tabText(a.Confirm, apath+".confirm", TabMaxConfirm, false); err != nil {
			return err
		}
		switch a.Style {
		case "", ActionDefault, ActionDestructive:
		default:
			return &TabError{Rule: TabRuleStyle, Path: apath + ".style", Msg: "not one of the styles of the contract"}
		}
		switch {
		case a.Form == "":
		case !reKey.MatchString(a.Form):
			return &TabError{Rule: TabRuleForm, Path: apath + ".form", Msg: "must match " + reKey.String()}
		case a.Confirm != "":
			return &TabError{Rule: TabRuleForm, Path: apath + ".confirm", Msg: "an action that opens a form asks nothing first"}
		}
	}
	return nil
}

// CheckTabForms checks that every action of doc that opens a form (TabAction.Form) names one of forms, the
// manifest's Forms; ParseTabDocument and ParseTabActionResult check only the shape of the name. The hub calls it
// after them, with the manifest of the module that answered. The error is a *TabError of TabRuleForm.
func CheckTabForms(doc TabDocument, forms map[string]Form) error {
	check := func(list []TabAction, path string) error {
		for k, a := range list {
			if _, ok := forms[a.Form]; a.Form != "" && !ok {
				return &TabError{Rule: TabRuleForm, Path: fmt.Sprintf("%s[%d].form", path, k),
					Msg: "names a form the manifest does not declare"}
			}
		}
		return nil
	}
	if err := check(doc.Actions, "actions"); err != nil {
		return err
	}
	for i, s := range doc.Sections {
		for j, r := range s.Rows {
			if err := check(r.Actions, fmt.Sprintf("sections[%d].rows[%d].actions", i, j)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidTabActionRequest reports whether req has the shape the hub passes on to POST /hub/v1/tab/action: Action is an
// id, and Section and Row are both ids (an action of a row) or both empty (an action of the whole document).
func ValidTabActionRequest(req TabActionRequest) bool {
	if !ValidTabID(req.Action) {
		return false
	}
	if req.Section == "" && req.Row == "" {
		return true
	}
	return ValidTabID(req.Section) && ValidTabID(req.Row)
}

// tabID checks an id against the contract's pattern and records it in seen, which holds the ids of its scope.
func tabID(id, path string, seen map[string]bool) error {
	if !reTabID.MatchString(id) {
		return &TabError{Rule: TabRuleID, Path: path, Msg: "must match " + reTabID.String()}
	}
	if seen[id] {
		return &TabError{Rule: TabRuleDuplicate, Path: path, Msg: "the id repeats within its scope"}
	}
	seen[id] = true
	return nil
}

// CleanTabText removes the control characters (Unicode Cc) of s but "\n", and the format characters (Cf: bidirectional
// controls, invisible operators, soft hyphens, tags, BOM) but the two joiners: what the hub does to every text of a
// module's tab. The bidi controls can reorder what a person reads, and the invisible ones make one text look like
// another. ZWJ (U+200D) and ZWNJ (U+200C) stay: they join emoji (a family, a profession) and Persian and Indic letters,
// and change no order and hide no text.
func CleanTabText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == zwj || r == zwnj {
			return r
		}
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return -1
		}
		return r
	}, s)
}

// The joiners CleanTabText keeps.
const (
	zwnj = '\u200C'
	zwj  = '\u200D'
)

// isBidiControl reports whether c is a Unicode bidirectional formatting character: LRM, RLM, ALM, the embeddings,
// overrides and isolates.
func isBidiControl(c rune) bool {
	return c == 0x061C || c == 0x200E || c == 0x200F || 0x202A <= c && c <= 0x202E || 0x2066 <= c && c <= 0x2069
}

// ValidTabID reports whether id is a section, row or action id the contract allows: ^[A-Za-z0-9._:-]{1,128}$.
func ValidTabID(id string) bool { return reTabID.MatchString(id) }

// tabText cleans s (CleanTabText) and checks its length in characters. A required text must have something besides
// white space left.
func tabText(s, path string, limit int, required bool) (string, error) {
	s = CleanTabText(s)
	switch n := utf8.RuneCountInString(s); {
	case n > limit:
		return "", &TabError{Rule: TabRuleLength, Path: path, Msg: fmt.Sprintf("at most %d characters, got %d", limit, n)}
	case required && strings.TrimSpace(s) == "":
		return "", &TabError{Rule: TabRuleLength, Path: path, Msg: "must not be empty"}
	}
	return s, nil
}

// tabURL accepts an absolute https URL with a host and no credentials, up to TabMaxURLBytes. The hub shows its host
// before opening it, and a user name in front of the host would pass for it. The host must be ASCII, so that an
// internationalized name arrives as punycode and a look-alike (a Cyrillic letter in a Latin name) is shown as it is.
func tabURL(raw, path string) error {
	if len(raw) > TabMaxURLBytes {
		return &TabError{Rule: TabRuleURL, Path: path, Msg: fmt.Sprintf("at most %d bytes", TabMaxURLBytes)}
	}
	if strings.IndexFunc(raw, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "must not hold spaces or control characters"}
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "not a valid URL"}
	case u.Scheme != "https" || u.Opaque != "":
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "must be an https URL"}
	case u.Hostname() == "":
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "must have a host"}
	case u.User != nil:
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "must not carry a user name or a password"}
	case strings.IndexFunc(u.Hostname(), func(c rune) bool { return c >= utf8.RuneSelf }) >= 0:
		// url.Parse also decodes a percent-encoded host, so this covers "https://%C3%A9xample.com" too.
		return &TabError{Rule: TabRuleURL, Path: path, Msg: "the host must be ASCII: write an internationalized name as punycode (xn--...)"}
	}
	return nil
}
