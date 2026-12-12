package contract

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// validateAutocomplete checks a field's autofill hint: empty, or one of AutocompleteTokens; a password hint only on a
// field whose value is not shown; none on a date-time, which the apps fill with a picker.
func validateAutocomplete(ps *problems, code, field string, f SetupField) {
	if f.Autocomplete == "" {
		return
	}
	if f.Type == FieldDatetime {
		ps.add(code, field, "a %q field takes no autofill hint", FieldDatetime)
		return
	}
	if _, ok := AutocompleteTokens[f.Autocomplete]; !ok {
		ps.add(code, field, "must be one of the tokens of contract.AutocompleteTokens (docs/CONTRACT.md), got %q",
			f.Autocomplete)
		return
	}
	if PasswordAutocomplete(f.Autocomplete) && f.Type != FieldSecret && f.Type != FieldSealed {
		ps.add(code, field, "%q needs a field of type %q or %q", f.Autocomplete, FieldSecret, FieldSealed)
	}
}

// validateForms checks the manifest's forms: at most FormMaxForms, only with a tab (an action of the tab opens them),
// ids like setup keys, the texts per language, and 1..FormMaxFields fields of the setup form's kind without steps.
func validateForms(ps *problems, m Manifest) {
	if m.Forms == nil {
		return
	}
	switch {
	case len(m.Forms) == 0:
		ps.add("forms", "forms", "must not be empty: declare a form, or leave the field out")
	case len(m.Forms) > FormMaxForms:
		ps.add("forms", "forms", "must have at most %d forms, got %d", FormMaxForms, len(m.Forms))
	}
	if m.Tab == nil {
		ps.add("forms", "forms", "needs tab: a form opens from an action of the module's tab")
	}
	for _, id := range slices.Sorted(maps.Keys(m.Forms)) {
		f, field := m.Forms[id], "forms."+id
		if !reKey.MatchString(id) {
			ps.add("form.id", field, "the id must match %s", reKey)
		}
		validateFormTexts(ps, "form.title", field+".title", f.Title, FormMaxTitle, true)
		validateFormTexts(ps, "form.description", field+".description", f.Description, FormMaxDescription, false)
		validateFormTexts(ps, "form.submit", field+".submit", f.Submit, FormMaxSubmit, false)
		if len(f.Fields) < 1 || len(f.Fields) > FormMaxFields {
			ps.add("form.fields", field+".fields", "must have 1-%d fields, got %d", FormMaxFields, len(f.Fields))
		}
		seen := make(map[string]bool, len(f.Fields))
		pins := 0
		for i, ff := range f.Fields {
			fpath := fmt.Sprintf("%s.fields[%d]", field, i)
			switch {
			case !reKey.MatchString(ff.Key):
				ps.add("form.field.key", fpath+".key", "must match %s", reKey)
			case seen[ff.Key]:
				ps.add("form.field.duplicate", fpath+".key", "%q appears more than once", ff.Key)
			}
			seen[ff.Key] = true
			if ff.Type != FieldText && ff.Type != FieldSecret && ff.Type != FieldSealed && ff.Type != FieldDatetime {
				ps.add("form.field.type", fpath+".type", "must be %q, %q, %q or %q", FieldText, FieldSecret, FieldSealed,
					FieldDatetime)
			}
			validateFormTexts(ps, "form.field.label", fpath+".label", ff.Label, FormMaxLabel, true)
			if ff.Step != "" {
				ps.add("form.field.step", fpath+".step", "a form has no steps")
			}
			validateSeal(ps, "form.field.seal", fpath, ff)
			validateAutocomplete(ps, "form.field.autocomplete", fpath+".autocomplete", ff)
			if ff.Scan != "" && (ff.Scan != ScanQR || ff.Type != FieldText) {
				ps.add("form.field.scan", fpath+".scan", "must be %q, on a field of type %q", ScanQR, FieldText)
			}
			if ff.Pins != "" {
				if ff.Pins != PinsReceiver || ff.Type != FieldText {
					ps.add("form.field.pins", fpath+".pins", "must be %q, on a field of type %q", PinsReceiver, FieldText)
				}
				if pins++; pins > 1 {
					ps.add("form.field.pins", fpath+".pins", "a form has at most one field with pins")
				}
			}
		}
	}
}

// validateFormTexts checks a text of a form per language: language codes as keys, an "en" entry, and 1..limit
// characters in every language. An absent optional text is fine.
func validateFormTexts(ps *problems, code, field string, texts map[string]string, limit int, required bool) {
	if texts == nil && !required {
		return
	}
	if strings.TrimSpace(texts["en"]) == "" {
		ps.add(code, field, "must have an \"en\" entry")
	}
	for _, lang := range slices.Sorted(maps.Keys(texts)) {
		lfield := field + "." + lang
		if !reLang.MatchString(lang) {
			ps.add(code, lfield, "the key must be a language code like en, ru or pt-BR (%s)", reLang)
			continue
		}
		blank := strings.TrimSpace(texts[lang]) == "" && lang != "en" // an empty "en" is reported above
		if blank || utf8.RuneCountInString(texts[lang]) > limit {
			ps.add(code, lfield, "must have 1-%d characters", limit)
		}
	}
}
