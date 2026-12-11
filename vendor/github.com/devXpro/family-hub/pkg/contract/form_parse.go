package contract

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// TabRuleValue is the rule a prefilled value of a FormState breaks: a key the form does not have, a field that is not
// FieldText or FieldDatetime, too long, or a date-time ParseDatetime refuses. The other rules of a FormState are
// TabRuleSize, TabRuleJSON and TabRuleLength.
const TabRuleValue = "value"

// ParseFormState parses and checks the answer of GET /hub/v1/forms/{form} for form, the manifest's declaration. Like
// ParseTabDocument it ignores unknown fields, cleans every text (CleanTabText) and returns a *TabError that names
// the rule and never the content. A Key of a form without a field sealed to the module is dropped (fields sealed to
// the device need none); the hub still checks a Key it keeps with sealed.CheckKey.
func ParseFormState(raw []byte, form Form) (FormState, error) {
	if len(raw) > FormMaxStateBytes {
		return FormState{}, &TabError{Rule: TabRuleSize,
			Msg: fmt.Sprintf("must be at most %d bytes, got %d", FormMaxStateBytes, len(raw))}
	}
	var st FormState
	if err := decodeTab(raw, &st); err != nil {
		return FormState{}, err
	}
	var err error
	if st.Notice, err = tabText(st.Notice, "notice", FormMaxNotice, false); err != nil {
		return FormState{}, err
	}
	types := make(map[string]string, len(form.Fields))
	for _, f := range form.Fields {
		types[f.Key] = f.Type
	}
	for _, k := range slices.Sorted(maps.Keys(st.Values)) {
		v := st.Values[k]
		switch typ, ok := types[k]; {
		case !ok:
			return FormState{}, &TabError{Rule: TabRuleValue, Path: "values", Msg: "a key the form does not have"}
		case typ != FieldText && typ != FieldDatetime:
			return FormState{}, &TabError{Rule: TabRuleValue, Path: "values." + k,
				Msg: "only a text or datetime field is prefilled"}
		case len(v) > FormMaxValueBytes:
			return FormState{}, &TabError{Rule: TabRuleValue, Path: "values." + k,
				Msg: fmt.Sprintf("at most %d bytes", FormMaxValueBytes)}
		case typ == FieldDatetime && !ValidDatetime(v):
			return FormState{}, &TabError{Rule: TabRuleValue, Path: "values." + k,
				Msg: "a datetime field takes an RFC 3339 date-time with a UTC offset"}
		}
		st.Values[k] = CleanTabText(v)
	}
	if !slices.ContainsFunc(form.Fields, func(f SetupField) bool { return f.Type == FieldSealed && f.Seal != SealDevice }) {
		st.Key = nil
	}
	return st, nil
}

// ParseFormRefusal reads a module's 4xx answer (not 401) to GET or POST /hub/v1/forms/{form} for form. It reports
// false when the body is no FormRefusal with a message, which the hub then treats as a module that broke the
// contract. The message is cleaned (CleanTabText) and cut to FormMaxMessage characters; an Error that is no code
// becomes "", and a Field that names no field of form is dropped.
func ParseFormRefusal(raw []byte, form Form) (FormRefusal, bool) {
	var r FormRefusal
	if json.Unmarshal(raw, &r) != nil {
		return FormRefusal{}, false
	}
	r.Message = CleanTabText(r.Message)
	if strings.TrimSpace(r.Message) == "" {
		return FormRefusal{}, false
	}
	if utf8.RuneCountInString(r.Message) > FormMaxMessage {
		r.Message = string([]rune(r.Message)[:FormMaxMessage-1]) + "…"
	}
	if !reCode.MatchString(r.Error) {
		r.Error = ""
	}
	if !slices.ContainsFunc(form.Fields, func(f SetupField) bool { return f.Key == r.Field }) {
		r.Field = ""
	}
	return r, true
}
