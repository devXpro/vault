package core

import (
	"context"
	"fmt"
	"strings"
)

// Languages are the languages of the Family Hub, in the codes the hub uses. Every person-facing text of the screen,
// the forms and the confirmations exists in each of them (the catalogs in i18n_*.go). What an assistant reads (the
// tool descriptions and the fixed tool answers, PROTOCOL §6) stays English.
var Languages = []string{"en", "ru", "uk", "pl", "de", "fr", "es", "it", "nl", "pt-BR", "tr", "ar", "zh-Hans", "zh-Hant"}

// catalog is language code → text key → text. A missing key falls back to English.
var catalog = map[string]map[string]string{
	"en": textsEN, "ru": textsRU, "uk": textsUK, "pl": textsPL, "de": textsDE, "fr": textsFR, "es": textsES,
	"it": textsIT, "nl": textsNL, "pt-BR": textsPTBR, "tr": textsTR, "ar": textsAR, "zh-Hans": textsZHHans,
	"zh-Hant": textsZHHant,
}

// normalize turns an Accept-Language value (the hub sends one tag, e.g. "pl", "pt-BR" or "zh-Hant-TW") into one of
// Languages; English for anything else.
func normalize(acceptLanguage string) string {
	tag, _, _ := strings.Cut(strings.TrimSpace(acceptLanguage), ",")
	tag, _, _ = strings.Cut(tag, ";")
	parts := strings.Split(strings.ToLower(strings.TrimSpace(tag)), "-")
	switch parts[0] {
	case "pt":
		return "pt-BR"
	case "zh":
		for _, p := range parts[1:] {
			switch p {
			case "hant", "tw", "hk", "mo":
				return "zh-Hant"
			}
		}
		return "zh-Hans"
	}
	for _, l := range Languages {
		if l == parts[0] {
			return l
		}
	}
	return "en"
}

type langKey struct{}

// WithLanguage puts the language of an Accept-Language value on ctx: the screen, the forms and the confirmations
// written under it speak that language. An empty value puts none: the person's saved language holds (languageFor).
func WithLanguage(ctx context.Context, acceptLanguage string) context.Context {
	if strings.TrimSpace(acceptLanguage) == "" {
		return ctx
	}
	return context.WithValue(ctx, langKey{}, normalize(acceptLanguage))
}

// requestLanguage is the language on ctx, if the request sent one.
func requestLanguage(ctx context.Context) (string, bool) {
	l, ok := ctx.Value(langKey{}).(string)
	return l, ok
}

// languageOr is the request's language, else the one saved in st (English when none is saved).
func languageOr(ctx context.Context, st *State) string {
	if l, ok := requestLanguage(ctx); ok {
		return l
	}
	return st.language()
}

// languageFor is the request's language, else the person's saved one: a call without Accept-Language keeps the
// language the person reads the hub in instead of turning it to English.
func (s *Service) languageFor(ctx context.Context, c Caller) string {
	if l, ok := requestLanguage(ctx); ok {
		return l
	}
	st, err := s.view(ctx, c.Acc, c.Sub)
	if err != nil {
		return "en"
	}
	return st.language()
}

type nameKey struct{}

// WithPersonName is ctx with the display name of the person whose screen it is (the identity's name): the screen
// names a receiver of the person's own with it (receiverLabel).
func WithPersonName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, nameKey{}, name)
}

// personNameOf is the person's display name on ctx; "" when there is none.
func personNameOf(ctx context.Context) string {
	n, _ := ctx.Value(nameKey{}).(string)
	return n
}

// tr is the text of key in lang, formatted with args; English when lang has no such key.
func tr(lang, key string, args ...any) string {
	t, ok := catalog[lang][key]
	if !ok {
		t = textsEN[key]
	}
	if len(args) == 0 {
		return t
	}
	return fmt.Sprintf(t, args...)
}
