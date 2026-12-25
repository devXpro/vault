package core

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract"
)

var reVerb = regexp.MustCompile(`%[sd]`)

// TestCatalogs: every language has exactly the keys of English, no empty text, the same formatting verbs in the same
// order, and a length the contract allows.
func TestCatalogs(t *testing.T) {
	if len(Languages) != 14 || len(catalog) != len(Languages) {
		t.Fatalf("%d languages, %d catalogs", len(Languages), len(catalog))
	}
	for _, lang := range Languages {
		cat, ok := catalog[lang]
		if !ok {
			t.Fatalf("no catalog for %s", lang)
		}
		for key, en := range textsEN {
			text, ok := cat[key]
			if !ok {
				t.Errorf("%s: no text for %q", lang, key)
				continue
			}
			if strings.TrimSpace(text) == "" {
				t.Errorf("%s: %q is empty", lang, key)
			}
			if !slices.Equal(reVerb.FindAllString(text, -1), reVerb.FindAllString(en, -1)) {
				t.Errorf("%s: %q has other verbs than English: %q", lang, key, text)
			}
			if lang != "en" && text == en && !strings.HasPrefix(key, "confirm.repair_2") {
				// Words that are the same in a language (online, offline, Login) are the translator's call; a whole
				// sentence left in English is not.
				if utf8.RuneCountInString(en) > 24 {
					t.Errorf("%s: %q is still English", lang, key)
				}
			}
			n := utf8.RuneCountInString(text)
			limit := 0
			switch {
			case strings.HasPrefix(key, "act."):
				limit = contract.TabMaxActionTitle
			case strings.HasPrefix(key, "tab.") && strings.Contains(key, "online") || key == "tab.offline" ||
				key == "tab.revoked" || key == "tab.untrusted" || key == "tab.needs_name" || strings.HasPrefix(key, "badge."):
				limit = contract.TabMaxBadge
			case strings.HasPrefix(key, "ref."):
				limit = contract.FormMaxMessage
			case key == "form.edit_notice" || key == "form.edit_notice_name":
				limit = contract.FormMaxNotice
			case strings.HasPrefix(key, "toast."):
				limit = contract.TabMaxToast
			case key == "tab.title":
				limit = contract.TabMaxTitle
			case key == "page.needs_name" || key == "page.signup_unclear":
				limit = contract.TabMaxBlockText - 64 // room for the host
			case key == "fact.created":
				limit = contract.TabMaxFactLabel
			case key == "fact.created_value":
				limit = contract.TabMaxFactValue - 32 - 48 - 16 // room for the asker, the receiver and the day
			case key == "export.note":
				limit = 500 // contract.TabExportBundles: a note of at most 500 characters
			case strings.HasPrefix(key, "page."):
				limit = contract.TabMaxFactLabel
			case key == "tab.pick_title":
				limit = contract.TabMaxText - 64 - 32 // room for the host and the asker
			case strings.HasPrefix(key, "status."):
				limit = 40 // the activity's subtitle opens with it: a phone line holds about 40 characters
			case strings.HasPrefix(key, "confirm.") && key != "confirm.login_title" && key != "confirm.show_title" &&
				key != "confirm.repair_title" && key != "confirm.pair_title" && key != "confirm.signup_title":
				limit = contract.ConfirmMaxLine - 40 // room for the value the line carries
			case strings.HasPrefix(key, "confirm."):
				limit = contract.ItemMaxTitle - 40
			}
			if limit > 0 && n > limit {
				t.Errorf("%s: %q is %d characters, the limit is %d", lang, key, n, limit)
			}
		}
		for key := range cat {
			if _, ok := textsEN[key]; !ok {
				t.Errorf("%s: %q is not an English key", lang, key)
			}
		}
	}
}

// TestEveryStatusHasAWord: the screen names every request status.
func TestEveryStatusHasAWord(t *testing.T) {
	for _, st := range []string{statusWaiting, statusFilling, statusDone, statusNeedsCode, statusLoginSent, statusRejected,
		statusLoginRejected, statusNotAccepted, statusCaptcha, statusDenied,
		statusExpired, statusWrongSite, statusNoLoginForm, statusTargetGone, statusReceiverOffline, statusNoDevice,
		statusFailed, statusSignedUp, statusSignupUnclear, statusNoSignupForm, statusLoginMismatch, statusPasswordRules} {
		if _, ok := textsEN["status."+st]; !ok {
			t.Errorf("no word for status %s", st)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"": "en", "en": "en", "en-US": "en", "ru": "ru", "RU-ru": "ru", "uk": "uk", "pl-PL": "pl", "de": "de",
		"fr-CA": "fr", "es-419": "es", "it": "it", "nl-BE": "nl", "pt": "pt-BR", "pt-BR": "pt-BR", "pt-PT": "pt-BR",
		"tr": "tr", "ar-EG": "ar", "zh": "zh-Hans", "zh-Hans": "zh-Hans", "zh-CN": "zh-Hans", "zh-Hant": "zh-Hant",
		"zh-Hant-TW": "zh-Hant", "zh-TW": "zh-Hant", "zh-HK": "zh-Hant", "ja": "en", "xx": "en",
		"pl,en;q=0.8": "pl",
	} {
		if got := normalize(in); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}

// TestScreenSpeaksTheLanguage: the screen, a refusal and a toast come in the person's language, an unknown language
// gets English, and a confirmation written later (a tool call carries no language) speaks the language the person
// last read the screen in.
func TestScreenSpeaksTheLanguage(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	pl := WithLanguage(context.Background(), "pl")

	doc, err := e.svc.Tab(pl, a)
	if err != nil || doc.Title != textsPL["tab.title"] || doc.Empty.Title != textsPL["tab.empty.title"] ||
		doc.Actions[0].Title != textsPL["act.add"] {
		t.Fatalf("empty screen in Polish: %+v, %v", doc, err)
	}
	// An unknown language is English.
	if doc, _ := e.svc.Tab(WithLanguage(context.Background(), "xx"), a); doc.Title != "Vault" {
		t.Fatalf("title %q", doc.Title)
	}

	e.ctx = pl
	res := e.addRecord(a, "https://login.example.com", "example.com", "u", "p")
	if res.Toast != textsPL["toast.added"] || res.Document.Title != textsPL["tab.title"] {
		t.Fatalf("add in Polish: %q", res.Toast)
	}
	_, err = e.submitAdd(a, "http://bad.example", "", "u", "p")
	var r *Refusal
	if !asRefusal(err, &r) || r.Code != "site_invalid" || r.Message != textsPL["ref.site_invalid"] {
		t.Fatalf("refusal %v", err)
	}
	if refSiteInvalid.Message != textsEN["ref.site_invalid"] {
		t.Fatal("localizing a refusal changed the shared one")
	}
	if e.state(a).Lang != "pl" {
		t.Fatalf("language %q is not kept", e.state(a).Lang)
	}

	// A tool call has no language: the confirmation uses the kept one.
	e.ctx = context.Background()
	if _, err := e.svc.Reveal(e.ctx, a, "example.com"); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, it := range e.outbox() {
		if strings.HasPrefix(it.ID, "vault:show:") {
			found = true
			if it.Title != tr("pl", "confirm.show_title", "example.com") ||
				it.Lines[len(it.Lines)-1] != textsPL["confirm.shown"] {
				t.Fatalf("the confirmation is not Polish: %+v", it)
			}
		}
	}
	if !found {
		t.Fatal("no show confirmation")
	}

	// The person reads the hub in another language now: a screen read keeps it.
	if _, err := e.svc.Tab(WithLanguage(context.Background(), "uk"), a); err != nil {
		t.Fatal(err)
	}
	if e.state(a).Lang != "uk" {
		t.Fatalf("language %q after the screen was read in Ukrainian", e.state(a).Lang)
	}
}

// TestNoLanguageKeepsTheSaved: a tab or form call without Accept-Language speaks the person's saved language and
// leaves it as it is, instead of turning it to English.
func TestNoLanguageKeepsTheSaved(t *testing.T) {
	e := newEnv(t)
	a := e.alice
	e.ctx = WithLanguage(context.Background(), "ru")
	e.addRecord(a, "https://login.example.com", "example.com", "u", "p")
	if e.state(a).Lang != "ru" {
		t.Fatalf("language %q", e.state(a).Lang)
	}

	none := WithLanguage(context.Background(), "")
	if doc, err := e.svc.Tab(none, a); err != nil || doc.Title != textsRU["tab.title"] {
		t.Fatalf("screen without a language: %q %v", doc.Title, err)
	}
	e.ctx = none
	if res := e.addRecord(a, "https://mail.example.com", "mail", "u", "p"); res.Toast != textsRU["toast.added"] {
		t.Fatalf("add without a language: %q", res.Toast)
	}
	var ref *Refusal
	if _, err := e.submitPair(a, "ABCD"); !asRefusal(err, &ref) || ref.Message != textsRU["ref.pair_invalid"] {
		t.Fatalf("pair refusal without a language: %v", err)
	}
	if _, err := e.svc.TabPage(none, a, secLogins, e.state(a).Records[0].ID); err != nil {
		t.Fatal(err)
	}
	if e.state(a).Lang != "ru" {
		t.Fatalf("a call without a language changed it to %q", e.state(a).Lang)
	}

	// With nothing saved yet, it is English.
	b := Caller{Acc: a.Acc, Sub: "per_bob"}
	if doc, err := e.svc.Tab(none, b); err != nil || doc.Title != "Vault" {
		t.Fatalf("a new person's screen: %q %v", doc.Title, err)
	}
}
