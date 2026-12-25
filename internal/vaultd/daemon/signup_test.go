package daemon_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devXpro/vault/internal/vaultd/backend"
	"github.com/devXpro/vault/internal/vaultd/store"
	"github.com/devXpro/vault/internal/wire"
)

const (
	signupSite  = "https://shop.example.com"
	signupLogin = "bella-signup@example.com"
)

// checkBackend is a backend that pre-checks sign-ups (backend.Prechecker): it answers result, records what it was
// asked, and records the mode of every fill.
type checkBackend struct {
	recBackend
	cmu      sync.Mutex
	result   backend.PrecheckResult
	asked    []backend.PrecheckRequest
	deadline time.Duration // how far off the pre-check's deadline was when it was called
	modes    []string
	block    bool // the pre-check waits for its deadline
}

func (b *checkBackend) Precheck(ctx context.Context, r backend.PrecheckRequest) backend.PrecheckResult {
	b.cmu.Lock()
	b.asked = append(b.asked, r)
	if dl, ok := ctx.Deadline(); ok {
		b.deadline = time.Until(dl)
	}
	res, block := b.result, b.block
	b.cmu.Unlock()
	if block {
		<-ctx.Done()
		return backend.PrecheckResult{Outcome: backend.Timeout, Detail: "deadline"}
	}
	return res
}

func (b *checkBackend) Fill(ctx context.Context, r backend.FillRequest) backend.FillResult {
	b.cmu.Lock()
	b.modes = append(b.modes, r.Mode)
	b.cmu.Unlock()
	return b.recBackend.Fill(ctx, r)
}

func signupEvent(req, tgt string) wire.Event {
	return wire.Event{Type: wire.EventKeyNeeded, Req: req, Round: 2, NotAfter: notAfter(), Target: tgt,
		Mode: wire.ModeSignup, Site: signupSite, Login: signupLogin}
}

// A sign-up's key_needed: the pre-check looks at the tab with vault's site and login; its key carries the mode and
// the form's rules; the envelope's mode reaches the backend; the report hands no tab over.
func TestSignupKeyAndFill(t *testing.T) {
	b := &checkBackend{result: backend.PrecheckResult{Rules: backend.Rules{MinLength: 8, MaxLength: 32,
		Pattern: "[A-Za-z0-9-]+", PasswordRules: "required: digit;"}}}
	b.outcome, b.tab = backend.SignedUp, "1765480000001-1"
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	req := "lr_SSSSSSSSSSSSSSSSSSSSSA"
	e.v.Push(r.ID, signupEvent(req, target))
	k := key(t, e.v)
	if k.Req != req || k.Round != 2 || k.Mode != wire.ModeSignup || k.Rules == nil ||
		*k.Rules != (wire.Rules{MinLength: 8, MaxLength: 32, Pattern: "[A-Za-z0-9-]+", PasswordRules: "required: digit;"}) {
		t.Fatalf("key %+v %+v", k, k.Rules)
	}
	b.cmu.Lock()
	asked := slices.Clone(b.asked)
	dl := b.deadline
	b.cmu.Unlock()
	if len(asked) != 1 || asked[0].Target != target || !slices.Equal(asked[0].Origins, []string{signupSite}) ||
		asked[0].Login != signupLogin || dl <= 0 || dl > 8*time.Second {
		t.Fatalf("pre-check %+v, deadline %v", asked, dl)
	}
	// vault repeats key_needed until it has the key: the same key goes out, and the tab is not checked again.
	e.v.Push(r.ID, signupEvent(req, target))
	time.Sleep(3200 * time.Millisecond) // republishAfter
	e.v.Push(r.ID, signupEvent(req, target))
	if k2 := key(t, e.v); string(k2.Pub) != string(k.Pub) || k2.Mode != wire.ModeSignup {
		t.Fatal("a repeated key_needed made another key")
	}
	if b.cmu.Lock(); len(b.asked) != 1 {
		t.Fatalf("pre-checked %d times", len(b.asked))
	}
	b.cmu.Unlock()

	e.v.Push(r.ID, wire.Event{Type: wire.EventEnvelope, Req: req,
		Envelope: e.v.SealSignup(e.dev, k, signupSite, signupLogin, "pw-new-1", target, exp())})
	rep := report(t, e.v)
	if rep.Req != req || rep.Outcome != wire.OutcomeSignedUp || rep.Tab != "" {
		t.Fatalf("report %+v", rep)
	}
	b.cmu.Lock()
	defer b.cmu.Unlock()
	if !slices.Equal(b.modes, []string{wire.ModeSignup}) || b.got[0] != signupLogin+"|pw-new-1" {
		t.Fatalf("fills %v %v", b.modes, b.got)
	}
}

// A refusal of the pre-check is reported in keying and no key is made; an outcome vault does not take there goes as
// backend_unavailable with the outcome as its detail; a backend that cannot pre-check refuses every sign-up.
func TestSignupPrecheckRefusals(t *testing.T) {
	b := &checkBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	for i, c := range []struct {
		res     backend.PrecheckResult
		outcome string
		detail  string
	}{
		{backend.PrecheckResult{Outcome: backend.NoSignupForm, Detail: "current_password"}, wire.OutcomeNoSignupForm, "current_password"},
		{backend.PrecheckResult{Outcome: backend.LoginMismatch}, wire.OutcomeLoginMismatch, ""},
		{backend.PrecheckResult{Outcome: backend.PasswordRules, Detail: "max_length"}, wire.OutcomePasswordRules, "max_length"},
		{backend.PrecheckResult{Outcome: backend.WrongSite, Detail: "Not A Code"}, wire.OutcomeWrongSite, ""},
		{backend.PrecheckResult{Outcome: backend.TargetGone}, wire.OutcomeTargetGone, ""},
		{backend.PrecheckResult{Outcome: backend.BackendUnavailable, Detail: "page_builtins"}, wire.OutcomeBackendUnavailable, "page_builtins"},
		{backend.PrecheckResult{Outcome: backend.Timeout}, wire.OutcomeBackendUnavailable, "timeout"},
	} {
		b.cmu.Lock()
		b.result = c.res
		b.cmu.Unlock()
		req := "lr_RRRRRRRRRRRRRRRRRRRRR" + string(rune('A'+i))
		e.v.Push(r.ID, signupEvent(req, target))
		rep := report(t, e.v)
		if rep.Req != req || rep.Outcome != c.outcome || rep.Detail != c.detail || rep.Tab != "" {
			t.Fatalf("%+v: report %+v", c.res, rep)
		}
		// vault repeats key_needed before the report reached it: nothing more happens.
		e.v.Push(r.ID, signupEvent(req, target))
		noKey(t, e.v, 300*time.Millisecond)
	}
	if st := e.d.Status(); len(st.Recent) != 7 || st.Recent[0].Outcome != wire.OutcomeNoSignupForm ||
		st.Recent[0].Alias != "shop.example.com" {
		t.Fatalf("recent %+v", st.Recent)
	}

	// A backend without a pre-check.
	e2 := newEnv(t, store.NewMemory(""), &recBackend{})
	r2 := e2.pair(t)
	e2.start(t)
	e2.v.Push(r2.ID, signupEvent("lr_NNNNNNNNNNNNNNNNNNNNNA", target))
	if rep := report(t, e2.v); rep.Outcome != wire.OutcomeBackendUnavailable || rep.Detail != "no_signup" {
		t.Fatalf("report %+v", rep)
	}
	noKey(t, e2.v, 300*time.Millisecond)
}

// A Paseo target must be one the agent bound with vault_target, before the tab is even looked at.
func TestSignupUnboundTarget(t *testing.T) {
	b := &checkBackend{}
	b.prefix = wire.BackendPaseo
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	tgt := "paseo:ag_1/tab_2"
	e.v.Push(r.ID, signupEvent("lr_UUUUUUUUUUUUUUUUUUUUUA", tgt))
	if rep := report(t, e.v); rep.Outcome != wire.OutcomeTargetGone || rep.Detail != "unbound" {
		t.Fatalf("report %+v", rep)
	}
	if b.cmu.Lock(); len(b.asked) != 0 {
		t.Fatal("an unbound tab was looked at")
	}
	b.cmu.Unlock()
	if err := e.d.BindTarget(tgt, "Shop helper"); err != nil {
		t.Fatal(err)
	}
	e.v.Push(r.ID, signupEvent("lr_UUUUUUUUUUUUUUUUUUUUUB", tgt))
	if k := key(t, e.v); k.Mode != wire.ModeSignup || k.Label != "Shop helper" {
		t.Fatalf("key %+v", k)
	}
}

// key_needed events a receiver ignores: an unknown mode, and a sign-up without exactly one origin or a clean login.
func TestSignupEventRefusals(t *testing.T) {
	b := &checkBackend{}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	bad := func(change func(*wire.Event)) wire.Event {
		ev := signupEvent("lr_BBBBBBBBBBBBBBBBBBBBBA", target)
		change(&ev)
		return ev
	}
	for _, ev := range []wire.Event{
		bad(func(ev *wire.Event) { ev.Mode = "register" }),
		bad(func(ev *wire.Event) { ev.Site = "https://a.example https://b.example" }),
		bad(func(ev *wire.Event) { ev.Site = "http://shop.example.com" }),
		bad(func(ev *wire.Event) { ev.Site = "" }),
		bad(func(ev *wire.Event) { ev.Login = "" }),
		bad(func(ev *wire.Event) { ev.Login = strings.Repeat("a", 257) }),
		bad(func(ev *wire.Event) { ev.Login = "a\x00b" }),
		bad(func(ev *wire.Event) { ev.Login = "a\nb" }),
	} {
		e.v.Push(r.ID, ev)
	}
	noKey(t, e.v, 700*time.Millisecond)
	select {
	case rep := <-e.v.Reports:
		t.Fatalf("a report for an event to ignore: %+v", rep)
	default:
	}
	if b.cmu.Lock(); len(b.asked) != 0 {
		t.Fatalf("pre-checked %+v", b.asked)
	}
	b.cmu.Unlock()
}

// The rules go out within the key op's limits; a pre-check that does not answer ends at its deadline.
func TestSignupRulesAndDeadline(t *testing.T) {
	b := &checkBackend{result: backend.PrecheckResult{Rules: backend.Rules{MinLength: -3, MaxLength: 100000, //nolint:gosec // G101: a form's passwordrules, no credential
		Pattern: string([]byte{0xff}), PasswordRules: "minlength: 9"}}}
	e := newEnv(t, store.NewMemory(""), b)
	r := e.pair(t)
	e.start(t)
	e.v.Push(r.ID, signupEvent("lr_LLLLLLLLLLLLLLLLLLLLLA", target))
	if k := key(t, e.v); k.Rules == nil ||
		*k.Rules != (wire.Rules{MinLength: 0, MaxLength: wire.MaxRuleLength, PasswordRules: "minlength: 9"}) { //nolint:gosec // G101: a form's passwordrules, no credential
		t.Fatalf("rules %+v", k.Rules)
	}
	if testing.Short() {
		return
	}
	b.cmu.Lock()
	b.block = true
	b.cmu.Unlock()
	start := time.Now()
	e.v.Push(r.ID, signupEvent("lr_LLLLLLLLLLLLLLLLLLLLLB", target))
	rep := report(t, e.v)
	if rep.Outcome != wire.OutcomeBackendUnavailable || rep.Detail != "timeout" || time.Since(start) > 10*time.Second {
		t.Fatalf("report %+v after %v", rep, time.Since(start))
	}
}
