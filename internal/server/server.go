// Package server is the module's main process over HTTP: health, the MCP tools, the hub's /hub/v1 endpoints (status,
// setup, delete, the outbox and its results, the tab and its forms) and the receiver API on the public sub-path of the
// app API. Every door but health checks the hub's signed token before anything is routed (family-hub
// docs/CONTRACT.md).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/devXpro/family-hub/pkg/contract"
	"github.com/devXpro/family-hub/pkg/contract/outbox"

	"github.com/devXpro/vault/internal/core"
)

// maxPerson bounds a person id in the path.
const maxPerson = 256

// maxHubBody bounds the bodies of a result, a tab action and a form: a form carries a bundle of at most 3 KiB.
const maxHubBody = 32 << 10

// Config is what the handler needs.
type Config struct {
	Service  *core.Service
	Verifier *contract.Verifier
	Log      *slog.Logger
	Version  string
	// OutboxPoll is how often a held GET /hub/v1/outbox looks at the outbox; 0: outbox.DefaultPoll.
	OutboxPoll time.Duration
}

type server struct {
	svc     *core.Service
	log     *slog.Logger
	version string
}

// New returns the module's HTTP handler.
func New(cfg Config) http.Handler {
	s := &server{svc: cfg.Service, log: cfg.Log, version: cfg.Version}
	if s.log == nil {
		s.log = slog.Default()
	}
	v := cfg.Verifier
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.Handle("/mcp", v.Middleware(contract.ScopeMCP)(s.mcpHandler()))

	mux.Handle("GET "+contract.PathStatus, v.Middleware(contract.ScopeStatus)(http.HandlerFunc(s.hubStatus)))
	setup := v.Middleware(contract.ScopeSetup)(http.HandlerFunc(s.setup))
	mux.Handle("GET "+contract.PathSetup, setup)
	mux.Handle("PUT "+contract.PathSetup, setup)
	mux.Handle("DELETE "+contract.PathAccount, v.Middleware(contract.ScopeDelete)(http.HandlerFunc(s.deleteAccount)))
	mux.Handle("DELETE "+contract.PathPerson, v.Middleware(contract.ScopeDelete)(http.HandlerFunc(s.deletePerson)))

	(&outbox.Handler{Store: s.svc.Outbox(), Poll: cfg.OutboxPoll}).Register(mux, v)
	mux.Handle("POST "+contract.PathNotifyResult, v.Middleware(contract.ScopeNotify)(http.HandlerFunc(s.result)))
	tab := v.Middleware(contract.ScopeTab)
	mux.Handle("GET "+contract.PathTab, tab(http.HandlerFunc(s.tab)))
	mux.Handle("POST "+contract.PathTabAction, tab(http.HandlerFunc(s.tabAction)))
	mux.Handle("GET "+contract.PathTabPage, tab(http.HandlerFunc(s.tabPage)))
	mux.Handle("POST "+contract.PathTabExport, tab(http.HandlerFunc(s.tabExport)))
	form := v.Middleware(contract.ScopeForm)
	mux.Handle("GET "+contract.PathForm, form(http.HandlerFunc(s.formGet)))
	mux.Handle("POST "+contract.PathForm, form(http.HandlerFunc(s.formPost)))
	mux.Handle("GET "+contract.PathUsage, v.Middleware(contract.ScopeUsage)(http.HandlerFunc(s.usage)))

	// http.api is /api for the public sub-path only (PROTOCOL §11): the receivers call it. Everything else under
	// /api takes an app identity first and then answers 404.
	mux.Handle("/api/public/", v.PublicMiddleware()(http.HandlerFunc(s.receiver)))
	mux.Handle("/api/", v.Middleware(contract.ScopeApp)(http.NotFoundHandler()))
	return mux
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok"))
}

func (s *server) hubStatus(w http.ResponseWriter, r *http.Request) {
	st := contract.Status{Configured: true, Healthy: true}
	if err := s.svc.Healthy(r.Context()); err != nil {
		st.Healthy, st.Detail = false, "the database does not answer"
	}
	writeJSON(w, http.StatusOK, st)
}

// setup: the module has no setup fields. A PUT with values names keys that do not exist: 400.
func (s *server) setup(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req contract.SetupRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, maxHubBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || len(req.Values) > 0 {
			writeJSON(w, http.StatusBadRequest, hubError{Error: "invalid", Message: "this module has no setup fields"})
			return
		}
	}
	writeJSON(w, http.StatusOK, contract.SetupState{Fields: map[string]bool{}, Configured: true})
}

func caller(r *http.Request) core.Caller {
	c, _ := contract.ClaimsFromContext(r.Context())
	return core.Caller{Acc: c.Account, Sub: c.Subject, Client: c.Client}
}

func (s *server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.DeleteAccount(r.Context(), caller(r).Acc); err != nil {
		s.log.Error("an account could not be deleted", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.log.Info("account deleted")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) deletePerson(w http.ResponseWriter, r *http.Request) {
	c := caller(r)
	person := r.PathValue("person")
	// The hub names the person being erased in sub too (family-hub docs/CONTRACT.md, "Person delete").
	if person == "" || len(person) > maxPerson || !utf8.ValidString(person) || person != c.Sub {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := s.svc.DeletePerson(r.Context(), c.Acc, person); err != nil {
		s.log.Error("a person could not be deleted", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	s.log.Info("person deleted")
	w.WriteHeader(http.StatusNoContent)
}

// result takes the hub's result of an item of the outbox: 204, also for an id the module does not know.
func (s *server) result(w http.ResponseWriter, r *http.Request) {
	var res contract.NotifyResult
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHubBody)).Decode(&res); err != nil {
		writeJSON(w, http.StatusBadRequest, hubError{Error: "invalid", Message: "the body is not a result"})
		return
	}
	if err := s.svc.Result(r.Context(), caller(r), res); err != nil {
		s.log.Error("a result could not be taken", "err", err)
		writeJSON(w, http.StatusInternalServerError, hubError{Error: "internal", Message: "the result could not be taken"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// withLanguage is the request's context with the language the hub sent in Accept-Language and the person's display
// name from the identity (a receiver of the person's own, such as the browser module's, is shown with it).
func withLanguage(r *http.Request) context.Context {
	c, _ := contract.ClaimsFromContext(r.Context())
	return core.WithPersonName(core.WithLanguage(r.Context(), r.Header.Get("Accept-Language")), c.Name)
}

func (s *server) tab(w http.ResponseWriter, r *http.Request) {
	doc, err := s.svc.Tab(withLanguage(r), caller(r))
	if err != nil {
		s.log.Error("a tab could not be made", "err", err)
		writeJSON(w, http.StatusInternalServerError, hubError{Error: "internal", Message: "The screen could not be made."})
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *server) tabAction(w http.ResponseWriter, r *http.Request) {
	var req contract.TabActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHubBody)).Decode(&req); err != nil ||
		!contract.ValidTabActionRequest(req) {
		writeJSON(w, http.StatusBadRequest, hubError{Error: "invalid", Message: "The request is not a tab action."})
		return
	}
	res, err := s.svc.TabAction(withLanguage(r), caller(r), req)
	s.answer(w, res, err, "a tab action failed")
}

// tabExport answers an export action of the iPhone app: the list of the logins, or their bundles (PROTOCOL §5).
func (s *server) tabExport(w http.ResponseWriter, r *http.Request) {
	var req contract.TabExportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHubBody)).Decode(&req); err != nil ||
		!contract.ValidTabExportRequest(req) {
		writeJSON(w, http.StatusBadRequest, hubError{Error: "invalid", Message: "The request is not an export."})
		return
	}
	res, err := s.svc.TabExport(withLanguage(r), caller(r), req)
	s.answer(w, res, err, "an export failed")
}

// tabPage answers a row's page, or 404 gone for a row the person does not have (now).
func (s *server) tabPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, err := s.svc.TabPage(withLanguage(r), caller(r), q.Get("section"), q.Get("row"))
	s.answer(w, page, err, "a page could not be made")
}

func (s *server) formGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := contract.TabActionRequest{Section: q.Get("section"), Row: q.Get("row"), Action: q.Get("action")}
	st, err := s.svc.FormGet(withLanguage(r), caller(r), r.PathValue("form"), req)
	s.answer(w, st, err, "a form could not be read")
}

func (s *server) formPost(w http.ResponseWriter, r *http.Request) {
	var req contract.FormRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHubBody)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, hubError{Error: "invalid", Message: "The request is not a form."})
		return
	}
	res, err := s.svc.FormPost(withLanguage(r), caller(r), r.PathValue("form"), req)
	s.answer(w, res, err, "a form could not be taken")
}

// answer writes a 200 with v, a refusal with its sentence, or a 500 that names nothing.
func (s *server) answer(w http.ResponseWriter, v any, err error, what string) {
	var ref *core.Refusal
	switch {
	case errors.As(err, &ref):
		writeJSON(w, ref.Status, contract.FormRefusal{Error: ref.Code, Message: ref.Message, Field: ref.Field})
	case err != nil:
		s.log.Error(what, "err", err)
		writeJSON(w, http.StatusInternalServerError, hubError{Error: "internal", Message: "Something went wrong. Try again."})
	default:
		writeJSON(w, http.StatusOK, v)
	}
}

// receiver serves the receiver API: POST /api/public/v1/<op> (PROTOCOL §8).
func (s *server) receiver(w http.ResponseWriter, r *http.Request) {
	op, ok := receiverOp(r)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, contract.MaxPublicBodyBytes+1))
	if err != nil || len(body) > contract.MaxPublicBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
		return
	}
	res, err := s.svc.Receive(r.Context(), op, body)
	var ae *core.APIError
	switch {
	case errors.As(err, &ae):
		if ae.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(ae.RetryAfter))
		}
		writeJSON(w, ae.Status, map[string]string{"error": ae.Code})
	case err != nil:
		if r.Context().Err() == nil {
			s.log.Error("a receiver call failed", "op", op, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		}
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

func receiverOp(r *http.Request) (string, bool) {
	const prefix = "/api/public/v1/"
	if r.Method != http.MethodPost || len(r.URL.Path) <= len(prefix) || r.URL.Path[:len(prefix)] != prefix {
		return "", false
	}
	op := r.URL.Path[len(prefix):]
	for _, c := range op {
		if (c < 'a' || c > 'z') && c != '_' {
			return "", false
		}
	}
	return op, true
}

type hubError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
