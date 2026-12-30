// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/bus"
	"github.com/Schildkrote/oiaf/core/internal/challenge"
	"github.com/Schildkrote/oiaf/core/internal/config"
	"github.com/Schildkrote/oiaf/core/internal/discovery"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/policy"
	"github.com/Schildkrote/oiaf/core/internal/risk"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

// policyFailStore is a storage.Store whose read-only readiness probe fails
// with an error that must never be exposed to clients.
type policyFailStore struct {
	storage.Store
	err error
}

func (s *policyFailStore) Policies(context.Context) storage.PolicyStore {
	return &failPolicyStore{err: s.err}
}

type failPolicyStore struct {
	storage.PolicyStore
	err error
}

func (s *failPolicyStore) List(context.Context) ([]*types.Policy, error) {
	return nil, s.err
}

// checkerStore implements the optional ReadinessChecker interface.
type checkerStore struct {
	storage.Store
	readyErr error
}

func (s *checkerStore) Policies(context.Context) storage.PolicyStore {
	panic("Policies must not be called when ReadinessChecker is implemented")
}

func (s *checkerStore) Ready(context.Context) error {
	return s.readyErr
}

func newTestServer(t *testing.T, store storage.Store) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Server.UIEnabled = false
	cfg.Server.MetricsEnabled = false
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditSvc := audit.New(store)
	totpSvc := mfa.NewTOTPService(store)
	pushSvc := mfa.NewPushService(store, 60)
	return New(
		cfg,
		store,
		logger,
		auth.New(store),
		auditSvc,
		policy.NewBuiltinEngine(store),
		risk.NewRuleEngine(risk.DefaultThresholds()),
		challenge.New(store, totpSvc, pushSvc, nil, auditSvc, 300, 5),
		totpSvc,
		pushSvc,
		nil,
		discovery.NewEngine(store, discovery.DefaultWeights()),
		nil,
		bus.New("test", nil),
	)
}

func doJSONRequest(t *testing.T, handler http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode JSON body %q: %v", rec.Body.String(), err)
	}
	return body
}

func TestReadyzReadyWithHealthyStore(t *testing.T) {
	srv := newTestServer(t, storage.NewMemoryStore())
	handler := srv.Handler()

	rec := doJSONRequest(t, handler, http.MethodGet, "/readyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	body := decodeJSON(t, rec)
	if body["status"] != "ready" {
		t.Fatalf("/readyz status = %q, want ready", body["status"])
	}

	rec = doJSONRequest(t, handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
	if body := decodeJSON(t, rec); body["status"] != "ok" {
		t.Fatalf("/healthz status = %q, want ok", body["status"])
	}
}

func TestReadyzNotReadyBeforeInitialization(t *testing.T) {
	srv := newTestServer(t, storage.NewMemoryStore())
	srv.initialized.Store(false)
	handler := srv.Handler()

	rec := doJSONRequest(t, handler, http.MethodGet, "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	body := decodeJSON(t, rec)
	if body["status"] != "not_ready" || body["error"] == "" {
		t.Fatalf("/readyz body = %#v, want status not_ready with non-empty error", body)
	}

	// Liveness must stay independent of readiness.
	rec = doJSONRequest(t, handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200 while not ready", rec.Code)
	}
}

func TestReadyzNotReadyWhileShuttingDown(t *testing.T) {
	srv := newTestServer(t, storage.NewMemoryStore())
	handler := srv.Handler()
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	rec := doJSONRequest(t, handler, http.MethodGet, "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	body := decodeJSON(t, rec)
	if body["status"] != "not_ready" || body["error"] == "" {
		t.Fatalf("/readyz body = %#v, want status not_ready with non-empty error", body)
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "secret") {
		t.Fatalf("/readyz leaked unexpected detail: %s", rec.Body.String())
	}

	rec = doJSONRequest(t, handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200 while shutting down", rec.Code)
	}
}

func TestReadyzStoreFailureHidesErrorDetail(t *testing.T) {
	const secret = "secret-dsn-postgres://user:pass@internal/db"
	srv := newTestServer(t, &policyFailStore{err: errors.New(secret)})
	handler := srv.Handler()

	rec := doJSONRequest(t, handler, http.MethodGet, "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	if strings.Contains(raw, secret) || strings.Contains(raw, "postgres") || strings.Contains(raw, "pass") {
		t.Fatalf("/readyz leaked store error detail: %s", raw)
	}
	body := decodeJSON(t, rec)
	if body["status"] != "not_ready" || body["error"] == "" {
		t.Fatalf("/readyz body = %#v, want status not_ready with non-empty error", body)
	}

	rec = doJSONRequest(t, handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200 while store is failing", rec.Code)
	}
}

func TestReadyzUsesOptionalReadinessChecker(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		srv := newTestServer(t, &checkerStore{readyErr: nil})
		rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/readyz")
		if rec.Code != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if body := decodeJSON(t, rec); body["status"] != "ready" {
			t.Fatalf("/readyz status = %q, want ready", body["status"])
		}
	})

	t.Run("failing", func(t *testing.T) {
		const secret = "secret-readiness-error"
		srv := newTestServer(t, &checkerStore{readyErr: errors.New(secret)})
		rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/readyz")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503; body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("/readyz leaked ReadinessChecker error: %s", rec.Body.String())
		}
		if body := decodeJSON(t, rec); body["status"] != "not_ready" || body["error"] == "" {
			t.Fatalf("/readyz body = %#v, want status not_ready with non-empty error", body)
		}
	})
}

func TestVersionReportsBuildMetadata(t *testing.T) {
	oldName, oldVersion, oldCommit, oldBuildDate := Name, Version, Commit, BuildDate
	t.Cleanup(func() {
		Name, Version, Commit, BuildDate = oldName, oldVersion, oldCommit, oldBuildDate
	})
	Name = "oiaf-test"
	Version = "v1.2.3-test"
	Commit = "abc1234"
	BuildDate = "2026-12-29T00:00:00Z"

	srv := newTestServer(t, storage.NewMemoryStore())
	rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/version")
	if rec.Code != http.StatusOK {
		t.Fatalf("/version status = %d, want 200", rec.Code)
	}
	body := decodeJSON(t, rec)
	want := map[string]string{
		"name":       "oiaf-test",
		"version":    "v1.2.3-test",
		"commit":     "abc1234",
		"build_date": "2026-12-29T00:00:00Z",
	}
	if len(body) != len(want) {
		t.Fatalf("/version fields = %#v, want %#v", body, want)
	}
	for key, value := range want {
		if body[key] != value {
			t.Fatalf("/version[%q] = %q, want %q", key, body[key], value)
		}
	}
}
