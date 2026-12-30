// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/Schildkrote/oiaf/core/internal/api"
	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/bus"
	"github.com/Schildkrote/oiaf/core/internal/challenge"
	"github.com/Schildkrote/oiaf/core/internal/config"
	"github.com/Schildkrote/oiaf/core/internal/discovery"
	"github.com/Schildkrote/oiaf/core/internal/inventory"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/middleware"
	"github.com/Schildkrote/oiaf/core/internal/policy"
	"github.com/Schildkrote/oiaf/core/internal/risk"
	"github.com/Schildkrote/oiaf/core/internal/storage"
)

// Build metadata reported by GET /version. These are variables so release
// builds can override them with -ldflags -X; the defaults deliberately avoid
// claiming a release version or a verified build when no metadata was injected.
var (
	Name      = "oiaf"
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// ReadinessChecker may optionally be implemented by a store to provide a
// lightweight local readiness probe. When it is not implemented, /readyz falls
// back to a read-only Policies().List() call against the store.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
}

type Server struct {
	cfg       *config.Config
	logger    *slog.Logger
	store     storage.Store
	auth      *auth.Authenticator
	audit     *audit.Service
	policy    *policy.BuiltinEngine
	risk      *risk.RuleEngine
	challenge *challenge.Service
	totp      *mfa.TOTPService
	push      *mfa.PushService
	webauthn  *mfa.WebAuthnService
	discovery *discovery.Engine
	inventory *inventory.Scanner
	bus       *bus.Emitter
	http      *http.Server
	// initialized becomes true once New has wired the server and becomes false
	// only in tests that need to exercise the pre-initialization readiness path.
	initialized atomic.Bool
	// draining is set before http.Server.Shutdown so readiness fails closed as
	// soon as shutdown begins.
	draining atomic.Bool
}

func New(cfg *config.Config, store storage.Store, logger *slog.Logger, authSvc *auth.Authenticator, auditSvc *audit.Service, policyEngine *policy.BuiltinEngine, riskEngine *risk.RuleEngine, challengeSvc *challenge.Service, totpSvc *mfa.TOTPService, pushSvc *mfa.PushService, webauthnSvc *mfa.WebAuthnService, discoveryEngine *discovery.Engine, inventoryScanner *inventory.Scanner, busEmitter *bus.Emitter) *Server {
	s := &Server{
		cfg:       cfg,
		logger:    logger,
		store:     store,
		auth:      authSvc,
		audit:     auditSvc,
		policy:    policyEngine,
		risk:      riskEngine,
		challenge: challengeSvc,
		totp:      totpSvc,
		push:      pushSvc,
		webauthn:  webauthnSvc,
		discovery: discoveryEngine,
		inventory: inventoryScanner,
		bus:       busEmitter,
	}
	s.http = &http.Server{
		Addr:    cfg.Server.Addr,
		Handler: s.Handler(),
	}
	s.initialized.Store(true)
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /readyz", s.handleReadyz)

	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"name":       Name,
			"version":    Version,
			"commit":     Commit,
			"build_date": BuildDate,
		})
	})

	if s.cfg != nil && s.cfg.Server.MetricsEnabled {
		mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("# oiaf metrics placeholder\n"))
		})
	}

	apiHandler := api.NewHandler(s.store, s.auth, s.audit, s.policy, s.risk, s.challenge, s.totp, s.push, s.webauthn, s.discovery, s.inventory, s.bus, s.logger)
	authMiddleware := auth.Middleware(s.auth)
	apiHandler.RegisterRoutes(mux, authMiddleware)

	if s.cfg != nil && s.cfg.Server.UIEnabled {
		mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html><body><h1>OIAF Admin UI</h1><p>Coming soon.</p></body></html>"))
		})
	}

	var handler http.Handler = mux
	handler = middleware.RequestLogger(s.logger)(handler)
	handler = middleware.BodyLimit(1 << 20)(handler)
	handler = middleware.Recover(s.logger)(handler)
	handler = middleware.SecurityHeaders(handler)
	handler = middleware.RequestID(handler)

	return handler
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !s.initialized.Load() || s.cfg == nil || s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"error":  "server is not initialized",
		})
		return
	}
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"error":  "server is shutting down",
		})
		return
	}

	if err := s.checkStoreReady(r.Context()); err != nil {
		// Do not return the raw store error: it may contain file paths, DSNs,
		// tokens, or other sensitive configuration.
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"error":  "store unavailable",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) checkStoreReady(ctx context.Context) error {
	if checker, ok := s.store.(ReadinessChecker); ok {
		return checker.Ready(ctx)
	}
	policies := s.store.Policies(ctx)
	if policies == nil {
		return errors.New("store returned nil policy store")
	}
	_, err := policies.List(ctx)
	return err
}

func (s *Server) Start() error {
	s.logger.Info("starting server", "addr", s.cfg.Server.Addr)
	if s.cfg.Server.TLSCertFile != "" && s.cfg.Server.TLSKeyFile != "" {
		return s.http.ListenAndServeTLS(s.cfg.Server.TLSCertFile, s.cfg.Server.TLSKeyFile)
	}
	return s.http.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.draining.Store(true)
	return s.http.Shutdown(ctx)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
