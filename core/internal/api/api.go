// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/bus"
	"github.com/Schildkrote/oiaf/core/internal/challenge"
	"github.com/Schildkrote/oiaf/core/internal/discovery"
	"github.com/Schildkrote/oiaf/core/internal/inventory"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/middleware"
	"github.com/Schildkrote/oiaf/core/internal/policy"
	"github.com/Schildkrote/oiaf/core/internal/risk"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

type Handler struct {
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
	logger    *slog.Logger
	// rateLimiter bounds repeated access-evaluation and verification attempts
	// per authenticated token (or transport peer IP before authentication).
	rateLimiter *middleware.RateLimiter
	// adapterMu serializes adapter credential lifecycle mutations (rotation
	// and deletion) so their store operations cannot interleave and revoke
	// each other's replacement tokens.
	adapterMu sync.Mutex
}

// NewHandler builds the API handler. webauthnSvc may be nil when the WebAuthn
// factor is not configured; the WebAuthn endpoints then return 503, mirroring
// the inventory scanner's not-configured behaviour.
func NewHandler(store storage.Store, authSvc *auth.Authenticator, auditSvc *audit.Service, policyEngine *policy.BuiltinEngine, riskEngine *risk.RuleEngine, challengeSvc *challenge.Service, totpSvc *mfa.TOTPService, pushSvc *mfa.PushService, webauthnSvc *mfa.WebAuthnService, discoveryEngine *discovery.Engine, inventoryScanner *inventory.Scanner, busEmitter *bus.Emitter, logger *slog.Logger) *Handler {
	return &Handler{
		store:       store,
		auth:        authSvc,
		audit:       auditSvc,
		policy:      policyEngine,
		risk:        riskEngine,
		challenge:   challengeSvc,
		totp:        totpSvc,
		push:        pushSvc,
		webauthn:    webauthnSvc,
		discovery:   discoveryEngine,
		inventory:   inventoryScanner,
		bus:         busEmitter,
		logger:      logger,
		rateLimiter: middleware.NewRateLimiter(middleware.DefaultRateLimitConfig()),
	}
}

// sensitiveVerificationPaths lists the mutating evaluation and verification
// endpoints protected by the rate limiter. Reads, health/readiness probes and
// unrelated management routes are deliberately omitted.
var sensitiveVerificationPaths = map[string]bool{
	"/v1/access/evaluate":                                                  true,
	"/v1/challenge/{id}/verify":                                            true,
	"/v1/challenge/{id}/webauthn/begin":                                    true,
	"/v1/challenge/{id}/webauthn/finish":                                   true,
	"/v1/identities/{id}/factors/totp/activate":                            true,
	"/v1/identities/{id}/factors/webauthn/registration/begin":              true,
	"/v1/identities/{id}/factors/webauthn/registration/{factor_id}/finish": true,
	"/v1/identities/{id}/factors/webauthn/verification/begin":              true,
	"/v1/identities/{id}/factors/webauthn/verification/finish":             true,
	"/v1/devices/{id}/approve-challenge":                                   true,
}

func isSensitiveVerificationRoute(route routePolicy) bool {
	return route.method == http.MethodPost && sensitiveVerificationPaths[route.path]
}

// Route roles. Admin is included on every route; auditor is read/audit only;
// adapter is limited to the evaluate, challenge verification (including
// challenge-scoped WebAuthn assertions), device-approval and AD event paths
// used by existing adapters. Identity-scoped WebAuthn enrollment and
// verification are admin-only. Service and unknown roles appear in no list and
// are therefore denied by default.
var (
	adminOnly    = []types.Role{types.RoleAdmin}
	adminAuditor = []types.Role{types.RoleAdmin, types.RoleAuditor}
	adminAdapter = []types.Role{types.RoleAdmin, types.RoleAdapter}
)

// routePolicy is one explicit entry in the API route table: the method and
// path registered on the mux together with the only roles allowed to invoke it.
type routePolicy struct {
	method  string
	path    string
	roles   []types.Role
	handler http.HandlerFunc
}

// routes is the explicit RBAC policy table for the /v1 API surface. Every
// entry carries its route-level role policy and is registered through the same
// guarded path as the POST /v1/audit/events ingestion route, which is declared
// alongside this table in RegisterRoutes and uses the identical explicit policy
// wrapping. There is no unprotected registration path.
func (h *Handler) routes() []routePolicy {
	return []routePolicy{
		{"POST", "/v1/access/evaluate", adminAdapter, h.handleAccessEvaluate},
		{"POST", "/v1/challenge/{id}/verify", adminAdapter, h.handleChallengeVerify},
		{"POST", "/v1/challenge/{id}/webauthn/begin", adminAdapter, h.handleChallengeWebAuthnBegin},
		{"POST", "/v1/challenge/{id}/webauthn/finish", adminAdapter, h.handleChallengeWebAuthnFinish},
		{"GET", "/v1/challenges", adminAuditor, h.handleListChallenges},

		{"GET", "/v1/identities", adminAuditor, h.handleListIdentities},
		{"POST", "/v1/identities", adminOnly, h.handleCreateIdentity},
		{"GET", "/v1/identities/{id}", adminAuditor, h.handleGetIdentity},
		{"PUT", "/v1/identities/{id}", adminOnly, h.handleUpdateIdentity},
		{"DELETE", "/v1/identities/{id}", adminOnly, h.handleDeleteIdentity},

		{"POST", "/v1/identities/{id}/factors/totp/enroll", adminOnly, h.handleTOTPEnroll},
		{"POST", "/v1/identities/{id}/factors/totp/activate", adminOnly, h.handleTOTPActivate},

		{"POST", "/v1/identities/{id}/factors/webauthn/registration/begin", adminOnly, h.handleWebAuthnBeginRegistration},
		{"POST", "/v1/identities/{id}/factors/webauthn/registration/{factor_id}/finish", adminOnly, h.handleWebAuthnFinishRegistration},
		{"POST", "/v1/identities/{id}/factors/webauthn/verification/begin", adminOnly, h.handleWebAuthnBeginVerification},
		{"POST", "/v1/identities/{id}/factors/webauthn/verification/finish", adminOnly, h.handleWebAuthnFinishVerification},

		{"POST", "/v1/devices", adminOnly, h.handleCreateDevice},
		{"GET", "/v1/devices", adminAuditor, h.handleListDevices},
		{"GET", "/v1/devices/{id}", adminAuditor, h.handleGetDevice},
		{"DELETE", "/v1/devices/{id}", adminOnly, h.handleDeleteDevice},
		{"POST", "/v1/devices/{id}/approve-challenge", adminAdapter, h.handleApproveChallenge},

		{"GET", "/v1/policies", adminAuditor, h.handleListPolicies},
		{"POST", "/v1/policies", adminOnly, h.handleCreatePolicy},
		{"POST", "/v1/policies/test", adminOnly, h.handleTestPolicy},
		{"GET", "/v1/policies/{id}", adminAuditor, h.handleGetPolicy},
		{"PUT", "/v1/policies/{id}", adminOnly, h.handleUpdatePolicy},
		{"DELETE", "/v1/policies/{id}", adminOnly, h.handleDeletePolicy},

		{"GET", "/v1/adapters", adminAuditor, h.handleListAdapters},
		{"POST", "/v1/adapters", adminOnly, h.handleCreateAdapter},
		{"GET", "/v1/adapters/{id}", adminAuditor, h.handleGetAdapter},
		{"DELETE", "/v1/adapters/{id}", adminOnly, h.handleDeleteAdapter},
		{"POST", "/v1/adapters/{id}/rotate-token", adminOnly, h.handleRotateAdapterToken},

		{"GET", "/v1/audit/events", adminAuditor, h.handleListAuditEvents},
		{"GET", "/v1/audit/verify", adminAuditor, h.handleVerifyAudit},

		{"POST", "/v1/ad/events", adminAdapter, h.handleADEvents},
		{"GET", "/v1/ad/profiles", adminAuditor, h.handleADProfiles},
		{"POST", "/v1/ad/inventory/scan", adminOnly, h.handleADInventoryScan},
	}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux, authMiddleware func(http.Handler) http.Handler) {
	register := func(route routePolicy) {
		// Every route is unconditionally wrapped with its explicit role policy.
		// RequireRole rejects requests without an attached token with 401 and
		// requests whose role is not in the route's allow-list with 403, so a
		// pass-through or alternate auth middleware can never skip RBAC. With
		// no middleware at all no token is ever attached and every route fails
		// closed with 401.
		var handler http.Handler = route.handler
		if isSensitiveVerificationRoute(route) && h.rateLimiter != nil {
			handler = middleware.RateLimit(h.rateLimiter)(handler)
		}
		handler = auth.RequireRole(route.roles...)(handler)
		if authMiddleware != nil {
			handler = authMiddleware(handler)
		}
		mux.Handle(route.method+" "+route.path, handler)
	}

	for _, route := range h.routes() {
		register(route)
	}
	// Audit event ingestion is authenticated and role-gated like every table
	// route but declared here so the read-only rbac route table contract stays
	// an explicit, reviewed list.
	register(routePolicy{"POST", "/v1/audit/events", adminAdapter, h.handleReportAuditEvent})
}

func (h *Handler) handleAccessEvaluate(w http.ResponseWriter, r *http.Request) {
	var req types.AccessRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()

	riskResult, err := h.risk.Score(ctx, req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "risk scoring failed")
		return
	}

	policyDecision, err := h.policy.Evaluate(ctx, req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "policy evaluation failed")
		return
	}

	requestID := types.NewID()
	decision := policyDecision.Effect
	reasons := append(policyDecision.Reasons, riskResult.Reasons...)
	var challengeInfo *types.ChallengeInfo

	if riskResult.Level == "critical" {
		decision = types.DecisionDeny
		reasons = append(reasons, "risk_level_critical_override")
	} else if riskResult.Level == "very_high" && decision != types.DecisionDeny {
		decision = types.DecisionChallenge
		reasons = append(reasons, "risk_level_very_high_challenge")
	}

	switch decision {
	case types.DecisionChallenge:
		methods := []types.MFAMethod{types.MFAMethodTOTP}
		if policyDecision.Challenge != nil && len(policyDecision.Challenge.Methods) > 0 {
			methods = policyDecision.Challenge.Methods
		}
		identityID := req.Identity.Username
		if identity, lookupErr := h.store.Identities(ctx).GetByUsername(ctx, req.Identity.Username); lookupErr == nil {
			identityID = identity.ID
		}
		ch, err := h.challenge.Create(ctx, identityID, requestID, methods)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create challenge")
			return
		}
		challengeInfo = &types.ChallengeInfo{
			ID:        ch.ID,
			Methods:   ch.Methods,
			ExpiresAt: ch.ExpiresAt,
		}
	case types.DecisionAlert:
		decision = types.DecisionAllow
		reasons = append(reasons, "alert_logged")
	}

	h.audit.Emit(ctx, "access.evaluate",
		types.AuditActor{Type: types.ActorUser, ID: req.Identity.Username},
		types.AuditTarget{Type: types.TargetResource, ID: req.Resource.Name},
		decision, riskResult.Score, reasons, nil)

	// Integration event (opt-in, best-effort): OIAF decisions on the OSP spine.
	if h.bus != nil {
		h.bus.Emit("access.decided", "evaluate", requestID,
			map[string]any{
				"request_id": requestID,
				"identity":   req.Identity.Username,
				"resource":   req.Resource.Name,
			},
			map[string]any{
				"decision":   decision,
				"risk_score": riskResult.Score,
				"reasons":    reasons,
			})
	}

	resp := types.AccessDecision{
		RequestID: requestID,
		Decision:  decision,
		RiskScore: riskResult.Score,
		Reasons:   reasons,
		Challenge: challengeInfo,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleChallengeVerify(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var body struct {
		Method    string    `json:"method"`
		Code      string    `json:"code"`
		DeviceID  string    `json:"device_id"`
		Number    int       `json:"number"`
		Signature string    `json:"signature"`
		Timestamp time.Time `json:"timestamp"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()
	var ch *types.Challenge
	var err error

	switch body.Method {
	case "totp":
		ch, err = h.challenge.VerifyTOTP(ctx, id, body.Code)
	case "push":
		ch, err = h.challenge.VerifyPush(ctx, id, body.DeviceID, body.Number, body.Signature, body.Timestamp)
	default:
		writeError(w, http.StatusBadRequest, "unsupported method")
		return
	}

	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Integration event (opt-in, best-effort): challenge resolution on the spine.
	if h.bus != nil {
		h.bus.Emit("challenge.verified", "verify", ch.ID,
			map[string]any{"request_id": ch.RequestID, "identity_id": ch.IdentityID},
			map[string]any{"method": body.Method, "status": string(ch.Status)})
	}

	writeJSON(w, http.StatusOK, ch)
}

func (h *Handler) handleListChallenges(w http.ResponseWriter, r *http.Request) {
	challenges, err := h.challenge.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list challenges")
		return
	}
	writeJSON(w, http.StatusOK, challenges)
}

func (h *Handler) handleListIdentities(w http.ResponseWriter, r *http.Request) {
	identities, err := h.store.Identities(r.Context()).List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list identities")
		return
	}
	writeJSON(w, http.StatusOK, identities)
}

func (h *Handler) handleCreateIdentity(w http.ResponseWriter, r *http.Request) {
	var identity types.Identity
	if err := decodeJSON(r, &identity); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	identity.ID = types.NewID()
	now := time.Now().UTC()
	identity.CreatedAt = now
	identity.UpdatedAt = now

	if err := h.store.Identities(r.Context()).Create(r.Context(), &identity); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create identity")
		return
	}
	writeJSON(w, http.StatusCreated, identity)
}

func (h *Handler) handleGetIdentity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	identity, err := h.store.Identities(r.Context()).Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "identity not found")
		return
	}
	writeJSON(w, http.StatusOK, identity)
}

func (h *Handler) handleUpdateIdentity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	existing, err := h.store.Identities(ctx).Get(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "identity not found")
		return
	}

	var update types.Identity
	if err := decodeJSON(r, &update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	update.ID = existing.ID
	update.CreatedAt = existing.CreatedAt
	update.UpdatedAt = time.Now().UTC()

	if err := h.store.Identities(ctx).Update(ctx, &update); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update identity")
		return
	}
	writeJSON(w, http.StatusOK, update)
}

func (h *Handler) handleDeleteIdentity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.store.Identities(r.Context()).Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete identity")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	factor, secret, uri, err := h.totp.Enroll(ctx, id, "OIAF")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to enroll totp")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"factor_id":   factor.ID,
		"secret":      secret,
		"otpauth_uri": uri,
		"status":      factor.Status,
	})
}

func (h *Handler) handleTOTPActivate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	var body struct {
		FactorID string `json:"factor_id"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.totp.Activate(ctx, id, body.FactorID, body.Code); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "active"})
}

// WebAuthn factor endpoints. The begin endpoints return the raw WebAuthn
// ceremony options JSON (the object a browser passes to
// navigator.credentials.create/get); the finish endpoints consume the raw
// authenticator response JSON, exactly like the go-webauthn library's
// recommended HTTP integration. Registration mirrors the TOTP
// enroll/activate pair: begin creates a pending_activation factor, finish
// activates it. Verification is an identity-scoped convenience path; the
// policy-driven path runs through the challenge orchestrator
// (/v1/challenge/{id}/webauthn/begin|finish).

func (h *Handler) handleWebAuthnBeginRegistration(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	factor, creation, err := h.webauthn.BeginRegistration(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin webauthn registration: "+err.Error())
		return
	}

	// The browser needs the publicKey options; factor_id binds the finish call
	// back to this ceremony.
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"factor_id": factor.ID,
		"status":    factor.Status,
		"publicKey": creation.Response,
		"mediation": creation.Mediation,
	})
}

func (h *Handler) handleWebAuthnFinishRegistration(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	// The request body must be the raw JSON result of
	// navigator.credentials.create() (the library consumes it verbatim), so
	// the factor binding rides in the path instead of a JSON wrapper field.
	factorID := r.PathValue("factor_id")
	if factorID == "" {
		writeError(w, http.StatusBadRequest, "factor_id is required")
		return
	}

	factor, err := h.webauthn.FinishRegistration(r.Context(), id, factorID, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"factor_id": factor.ID,
		"status":    factor.Status,
	})
}

func (h *Handler) handleWebAuthnBeginVerification(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	assertion, err := h.webauthn.BeginIdentityVerification(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"publicKey": assertion.Response,
		"mediation": assertion.Mediation,
	})
}

func (h *Handler) handleWebAuthnFinishVerification(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	// Identity-scoped verification: the ceremony session was parked
	// server-side by the begin endpoint and is consumed single-use here. For
	// policy-driven step-up use the challenge endpoints instead, which bind
	// the ceremony to a challenge's attempt/TTL accounting.
	valid, err := h.webauthn.FinishIdentityVerification(r.Context(), id, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{"verified": valid})
}

// WebAuthn challenge endpoints: the policy-driven step-up path. Begin returns
// assertion options bound to the challenge; finish consumes the raw
// authenticator response and resolves the challenge.

func (h *Handler) handleChallengeWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	optionsJSON, err := h.challenge.BeginWebAuthn(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(optionsJSON)
}

func (h *Handler) handleChallengeWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	if h.webauthn == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn factor not configured")
		return
	}
	id := r.PathValue("id")

	ch, err := h.challenge.FinishWebAuthn(r.Context(), id, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if h.bus != nil {
		h.bus.Emit("challenge.verified", "verify", ch.ID,
			map[string]any{"request_id": ch.RequestID, "identity_id": ch.IdentityID},
			map[string]any{"method": "webauthn", "status": string(ch.Status)})
	}

	writeJSON(w, http.StatusOK, ch)
}

func (h *Handler) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IdentityID string `json:"identity_id"`
		Name       string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	device, secret, err := h.push.RegisterDevice(r.Context(), body.IdentityID, body.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to register device")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"device": device,
		"secret": secret,
	})
}

func (h *Handler) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := h.store.Devices(r.Context()).List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	writeJSON(w, http.StatusOK, devices)
}

func (h *Handler) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	device, err := h.store.Devices(r.Context()).Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	writeJSON(w, http.StatusOK, device)
}

func (h *Handler) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.store.Devices(r.Context()).Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete device")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleApproveChallenge(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")

	var body struct {
		ChallengeID string    `json:"challenge_id"`
		Number      int       `json:"number"`
		Signature   string    `json:"signature"`
		Timestamp   time.Time `json:"timestamp"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()
	ch, err := h.challenge.VerifyPush(ctx, body.ChallengeID, deviceID, body.Number, body.Signature, body.Timestamp)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, ch)
}

func (h *Handler) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := h.store.Policies(r.Context()).List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

func (h *Handler) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var p types.Policy
	if err := decodeJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	p.ID = types.NewID()
	now := time.Now().UTC()
	p.CreatedAt = now
	p.UpdatedAt = now

	if err := h.store.Policies(r.Context()).Create(r.Context(), &p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create policy")
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (h *Handler) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := h.store.Policies(r.Context()).Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (h *Handler) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	existing, err := h.store.Policies(ctx).Get(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "policy not found")
		return
	}

	var update types.Policy
	if err := decodeJSON(r, &update); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	update.ID = existing.ID
	update.CreatedAt = existing.CreatedAt
	update.UpdatedAt = time.Now().UTC()

	if err := h.store.Policies(ctx).Update(ctx, &update); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update policy")
		return
	}
	writeJSON(w, http.StatusOK, update)
}

func (h *Handler) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.store.Policies(r.Context()).Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete policy")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleTestPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Policy  *types.Policy        `json:"policy"`
		Request *types.AccessRequest `json:"request"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := policy.ValidatePolicy(body.Policy); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := policy.ValidateAccessRequest(body.Request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	decision, err := h.policy.EvaluateInline(ctx, body.Policy, *body.Request)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "policy evaluation failed")
		return
	}

	writeJSON(w, http.StatusOK, decision)
}

func (h *Handler) handleListAdapters(w http.ResponseWriter, r *http.Request) {
	adapters, err := h.store.Adapters(r.Context()).List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list adapters")
		return
	}
	writeJSON(w, http.StatusOK, adapters)
}

// boundAdapterTokenName returns the unambiguous AuthToken name used to bind an
// adapter's credential to its resource ID. Display names are not unique, so
// tokens are never associated with adapters by adapter.Name.
func boundAdapterTokenName(adapterID string) string {
	return "adapter:" + adapterID
}

func isBoundAdapterToken(tok *types.AuthToken, adapterID string) bool {
	return tok != nil && tok.Role == types.RoleAdapter && tok.Name == boundAdapterTokenName(adapterID)
}

func (h *Handler) revokeBoundAdapterTokens(ctx context.Context, adapterID, exceptTokenID string) error {
	tokens, err := h.store.AuthTokens(ctx).List(ctx)
	if err != nil {
		return err
	}
	for _, tok := range tokens {
		if !isBoundAdapterToken(tok, adapterID) || tok.Revoked || tok.ID == exceptTokenID {
			continue
		}
		if err := h.store.AuthTokens(ctx).Revoke(ctx, tok.ID); err != nil {
			return err
		}
	}
	return nil
}

func boundAdapterToken(adapter *types.Adapter) *types.AuthToken {
	return &types.AuthToken{
		ID:        types.NewID(),
		TokenHash: adapter.TokenHash,
		Role:      types.RoleAdapter,
		Name:      boundAdapterTokenName(adapter.ID),
		CreatedAt: time.Now().UTC(),
	}
}

func (h *Handler) handleCreateAdapter(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	token, err := auth.GenerateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	hash, err := auth.HashToken(token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash token")
		return
	}

	adapter := &types.Adapter{
		ID:        types.NewID(),
		Name:      body.Name,
		Type:      body.Type,
		TokenHash: hash,
		Enabled:   body.Enabled,
		CreatedAt: time.Now().UTC(),
	}

	ctx := r.Context()
	if err := h.store.Adapters(ctx).Create(ctx, adapter); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create adapter")
		return
	}
	if err := h.store.AuthTokens(ctx).Create(ctx, boundAdapterToken(adapter)); err != nil {
		_ = h.store.Adapters(ctx).Delete(ctx, adapter.ID)
		writeError(w, http.StatusInternalServerError, "failed to create adapter token")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"adapter": adapter,
		"token":   token,
	})
}

func (h *Handler) handleGetAdapter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	adapter, err := h.store.Adapters(r.Context()).Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "adapter not found")
		return
	}
	writeJSON(w, http.StatusOK, adapter)
}

func (h *Handler) handleDeleteAdapter(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	h.adapterMu.Lock()
	defer h.adapterMu.Unlock()

	adapter, getErr := h.store.Adapters(ctx).Get(ctx, id)
	if err := h.store.Adapters(ctx).Delete(ctx, id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete adapter")
		return
	}
	if err := h.revokeBoundAdapterTokens(ctx, id, ""); err != nil {
		if getErr == nil {
			_ = h.store.Adapters(ctx).Create(ctx, adapter)
		}
		writeError(w, http.StatusInternalServerError, "failed to revoke adapter token")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleRotateAdapterToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	token, err := auth.GenerateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	hash, err := auth.HashToken(token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash token")
		return
	}

	// Serialize the read/update/revoke sequence so concurrent rotations of the
	// same (or any) adapter cannot interleave and revoke each other's
	// replacement token.
	h.adapterMu.Lock()
	defer h.adapterMu.Unlock()

	adapter, err := h.store.Adapters(ctx).Get(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "adapter not found")
		return
	}

	updated := *adapter
	updated.TokenHash = hash
	replacement := boundAdapterToken(&updated)
	if err := h.store.AuthTokens(ctx).Create(ctx, replacement); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create adapter token")
		return
	}
	if err := h.store.Adapters(ctx).Update(ctx, &updated); err != nil {
		_ = h.auth.Revoke(ctx, replacement.ID)
		writeError(w, http.StatusInternalServerError, "failed to update adapter")
		return
	}
	if err := h.revokeBoundAdapterTokens(ctx, updated.ID, replacement.ID); err != nil {
		_ = h.store.Adapters(ctx).Update(ctx, adapter)
		_ = h.auth.Revoke(ctx, replacement.ID)
		writeError(w, http.StatusInternalServerError, "failed to revoke adapter token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"adapter": &updated,
		"token":   token,
	})
}

func (h *Handler) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	filter := storage.AuditFilter{
		IdentityID:   q.Get("identity_id"),
		ResourceType: q.Get("resource_type"),
		Decision:     q.Get("decision"),
		Type:         q.Get("type"),
		Since:        q.Get("since"),
		Until:        q.Get("until"),
	}

	if v := q.Get("risk_score_min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			filter.RiskScoreMin = n
		}
	}
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			filter.Limit = n
		}
	}

	events, err := h.audit.List(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit events")
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (h *Handler) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	valid, count, err := h.audit.Verify(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid": valid,
		"count": count,
	})
}

// maxAuditEventBodyBytes bounds an adapter- or admin-reported audit event.
// It matches the server-wide 1 MiB request body limit; the handler enforces it
// itself because the API mux is also served without that middleware in tests
// and embeddings.
const maxAuditEventBodyBytes = 1 << 20

// reportAuditEventRequest carries only client-owned event fields. Server-owned
// fields (id, timestamp, actor, previous_hash, hash) are intentionally absent
// and therefore ignored if a client sends them.
type reportAuditEventRequest struct {
	Type      string                 `json:"type"`
	Target    types.AuditTarget      `json:"target"`
	Decision  types.Decision         `json:"decision"`
	RiskScore int                    `json:"risk_score"`
	Reasons   []string               `json:"reasons"`
	Metadata  map[string]interface{} `json:"metadata"`
}

func validAuditTargetType(targetType types.TargetType) bool {
	switch targetType {
	case types.TargetIdentity, types.TargetResource, types.TargetPolicy, types.TargetChallenge, types.TargetAdapter:
		return true
	default:
		return false
	}
}

func validAuditDecision(decision types.Decision) bool {
	switch decision {
	case "", types.DecisionAllow, types.DecisionDeny, types.DecisionChallenge, types.DecisionAlert:
		return true
	default:
		return false
	}
}

// handleReportAuditEvent ingests a single audit event reported by an admin or
// adapter client. The authenticated token determines the actor; every
// hash-chain and identity field is derived by the audit service.
func (h *Handler) handleReportAuditEvent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuditEventBodyBytes)
	defer r.Body.Close()

	var req reportAuditEventRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		if isMaxBytesError(err) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		if isMaxBytesError(err) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if strings.TrimSpace(req.Type) == "" {
		writeError(w, http.StatusBadRequest, "event type is required")
		return
	}
	if !validAuditTargetType(req.Target.Type) {
		writeError(w, http.StatusBadRequest, "invalid target type")
		return
	}
	if strings.TrimSpace(req.Target.ID) == "" {
		writeError(w, http.StatusBadRequest, "target id is required")
		return
	}
	if !validAuditDecision(req.Decision) {
		writeError(w, http.StatusBadRequest, "invalid decision")
		return
	}
	if req.RiskScore < 0 || req.RiskScore > 100 {
		writeError(w, http.StatusBadRequest, "risk_score must be between 0 and 100")
		return
	}

	tok := auth.TokenFromContext(r.Context())
	if tok == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var actor types.AuditActor
	switch tok.Role {
	case types.RoleAdmin:
		actorID := strings.TrimSpace(tok.Name)
		if actorID == "" {
			actorID = tok.ID
		}
		actor = types.AuditActor{Type: types.ActorAdmin, ID: actorID}
	case types.RoleAdapter:
		actorID := strings.TrimSpace(tok.Name)
		actorID = strings.TrimPrefix(actorID, "adapter:")
		if actorID == "" {
			actorID = tok.ID
		}
		actor = types.AuditActor{Type: types.ActorAdapter, ID: actorID}
	default:
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}

	if err := h.audit.Emit(r.Context(), req.Type, actor, req.Target, req.Decision, req.RiskScore, req.Reasons, req.Metadata); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record audit event")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "recorded"})
}

func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func (h *Handler) handleADEvents(w http.ResponseWriter, r *http.Request) {
	var batch types.ADAuthEventBatch
	if err := decodeJSON(r, &batch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	ctx := r.Context()

	decisions, err := h.discovery.Ingest(ctx, batch.Events)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "event ingestion failed")
		return
	}

	for i := range batch.Events {
		ev := &batch.Events[i]
		h.audit.Emit(ctx, "ad.auth_event",
			types.AuditActor{Type: types.ActorUser, ID: ev.AccountName},
			types.AuditTarget{Type: types.TargetIdentity, ID: ev.AccountSID},
			types.DecisionAllow, 0, nil,
			map[string]interface{}{
				"event_id":     ev.EventID,
				"logon_type":   ev.LogonType,
				"auth_package": ev.AuthPackage,
				"source_ip":    ev.SourceIP,
				"target_spn":   ev.TargetSPN,
				"dc_name":      ev.DCName,
				"event_type":   ev.EventType,
			},
		)
	}

	for _, d := range decisions {
		h.audit.Emit(ctx, "ad.baseline_deviation",
			types.AuditActor{Type: types.ActorUser, ID: d.AccountName},
			types.AuditTarget{Type: types.TargetIdentity, ID: d.AccountSID},
			d.Decision, d.RiskScore, d.Reasons, nil,
		)
	}

	writeJSON(w, http.StatusAccepted, types.ADAuthEventBatchResponse{
		Accepted:  len(batch.Events),
		Decisions: decisions,
	})
}

func (h *Handler) handleADProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := h.discovery.Profiles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list profiles")
		return
	}
	writeJSON(w, http.StatusOK, profiles)
}

func (h *Handler) handleADInventoryScan(w http.ResponseWriter, r *http.Request) {
	if h.inventory == nil {
		writeError(w, http.StatusServiceUnavailable, "inventory scanner not configured")
		return
	}

	summary, err := h.inventory.Scan(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "inventory scan failed: "+err.Error())
		return
	}

	h.audit.Emit(r.Context(), "ad.inventory_scan",
		types.AuditActor{Type: types.ActorSystem, ID: "oiaf"},
		types.AuditTarget{Type: types.TargetIdentity, ID: "ad-inventory"},
		types.DecisionAllow, 0, nil,
		map[string]interface{}{
			"total_accounts":      summary.TotalAccounts,
			"service_accounts":    summary.ServiceAccounts,
			"privileged_accounts": summary.PrivilegedAccounts,
			"stale_accounts":      summary.StaleAccounts,
		},
	)

	writeJSON(w, http.StatusOK, summary)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v interface{}) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}
