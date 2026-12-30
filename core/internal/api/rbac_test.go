// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Schildkrote/oiaf/core/internal/audit"
	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/challenge"
	"github.com/Schildkrote/oiaf/core/internal/discovery"
	"github.com/Schildkrote/oiaf/core/internal/mfa"
	"github.com/Schildkrote/oiaf/core/internal/policy"
	"github.com/Schildkrote/oiaf/core/internal/risk"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
	"github.com/Schildkrote/oiaf/core/internal/webauthntest"
)

// The expected /v1 route surface and its explicit RBAC policy. This table is
// intentionally independent of Handler.routes so the test fails if a route is
// added, removed, or granted the wrong roles without a deliberate update.
var expectedRouteRoles = map[string][]types.Role{
	"POST /v1/access/evaluate":                                                  {types.RoleAdmin, types.RoleAdapter},
	"POST /v1/challenge/{id}/verify":                                            {types.RoleAdmin, types.RoleAdapter},
	"POST /v1/challenge/{id}/webauthn/begin":                                    {types.RoleAdmin, types.RoleAdapter},
	"POST /v1/challenge/{id}/webauthn/finish":                                   {types.RoleAdmin, types.RoleAdapter},
	"GET /v1/challenges":                                                        {types.RoleAdmin, types.RoleAuditor},
	"GET /v1/identities":                                                        {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/identities":                                                       {types.RoleAdmin},
	"GET /v1/identities/{id}":                                                   {types.RoleAdmin, types.RoleAuditor},
	"PUT /v1/identities/{id}":                                                   {types.RoleAdmin},
	"DELETE /v1/identities/{id}":                                                {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/totp/enroll":                              {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/totp/activate":                            {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/webauthn/registration/begin":              {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/webauthn/registration/{factor_id}/finish": {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/webauthn/verification/begin":              {types.RoleAdmin},
	"POST /v1/identities/{id}/factors/webauthn/verification/finish":             {types.RoleAdmin},
	"POST /v1/devices":                                                          {types.RoleAdmin},
	"GET /v1/devices":                                                           {types.RoleAdmin, types.RoleAuditor},
	"GET /v1/devices/{id}":                                                      {types.RoleAdmin, types.RoleAuditor},
	"DELETE /v1/devices/{id}":                                                   {types.RoleAdmin},
	"POST /v1/devices/{id}/approve-challenge":                                   {types.RoleAdmin, types.RoleAdapter},
	"GET /v1/policies":                                                          {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/policies":                                                         {types.RoleAdmin},
	"POST /v1/policies/test":                                                    {types.RoleAdmin},
	"GET /v1/policies/{id}":                                                     {types.RoleAdmin, types.RoleAuditor},
	"PUT /v1/policies/{id}":                                                     {types.RoleAdmin},
	"DELETE /v1/policies/{id}":                                                  {types.RoleAdmin},
	"GET /v1/adapters":                                                          {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/adapters":                                                         {types.RoleAdmin},
	"GET /v1/adapters/{id}":                                                     {types.RoleAdmin, types.RoleAuditor},
	"DELETE /v1/adapters/{id}":                                                  {types.RoleAdmin},
	"POST /v1/adapters/{id}/rotate-token":                                       {types.RoleAdmin},
	"GET /v1/audit/events":                                                      {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/audit/events":                                                     {types.RoleAdmin, types.RoleAdapter},
	"GET /v1/audit/verify":                                                      {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/ad/events":                                                        {types.RoleAdmin, types.RoleAdapter},
	"GET /v1/ad/profiles":                                                       {types.RoleAdmin, types.RoleAuditor},
	"POST /v1/ad/inventory/scan":                                                {types.RoleAdmin},
}

type rbacFixture struct {
	mux      http.Handler
	store    storage.Store
	authSvc  *auth.Authenticator
	auditSvc *audit.Service
	handler  *Handler
}

func newRBACFixture(t *testing.T, middleware func(http.Handler) http.Handler) *rbacFixture {
	t.Helper()
	store := storage.NewMemoryStore()
	authSvc := auth.New(store)
	auditSvc := audit.New(store)
	policyEngine := policy.NewBuiltinEngine(store)
	riskEngine := risk.NewRuleEngine(risk.DefaultThresholds())
	totpSvc := mfa.NewTOTPService(store)
	pushSvc := mfa.NewPushService(store, 60)
	webauthnSvc, err := mfa.NewWebAuthnService(store, mfa.WebAuthnSettings{
		RPID:          webauthntest.RPID,
		RPDisplayName: "OIAF Test",
		RPOrigins:     []string{webauthntest.Origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	challengeSvc := challenge.New(store, totpSvc, pushSvc, webauthnSvc, auditSvc, 300, 5)
	discoveryEngine := discovery.NewEngine(store, discovery.DefaultWeights())
	handler := NewHandler(store, authSvc, auditSvc, policyEngine, riskEngine, challengeSvc, totpSvc, pushSvc, webauthnSvc, discoveryEngine, nil, nil, slog.Default())

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux, middleware)
	return &rbacFixture{mux: mux, store: store, authSvc: authSvc, auditSvc: auditSvc, handler: handler}
}

func newRBACFixtureWithRealAuth(t *testing.T) *rbacFixture {
	t.Helper()
	fixture := newRBACFixture(t, nil)
	mux := http.NewServeMux()
	fixture.handler.RegisterRoutes(mux, auth.Middleware(fixture.authSvc))
	fixture.mux = mux
	return fixture
}

// syntheticRoleMiddleware injects an AuthToken with the role named by the
// X-Test-Role header. It lets the matrix test exercise the real mux and role
// guard across every route without paying bcrypt cost for each request; real
// token authentication is covered separately by auth.Middleware tests. When
// the header is empty it behaves like a pass-through middleware, so the route
// RBAC guard itself must reject the token-less request with 401.
func syntheticRoleMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Test-Role")
		if role == "" {
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), auth.TokenContextKey, &types.AuthToken{
			ID:   "test-token",
			Name: "test",
			Role: types.Role(role),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func routePath(path string) string {
	return strings.NewReplacer("{id}", "missing-id", "{factor_id}", "missing-factor").Replace(path)
}

func routeBody(method string) io.Reader {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return strings.NewReader(`{}`)
	default:
		return nil
	}
}

func serveRoute(t *testing.T, h http.Handler, method, path string, role types.Role, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, routePath(path), routeBody(method))
	req.Header.Set("Content-Type", "application/json")
	if role != "" {
		req.Header.Set("X-Test-Role", string(role))
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func serveRealAuth(t *testing.T, h http.Handler, method, path, token string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func roleAllowed(roles []types.Role, role types.Role) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func containsRole(roles []types.Role, want types.Role) bool {
	return roleAllowed(roles, want)
}

// auditIngestionRoute is registered by RegisterRoutes outside the routes()
// table; it is covered by expectedRouteRoles and the mux-level matrix tests.
const auditIngestionRoute = "POST /v1/audit/events"

func TestRouteTableHasExplicitPolicyForEveryV1Route(t *testing.T) {
	fixture := newRBACFixture(t, syntheticRoleMiddleware)
	routes := fixture.handler.routes()

	if _, ok := expectedRouteRoles[auditIngestionRoute]; !ok {
		t.Fatalf("expected policy for %s is missing", auditIngestionRoute)
	}
	if len(routes)+1 != len(expectedRouteRoles) {
		t.Fatalf("route table has %d routes, expected %d plus %s", len(routes), len(expectedRouteRoles)-1, auditIngestionRoute)
	}

	seen := make(map[string]bool, len(routes))
	for _, route := range routes {
		key := route.method + " " + route.path
		if !strings.HasPrefix(route.path, "/v1/") {
			t.Errorf("route %s is not under /v1/", key)
		}
		if seen[key] {
			t.Errorf("duplicate route %s", key)
		}
		seen[key] = true

		if key == auditIngestionRoute {
			t.Errorf("route %s must be registered outside the routes() table", key)
			continue
		}
		want, ok := expectedRouteRoles[key]
		if !ok {
			t.Errorf("route %s has no expected policy entry", key)
			continue
		}
		if len(route.roles) == 0 {
			t.Errorf("route %s has an empty role allow-list", key)
			continue
		}
		if !containsRole(route.roles, types.RoleAdmin) {
			t.Errorf("route %s does not allow admin", key)
		}
		for _, role := range route.roles {
			switch role {
			case types.RoleAdmin, types.RoleAuditor, types.RoleAdapter:
			default:
				t.Errorf("route %s grants unsupported role %q", key, role)
			}
		}
		if len(route.roles) != len(want) || !roleAllowed(want, route.roles[0]) {
			t.Errorf("route %s roles = %v, want %v", key, route.roles, want)
			continue
		}
		for _, role := range want {
			if !roleAllowed(route.roles, role) {
				t.Errorf("route %s roles = %v, want %v", key, route.roles, want)
				break
			}
		}
	}

	for key := range expectedRouteRoles {
		if key == auditIngestionRoute {
			continue
		}
		if !seen[key] {
			t.Errorf("expected route %s is not registered", key)
		}
	}

	// Service tokens are deny-by-default: no route may grant them access.
	for _, route := range routes {
		if containsRole(route.roles, types.RoleService) {
			t.Errorf("route %s %s grants service role", route.method, route.path)
		}
	}
}

func TestMissingOrInvalidTokenReturns401OnEveryRoute(t *testing.T) {
	// No registered tokens keeps bcrypt out of this exhaustive sweep while
	// still exercising the real auth.Middleware on every route.
	fixture := newRBACFixtureWithRealAuth(t)

	headers := []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"malformed", "Basic abc"},
		{"invalid", "Bearer definitely-not-a-token"},
	}
	for _, hdr := range headers {
		for key := range expectedRouteRoles {
			parts := strings.SplitN(key, " ", 2)
			method, path := parts[0], parts[1]
			req := httptest.NewRequest(method, routePath(path), routeBody(method))
			req.Header.Set("Content-Type", "application/json")
			if hdr.header != "" {
				req.Header.Set("Authorization", hdr.header)
			}
			w := httptest.NewRecorder()
			fixture.mux.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s token on %s: expected 401, got %d: %s", hdr.name, key, w.Code, w.Body.String())
			}
		}
	}

	identities, err := fixture.store.Identities(context.Background()).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != 0 {
		t.Fatalf("unauthenticated requests created %d identities", len(identities))
	}
}

// A pass-through (or otherwise token-less) auth middleware must not expose any
// /v1 route: RequireRole rejects the request with 401 before the handler runs.
func TestPassThroughMiddlewareWithoutTokenReturns401OnEveryRoute(t *testing.T) {
	passThrough := func(next http.Handler) http.Handler { return next }
	for name, middleware := range map[string]func(http.Handler) http.Handler{
		"pass-through":      passThrough,
		"synthetic-no-role": syntheticRoleMiddleware,
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newRBACFixture(t, middleware)
			ctx := context.Background()

			for key := range expectedRouteRoles {
				parts := strings.SplitN(key, " ", 2)
				method, path := parts[0], parts[1]
				req := httptest.NewRequest(method, routePath(path), routeBody(method))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				fixture.mux.ServeHTTP(w, req)
				if w.Code != http.StatusUnauthorized {
					t.Errorf("no token on %s: expected 401, got %d: %s", key, w.Code, w.Body.String())
				}
			}

			identities, err := fixture.store.Identities(ctx).List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(identities) != 0 {
				t.Fatalf("token-less requests created %d identities", len(identities))
			}
			policies, err := fixture.store.Policies(ctx).List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(policies) != 0 {
				t.Fatalf("token-less requests created %d policies", len(policies))
			}
			events, err := fixture.auditSvc.List(ctx, storage.AuditFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if len(events) != 0 {
				t.Fatalf("token-less requests created %d audit events", len(events))
			}
		})
	}
}

func TestRouteRoleMatrixThroughMux(t *testing.T) {
	fixture := newRBACFixture(t, syntheticRoleMiddleware)

	roles := []types.Role{
		types.RoleAdmin,
		types.RoleAuditor,
		types.RoleAdapter,
		types.RoleService,
		types.Role("unknown"),
	}

	for key, allowed := range expectedRouteRoles {
		parts := strings.SplitN(key, " ", 2)
		method, path := parts[0], parts[1]
		for _, role := range roles {
			w := serveRoute(t, fixture.mux, method, path, role, "")
			if roleAllowed(allowed, role) {
				if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
					t.Errorf("%s on %s: allowed role was rejected with %d: %s", role, key, w.Code, w.Body.String())
				}
			} else if w.Code != http.StatusForbidden {
				t.Errorf("%s on %s: expected 403 for disallowed role, got %d: %s", role, key, w.Code, w.Body.String())
			}
		}
	}
}

func TestWrongRoleDeniedBeforeHandlerSideEffectsWithRealTokens(t *testing.T) {
	fixture := newRBACFixtureWithRealAuth(t)
	ctx := context.Background()

	tokens := map[types.Role]string{}
	for _, role := range []types.Role{
		types.RoleAdmin,
		types.RoleAuditor,
		types.RoleAdapter,
		types.RoleService,
		types.Role("unknown"),
	} {
		plain := "test-" + string(role) + "-token"
		if _, err := fixture.authSvc.RegisterToken(ctx, plain, string(role), role); err != nil {
			t.Fatalf("register %s token: %v", role, err)
		}
		tokens[role] = plain
	}

	listIdentities := func() []*types.Identity {
		t.Helper()
		identities, err := fixture.store.Identities(ctx).List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return identities
	}
	listPolicies := func() []*types.Policy {
		t.Helper()
		policies, err := fixture.store.Policies(ctx).List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return policies
	}
	listAudit := func() []*types.AuditEvent {
		t.Helper()
		events, err := fixture.auditSvc.List(ctx, storage.AuditFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return events
	}

	// Wrong role must be rejected before the handler creates anything.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", tokens[types.RoleAdapter], strings.NewReader(`{"username":"adapter-created"}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("adapter creating identity: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if got := listIdentities(); len(got) != 0 {
		t.Fatalf("adapter identity create had side effects: %d identities", len(got))
	}

	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/policies", tokens[types.RoleAuditor], strings.NewReader(`{"id":"auditor-policy","enabled":true,"effect":"allow"}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("auditor creating policy: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if got := listPolicies(); len(got) != 0 {
		t.Fatalf("auditor policy create had side effects: %d policies", len(got))
	}

	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", tokens[types.RoleService], strings.NewReader(`{"identity":{"username":"svc","type":"service_account"},"resource":{"type":"ssh","name":"host","sensitivity":"high"}}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("service evaluating access: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if got := listAudit(); len(got) != 0 {
		t.Fatalf("service access evaluation had side effects: %d audit events", len(got))
	}

	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/verify", tokens[types.Role("unknown")], nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unknown role verifying audit: expected 403, got %d: %s", w.Code, w.Body.String())
	}

	// Seed an identity through the admin path, then prove a disallowed delete
	// leaves it intact.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", tokens[types.RoleAdmin], strings.NewReader(`{"username":"keep-me","type":"person"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("admin creating identity: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	identities := listIdentities()
	if len(identities) != 1 {
		t.Fatalf("expected 1 seeded identity, got %d", len(identities))
	}
	seededID := identities[0].ID

	w = serveRealAuth(t, fixture.mux, http.MethodDelete, "/v1/identities/"+seededID, tokens[types.RoleAuditor], nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("auditor deleting identity: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	if _, err := fixture.store.Identities(ctx).Get(ctx, seededID); err != nil {
		t.Fatalf("auditor identity delete had side effects: %v", err)
	}

	// Allowed roles reach their handlers with real tokens.
	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/identities", tokens[types.RoleAdmin], nil)
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("admin listing identities was rejected: %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/events", tokens[types.RoleAuditor], nil)
	if w.Code != http.StatusOK {
		t.Fatalf("auditor listing audit events: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/verify", tokens[types.RoleAuditor], nil)
	if w.Code != http.StatusOK {
		t.Fatalf("auditor verifying audit: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", tokens[types.RoleAdapter], strings.NewReader(`{"identity":{"username":"user","type":"person"},"resource":{"type":"ssh","name":"host","sensitivity":"low"}}`))
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("adapter evaluating access was rejected: %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/challenge/missing-id/verify", tokens[types.RoleAdapter], strings.NewReader(`{"method":"totp","code":"000000"}`))
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("adapter verifying challenge was rejected: %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/ad/events", tokens[types.RoleAdapter], strings.NewReader(`{}`))
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("adapter ingesting AD events was rejected: %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/devices/missing-id/approve-challenge", tokens[types.RoleAdapter], strings.NewReader(`{}`))
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("adapter approving challenge was rejected: %d: %s", w.Code, w.Body.String())
	}
	// Adapter tokens must not enroll or verify identity-scoped WebAuthn factors.
	// Reject before the handler runs so no pending factor or ceremony state is
	// created for the identity.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities/"+seededID+"/factors/webauthn/registration/begin", tokens[types.RoleAdapter], strings.NewReader(`{}`))
	if w.Code != http.StatusForbidden {
		t.Fatalf("adapter beginning identity WebAuthn registration: expected 403, got %d: %s", w.Code, w.Body.String())
	}
	factors, err := fixture.store.Factors(ctx).ListByIdentity(ctx, seededID)
	if err != nil {
		t.Fatal(err)
	}
	if len(factors) != 0 {
		t.Fatalf("forbidden adapter WebAuthn enrollment had side effects: %d factors", len(factors))
	}

	// Missing and invalid tokens still return 401 on the real-token mux.
	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/events", "", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: expected 401, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/events", "not-a-valid-token", nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token: expected 401, got %d: %s", w.Code, w.Body.String())
	}
}

// Every route is unconditionally wrapped with auth.RequireRole for its explicit
// role policy. auth.Middleware rejects missing or invalid credentials with 401
// before RBAC sees them; pass-through or alternate middleware cannot bypass the
// guard because a missing token is rejected by RequireRole with 401 and a
// disallowed role with 403. With no middleware at all every route fails closed.
func TestNilMiddlewareFailsClosedAndInjectedRolesAreEnforced(t *testing.T) {
	t.Run("nil-middleware", func(t *testing.T) {
		fixture := newRBACFixture(t, nil)
		ctx := context.Background()

		// A protected mutation with no token must be rejected before the
		// handler creates anything.
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", "", strings.NewReader(`{"username":"intruder","type":"person"}`))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("missing token creating identity: expected 401, got %d: %s", w.Code, w.Body.String())
		}
		identities, err := fixture.store.Identities(ctx).List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(identities) != 0 {
			t.Fatalf("missing-token request created %d identities", len(identities))
		}

		// A read route, an Authorization header, or a synthetic role header
		// must not bypass the fail-closed guard when no middleware is wired.
		for _, token := range []string{"", "unvalidated-token"} {
			w = serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/audit/events", token, nil)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("token %q on audit events: expected 401, got %d: %s", token, w.Code, w.Body.String())
			}
		}
		w = serveRoute(t, fixture.mux, http.MethodGet, "/v1/audit/events", types.RoleAdmin, "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("role header with nil middleware: expected 401, got %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("injected-roles-enforced-before-handler", func(t *testing.T) {
		fixture := newRBACFixture(t, syntheticRoleMiddleware)
		ctx := context.Background()

		// syntheticRoleMiddleware attaches a token when X-Test-Role is set; the
		// route policy must reject a disallowed role before the handler runs
		// and allow an allowed role through.
		w := serveRoute(t, fixture.mux, http.MethodPost, "/v1/identities", types.RoleAdapter, "")
		if w.Code != http.StatusForbidden {
			t.Fatalf("adapter creating identity: expected 403, got %d: %s", w.Code, w.Body.String())
		}
		identities, err := fixture.store.Identities(ctx).List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(identities) != 0 {
			t.Fatalf("forbidden adapter request created %d identities", len(identities))
		}

		// An injected admin token is allowed through to the handler.
		w = serveRoute(t, fixture.mux, http.MethodPost, "/v1/identities", types.RoleAdmin, "")
		if w.Code != http.StatusCreated {
			t.Fatalf("admin creating identity: expected 201, got %d: %s", w.Code, w.Body.String())
		}
	})

	// The real admin token path still authenticates and authorizes.
	fixture := newRBACFixtureWithRealAuth(t)
	token, _, err := fixture.authSvc.CreateToken(context.Background(), "fail-closed-admin", types.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", token, strings.NewReader(`{"username":"admin-created","type":"person"}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("admin creating identity with real token: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	identities, err := fixture.store.Identities(context.Background()).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(identities) != 1 || identities[0].Username != "admin-created" {
		t.Fatalf("expected admin-created identity, got %+v", identities)
	}
}
