// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/middleware"
	"github.com/Schildkrote/oiaf/core/internal/storage"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

// apiFakeClock is a simple injectable clock for deterministic rate-limit tests.
type apiFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newAPIFakeClock() *apiFakeClock {
	return &apiFakeClock{now: time.Unix(1700000000, 0).UTC()}
}

func (c *apiFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *apiFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newRateLimitedFixture builds a real-auth API fixture whose sensitive routes
// run through a small injectable rate limiter.
func newRateLimitedFixture(t *testing.T, clock *apiFakeClock, limit int) *rbacFixture {
	t.Helper()
	fixture := newRBACFixtureWithRealAuth(t)
	fixture.handler.rateLimiter = middleware.NewRateLimiter(middleware.RateLimitConfig{
		Limit:   limit,
		Window:  time.Minute,
		MaxKeys: 64,
		IdleTTL: 10 * time.Minute,
		Now:     clock.Now,
	})
	mux := http.NewServeMux()
	fixture.handler.RegisterRoutes(mux, auth.Middleware(fixture.authSvc))
	fixture.mux = mux
	return fixture
}

func createRealToken(t *testing.T, fixture *rbacFixture, name string, role types.Role) string {
	t.Helper()
	token, _, err := fixture.authSvc.CreateToken(context.Background(), name, role)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func listRateLimitAuditEvents(t *testing.T, fixture *rbacFixture) []*types.AuditEvent {
	t.Helper()
	events, err := fixture.auditSvc.List(context.Background(), storage.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func countAccessEvaluateAudits(t *testing.T, fixture *rbacFixture) int {
	t.Helper()
	events, err := fixture.auditSvc.List(context.Background(), storage.AuditFilter{Type: "access.evaluate"})
	if err != nil {
		t.Fatal(err)
	}
	return len(events)
}

const validEvaluateBody = `{"identity":{"username":"rate-limit-user","type":"person"},"resource":{"type":"ssh","name":"rate-limit-host","sensitivity":"low"}}`

func assertRetryAfter(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	raw := w.Header().Get("Retry-After")
	if raw == "" {
		t.Fatal("429 response missing Retry-After header")
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("Retry-After = %q, want numeric seconds: %v", raw, err)
	}
	if seconds < 1 {
		t.Fatalf("Retry-After = %d, want >= 1", seconds)
	}
	return seconds
}

func TestAccessEvaluateRateLimitPerTokenAndWindowReset(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 2)
	adminToken := createRealToken(t, fixture, "rate-limited-admin", types.RoleAdmin)

	for i := 0; i < 2; i++ {
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
		if w.Code != http.StatusOK {
			t.Fatalf("allowed evaluate request %d: expected 200, got %d: %s", i+1, w.Code, w.Body.String())
		}
	}
	if got := countAccessEvaluateAudits(t, fixture); got != 2 {
		t.Fatalf("access.evaluate audit count = %d, want 2", got)
	}

	// Third request in the same window must be rejected with a JSON 429 and a
	// numeric Retry-After, without reaching the handler or emitting audit.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit evaluate request: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("429 Content-Type = %q, want application/json", got)
	}
	retryAfter := assertRetryAfter(t, w)
	if retryAfter > 60 {
		t.Fatalf("Retry-After = %d, want <= 60 for a one-minute window", retryAfter)
	}
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil || payload.Error == "" {
		t.Fatalf("429 body = %q, want JSON error message (err=%v)", w.Body.String(), err)
	}
	if got := countAccessEvaluateAudits(t, fixture); got != 2 {
		t.Fatalf("denied evaluate request emitted audit: count = %d, want 2", got)
	}
	before := len(listRateLimitAuditEvents(t, fixture))
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second over-limit request: expected 429, got %d", w.Code)
	}
	if after := len(listRateLimitAuditEvents(t, fixture)); after != before {
		t.Fatalf("denied evaluate request changed audit events: %d -> %d", before, after)
	}

	// After the fixed window elapses, the token gets a fresh allowance.
	clock.Advance(time.Minute)
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusOK {
		t.Fatalf("evaluate request after window reset: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := countAccessEvaluateAudits(t, fixture); got != 3 {
		t.Fatalf("access.evaluate audit count after reset = %d, want 3", got)
	}
}

func TestAccessEvaluateRateLimitIsolatesTokensByTokenID(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 1)
	tokenA := createRealToken(t, fixture, "admin-a", types.RoleAdmin)
	tokenB := createRealToken(t, fixture, "admin-b", types.RoleAdmin)

	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", tokenA, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusOK {
		t.Fatalf("token A first request: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", tokenA, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("token A second request: expected 429, got %d", w.Code)
	}
	// Same client address (httptest default RemoteAddr) but distinct token ID:
	// token B keeps its own allowance.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", tokenB, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusOK {
		t.Fatalf("token B request after token A exhausted: expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRateLimitCoversChallengeAndWebAuthnVerificationRoutes(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 2)

	// Exercise the mux with a synthetic token so no bcrypt cost is paid while
	// proving limiter wiring across challenge/WebAuthn/device approval paths.
	// Each route gets a fresh limiter and mux so routes cannot share a bucket.
	sensitivePaths := []struct {
		method string
		path   string
		body   string
		role   types.Role
	}{
		{http.MethodPost, "/v1/challenge/c1/verify", `{"method":"totp","code":"000000"}`, types.RoleAdmin},
		{http.MethodPost, "/v1/challenge/c1/webauthn/begin", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/challenge/c1/webauthn/finish", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/identities/i1/factors/totp/activate", `{"factor_id":"f1","code":"000000"}`, types.RoleAdmin},
		{http.MethodPost, "/v1/identities/i1/factors/webauthn/registration/begin", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/identities/i1/factors/webauthn/registration/f1/finish", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/identities/i1/factors/webauthn/verification/begin", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/identities/i1/factors/webauthn/verification/finish", `{}`, types.RoleAdmin},
		{http.MethodPost, "/v1/devices/d1/approve-challenge", `{"challenge_id":"c1"}`, types.RoleAdmin},
	}

	for _, tc := range sensitivePaths {
		t.Run(tc.path, func(t *testing.T) {
			fixture.handler.rateLimiter = middleware.NewRateLimiter(middleware.RateLimitConfig{
				Limit:   1,
				Window:  time.Minute,
				MaxKeys: 16,
				IdleTTL: time.Minute,
				Now:     clock.Now,
			})
			routeMux := http.NewServeMux()
			fixture.handler.RegisterRoutes(routeMux, syntheticRoleMiddleware)

			// First request reaches the handler (which may return a non-429
			// client error for missing IDs), proving the limiter consumed a
			// token. The second request must be rejected by the limiter.
			first := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			first.Header.Set("Content-Type", "application/json")
			first.Header.Set("X-Test-Role", string(tc.role))
			firstW := httptest.NewRecorder()
			routeMux.ServeHTTP(firstW, first)
			if firstW.Code == http.StatusTooManyRequests {
				t.Fatalf("first request was already rate limited: %d: %s", firstW.Code, firstW.Body.String())
			}
			if firstW.Code == http.StatusUnauthorized || firstW.Code == http.StatusForbidden {
				t.Fatalf("first request was rejected before the sensitive handler: %d: %s", firstW.Code, firstW.Body.String())
			}

			second := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			second.Header.Set("Content-Type", "application/json")
			second.Header.Set("X-Test-Role", string(tc.role))
			secondW := httptest.NewRecorder()
			routeMux.ServeHTTP(secondW, second)
			if secondW.Code != http.StatusTooManyRequests {
				t.Fatalf("second request: expected 429, got %d: %s", secondW.Code, secondW.Body.String())
			}
			assertRetryAfter(t, secondW)
		})
	}
}

func TestRateLimitDoesNotWrapNonSensitiveOrAuditIngestRoutes(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 1)
	adminToken := createRealToken(t, fixture, "unlimited-admin", types.RoleAdmin)
	adapterToken := createRealToken(t, fixture, "unlimited-adapter", types.RoleAdapter)

	// Repeated reads and identity creation are not sensitive verification
	// endpoints and must not be rate limited.
	for i := 0; i < 5; i++ {
		w := serveRealAuth(t, fixture.mux, http.MethodGet, "/v1/identities", adminToken, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("list identities request %d: expected 200, got %d: %s", i+1, w.Code, w.Body.String())
		}
	}
	for i := 0; i < 3; i++ {
		body := `{"username":"unlimited-user-` + strconv.Itoa(i) + `","type":"person"}`
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/identities", adminToken, strings.NewReader(body))
		if w.Code != http.StatusCreated {
			t.Fatalf("create identity request %d: expected 201, got %d: %s", i+1, w.Code, w.Body.String())
		}
	}

	// The separately registered audit ingestion route is not wrapped either.
	for i := 0; i < 5; i++ {
		body := `{"type":"adapter.event","target":{"type":"resource","id":"r"},"decision":"allow"}`
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/audit/events", adapterToken, strings.NewReader(body))
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("audit ingestion request %d was rate limited: %d: %s", i+1, w.Code, w.Body.String())
		}
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("audit ingestion request %d: unexpected status %d: %s", i+1, w.Code, w.Body.String())
		}
	}
}

func TestRateLimitRunsAfterAuthenticationAndRoleChecks(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 1)
	adminToken := createRealToken(t, fixture, "authorized-admin", types.RoleAdmin)
	serviceToken := createRealToken(t, fixture, "unauthorized-service", types.RoleService)

	// Unauthenticated and wrong-role requests are rejected by auth/RBAC before
	// the limiter, so they do not consume the admin token's allowance and
	// never produce handler side effects.
	for i := 0; i < 3; i++ {
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", "", strings.NewReader(validEvaluateBody))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated request %d: expected 401, got %d: %s", i+1, w.Code, w.Body.String())
		}
		w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", "not-a-real-token", strings.NewReader(validEvaluateBody))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("invalid bearer request %d: expected 401, got %d: %s", i+1, w.Code, w.Body.String())
		}
		w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", serviceToken, strings.NewReader(validEvaluateBody))
		if w.Code != http.StatusForbidden {
			t.Fatalf("forbidden role request %d: expected 403, got %d: %s", i+1, w.Code, w.Body.String())
		}
	}
	if got := len(listRateLimitAuditEvents(t, fixture)); got != 0 {
		t.Fatalf("rejected auth/RBAC requests had side effects: %d audit events", got)
	}

	// The admin token still has its single allowance available.
	w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusOK {
		t.Fatalf("authorized request after rejected ones: expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := countAccessEvaluateAudits(t, fixture); got != 1 {
		t.Fatalf("access.evaluate audit count = %d, want 1", got)
	}

	// Exhaust the token, then prove wrong-role still gets 403 rather than 429
	// and causes no audit side effects.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", adminToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over-limit admin request: expected 429, got %d", w.Code)
	}
	before := len(listRateLimitAuditEvents(t, fixture))
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/access/evaluate", serviceToken, strings.NewReader(validEvaluateBody))
	if w.Code != http.StatusForbidden {
		t.Fatalf("service request after admin exhausted: expected 403, got %d", w.Code)
	}
	if after := len(listRateLimitAuditEvents(t, fixture)); after != before {
		t.Fatalf("forbidden request changed audit events: %d -> %d", before, after)
	}

	// A wrong-role attempt against a challenge verification route must also
	// be 403, not 429, and must not consume the adapter allowance.
	adapterToken := createRealToken(t, fixture, "authorized-adapter", types.RoleAdapter)
	for i := 0; i < 3; i++ {
		w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/challenge/missing-id/verify", serviceToken, strings.NewReader(`{"method":"totp","code":"000000"}`))
		if w.Code != http.StatusForbidden {
			t.Fatalf("service challenge verify attempt %d: expected 403, got %d", i+1, w.Code)
		}
	}
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/challenge/missing-id/verify", adapterToken, strings.NewReader(`{"method":"totp","code":"000000"}`))
	if w.Code == http.StatusTooManyRequests {
		t.Fatalf("adapter challenge verify was rate limited by forbidden attempts: %d: %s", w.Code, w.Body.String())
	}
	// Second adapter call hits the limit because the adapter token has limit 1.
	w = serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/challenge/missing-id/verify", adapterToken, strings.NewReader(`{"method":"totp","code":"000000"}`))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second adapter challenge verify: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	assertRetryAfter(t, w)
}

func TestRateLimitNotAppliedToUnmatchedPaths(t *testing.T) {
	clock := newAPIFakeClock()
	fixture := newRateLimitedFixture(t, clock, 1)

	for i := 0; i < 3; i++ {
		w := serveRealAuth(t, fixture.mux, http.MethodPost, "/v1/does-not-exist", "", nil)
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("unmatched path request %d was rate limited: %d", i+1, w.Code)
		}
	}
}
