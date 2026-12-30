// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/auth"
	"github.com/Schildkrote/oiaf/core/internal/types"
)

// fakeClock is a concurrency-safe injectable clock. Tests advance it directly
// rather than sleeping so window and idle-expiry behaviour is deterministic.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(1700000000, 0).UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestNewRateLimiterFillsDefaults(t *testing.T) {
	l := NewRateLimiter(RateLimitConfig{})
	if l.cfg.Limit != DefaultRateLimitRequests {
		t.Fatalf("limit = %d, want %d", l.cfg.Limit, DefaultRateLimitRequests)
	}
	if l.cfg.Window != DefaultRateLimitWindow {
		t.Fatalf("window = %v, want %v", l.cfg.Window, DefaultRateLimitWindow)
	}
	if l.cfg.MaxKeys != DefaultRateLimitMaxKeys {
		t.Fatalf("max keys = %d, want %d", l.cfg.MaxKeys, DefaultRateLimitMaxKeys)
	}
	if l.cfg.IdleTTL != DefaultRateLimitIdleTTL {
		t.Fatalf("idle ttl = %v, want %v", l.cfg.IdleTTL, DefaultRateLimitIdleTTL)
	}
	if l.cfg.Now == nil {
		t.Fatal("Now must default to time.Now")
	}

	// Zero/negative fields on an otherwise configured limiter also fall back
	// so the limiter cannot accidentally become unbounded or permanently deny.
	l = NewRateLimiter(RateLimitConfig{Limit: -3, Window: -time.Second, MaxKeys: 0, IdleTTL: 0})
	if l.cfg.Limit != DefaultRateLimitRequests || l.cfg.Window != DefaultRateLimitWindow ||
		l.cfg.MaxKeys != DefaultRateLimitMaxKeys || l.cfg.IdleTTL != DefaultRateLimitIdleTTL {
		t.Fatalf("partial defaults were not applied: %+v", l.cfg)
	}
}

func TestRateLimiterAllowsLimitThenResetsWindow(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:  3,
		Window: time.Minute,
		Now:    clock.Now,
	})

	for i := 0; i < 3; i++ {
		allowed, retryAfter := limiter.Allow("token:a")
		if !allowed {
			t.Fatalf("request %d should be allowed", i+1)
		}
		if retryAfter != 0 {
			t.Fatalf("request %d retry-after = %v, want 0", i+1, retryAfter)
		}
	}

	allowed, retryAfter := limiter.Allow("token:a")
	if allowed {
		t.Fatal("request above the limit must be denied")
	}
	if retryAfter != time.Minute {
		t.Fatalf("retry-after = %v, want %v", retryAfter, time.Minute)
	}

	// Partway through the window the request is still denied and reports the
	// remaining time.
	clock.Advance(15 * time.Second)
	allowed, retryAfter = limiter.Allow("token:a")
	if allowed {
		t.Fatal("request before window reset must be denied")
	}
	if retryAfter != 45*time.Second {
		t.Fatalf("retry-after midway = %v, want 45s", retryAfter)
	}

	// At the window boundary the fixed window resets.
	clock.Advance(45 * time.Second)
	allowed, retryAfter = limiter.Allow("token:a")
	if !allowed {
		t.Fatal("request after window boundary should be allowed")
	}
	if retryAfter != 0 {
		t.Fatalf("retry-after after reset = %v, want 0", retryAfter)
	}
}

func TestRateLimitMiddlewareReturns429WithRetryAfter(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:  1,
		Window: 45 * time.Second,
		Now:    clock.Now,
	})

	var calls atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Handler-Ran", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	})
	handler := RateLimit(limiter)(next)

	req := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)
	req.RemoteAddr = "203.0.113.10:1234"

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("first request: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1", calls.Load())
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "45" {
		t.Fatalf("Retry-After = %q, want 45", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := w.Header().Get("X-Handler-Ran"); got != "" {
		t.Fatalf("rate-limited request reached handler: X-Handler-Ran = %q", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("denied request ran handler: calls = %d, want 1", calls.Load())
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("429 body is not valid JSON: %v: %q", err, w.Body.String())
	}
	if payload["error"] == "" {
		t.Fatalf("429 body missing error message: %q", w.Body.String())
	}

	// Retry-After rounds up to whole seconds and never drops below 1.
	clock.Advance(20 * time.Second)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("request midway through window: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "25" {
		t.Fatalf("mid-window Retry-After = %q, want 25", got)
	}

	clock.Advance(24*time.Second + 500*time.Millisecond)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("request 44.5s into window: expected 429, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("sub-second remaining Retry-After = %q, want ceil 1", got)
	}

	clock.Advance(500 * time.Millisecond)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("request after window reset: expected 201, got %d: %s", w.Code, w.Body.String())
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls after reset = %d, want 2", calls.Load())
	}
}

func TestRateLimitMiddlewareRetryAfterRoundsUpSubSecondWindow(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{Limit: 1, Window: 1500 * time.Millisecond, Now: clock.Now})
	handler := RateLimit(limiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d", w.Code)
	}
	clock.Advance(100 * time.Millisecond)

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: expected 429, got %d", w.Code)
	}
	if got := w.Header().Get("Retry-After"); got != "2" {
		t.Fatalf("Retry-After = %q, want 2 (ceil of 1.4s)", got)
	}
}

func TestRateLimitNilLimiterIsPassThrough(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	handler := RateLimit(nil)(next)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil))
	if w.Code != http.StatusOK || !called {
		t.Fatalf("nil limiter did not pass through: status=%d called=%v", w.Code, called)
	}
}

func withToken(r *http.Request, tok *types.AuthToken) *http.Request {
	if tok == nil {
		return r
	}
	ctx := context.WithValue(r.Context(), auth.TokenContextKey, tok)
	return r.WithContext(ctx)
}

func TestRateLimitKeyUsesTokenIDOrRemoteIPNeverHeaderText(t *testing.T) {
	base := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)

	noTokenA := base.Clone(base.Context())
	noTokenA.RemoteAddr = "203.0.113.5:4321"
	noTokenA.Header.Set("Authorization", "Bearer random-bearer-a")
	noTokenA.Header.Set("X-Forwarded-For", "198.51.100.11")
	noTokenA.Header.Set("X-Real-IP", "198.51.100.12")
	keyA := RateLimitKey(noTokenA)
	if keyA != "ip:203.0.113.5" {
		t.Fatalf("fallback key = %q, want ip:203.0.113.5", keyA)
	}

	noTokenB := base.Clone(base.Context())
	noTokenB.RemoteAddr = "203.0.113.5:9999"
	noTokenB.Header.Set("Authorization", "Bearer random-bearer-b")
	noTokenB.Header.Set("X-Forwarded-For", "198.51.100.99")
	noTokenB.Header.Set("X-Real-IP", "198.51.100.100")
	if keyB := RateLimitKey(noTokenB); keyB != keyA {
		t.Fatalf("rotating Authorization/XFF changed fallback key: %q vs %q", keyB, keyA)
	}

	otherIP := base.Clone(base.Context())
	otherIP.RemoteAddr = "203.0.113.6:4321"
	if key := RateLimitKey(otherIP); key != "ip:203.0.113.6" {
		t.Fatalf("different peer IP key = %q, want ip:203.0.113.6", key)
	} else if key == keyA {
		t.Fatalf("different peer IPs share key %q", key)
	}

	ipv6 := base.Clone(base.Context())
	ipv6.RemoteAddr = "[2001:db8::1]:443"
	if key := RateLimitKey(ipv6); key != "ip:2001:db8::1" {
		t.Fatalf("IPv6 key = %q, want ip:2001:db8::1", key)
	}

	empty := base.Clone(base.Context())
	empty.RemoteAddr = ""
	if key := RateLimitKey(empty); key != "ip:unknown" {
		t.Fatalf("empty RemoteAddr key = %q, want ip:unknown", key)
	}

	// Authenticated token IDs are authoritative over IP and headers.
	tokenA1 := withToken(base.Clone(base.Context()), &types.AuthToken{ID: "token-a", Role: types.RoleAdmin})
	tokenA1.RemoteAddr = "203.0.113.5:4321"
	tokenA1.Header.Set("Authorization", "Bearer anything-1")
	if key := RateLimitKey(tokenA1); key != "token:token-a" {
		t.Fatalf("token key = %q, want token:token-a", key)
	}
	tokenA2 := withToken(base.Clone(base.Context()), &types.AuthToken{ID: "token-a", Role: types.RoleAdmin})
	tokenA2.RemoteAddr = "198.51.100.77:1111"
	tokenA2.Header.Set("Authorization", "Bearer anything-2")
	if key := RateLimitKey(tokenA2); key != "token:token-a" {
		t.Fatalf("token key over different IP = %q, want token:token-a", key)
	}
	tokenB := withToken(base.Clone(base.Context()), &types.AuthToken{ID: "token-b", Role: types.RoleAdmin})
	if key := RateLimitKey(tokenB); key != "token:token-b" {
		t.Fatalf("token B key = %q, want token:token-b", key)
	}

	// A token in context without an ID falls back to the transport peer IP.
	emptyToken := withToken(base.Clone(base.Context()), &types.AuthToken{ID: "", Role: types.RoleAdmin})
	emptyToken.RemoteAddr = "203.0.113.8:1234"
	if key := RateLimitKey(emptyToken); key != "ip:203.0.113.8" {
		t.Fatalf("empty token ID key = %q, want ip:203.0.113.8", key)
	}
}

func TestRateLimitMiddlewareIsolatesTokensAndRandomBearers(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{Limit: 1, Window: time.Minute, Now: clock.Now})

	var calls atomic.Int64
	handler := RateLimit(limiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	serve := func(remote string, tok *types.AuthToken, authHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)
		req.RemoteAddr = remote
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		req = withToken(req, tok)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	tokenA := &types.AuthToken{ID: "token-a", Role: types.RoleAdmin}
	tokenB := &types.AuthToken{ID: "token-b", Role: types.RoleAdmin}

	if w := serve("203.0.113.5:1111", tokenA, "Bearer first"); w.Code != http.StatusOK {
		t.Fatalf("token A first request: expected 200, got %d", w.Code)
	}
	// Same token from another IP with different attacker-chosen header text
	// still shares token A's bucket.
	if w := serve("198.51.100.9:2222", tokenA, "Bearer rotated"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("token A second request: expected 429, got %d", w.Code)
	}
	// Token B is isolated even over token A's peer IP.
	if w := serve("203.0.113.5:1111", tokenB, "Bearer other"); w.Code != http.StatusOK {
		t.Fatalf("token B request: expected 200, got %d", w.Code)
	}

	// Unauthenticated fallback is keyed by peer IP: random Authorization text
	// and forwarding headers cannot mint a fresh bucket.
	if w := serve("203.0.113.20:1111", nil, "Bearer random-1"); w.Code != http.StatusOK {
		t.Fatalf("IP fallback first request: expected 200, got %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)
	req.RemoteAddr = "203.0.113.20:3333"
	req.Header.Set("Authorization", "Bearer random-2")
	req.Header.Set("X-Forwarded-For", "198.51.100.200")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("IP fallback with rotated Authorization/XFF: expected 429, got %d", w.Code)
	}
	// A different peer IP has its own fallback bucket.
	if w := serve("203.0.113.21:1111", nil, "Bearer random-3"); w.Code != http.StatusOK {
		t.Fatalf("different IP fallback request: expected 200, got %d", w.Code)
	}

	// Four requests reached the handler; the two denials did not.
	if got := calls.Load(); got != 4 {
		t.Fatalf("handler calls = %d, want 4", got)
	}
}

func TestRateLimiterCleanupRemovesIdleKeys(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:   5,
		Window:  time.Minute,
		MaxKeys: 16,
		IdleTTL: 10 * time.Minute,
		Now:     clock.Now,
	})

	limiter.Allow("token:a")
	clock.Advance(time.Minute)
	limiter.Allow("token:b")
	if got := limiter.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}

	clock.Advance(10 * time.Minute)
	if got := limiter.Cleanup(); got != 2 {
		t.Fatalf("Cleanup removed %d entries, want 2", got)
	}
	if got := limiter.Len(); got != 0 {
		t.Fatalf("Len after Cleanup = %d, want 0", got)
	}
	if got := limiter.Cleanup(); got != 0 {
		t.Fatalf("second Cleanup removed %d entries, want 0", got)
	}
}

func TestRateLimiterLazySweepAndCapacityRecovery(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:   2,
		Window:  time.Minute,
		MaxKeys: 2,
		IdleTTL: 5 * time.Minute,
		Now:     clock.Now,
	})

	limiter.Allow("token:a")
	clock.Advance(time.Minute)
	limiter.Allow("token:b")
	if got := limiter.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}

	// Advance past IdleTTL. Inserting a new key lazily sweeps the stale entries
	// and reuses the reclaimed capacity.
	clock.Advance(5 * time.Minute)
	limiter.Allow("token:c")
	if got := limiter.Len(); got != 1 {
		t.Fatalf("Len after lazy sweep = %d, want 1 (stale keys reclaimed)", got)
	}

	// Capacity is still bounded and both active keys fit.
	limiter.Allow("token:d")
	if got := limiter.Len(); got != 2 {
		t.Fatalf("Len after refill = %d, want 2", got)
	}
}

func TestRateLimiterBoundsMemoryAndEvictsLeastRecentlySeen(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:   2,
		Window:  time.Minute,
		MaxKeys: 2,
		IdleTTL: time.Hour,
		Now:     clock.Now,
	})

	if ok, _ := limiter.Allow("token:a"); !ok {
		t.Fatal("first key should be allowed")
	}
	clock.Advance(time.Second)
	if ok, _ := limiter.Allow("token:b"); !ok {
		t.Fatal("second key should be allowed")
	}
	clock.Advance(time.Second)
	// Map is full; inserting "token:c" evicts "token:a" (least recently seen).
	if ok, _ := limiter.Allow("token:c"); !ok {
		t.Fatal("third key should be allowed")
	}
	if got := limiter.Len(); got != 2 {
		t.Fatalf("Len = %d, want bounded at 2", got)
	}

	// token:b still has one remaining request in its bucket, proving it was
	// not evicted and did not lose its count.
	if ok, _ := limiter.Allow("token:b"); !ok {
		t.Fatal("retained key should still have one request left")
	}
	if ok, _ := limiter.Allow("token:b"); ok {
		t.Fatal("retained key exceeded its limit")
	}

	// Insert many distinct keys and confirm the map never grows past MaxKeys.
	for i := 0; i < 100; i++ {
		clock.Advance(time.Millisecond)
		limiter.Allow("flood-" + time.Duration(i).String())
		if got := limiter.Len(); got > 2 {
			t.Fatalf("Len = %d after flood, want <= 2", got)
		}
	}
}

func TestRateLimiterConcurrentAccessIsSafe(t *testing.T) {
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{
		Limit:   10,
		Window:  time.Minute,
		MaxKeys: 32,
		IdleTTL: time.Hour,
		Now:     clock.Now,
	})

	const workers = 100
	var wg sync.WaitGroup
	var sharedAllowed atomic.Int64
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if ok, _ := limiter.Allow("shared"); ok {
				sharedAllowed.Add(1)
			}
			key := "worker-" + time.Duration(i%10).String()
			limiter.Allow(key)
			_ = limiter.Len()
			if i%7 == 0 {
				limiter.Cleanup()
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := sharedAllowed.Load(); got != 10 {
		t.Fatalf("shared key allowed %d requests, want exactly 10", got)
	}
	if got := limiter.Len(); got > 32 {
		t.Fatalf("Len = %d, want <= 32", got)
	}
}

func TestRateLimitContextIndependentOfHeaders(t *testing.T) {
	// Regression guard: the middleware key must not incorporate arbitrary
	// Authorization bearer text, even when no auth token is in context.
	clock := newFakeClock()
	limiter := NewRateLimiter(RateLimitConfig{Limit: 1, Window: time.Minute, Now: clock.Now})
	handler := RateLimit(limiter)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i, header := range []string{"Bearer one", "Bearer two", "Bearer three"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/access/evaluate", nil)
		req.RemoteAddr = "203.0.113.55:4444"
		req.Header.Set("Authorization", header)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if i == 0 && w.Code != http.StatusOK {
			t.Fatalf("first request: expected 200, got %d", w.Code)
		}
		if i > 0 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("request %d with distinct bearer text: expected 429, got %d", i+1, w.Code)
		}
	}
}
