// Copyright 2026 OIAF Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package middleware

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Schildkrote/oiaf/core/internal/auth"
)

// Default rate-limit settings for sensitive verification endpoints. They are
// deliberately simple and conservative: one in-memory fixed window per
// authenticated token (or client IP fallback), bounded key cardinality, and
// idle-key eviction. Deployments that need distributed limits should add them
// at their ingress rather than replacing this local safety net.
const (
	DefaultRateLimitRequests = 20
	DefaultRateLimitWindow   = time.Minute
	DefaultRateLimitMaxKeys  = 4096
	DefaultRateLimitIdleTTL  = 10 * time.Minute
)

// RateLimitConfig configures a RateLimiter.
type RateLimitConfig struct {
	// Limit is the maximum number of requests allowed per key in one Window.
	Limit int
	// Window is the fixed-window duration for each key.
	Window time.Duration
	// MaxKeys bounds the number of tracked keys in memory. When the map is
	// full, expired entries are removed first, then the least recently seen
	// entry is evicted.
	MaxKeys int
	// IdleTTL is how long an unused key is retained before it is eligible for
	// cleanup.
	IdleTTL time.Duration
	// Now returns the current time. Nil defaults to time.Now. Tests inject a
	// deterministic clock through this hook.
	Now func() time.Time
}

// DefaultRateLimitConfig returns the conservative default limiter settings.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Limit:   DefaultRateLimitRequests,
		Window:  DefaultRateLimitWindow,
		MaxKeys: DefaultRateLimitMaxKeys,
		IdleTTL: DefaultRateLimitIdleTTL,
	}
}

type rateLimitBucket struct {
	windowStart time.Time
	count       int
	lastSeen    time.Time
}

// RateLimiter is an in-memory, bounded fixed-window limiter. It is safe for
// concurrent use by HTTP handlers.
type RateLimiter struct {
	mu         sync.Mutex
	cfg        RateLimitConfig
	keys       map[string]*rateLimitBucket
	lastSweep  time.Time
	sweepEvery time.Duration
}

// NewRateLimiter builds a limiter from cfg. Zero or negative values fall back
// to the defaults so a partially configured limiter cannot become unbounded.
func NewRateLimiter(cfg RateLimitConfig) *RateLimiter {
	if cfg.Limit <= 0 {
		cfg.Limit = DefaultRateLimitRequests
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultRateLimitWindow
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = DefaultRateLimitMaxKeys
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = DefaultRateLimitIdleTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sweepEvery := cfg.IdleTTL / 2
	if cfg.Window < sweepEvery {
		sweepEvery = cfg.Window
	}
	if sweepEvery <= 0 {
		sweepEvery = time.Second
	}
	return &RateLimiter{
		cfg:        cfg,
		keys:       make(map[string]*rateLimitBucket),
		sweepEvery: sweepEvery,
	}
}

// Allow records a request for key and reports whether it is permitted. When it
// is not permitted the returned duration is the time until the current window
// resets, suitable for a Retry-After response header.
func (l *RateLimiter) Allow(key string) (bool, time.Duration) {
	if key == "" {
		key = "unknown"
	}
	now := l.cfg.Now()

	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allowLocked(key, now)
}

// Len returns the number of tracked keys. It is primarily useful for tests and
// diagnostics.
func (l *RateLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.keys)
}

// Cleanup removes keys that have been idle for at least IdleTTL and returns
// the number of removed entries.
func (l *RateLimiter) Cleanup() int {
	now := l.cfg.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cleanupLocked(now)
}

func (l *RateLimiter) allowLocked(key string, now time.Time) (bool, time.Duration) {
	l.maybeSweepLocked(now)

	b, ok := l.keys[key]
	if !ok {
		l.ensureRoomLocked(now)
		b = &rateLimitBucket{windowStart: now}
		l.keys[key] = b
	} else if !now.Before(b.windowStart.Add(l.cfg.Window)) {
		b.windowStart = now
		b.count = 0
	}
	b.lastSeen = now

	if b.count >= l.cfg.Limit {
		retryAfter := b.windowStart.Add(l.cfg.Window).Sub(now)
		if retryAfter < 0 {
			retryAfter = 0
		}
		return false, retryAfter
	}
	b.count++
	return true, 0
}

func (l *RateLimiter) maybeSweepLocked(now time.Time) {
	if l.lastSweep.IsZero() || !now.Before(l.lastSweep.Add(l.sweepEvery)) {
		l.cleanupLocked(now)
	}
}

func (l *RateLimiter) cleanupLocked(now time.Time) int {
	removed := 0
	for key, b := range l.keys {
		if now.Sub(b.lastSeen) >= l.cfg.IdleTTL {
			delete(l.keys, key)
			removed++
		}
	}
	l.lastSweep = now
	return removed
}

func (l *RateLimiter) ensureRoomLocked(now time.Time) {
	if len(l.keys) < l.cfg.MaxKeys {
		return
	}
	// First reclaim idle entries; only if the map is still full do we evict
	// the least recently seen key so memory stays bounded.
	l.cleanupLocked(now)
	if len(l.keys) < l.cfg.MaxKeys {
		return
	}
	var oldestKey string
	var oldest time.Time
	for key, b := range l.keys {
		if oldestKey == "" || b.lastSeen.Before(oldest) {
			oldestKey = key
			oldest = b.lastSeen
		}
	}
	if oldestKey != "" {
		delete(l.keys, oldestKey)
	}
}

// RateLimitKey derives the limiter key for a request. Authenticated token IDs
// are authoritative. Without one, the key falls back to the transport peer IP;
// attacker-chosen Authorization header text and forwarding headers are never
// used as keys, so random bearer tokens cannot mint fresh buckets.
func RateLimitKey(r *http.Request) string {
	if tok := auth.TokenFromContext(r.Context()); tok != nil && tok.ID != "" {
		return "token:" + tok.ID
	}
	return "ip:" + clientIP(r)
}

// clientIP uses only the transport peer address. Forwarding headers such as
// X-Forwarded-For or X-Real-IP are deliberately ignored because clients can
// spoof them unless a trusted proxy has been configured; honoring them here
// would let an unauthenticated caller bypass the IP fallback by rotating
// header values.
func clientIP(r *http.Request) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if remote == "" {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = strings.Trim(remote, "[]")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if host == "" {
		return "unknown"
	}
	return host
}

// RateLimit returns middleware that enforces limiter for each request key and
// returns 429 with a Retry-After header when the limit is exceeded. It should
// be installed after authentication and authorization so unauthenticated or
// forbidden requests are rejected first and cannot consume another token's
// quota.
func RateLimit(limiter *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if limiter == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allowed, retryAfter := limiter.Allow(RateLimitKey(r))
			if !allowed {
				seconds := int(math.Ceil(retryAfter.Seconds()))
				if seconds < 1 {
					seconds = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(seconds))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}` + "\n"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
