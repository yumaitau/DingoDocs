package authcore

import (
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rateRule is a window (seconds) + max.
type rateRule struct {
	window int
	max    int
}

// rateLimiter mirrors better-auth's in-memory rate limiter (storage
// "memory": no secondaryStorage configured). Key = "<ip>|<path>".
type rateLimiter struct {
	mu         sync.Mutex
	entries    map[string]rateEntry
	lastPrune  int64 // ms
	now        func() time.Time
	maxEntries int
}

type rateEntry struct {
	count       int
	lastRequest int64 // ms
	expiresAt   int64 // ms
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{entries: map[string]rateEntry{}, now: time.Now}
}

// ruleFor mirrors resolveRateLimitConfig for src/lib/auth/auth.ts:
// global 30/60; default special rules; plugin rules (two-factor 3/10,
// magic-link 5/60, SAML /sso/ 60/60); custom rules (/sign-in/* 30/60,
// /request-password-reset and /send-verification-email 5/300).
func ruleFor(path string) rateRule {
	r := rateRule{window: 60, max: 30}
	switch {
	case strings.HasPrefix(path, "/sign-in") || strings.HasPrefix(path, "/sign-up") ||
		strings.HasPrefix(path, "/change-password") || strings.HasPrefix(path, "/change-email"):
		r = rateRule{10, 3}
	case path == "/request-password-reset" || path == "/send-verification-email" ||
		strings.HasPrefix(path, "/forget-password") || path == "/email-otp/send-verification-otp" ||
		path == "/email-otp/request-password-reset":
		r = rateRule{60, 3}
	}
	// Plugin rules in plugin order: passkey(none), twoFactor, magicLink, ..., saml.
	switch {
	case strings.HasPrefix(path, "/two-factor/"):
		r = rateRule{10, 3}
	case strings.HasPrefix(path, "/sign-in/magic-link") || strings.HasPrefix(path, "/magic-link/verify"):
		r = rateRule{60, 5}
	case strings.HasPrefix(path, "/sso/"):
		r = rateRule{60, 60}
	}
	// Custom rules (wildcardMatch("/sign-in/*") matches one segment).
	switch {
	case path == "/request-password-reset" || path == "/send-verification-email":
		r = rateRule{300, 5}
	case strings.HasPrefix(path, "/sign-in/") && !strings.Contains(path[len("/sign-in/"):], "/") && len(path) > len("/sign-in/"):
		r = rateRule{60, 30}
	}
	return r
}

const maxRateLimitEntries = 200_000

// consume mirrors the memory storage consume + decideConsume. Returns
// (allowed, retryAfterSeconds).
func (l *rateLimiter) consume(key string, rule rateRule) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	limit := l.maxEntries
	if limit <= 0 {
		limit = maxRateLimitEntries
	}
	now := l.now().UnixMilli()
	if (len(l.entries) > 100000 && now-l.lastPrune >= 10000) || len(l.entries) >= limit {
		l.lastPrune = now
		for k, e := range l.entries {
			if now >= e.expiresAt {
				delete(l.entries, k)
			}
		}
	}
	windowMs := int64(rule.window) * 1000
	e, ok := l.entries[key]
	if ok && now >= e.expiresAt {
		ok = false
	}
	if !ok && len(l.entries) >= limit {
		retry := rule.window
		if retry < 1 {
			retry = 1
		}
		return false, retry
	}
	ttl := now + windowMs
	switch {
	case !ok:
		l.entries[key] = rateEntry{count: 1, lastRequest: now, expiresAt: ttl}
		return true, 0
	case now-e.lastRequest >= windowMs:
		l.entries[key] = rateEntry{count: 1, lastRequest: now, expiresAt: ttl}
		return true, 0
	case e.count >= rule.max:
		retry := int(math.Ceil(float64(e.lastRequest+windowMs-now) / 1000))
		return false, retry
	default:
		l.entries[key] = rateEntry{count: e.count + 1, lastRequest: now, expiresAt: ttl}
		return true, 0
	}
}

// rateLimitIP mirrors getIP for the default x-forwarded-for header: only a
// single valid IP is trusted; otherwise fall back to 127.0.0.1 outside
// production and "no-trusted-ip" in production.
func rateLimitIP(xff string, production bool) string {
	parts := []string{}
	for _, p := range strings.Split(xff, ",") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 1 {
		if ip := net.ParseIP(parts[0]); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				return v4.String()
			}
			// /64 subnet normalisation.
			mask := net.CIDRMask(64, 128)
			masked := ip.Mask(mask)
			var groups []string
			for i := 0; i < 16; i += 2 {
				groups = append(groups, strings.ToLower(strconv.FormatInt(int64(masked[i])<<8|int64(masked[i+1]), 16)))
			}
			for i, g := range groups {
				groups[i] = strings.Repeat("0", 4-len(g)) + g
			}
			return strings.Join(groups, ":")
		}
	}
	if !production {
		return "127.0.0.1"
	}
	return "no-trusted-ip"
}
