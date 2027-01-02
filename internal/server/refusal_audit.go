package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
)

const (
	unauth401AuditLimit      = 20
	unauthRefusalGlobalLimit = 200
	unauth401AuditWindow     = time.Minute
	unauth401AuditMaxTracked = 4096
)

type refusalWindow struct {
	resetAt time.Time
	count   int
}

type ipRefusalLimiter struct {
	mu          sync.Mutex
	buckets     map[string]refusalWindow
	global      refusalWindow
	limit       int
	globalLimit int
	maxTracked  int
	window      time.Duration
	now         func() time.Time
}

func newIPRefusalLimiter(limit, globalLimit int, window time.Duration) *ipRefusalLimiter {
	return &ipRefusalLimiter{
		buckets:     make(map[string]refusalWindow),
		limit:       limit,
		globalLimit: globalLimit,
		maxTracked:  unauth401AuditMaxTracked,
		window:      window,
		now:         time.Now,
	}
}

func peerAddrKey(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		return host
	}
	return trimmed
}

// refusalKey is the address whose refused requests are counted together. Behind
// a reverse proxy everybody shares its address, so there the last entry of
// X-Forwarded-For counts: the nearest proxy wrote it, and unlike the entries
// before it a client can't make it up. From a public address the header is
// ignored, because no proxy of the installation has written it.
func refusalKey(r *http.Request) string {
	peer := peerAddrKey(r.RemoteAddr)
	ip := net.ParseIP(peer)
	if ip == nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return peer
	}
	entries := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	client := net.ParseIP(strings.TrimSpace(entries[len(entries)-1]))
	switch {
	case client == nil:
		return peer
	case client.To4() == nil:
		// One connection usually has a whole /64.
		return client.Mask(net.CIDRMask(64, 128)).String()
	}
	return client.String()
}

func (l *ipRefusalLimiter) allow(peer string) bool {
	if peer == "" {
		peer = "unknown"
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if !now.Before(l.global.resetAt) {
		l.global = refusalWindow{resetAt: now.Add(l.window), count: 0}
	}
	if l.globalLimit > 0 && l.global.count >= l.globalLimit {
		return false
	}

	// Check existing peer buckets BEFORE enforcing maxTracked for new peers so
	// flooding distinct peer addresses cannot starve already-tracked peers.
	if b, ok := l.buckets[peer]; ok {
		if !now.Before(b.resetAt) {
			b = refusalWindow{resetAt: now.Add(l.window), count: 0}
		}
		if b.count >= l.limit {
			l.buckets[peer] = b
			return false
		}
		b.count++
		l.buckets[peer] = b
		l.global.count++
		return true
	}

	if len(l.buckets) >= l.maxTracked {
		for k, b := range l.buckets {
			if !now.Before(b.resetAt) {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= l.maxTracked {
			return false
		}
	}
	l.buckets[peer] = refusalWindow{resetAt: now.Add(l.window), count: 1}
	l.global.count++
	return true
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	// Interim 1xx status codes (except 101 Switching Protocols) must not lock
	// in the final response status.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// auditRefusedMiddleware logs and audits refused API requests (401, 403, 404).
// It skips unauthenticated GET/HEAD /api/app/session 401 checks, avoids
// duplicating auth/SAML/SCIM/in-band refusals marked via
// audit.MarkRefusalAudited, omits DB inserts for unauthenticated unknown-route
// 404s, scrubs token-bearing paths before logging or storing, and rate-limits
// all unauthenticated 401/403 DB writes by client address plus a global cap.
func auditRefusedMiddleware(d *app.Deps) func(http.Handler) http.Handler {
	limiter := newIPRefusalLimiter(unauth401AuditLimit, unauthRefusalGlobalLimit, unauth401AuditWindow)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				next.ServeHTTP(w, r)
				return
			}
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			status := rec.status
			if status != http.StatusUnauthorized && status != http.StatusForbidden && status != http.StatusNotFound {
				return
			}
			if status == http.StatusUnauthorized &&
				(r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				r.URL.Path == "/api/app/session" {
				return
			}

			cleanPath := audit.SanitiseRequestPath(r)
			meta := audit.MetaFrom(r)
			principal := audit.PrincipalFrom(r.Context())
			authenticated := principal.ActorID != "" || principal.OrganisationID != "" || principal.ServiceAccountID != ""

			logFields := map[string]any{
				"status":    status,
				"method":    r.Method,
				"path":      cleanPath,
				"requestId": meta.RequestID,
				"ipAddress": meta.IPAddress,
			}
			if principal.OrganisationID != "" {
				logFields["organisationId"] = principal.OrganisationID
			}
			if imp, ok := audit.ImpersonationFrom(r.Context()); ok {
				logFields["actorId"] = imp.ImpersonatedBy
				logFields["impersonatedBy"] = imp.ImpersonatedBy
				logFields["impersonatedUserId"] = imp.ImpersonatedUserID
			} else if principal.ActorID != "" {
				logFields["actorId"] = principal.ActorID
			}
			if principal.ServiceAccountID != "" {
				logFields["serviceAccountId"] = principal.ServiceAccountID
			}

			shouldWriteDB := d != nil && d.Audit != nil && d.DB != nil && d.DB.Pool != nil && !audit.IsRefusalAudited(r.Context())
			if shouldWriteDB && status == http.StatusNotFound && !authenticated {
				shouldWriteDB = false
			}
			if shouldWriteDB && !authenticated {
				if !limiter.allow(refusalKey(r)) {
					shouldWriteDB = false
					logFields["auditRateLimited"] = true
				}
			}

			logx.Warn("http.refused", logFields)

			if !shouldWriteDB {
				return
			}
			refCtx, cancel := context.WithTimeout(context.WithoutCancel(db.WithoutScope(r.Context())), 5*time.Second)
			defer cancel()
			if err := d.Audit.Record(refCtx, meta, audit.Event{
				OrganisationID: principal.OrganisationID,
				ActorID:        principal.ActorID,
				Action:         "access.refused",
				TargetType:     "http_endpoint",
				TargetID:       r.Method + " " + cleanPath,
				Metadata: map[string]any{
					"status": status,
					"method": r.Method,
					"path":   cleanPath,
				},
			}); err != nil {
				logx.Warn("audit.refused.write_failed", map[string]any{
					"requestId": meta.RequestID,
					"status":    status,
					"path":      cleanPath,
					"errorType": fmt.Sprintf("%T", err),
				})
			}
		})
	}
}
