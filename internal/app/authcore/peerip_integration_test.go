package authcore_test

import (
	"context"
	"net"
	"net/http"
	"testing"
)

// Under `next start` base-server.js filled x-forwarded-for with the socket's
// remoteAddress when no proxy set it, so in production Better Auth's getIP
// and route.ts saw the real peer: per-client rate-limit buckets, and the IP
// stored on sessions, login_attempts and authentication audit events. Go
// must do the same (httpx.ForwardedFor) instead of collapsing every client
// into one "no-trusted-ip" bucket.
func TestProductionUsesPeerAddressWithoutForwardedHeader(t *testing.T) {
	h := newHarness(t, map[string]string{"NODE_ENV": "production", "BETTER_AUTH_SECRET": "prod-integration-secret-6f1d0c9a7b2e4f13a8c5"})
	email := unique("peerip")
	id := h.createUser(email, pw, true, false)
	c := h.client()
	// No X-Forwarded-For header anywhere in this test.
	ok := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, nil)
	if ok.status != 200 {
		t.Fatalf("sign-in %d %s", ok.status, ok.raw)
	}
	var sessionIP, attemptIP, auditIP *string
	_ = h.pool.QueryRow(context.Background(), `select ip_address from sessions where user_id = $1`, id).Scan(&sessionIP)
	_ = h.pool.QueryRow(context.Background(), `select ip_address from login_attempts where identifier = encode(sha256($1::bytea), 'hex') order by occurred_at desc limit 1`, email).Scan(&attemptIP)
	_ = h.pool.QueryRow(context.Background(), `select ip_address from audit_events where action = 'authentication.succeeded' and target_id = left(encode(sha256($1::bytea), 'hex'), 24)`, email).Scan(&auditIP)
	for name, v := range map[string]*string{"sessions": sessionIP, "login_attempts": attemptIP, "audit_events": auditIP} {
		if v == nil || net.ParseIP(*v) == nil || !net.ParseIP(*v).IsLoopback() {
			t.Errorf("%s.ip_address = %v, want the loopback peer address", name, v)
		}
	}
	_, _ = h.pool.Exec(context.Background(), `delete from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, email)
	h.cleanupAuditByTarget(email)

	// Exhaust the loopback peer's /sign-up/email bucket (3 per 10s).
	var last resp
	for i := 0; i < 4; i++ {
		last = c.do("POST", "/api/auth/sign-up/email", map[string]any{}, nil)
	}
	if last.status != 429 {
		t.Fatalf("peer bucket not limited: %d %s", last.status, last.raw)
	}
	// A different client (a proxy-set address) has its own bucket, so one
	// client cannot exhaust another's.
	other := c.do("POST", "/api/auth/sign-up/email", map[string]any{}, map[string]string{"X-Forwarded-For": "198.51.100.200"})
	if other.status == http.StatusTooManyRequests {
		t.Fatalf("separate client shares the peer bucket: %d %v", other.status, other.header)
	}
}
