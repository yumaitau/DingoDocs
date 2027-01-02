package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
)

func TestReadyIncludesSIEMStatusAndStaysReadyOnDeadLetter(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	d := testDeps(t, map[string]string{
		"LOCAL_STORAGE_ROOT": t.TempDir(),
		"SIEM_WEBHOOK_URL":   "http://127.0.0.1:9999/ingest",
	})
	orgID := uuid.NewString()
	ctx := context.Background()
	if _, err := d.DB.Pool.Exec(ctx, `insert into organisations (id, name, slug) values ($1, 'Ready SIEM Org', $2)`, orgID, "ready-siem-"+orgID[:8]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, err := d.DB.Pool.Begin(context.Background())
		if err != nil {
			return
		}
		defer tx.Rollback(context.Background())
		_, _ = tx.Exec(context.Background(), `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from audit_events where organisation_id = $1::uuid`, orgID)
		_, _ = tx.Exec(context.Background(), `alter table audit_events enable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from organisations where id = $1::uuid`, orgID)
		_ = tx.Commit(context.Background())
	})

	if err := d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: orgID,
		Action:         "ready.siem.test",
		TargetType:     "organisation",
		TargetID:       orgID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DB.Pool.Exec(ctx, `update siem_deliveries set status = 'dead_letter', failed_at = now(), last_error = 'HTTP 503' where organisation_id = $1`, orgID); err != nil {
		t.Fatal(err)
	}

	h := newHandler(t, d, Domains)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/ready status = %d, want 200 even with SIEM dead letters: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Status string           `json:"status"`
		SIEM   audit.SIEMStatus `json:"siem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ready" || !body.SIEM.Configured || body.SIEM.DeadLetter < 1 || body.SIEM.LastError == nil || *body.SIEM.LastError != "HTTP 503" {
		t.Fatalf("unexpected /api/ready SIEM status: %+v (raw=%s)", body, rec.Body.String())
	}
}

func TestRefusedActionsAuditedAndFiltered(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	d := testDeps(t, map[string]string{"LOCAL_STORAGE_ROOT": t.TempDir()})
	ctx := context.Background()
	orgID := uuid.NewString()
	userID := uuid.NewString()
	if _, err := d.DB.Pool.Exec(ctx, `insert into organisations (id, name, slug) values ($1, 'Refused Test Org', $2)`, orgID, "refused-"+orgID[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DB.Pool.Exec(ctx, `insert into users (id, name, email) values ($1, 'Refused Tester', $2)`, userID, "refused-"+userID[:8]+"@test.invalid"); err != nil {
		t.Fatal(err)
	}
	unauthIP := "198.51.100." + string(rune('1'+(int(orgID[0])%9)))
	t.Cleanup(func() {
		tx, err := d.DB.Pool.Begin(context.Background())
		if err != nil {
			return
		}
		defer tx.Rollback(context.Background())
		_, _ = tx.Exec(context.Background(), `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from audit_events where organisation_id = $1::uuid or ip_address = $2`, orgID, unauthIP)
		_, _ = tx.Exec(context.Background(), `alter table audit_events enable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from users where id = $1::uuid`, userID)
		_, _ = tx.Exec(context.Background(), `delete from organisations where id = $1::uuid`, orgID)
		_ = tx.Commit(context.Background())
	})

	domains := []Domain{
		{"platform", func(r app.Router, d *app.Deps) error {
			r.App.Get("/api/app/platform/refuse-403", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: userID})
				w.WriteHeader(http.StatusForbidden)
			})
			r.App.Get("/api/app/platform/refuse-404", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: userID})
				w.WriteHeader(http.StatusNotFound)
			})
			r.App.Get("/api/app/platform/already-audited", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: userID})
				audit.MarkRefusalAudited(r.Context())
				w.WriteHeader(http.StatusForbidden)
			})
			r.App.Get("/api/app/platform/unauth-401", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})
			return nil
		}},
		{"authcore", func(r app.Router, d *app.Deps) error {
			r.App.Get("/api/app/session", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
			})
			return nil
		}},
	}
	h := newHandler(t, d, domains)

	send := func(path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-Forwarded-For", unauthIP)
		req.Header.Set("User-Agent", "RefusalTest/1.0")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Authenticated 403 and 404 write access.refused rows with org + actor + status.
	if code := send("/api/app/platform/refuse-403"); code != 403 {
		t.Fatalf("got %d, want 403", code)
	}
	if code := send("/api/app/platform/refuse-404"); code != 404 {
		t.Fatalf("got %d, want 404", code)
	}
	// 2. MarkRefusalAudited prevents duplicate access.refused rows.
	if code := send("/api/app/platform/already-audited"); code != 403 {
		t.Fatalf("got %d, want 403", code)
	}
	// 3. GET /api/app/session 401 and unauthenticated unknown-route 404 are skipped.
	if code := send("/api/app/session"); code != 401 {
		t.Fatalf("got %d, want 401", code)
	}
	if code := send("/api/v1/unknown-route-404"); code != 404 {
		t.Fatalf("got %d, want 404", code)
	}

	var orgRefusals int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'access.refused'`, orgID, userID).Scan(&orgRefusals); err != nil {
		t.Fatal(err)
	}
	if orgRefusals != 2 {
		t.Fatalf("expected exactly 2 org access.refused rows (403 + 404, excluding already-audited), got %d", orgRefusals)
	}
	// A header that is not valid text does not keep the refusal out of the log.
	for _, agent := range []string{"Scanner/\xff", "Scanner/" + strings.Repeat("x", 5_000)} {
		req := httptest.NewRequest("GET", "/api/app/platform/refuse-403", nil)
		req.Header.Set("X-Forwarded-For", unauthIP)
		req.Header.Set("User-Agent", agent)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	var odd int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and action = 'access.refused' and user_agent like 'Scanner/%' and length(user_agent) <= 512`, orgID).Scan(&odd); err != nil || odd != 2 {
		t.Fatalf("%d of 2 refusals with an odd User-Agent were recorded: %v", odd, err)
	}
	var skippedCount int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where action = 'access.refused' and ip_address = $1 and target_id in ('GET /api/app/session', 'GET /api/v1/unknown-route-404', 'GET /api/app/platform/already-audited')`, unauthIP).Scan(&skippedCount); err != nil {
		t.Fatal(err)
	}
	if skippedCount != 0 {
		t.Fatalf("expected 0 rows for skipped refusals, got %d", skippedCount)
	}

	// 4. Unauthenticated 401 DB writes are rate-limited per IP (cap = 20/min).
	for i := 0; i < unauth401AuditLimit+5; i++ {
		if code := send("/api/app/platform/unauth-401"); code != 401 {
			t.Fatalf("iteration %d: got %d, want 401", i, code)
		}
	}
	var unauthCount int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where action = 'access.refused' and ip_address = $1 and target_id = 'GET /api/app/platform/unauth-401'`, unauthIP).Scan(&unauthCount); err != nil {
		t.Fatal(err)
	}
	if unauthCount != unauth401AuditLimit {
		t.Fatalf("unauthenticated 401 audit rows = %d, want rate-limited cap %d", unauthCount, unauth401AuditLimit)
	}
}

func TestIPRefusalLimiterGlobalCapAndNoStarvation(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	l := newIPRefusalLimiter(5, 100, time.Minute)
	l.maxTracked = 4
	l.now = func() time.Time { return now }

	// Seed an existing peer, then fill the remaining slots with new peers.
	if !l.allow("existing-peer") {
		t.Fatal("existing peer first hit refused")
	}
	for i := 0; i < 3; i++ {
		if !l.allow(fmt.Sprintf("filler-%d", i)) {
			t.Fatalf("filler-%d refused", i)
		}
	}
	// Map is now at maxTracked=4: a brand-new peer is refused, but existing-peer
	// must NOT be starved and must still receive its remaining 4 hits.
	if l.allow("overflow-peer") {
		t.Fatal("overflow peer should be refused when map is full")
	}
	for i := 1; i < 5; i++ {
		if !l.allow("existing-peer") {
			t.Fatalf("existing-peer starved on hit %d while map full", i+1)
		}
	}
	if l.allow("existing-peer") {
		t.Fatal("existing-peer exceeded per-peer limit")
	}

	// Global cap must stop unauthenticated DB writes across distinct peers.
	lg := newIPRefusalLimiter(20, 5, time.Minute)
	lg.now = func() time.Time { return now }
	allowed := 0
	for i := 0; i < 12; i++ {
		if lg.allow(fmt.Sprintf("peer-%d", i)) {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("global cap allowed = %d, want 5", allowed)
	}
}

func TestRefusalAuditingTokenScrubbingXFFRateLimitDisconnectAndStatusRecorder(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	d := testDeps(t, map[string]string{"LOCAL_STORAGE_ROOT": t.TempDir()})
	ctx := context.Background()
	orgID := uuid.NewString()
	adminID := uuid.NewString()
	targetID := uuid.NewString()
	if _, err := d.DB.Pool.Exec(ctx, `insert into organisations (id, name, slug) values ($1, 'Refusal Hardening Org', $2)`, orgID, "refhard-"+orgID[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DB.Pool.Exec(ctx, `insert into users (id, name, email) values ($1, 'Ref Admin', $2), ($3, 'Ref Target', $4)`,
		adminID, "refadm-"+adminID[:8]+"@test.invalid", targetID, "reftgt-"+targetID[:8]+"@test.invalid"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, err := d.DB.Pool.Begin(context.Background())
		if err != nil {
			return
		}
		defer tx.Rollback(context.Background())
		_, _ = tx.Exec(context.Background(), `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from audit_events where organisation_id = $1::uuid or request_id like 'refhard-%'`, orgID)
		_, _ = tx.Exec(context.Background(), `alter table audit_events enable trigger audit_events_append_only`)
		_, _ = tx.Exec(context.Background(), `delete from users where id in ($1::uuid, $2::uuid)`, adminID, targetID)
		_, _ = tx.Exec(context.Background(), `delete from organisations where id = $1::uuid`, orgID)
		_ = tx.Commit(context.Background())
	})

	var flushErr error
	domains := []Domain{
		{"authcore", func(r app.Router, _ *app.Deps) error {
			r.Root.Get("/api/auth/*", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: targetID})
				w.WriteHeader(http.StatusForbidden)
			})
			r.App.Post("/api/app/authcore/invite/{token}/accept", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: targetID})
				w.WriteHeader(http.StatusForbidden)
			})
			return nil
		}},
		{"platform", func(r app.Router, _ *app.Deps) error {
			r.App.Get("/api/app/platform/unauth-403", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			})
			r.App.Get("/api/app/platform/early-hints-403", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: targetID})
				audit.SetImpersonation(r.Context(), audit.Impersonation{ImpersonatedBy: adminID, ImpersonatedUserID: targetID})
				w.WriteHeader(http.StatusEarlyHints)
				flushErr = http.NewResponseController(w).Flush()
				w.WriteHeader(http.StatusForbidden)
			})
			r.App.Get("/api/app/platform/disconnect-403", func(w http.ResponseWriter, r *http.Request) {
				audit.SetPrincipal(r.Context(), audit.Principal{OrganisationID: orgID, ActorID: targetID})
				w.WriteHeader(http.StatusForbidden)
			})
			return nil
		}},
	}
	h := newHandler(t, d, domains)

	// 1. Token-bearing URLs must be scrubbed in both wildcard (/api/auth/*) and
	// matched parameterized (/api/app/authcore/invite/{token}/accept) routes.
	resetSecret := "LIVE_RESET_SECRET_99999"
	inviteSecret := "LIVE_INVITE_SECRET_88888"
	for _, tc := range []struct {
		method string
		path   string
		reqID  string
	}{
		{"GET", "/api/auth/reset-password/" + resetSecret, "refhard-reset"},
		{"POST", "/api/app/authcore/invite/" + inviteSecret + "/accept", "refhard-invite"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Origin", "http://localhost:3000")
		req.Header.Set("X-Request-Id", tc.reqID)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("%s %s status = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	var resetTarget, resetPath string
	if err := d.DB.Pool.QueryRow(ctx, `select target_id, metadata->>'path' from audit_events where request_id = 'refhard-reset' and action = 'access.refused'`).Scan(&resetTarget, &resetPath); err != nil {
		t.Fatalf("missing reset refusal audit: %v", err)
	}
	if strings.Contains(resetTarget, resetSecret) || strings.Contains(resetPath, resetSecret) || resetPath != "/api/auth/reset-password/[redacted]" {
		t.Fatalf("reset token leaked or not redacted: target=%q path=%q", resetTarget, resetPath)
	}
	var invTarget, invPath string
	if err := d.DB.Pool.QueryRow(ctx, `select target_id, metadata->>'path' from audit_events where request_id = 'refhard-invite' and action = 'access.refused'`).Scan(&invTarget, &invPath); err != nil {
		t.Fatalf("missing invite refusal audit: %v", err)
	}
	if strings.Contains(invTarget, inviteSecret) || strings.Contains(invPath, inviteSecret) || invPath != "/api/app/authcore/invite/{token}/accept" {
		t.Fatalf("invite token leaked or route pattern unused: target=%q path=%q", invTarget, invPath)
	}

	// 2. Unauthenticated 403s must be rate-limited by RemoteAddr even when XFF is rotated on every request.
	for i := 0; i < unauth401AuditLimit+5; i++ {
		req := httptest.NewRequest("GET", "/api/app/platform/unauth-403", nil)
		req.RemoteAddr = "203.0.113.55:44321"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		req.Header.Set("X-Request-Id", fmt.Sprintf("refhard-unauth403-%d", i))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("unauth 403 iteration %d: got %d", i, rec.Code)
		}
	}
	var unauth403Count int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where action = 'access.refused' and request_id like 'refhard-unauth403-%'`).Scan(&unauth403Count); err != nil {
		t.Fatal(err)
	}
	if unauth403Count != unauth401AuditLimit {
		t.Fatalf("unauthenticated 403 audit count with rotated XFF = %d, want capped %d", unauth403Count, unauth401AuditLimit)
	}

	// 3. statusRecorder ignores interim 1xx (103 Early Hints), supports Flush(),
	// records final 403, and preserves impersonation attribution.
	req1xx := httptest.NewRequest("GET", "/api/app/platform/early-hints-403", nil)
	req1xx.Header.Set("X-Request-Id", "refhard-1xx")
	rec1xx := httptest.NewRecorder()
	h.ServeHTTP(rec1xx, req1xx)
	if flushErr != nil {
		t.Fatalf("ResponseController.Flush through statusRecorder failed: %v", flushErr)
	}
	var impActor, impBy, impUser string
	var status1xx int
	if err := d.DB.Pool.QueryRow(ctx, `select actor_id::text, metadata->>'impersonatedBy', metadata->>'impersonatedUserId', (metadata->>'status')::int
from audit_events where request_id = 'refhard-1xx' and action = 'access.refused'`).Scan(&impActor, &impBy, &impUser, &status1xx); err != nil {
		t.Fatalf("1xx + 403 refusal not recorded: %v", err)
	}
	if status1xx != 403 || impActor != adminID || impBy != adminID || impUser != targetID {
		t.Fatalf("unexpected 1xx/impersonation refusal: status=%d actor=%s impBy=%s impUser=%s", status1xx, impActor, impBy, impUser)
	}

	// 4. Refusal audit write succeeds even if client disconnects (request ctx cancelled).
	discCtx, discCancel := context.WithCancel(ctx)
	discCancel()
	reqDisc := httptest.NewRequest("GET", "/api/app/platform/disconnect-403", nil).WithContext(discCtx)
	reqDisc.Header.Set("X-Request-Id", "refhard-disconnect")
	h.ServeHTTP(httptest.NewRecorder(), reqDisc)
	var discCount int
	if err := d.DB.Pool.QueryRow(ctx, `select count(*) from audit_events where request_id = 'refhard-disconnect' and action = 'access.refused'`).Scan(&discCount); err != nil {
		t.Fatal(err)
	}
	if discCount != 1 {
		t.Fatalf("disconnect refusal audit count = %d, want 1", discCount)
	}
}

func TestRefusalsAreCountedByClientBehindAProxy(t *testing.T) {
	for _, c := range []struct{ remote, forwarded, want string }{
		{"203.0.113.9:5000", "", "203.0.113.9"},
		{"203.0.113.9:5000", "198.51.100.7", "203.0.113.9"}, // no proxy of ours
		{"10.0.0.2:5000", "", "10.0.0.2"},
		{"10.0.0.2:5000", "198.51.100.7", "198.51.100.7"},
		{"10.0.0.2:5000", "1.1.1.1, 198.51.100.7", "198.51.100.7"}, // the first entry is made up
		{"127.0.0.1:5000", "garbage", "127.0.0.1"},
		{"[::1]:5000", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"},
	} {
		r := httptest.NewRequest("GET", "/api/x", nil)
		r.RemoteAddr = c.remote
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := refusalKey(r); got != c.want {
			t.Errorf("%s with %q counts as %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
}
