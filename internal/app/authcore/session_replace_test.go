package authcore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
)

func TestRotateSessionPreservesImpersonationAndExpiryBounds(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	cfg, err := config.FromEnv(func(k string) string {
		return map[string]string{
			"BETTER_AUTH_URL":    "http://localhost:3000",
			"TRUSTED_ORIGINS":    "http://localhost:3000",
			"BETTER_AUTH_SECRET": "test-secret-aaaaaaaaaaaaaaaaaaaaaaaa",
			"NODE_ENV":           "test",
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	database := db.New(pool)
	sessions := &session.Store{
		DB:              database,
		Secret:          cfg.AuthSecret,
		Names:           session.Names(false),
		IdleTimeout:     8 * time.Hour, // > 60m to prove impersonation stays capped at 1h
		AbsoluteTimeout: 12 * time.Hour,
		PolicySource:    session.SourceConfigured,
	}
	checker := &authz.Checker{DB: database}
	deps := &app.Deps{
		Config:   cfg,
		DB:       database,
		Sessions: sessions,
		Checker:  checker,
		Auth:     &authz.Resolver{DB: database, Sessions: sessions, Checker: checker},
		Audit:    &audit.Logger{DB: database},
		Email:    email.Noop{},
		Events:   events.Noop{},
		Services: &app.Services{},
	}
	eng, err := NewEngine(deps)
	if err != nil {
		t.Fatal(err)
	}

	adminID := uuid.NewString()
	targetID := uuid.NewString()
	orgID := uuid.NewString()
	if _, err := pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values
($1, 'Rotate Admin', $2, true, 'user'),
($3, 'Rotate Target', $4, true, 'user')`, adminID, adminID+"@test.invalid", targetID, targetID+"@test.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisations (id, name, slug) values ($1, 'Rotate Org', $2)`, orgID, "rotate-"+orgID[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at, sessions_revoked_at)
values ($1, $2, 'consultant', now(), now() - interval '1 minute')`, orgID, targetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanCtx := context.Background()
		tx, err := pool.Begin(cleanCtx)
		if err != nil {
			t.Errorf("cleanup begin: %v", err)
			return
		}
		defer tx.Rollback(cleanCtx)
		if _, err := tx.Exec(cleanCtx, `alter table audit_events disable trigger audit_events_append_only`); err != nil {
			t.Errorf("cleanup disable trigger: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `delete from audit_events where actor_id in ($1, $2)`, adminID, targetID); err != nil {
			t.Errorf("cleanup delete audit_events: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `alter table audit_events enable trigger audit_events_append_only`); err != nil {
			t.Errorf("cleanup enable trigger: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `delete from sessions where user_id in ($1, $2) or impersonated_by in ($1::text, $2::text)`, adminID, targetID); err != nil {
			t.Errorf("cleanup delete sessions: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `delete from organisation_members where organisation_id = $1`, orgID); err != nil {
			t.Errorf("cleanup delete membership: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `delete from organisations where id = $1`, orgID); err != nil {
			t.Errorf("cleanup delete organisation: %v", err)
			return
		}
		if _, err := tx.Exec(cleanCtx, `delete from users where id in ($1, $2)`, adminID, targetID); err != nil {
			t.Errorf("cleanup delete users: %v", err)
			return
		}
		if err := tx.Commit(cleanCtx); err != nil {
			t.Errorf("cleanup commit: %v", err)
		}
	})

	origExp := time.Now().Add(25 * time.Minute).UTC().Truncate(time.Second)
	origTok := session.GenerateID(32)
	samlMethod := "saml"
	samlProv := "saml:" + orgID
	samlIss := "https://idp.example/saml"
	var origID string
	if err := pool.QueryRow(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by, auth_method)
values ($1, $2, $3, $3, $4, 'impersonation') returning id`, targetID, origTok, origExp, adminID).Scan(&origID); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", "/api/auth/two-factor/verify-totp", nil)
	c := &rc{e: eng, r: req, ctx: ctx, path: "/two-factor/verify-totp", headers: http.Header{}}
	active := session.Session{
		ID:                origID,
		UserID:            targetID,
		Token:             origTok,
		ExpiresAt:         origExp,
		AbsoluteExpiresAt: origExp,
		ImpersonatedBy:    &adminID,
		// Even if an active struct carried IdP provenance, replacing an impersonated
		// session must force auth_method='impersonation' and clear IdP fields.
		AuthMethod:     &samlMethod,
		AuthProviderID: &samlProv,
		AuthIssuer:     &samlIss,
		CreatedAt:      time.Now().Add(-5 * time.Minute),
		UpdatedAt:      time.Now().Add(-5 * time.Minute),
	}
	newTok, err := eng.rotateSession(c, active, "")
	if err != nil {
		t.Fatalf("rotateSession: %v", err)
	}

	var impBy, authMethod, authProv, authIss, authClient *string
	var newExp, newAbsExp time.Time
	if err := pool.QueryRow(ctx, `select impersonated_by, expires_at, absolute_expires_at, auth_method, auth_provider_id, auth_issuer, auth_client_id from sessions where token = $1`, newTok).
		Scan(&impBy, &newExp, &newAbsExp, &authMethod, &authProv, &authIss, &authClient); err != nil {
		t.Fatal(err)
	}
	if impBy == nil || *impBy != adminID {
		t.Fatalf("rotateSession lost impersonated_by: got %v, want %s", impBy, adminID)
	}
	if newExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotateSession extended expires_at under 8h idle: orig=%v new=%v", origExp, newExp)
	}
	if newAbsExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotateSession extended absolute_expires_at under 12h absolute: orig=%v new=%v", origExp, newAbsExp)
	}
	if authMethod == nil || *authMethod != "impersonation" || authProv != nil || authIss != nil || authClient != nil {
		t.Fatalf("rotateSession provenance = (%v, %v, %v, %v), want (impersonation, nil, nil, nil)", authMethod, authProv, authIss, authClient)
	}

	// currentSession must propagate Principal and Impersonation into audit context on any endpoint.
	reqCtx := audit.EnsureContext(ctx)
	sessReq := httptest.NewRequest("POST", "/api/auth/change-password", nil).WithContext(reqCtx)
	sessReq.AddCookie(&http.Cookie{Name: eng.names.SessionToken, Value: session.SignCookieValue(newTok, cfg.AuthSecret)})
	sessRC := &rc{e: eng, r: sessReq, ctx: reqCtx, path: "/change-password", headers: http.Header{}}
	if s, err := sessRC.currentSession(); err != nil || s == nil {
		t.Fatalf("currentSession: s=%v err=%v", s, err)
	}
	if p := audit.PrincipalFrom(reqCtx); p.ActorID != targetID {
		t.Fatalf("currentSession did not set audit principal: got %+v, want ActorID=%s", p, targetID)
	}
	if imp, ok := audit.ImpersonationFrom(reqCtx); !ok || imp.ImpersonatedBy != adminID || imp.ImpersonatedUserID != targetID {
		t.Fatalf("currentSession did not set audit impersonation: got (%+v, %v)", imp, ok)
	}

	// Also verify rotateSessionIfRejoinedRevoked keeps fixed impersonation bounds,
	// forces auth_method='impersonation', and omits Max-Age on Set-Cookie even when
	// SESSION_IDLE_MINUTES > 60 and dont_remember cookie is absent.
	api := &appAPI{d: deps, engine: eng}
	rec := httptest.NewRecorder()
	rejoinReq := httptest.NewRequest("POST", "/api/app/authcore/invite/tok/accept", nil)
	active.Token = newTok
	if err := api.rotateSessionIfRejoinedRevoked(rec, rejoinReq, active, orgID); err != nil {
		t.Fatalf("rotateSessionIfRejoinedRevoked: %v", err)
	}
	setCookie := rec.Header().Get("Set-Cookie")
	if setCookie == "" {
		t.Fatal("expected rotated Set-Cookie")
	}
	if containsMaxAge(setCookie) {
		t.Fatalf("rotateSessionIfRejoinedRevoked must omit Max-Age for impersonation: %q", setCookie)
	}
	var rejoinExp, rejoinAbsExp time.Time
	if err := pool.QueryRow(ctx, `select impersonated_by, expires_at, absolute_expires_at, auth_method, auth_provider_id, auth_issuer, auth_client_id
from sessions where user_id = $1 and token <> $2 order by created_at desc limit 1`, targetID, newTok).
		Scan(&impBy, &rejoinExp, &rejoinAbsExp, &authMethod, &authProv, &authIss, &authClient); err != nil {
		t.Fatal(err)
	}
	if impBy == nil || *impBy != adminID {
		t.Fatalf("rotateSessionIfRejoinedRevoked lost impersonated_by: %v", impBy)
	}
	if rejoinExp.After(origExp.Add(time.Second)) || rejoinAbsExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotateSessionIfRejoinedRevoked extended impersonation bounds: orig=%v exp=%v abs=%v", origExp, rejoinExp, rejoinAbsExp)
	}
	if authMethod == nil || *authMethod != "impersonation" || authProv != nil || authIss != nil || authClient != nil {
		t.Fatalf("rotateSessionIfRejoinedRevoked provenance = (%v, %v, %v, %v), want (impersonation, nil, nil, nil)", authMethod, authProv, authIss, authClient)
	}
}

type unwrapOnlyWriter struct {
	http.ResponseWriter
}

func (u *unwrapOnlyWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

func TestRunAfterResponseFlushesThroughUnwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	wrapped := &unwrapOnlyWriter{ResponseWriter: rec}
	called := false
	runAfterResponse(wrapped, []func(){func() { called = true }})
	if !called {
		t.Fatal("after callback was not executed")
	}
	if !rec.Flushed {
		t.Fatal("runAfterResponse did not flush through Unwrap() via http.NewResponseController")
	}
}

func containsMaxAge(setCookie string) bool {
	return len(setCookie) > 0 && (indexFold(setCookie, "max-age=") >= 0)
}

func indexFold(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
