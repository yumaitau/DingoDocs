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
	sessions := &session.Store{DB: database, Secret: cfg.AuthSecret, Names: session.Names(false)}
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
	if _, err := pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values
($1, 'Rotate Admin', $2, true, 'user'),
($3, 'Rotate Target', $4, true, 'user')`, adminID, adminID+"@test.invalid", targetID, targetID+"@test.invalid"); err != nil {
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
	var origID string
	if err := pool.QueryRow(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, $3, $3, $4) returning id`, targetID, origTok, origExp, adminID).Scan(&origID); err != nil {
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
		CreatedAt:         time.Now().Add(-5 * time.Minute),
		UpdatedAt:         time.Now().Add(-5 * time.Minute),
	}
	newTok, err := eng.rotateSession(c, active)
	if err != nil {
		t.Fatalf("rotateSession: %v", err)
	}

	var impBy *string
	var newExp, newAbsExp time.Time
	if err := pool.QueryRow(ctx, `select impersonated_by, expires_at, absolute_expires_at from sessions where token = $1`, newTok).Scan(&impBy, &newExp, &newAbsExp); err != nil {
		t.Fatal(err)
	}
	if impBy == nil || *impBy != adminID {
		t.Fatalf("rotateSession lost impersonated_by: got %v, want %s", impBy, adminID)
	}
	if newExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotateSession extended expires_at: orig=%v new=%v", origExp, newExp)
	}
	if newAbsExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotateSession extended absolute_expires_at: orig=%v new=%v", origExp, newAbsExp)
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
