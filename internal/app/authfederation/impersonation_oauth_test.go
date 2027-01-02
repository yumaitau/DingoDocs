package authfederation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
)

func TestImpersonationRefusedForOAuthLinkingTokensAndSCIMToken(t *testing.T) {
	f := newFakeOIDC(t)
	e := newTestEnv(t, map[string]string{
		"OIDC_CLIENT_ID":     "oidc-client",
		"OIDC_CLIENT_SECRET": "oidc-secret",
		"OIDC_DISCOVERY_URL": f.srv.URL + "/.well-known/openid-configuration",
		"OIDC_PROVIDER_ID":   "corp",
	})

	ctx := context.Background()
	adminID := uuid.NewString()
	userID := uuid.NewString()
	orgID := uuid.NewString()
	e.exec(`insert into users (id, name, email, email_verified, role) values
($1, 'OAuth Imp Admin', $2, true, 'user'),
($3, 'OAuth Imp Target', $4, true, 'user')`, adminID, adminID+"@example.invalid", userID, userID+"@example.invalid")
	e.exec(`insert into organisations (id, name, slug) values ($1, 'Imp SCIM Org', $2)`, orgID, "imp-scim-"+orgID[:8])
	t.Cleanup(func() {
		_, _ = e.pool.Exec(context.Background(), `update users set role = 'user', disabled_at = now() where id in ($1, $2)`, adminID, userID)
		_, _ = e.pool.Exec(context.Background(), `delete from scim_tokens where organisation_id = $1`, orgID)
		_, _ = e.pool.Exec(context.Background(), `delete from sessions where user_id in ($1, $2) or impersonated_by in ($1::text, $2::text)`, adminID, userID)
		_, _ = e.pool.Exec(context.Background(), `delete from accounts where user_id in ($1, $2)`, adminID, userID)
		_, _ = e.pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = e.pool.Exec(context.Background(), `delete from users where id in ($1, $2)`, adminID, userID)
	})

	acc1 := uuid.NewString()
	acc2 := uuid.NewString()
	encAccess, err := encryptToken(e.Deps.Config.AuthSecret, "secret-access-tok")
	if err != nil {
		t.Fatal(err)
	}
	encRefresh, err := encryptToken(e.Deps.Config.AuthSecret, "secret-refresh-tok")
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`insert into accounts (id, user_id, provider_id, account_id, access_token, refresh_token) values
($1, $2, 'corp', 'sub-1', $3, $4),
($5, $2, 'credential', $2::text, null, null)`, acc1, userID, encAccess, encRefresh, acc2)

	impTok := session.GenerateID(32)
	e.exec(`insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', now() + interval '1 hour', $3)`, userID, impTok, adminID)
	impCookie := e.Deps.Sessions.Names.SessionToken + "=" + session.SignCookieValue(impTok, e.Deps.Config.AuthSecret)
	hdr := map[string]string{"Content-Type": "application/json", "Origin": e.Base, "Cookie": impCookie}

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"link-social", "POST", "/api/auth/link-social", `{"provider":"corp","callbackURL":"/account/security"}`},
		{"unlink-account", "POST", "/api/auth/unlink-account", `{"accountId":"` + acc1 + `"}`},
		{"get-access-token", "POST", "/api/auth/get-access-token", `{"accountId":"` + acc1 + `"}`},
		{"refresh-token", "POST", "/api/auth/refresh-token", `{"accountId":"` + acc1 + `"}`},
		{"account-info", "GET", "/api/auth/account-info?accountId=" + acc1, ""},
	} {
		r := e.do(tc.method, e.Base+tc.path, tc.body, hdr)
		if r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "IMPERSONATION_NOT_ALLOWED") || !strings.Contains(strings.ToLower(r.Body.String()), "stop impersonating") {
			t.Errorf("%s while impersonating = %d %s, want 403 IMPERSONATION_NOT_ALLOWED", tc.name, r.Code, r.Body.String())
		}
		if strings.Contains(r.Body.String(), "secret-access-tok") || strings.Contains(r.Body.String(), "secret-refresh-tok") {
			t.Errorf("%s leaked OAuth token while impersonating", tc.name)
		}
	}

	// linkSessionValid must reject an impersonated session as well.
	if linkSessionValid(&session.Result{
		Session: session.Session{
			UserID:            userID,
			ExpiresAt:         time.Now().Add(30 * time.Minute),
			AbsoluteExpiresAt: time.Now().Add(30 * time.Minute),
			ImpersonatedBy:    &adminID,
		},
	}, userID, time.Now()) {
		t.Error("linkSessionValid accepted an impersonated session")
	}

	// ScimService.CreateScimToken and DomainService mutations must refuse when impersonation context is active.
	scimSvc := &ScimService{DB: e.DB}
	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{ImpersonatedBy: adminID, ImpersonatedUserID: userID})
	if _, tok, _, err := scimSvc.CreateScimToken(impCtx, orgID, userID); err == nil || tok != "" {
		t.Fatalf("ScimService.CreateScimToken succeeded while impersonating: tok=%q err=%v", tok, err)
	} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
		t.Fatalf("ScimService.CreateScimToken error = %v, want stop impersonating guidance", err)
	}
	domSvc := &DomainService{DB: e.DB}
	if _, err := domSvc.AddScimDomain(impCtx, DomainActor{OrganisationID: orgID, UserID: userID}, "imp-domain.example"); err == nil {
		t.Fatal("DomainService.AddScimDomain succeeded while impersonating")
	} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
		t.Fatalf("DomainService.AddScimDomain error = %v, want stop impersonating guidance", err)
	}

	// requireSession and tokenSession must propagate both Principal and Impersonation into the audit context.
	oh := &handler{db: e.DB, sessions: e.Deps.Sessions}
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request) *session.Result
	}{
		{"requireSession", oh.requireSession},
		{"tokenSession", oh.tokenSession},
	} {
		req := httptest.NewRequest("GET", "/api/auth/list-accounts", nil).WithContext(audit.EnsureContext(ctx))
		req.Header.Set("Cookie", impCookie)
		if res := tc.call(httptest.NewRecorder(), req); res == nil {
			t.Fatalf("%s returned nil session", tc.name)
		}
		if p := audit.PrincipalFrom(req.Context()); p.ActorID != userID {
			t.Errorf("%s did not set audit principal: got %+v, want ActorID=%s", tc.name, p, userID)
		}
		if imp, ok := audit.ImpersonationFrom(req.Context()); !ok || imp.ImpersonatedBy != adminID || imp.ImpersonatedUserID != userID {
			t.Errorf("%s did not set audit impersonation: got (%+v, %v)", tc.name, imp, ok)
		}
	}

	// AuthenticateScimRequest must propagate OrganisationID into audit.Principal.
	scimTok := "scim_test_principal_token_12345"
	e.exec(`insert into scim_tokens (organisation_id, token_hash) values ($1, $2)`, orgID, HashScimToken(scimTok))
	scimReq := httptest.NewRequest("GET", "/api/scim/v2/Users", nil).WithContext(audit.EnsureContext(ctx))
	scimReq.Header.Set("Authorization", "Bearer "+scimTok)
	if _, err := scimSvc.AuthenticateScimRequest(scimReq.Context(), scimReq); err != nil {
		t.Fatalf("AuthenticateScimRequest: %v", err)
	}
	if p := audit.PrincipalFrom(scimReq.Context()); p.OrganisationID != orgID {
		t.Fatalf("AuthenticateScimRequest did not set audit principal org: got %+v, want %s", p, orgID)
	}
}
