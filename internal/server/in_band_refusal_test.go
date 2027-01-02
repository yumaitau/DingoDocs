package server

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/app/findings"
	"dingodocs/internal/auth/session"
)

// TestRefusalsAnsweredWithoutARefusalStatusLeaveOneEntry sends real requests
// through the whole server. Each refused one leaves exactly one access.refused
// entry, whether the refusal is the status or an error text in a 200 or 422.
func TestRefusalsAnsweredWithoutARefusalStatusLeaveOneEntry(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	d := testDeps(t, map[string]string{
		"LOCAL_STORAGE_ROOT": t.TempDir(),
		"BETTER_AUTH_SECRET": strings.Repeat("test-only ", 5),
	})
	h := newHandler(t, d, Domains)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.DB.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	orgID, clientID, engagementID, findingID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	users := map[string]string{}
	t.Cleanup(func() {
		tx, err := d.DB.Pool.Begin(ctx)
		if err != nil {
			return
		}
		defer tx.Rollback(ctx)
		ids := []string{}
		for _, id := range users {
			ids = append(ids, id)
		}
		_, _ = tx.Exec(ctx, `alter table audit_events disable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from audit_events where organisation_id = $1`, orgID)
		_, _ = tx.Exec(ctx, `alter table audit_events enable trigger audit_events_append_only`)
		_, _ = tx.Exec(ctx, `delete from organisations where id = $1`, orgID)
		_, _ = tx.Exec(ctx, `delete from users where id = any($1::uuid[])`, ids)
		if err := tx.Commit(ctx); err != nil {
			t.Log("cleanup:", err)
		}
	})
	exec(`insert into organisations (id, name, slug) values ($1, 'In-band refusals', $2)`, orgID, "in-band-"+orgID)
	for _, role := range []string{"organisation_owner", "consultant", "read_only", "client_user", "administrator"} {
		id := uuid.NewString()
		users[role] = id
		exec(`insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`, id, role, id+"@test.invalid")
		if role != "administrator" { // the impersonating person, in no organisation
			exec(`insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, now())`, orgID, id, role)
		}
	}
	exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Client')`, clientID, orgID)
	exec(`insert into engagements (id, organisation_id, client_id, name, reference, type) values ($1, $2, $3, 'Engagement', $4, 'Web')`,
		engagementID, orgID, clientID, "ENG-"+engagementID[:8])
	exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity) values ($1, $2, $3, 'F-1', 'Finding', 'high')`,
		findingID, orgID, engagementID)

	cookie := func(role string, impersonated bool) string {
		t.Helper()
		s, err := d.Sessions.Create(ctx, users[role], "127.0.0.1", "go-test", false)
		if err != nil {
			t.Fatal(err)
		}
		if impersonated {
			exec(`update sessions set impersonated_by = $1 where id = $2`, users["administrator"], s.ID)
		}
		return d.Sessions.Names.SessionToken + "=" + session.SignCookieValue(s.Token, d.Config.AuthSecret)
	}

	const importBundle = "/api/app/importsexchange/import-organisation-bundle"
	assist := "/api/app/findings/findings/" + findingID + "/assist"
	assistBody := `{"engagementId":"` + engagementID + `","action":"remediation","confirmation":"` + findings.AIConfirmation + `"}`
	cases := []struct {
		name, role, method, path, body string
		impersonated                   bool
		status                         int
		contains                       string
		entries                        int
	}{
		{"organisation import", "consultant", "POST", importBundle, `{}`, false, 200, "Permission denied", 1},
		{"organisation import while impersonating", "consultant", "POST", importBundle, `{}`, true, 200, "Permission denied", 1},
		{"AI assist by a client account", "client_user", "POST", assist, assistBody, false, 200, "Permission denied", 1},
		{"AI assist without the permission", "read_only", "POST", assist, assistBody, false, 200, "Permission denied", 1},
		{"AI assist while impersonating", "read_only", "POST", assist, assistBody, true, 200, "Permission denied", 1},
		{"portal comment by staff", "consultant", "POST", "/api/app/portal/engagements/" + engagementID + "/add-comment", `{}`, false, 422, "Client portal access is required", 1},
		{"portal posture export by staff", "consultant", "GET", "/api/portal/posture/export", "", false, 422, "Client portal access is required", 1},
		{"MFA policy", "read_only", "POST", "/api/app/platform/save-mfa-policy", `{"mfaMode":"optional"}`, false, 200, "Permission denied", 1},
		{"MFA policy while impersonating", "organisation_owner", "POST", "/api/app/platform/save-mfa-policy", `{"mfaMode":"optional"}`, true, 200, "impersonating", 1},
		{"session limits", "read_only", "POST", "/api/app/platform/adopt-default-session-limits", `{}`, false, 200, "Permission denied", 1},
		{"session limits while impersonating", "organisation_owner", "POST", "/api/app/platform/adopt-default-session-limits", `{}`, true, 200, "impersonating", 1},
		{"API key creation", "read_only", "POST", "/api/app/integrationsops/create-api-key", `{}`, false, 200, "Permission denied", 1},
		{"refusal by status", "read_only", "POST", "/api/app/integrationsops/revoke-api-key", `{}`, false, 403, "permission_denied", 1},

		{"validation error in AI assist", "organisation_owner", "POST", assist, `{"engagementId":"` + engagementID + `","action":"remediation"}`, false, 200, "Invalid input", 0},
		{"validation error in the organisation import", "organisation_owner", "POST", importBundle, `{}`, false, 200, `"error"`, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, d.Config.AuthOrigin()+c.path, strings.NewReader(c.body))
			req.Header.Set("Cookie", cookie(c.role, c.impersonated))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", d.Config.AuthOrigin())
			req.Header.Set("X-DingoDocs-Action", "1")
			requestID := "in-band-" + uuid.NewString()
			req.Header.Set("X-Request-Id", requestID)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.contains) {
				t.Fatalf("got %d %s, want %d containing %q", rec.Code, rec.Body.String(), c.status, c.contains)
			}

			actor, impersonatedUser := users[c.role], ""
			if c.impersonated {
				actor, impersonatedUser = users["administrator"], users[c.role]
			}
			var all, exact int
			if err := d.DB.Pool.QueryRow(ctx, `select count(*), count(*) filter (where organisation_id = $2 and actor_id = $3
  and target_type = 'http_endpoint' and (metadata->>'status')::int = 403
  and coalesce(metadata->>'impersonatedUserId', '') = $4
  and coalesce(metadata->>'impersonatedBy', '') = case when $4 = '' then '' else $3::text end)
from audit_events where action = 'access.refused' and request_id = $1`,
				requestID, orgID, actor, impersonatedUser).Scan(&all, &exact); err != nil {
				t.Fatal(err)
			}
			if all != c.entries || exact != c.entries {
				t.Fatalf("access.refused entries = %d, naming organisation and person = %d, want %d", all, exact, c.entries)
			}
		})
	}
}
