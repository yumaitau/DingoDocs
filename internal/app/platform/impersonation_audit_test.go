package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/httpx"
)

func TestAuditLogDisplaysAndSearchesBothImpersonationActors(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation Audit Org")
	adminID := f.user("Platform Admin Alice")
	targetID := f.user("Consultant Bob")
	ownerID := f.user("Org Owner Carol")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, targetID, "consultant")

	clientID := httpx.NewUUID()
	engID := httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Imp Client')`, clientID, org)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Imp Eng', $4, 'Web', 'testing')`, engID, org, clientID, "IMP-"+engID[:8])

	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{
		ImpersonatedBy:     adminID,
		ImpersonatedUserID: targetID,
	})
	if err := f.d.Audit.Record(impCtx, audit.RequestMeta{RequestID: "req-imp-1"}, audit.Event{
		OrganisationID: org,
		ActorID:        targetID,
		Action:         "engagement.updated",
		TargetType:     "engagement",
		TargetID:       engID,
		Metadata:       map[string]any{"field": "status"},
	}); err != nil {
		t.Fatal(err)
	}

	// Querying /audit with search for EITHER the administrator or the impersonated user finds the row and returns both names.
	for _, query := range []string{"Platform Admin Alice", "Consultant Bob"} {
		rows, page, err := loadAuditEventsPage(ctx, f.d.DB.System(), org, AuditListFilters{Q: query}, 1, "Australia/Sydney")
		if err != nil {
			t.Fatalf("search %q: %v", query, err)
		}
		if page.Total != 1 || len(rows) != 1 {
			t.Fatalf("search %q: got %d rows (total %d), want 1", query, len(rows), page.Total)
		}
		row := rows[0]
		if row.ActorID == nil || *row.ActorID != adminID {
			t.Errorf("search %q: actorId = %v, want %s", query, row.ActorID, adminID)
		}
		if row.ActorName == nil || *row.ActorName != "Platform Admin Alice" {
			t.Errorf("search %q: actorName = %v, want Platform Admin Alice", query, row.ActorName)
		}
		if row.ImpersonatedUserID == nil || *row.ImpersonatedUserID != targetID {
			t.Errorf("search %q: impersonatedUserId = %v, want %s", query, row.ImpersonatedUserID, targetID)
		}
		if row.ImpersonatedUserName == nil || *row.ImpersonatedUserName != "Consultant Bob" {
			t.Errorf("search %q: impersonatedUserName = %v, want Consultant Bob", query, row.ImpersonatedUserName)
		}
	}

	// Engagement audit history also names both people.
	engEvents, err := audit.EngagementEvents(ctx, f.d.DB.System(), org, engID)
	if err != nil {
		t.Fatal(err)
	}
	if len(engEvents) != 1 || engEvents[0].ActorName == nil || *engEvents[0].ActorName != "Platform Admin Alice (acting as Consultant Bob)" {
		t.Fatalf("unexpected engagement audit actor name: %+v", engEvents)
	}

	// Smoke-check direct audit writer (h.auditDirect) also respects impersonation context.
	if err := f.h.auditDirect(impCtx, audit.Event{
		OrganisationID: org, ActorID: targetID, Action: "organisation.settings.updated", TargetType: "organisation", TargetID: org,
	}); err != nil {
		t.Fatal(err)
	}
	var directCount int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and actor_id = $2 and action = 'organisation.settings.updated' and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $3::text`,
		org, adminID, targetID).Scan(&directCount); err != nil || directCount != 1 {
		t.Fatalf("auditDirect impersonation count = %d (err=%v), want 1", directCount, err)
	}

	// Ensure unused imports aren't introduced.
	_ = http.StatusOK
	_ = httptest.NewRecorder
}

func TestRetentionEvidenceDestructionRecordsImpersonation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation Retention Org")
	adminID := f.user("Platform Admin Ret")
	ownerID := f.user("Org Owner Ret")
	f.member(org, ownerID, "organisation_owner")

	clientID := httpx.NewUUID()
	engID := httpx.NewUUID()
	evidenceID := httpx.NewUUID()
	f.exec(`insert into clients (id, organisation_id, name) values ($1, $2, 'Ret Client')`, clientID, org)
	f.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'Ret Eng', $4, 'Web', 'testing')`,
		engID, org, clientID, "RET-"+engID[:8])
	f.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, uploaded_by, retention_until)
values ($1, $2, $3, $4, 'expired.txt', 'test', $5, 'text/plain', 4, $6, $7, now() - interval '1 hour')`,
		evidenceID, org, clientID, engID, "retention/"+evidenceID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ownerID)

	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{
		ImpersonatedBy:     adminID,
		ImpersonatedUserID: ownerID,
	})
	confirm := "PURGE 1"
	provider := &memStorage{}
	var res PurgeResult
	if err := f.d.DB.WithTenant(impCtx, org, func(ctx context.Context) error {
		var err error
		res, err = f.h.PurgeExpiredEvidence(ctx, org, PurgeOptions{ActorID: ownerID, Confirmation: &confirm, Provider: provider})
		return err
	}); err != nil {
		t.Fatalf("PurgeExpiredEvidence: %v", err)
	}
	if res != (PurgeResult{Eligible: 1, Destroyed: 1}) {
		t.Fatalf("PurgeResult = %+v, want {1 1}", res)
	}

	var count int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and action = 'retention.evidence.destroyed' and target_id = $2
  and actor_id = $3 and metadata->>'requestedBy' = $3::text
  and metadata->>'impersonatedBy' = $3::text and metadata->>'impersonatedUserId' = $4::text`,
		org, evidenceID, adminID, ownerID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("impersonated retention.evidence.destroyed count = %d, want 1", count)
	}

	// Verify queued retention.delete job payload also preserves impersonation for async retries.
	var jobCount int
	if err := f.pool.QueryRow(ctx, `select count(*) from background_jobs
where organisation_id = $1 and type = 'retention.delete' and idempotency_key = $2
  and payload->>'impersonatedBy' = $3::text and payload->>'impersonatedUserId' = $4::text`,
		org, "retention.delete:"+evidenceID, adminID, ownerID).Scan(&jobCount); err != nil {
		t.Fatal(err)
	}
	if jobCount != 1 {
		t.Fatalf("retention.delete job payload with impersonation = %d, want 1", jobCount)
	}
}

func TestImpersonationRefusedForSCIMTokenAndSSOPolicy(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation SCIM Org")
	adminID := f.user("Platform Admin SCIM")
	ownerID := f.user("Org Owner SCIM")
	f.member(org, ownerID, "organisation_owner")

	c := f.signedIn(ownerID)
	f.exec(`update sessions set impersonated_by = $1 where user_id = $2`, adminID, ownerID)

	// 1. SCIM token creation must be refused while impersonating and return no token.
	_, body := c.do("POST", "/api/app/platform/create-scim-token", map[string]any{})
	if strings.Contains(string(body), `"secret":"scim_`) || !strings.Contains(strings.ToLower(string(body)), "stop impersonating") {
		t.Fatalf("create-scim-token while impersonating = %s, want refusal with stop impersonating guidance", string(body))
	}
	var scimTokens int
	if err := f.pool.QueryRow(ctx, `select count(*) from scim_tokens where organisation_id = $1`, org).Scan(&scimTokens); err != nil {
		t.Fatal(err)
	}
	if scimTokens != 0 {
		t.Fatalf("found %d scim_tokens created while impersonating, want 0", scimTokens)
	}

	// 2. SSO policy changes must be refused while impersonating.
	_, ssoBody := c.do("POST", "/api/app/platform/save-sso-policy", map[string]any{
		"protocol":   "oidc",
		"issuer":     "https://rogue-idp.example",
		"clientId":   "rogue",
		"entryPoint": "https://rogue-idp.example/authorize",
	})
	if !strings.Contains(strings.ToLower(string(ssoBody)), "stop impersonating") {
		t.Fatalf("save-sso-policy while impersonating = %s, want refusal with stop impersonating guidance", string(ssoBody))
	}

	// 3. SCIM domain changes and organisation MFA policy changes must also be refused while impersonating.
	_, domBody := c.do("POST", "/api/app/platform/add-scim-domain", map[string]any{
		"domain": "rogue-tenant.example",
	})
	if !strings.Contains(strings.ToLower(string(domBody)), "stop impersonating") {
		t.Fatalf("add-scim-domain while impersonating = %s, want refusal with stop impersonating guidance", string(domBody))
	}
	_, mfaBody := c.do("POST", "/api/app/platform/save-mfa-policy", map[string]any{
		"mfaMode":            "optional",
		"mfaGracePeriodDays": "0",
	})
	if !strings.Contains(strings.ToLower(string(mfaBody)), "stop impersonating") {
		t.Fatalf("save-mfa-policy while impersonating = %s, want refusal with stop impersonating guidance", string(mfaBody))
	}

	// 4. Non-credential outbound Jira configuration is not blocked by the impersonation refusal.
	_, jiraBody := c.do("POST", "/api/app/platform/save-jira-connection", map[string]any{
		"baseUrl": "not-a-url",
	})
	if strings.Contains(strings.ToLower(string(jiraBody)), "stop impersonating") {
		t.Fatalf("save-jira-connection unexpectedly returned impersonation refusal: %s", string(jiraBody))
	}
}

func TestImpersonationBlocksAccessGrantsInPlatformServiceAndHandlers(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation Platform Grants Org")
	adminID := f.user("Platform Admin Grants")
	ownerID := f.user("Org Owner Grants")
	memberID := f.user("Org Consultant Grants")
	f.member(org, ownerID, "organisation_owner")
	f.member(org, memberID, "consultant")

	// Direct platform service checks (used when auth-core port is absent):
	impSecActor := SecurityActor{OrganisationID: org, UserID: ownerID, ImpersonatedBy: adminID}
	plainSecActor := SecurityActor{OrganisationID: org, UserID: ownerID}
	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{ImpersonatedBy: adminID, ImpersonatedUserID: ownerID})

	directInviteEmail := "direct-imp-invite@example.invalid"
	if id, err := f.h.CreateSecureInvitation(ctx, impSecActor, directInviteEmail, "organisation_owner"); err == nil || id != "" {
		t.Fatalf("platform.CreateSecureInvitation allowed with ImpersonatedBy: id=%q err=%v", id, err)
	} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
		t.Fatalf("platform.CreateSecureInvitation err = %v, want stop impersonating guidance", err)
	}
	if id, err := f.h.CreateSecureInvitation(impCtx, plainSecActor, directInviteEmail, "consultant"); err == nil || id != "" {
		t.Fatalf("platform.CreateSecureInvitation allowed with audit impersonation context: id=%q err=%v", id, err)
	}
	if err := f.h.UpdateOrganisationMemberRole(ctx, impSecActor, memberID, "organisation_owner"); err == nil {
		t.Fatal("platform.UpdateOrganisationMemberRole allowed raising consultant -> organisation_owner with ImpersonatedBy")
	} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
		t.Fatalf("platform.UpdateOrganisationMemberRole err = %v, want stop impersonating guidance", err)
	}
	if err := f.h.UpdateOrganisationMemberRole(impCtx, plainSecActor, memberID, "reviewer"); err == nil {
		t.Fatal("platform.UpdateOrganisationMemberRole allowed sideways consultant -> reviewer with audit impersonation context")
	}

	// Seed a pending invitation before entering impersonation so we can confirm revoking stays possible.
	seedInvID, err := f.h.CreateSecureInvitation(ctx, plainSecActor, "seed-revoke@example.invalid", "consultant")
	if err != nil {
		t.Fatalf("seed platform invitation: %v", err)
	}

	// HTTP handler checks while impersonating:
	c := f.signedIn(ownerID)
	f.exec(`update sessions set impersonated_by = $1 where user_id = $2`, adminID, ownerID)

	invResp, invBody := c.do("POST", "/api/app/platform/create-invitation", map[string]any{
		"email": "http-imp-invite@example.invalid",
		"role":  "organisation_owner",
	})
	if invResp.StatusCode != 403 || !strings.Contains(strings.ToLower(string(invBody)), "stop impersonating") {
		t.Fatalf("POST /api/app/platform/create-invitation while impersonating = %d %s, want 403 with stop impersonating guidance", invResp.StatusCode, string(invBody))
	}
	var invCount int
	if err := f.pool.QueryRow(ctx, `select count(*) from organisation_invitations where organisation_id = $1 and email in ($2, $3)`, org, directInviteEmail, "http-imp-invite@example.invalid").Scan(&invCount); err != nil {
		t.Fatal(err)
	}
	if invCount != 0 {
		t.Fatalf("found %d invitations created during impersonation, want 0", invCount)
	}

	// Revoking an invitation stays allowed while impersonating.
	revResp, revBody := c.do("POST", "/api/app/platform/revoke-invitation", map[string]any{
		"invitationId": seedInvID,
	})
	if revResp.StatusCode != 200 {
		t.Fatalf("POST /api/app/platform/revoke-invitation while impersonating = %d %s, want 200", revResp.StatusCode, string(revBody))
	}

	// Raising a member's role via HTTP is refused while impersonating.
	raiseResp, raiseBody := c.do("POST", "/api/app/platform/update-member-role", map[string]any{
		"userId": memberID,
		"role":   "organisation_owner",
	})
	if raiseResp.StatusCode != 403 || !strings.Contains(strings.ToLower(string(raiseBody)), "stop impersonating") {
		t.Fatalf("POST /api/app/platform/update-member-role (raise) while impersonating = %d %s, want 403 with stop impersonating guidance", raiseResp.StatusCode, string(raiseBody))
	}

	// Lowering a member's role via HTTP stays allowed while impersonating.
	lowerResp, lowerBody := c.do("POST", "/api/app/platform/update-member-role", map[string]any{
		"userId": memberID,
		"role":   "read_only",
	})
	if lowerResp.StatusCode != 200 {
		t.Fatalf("POST /api/app/platform/update-member-role (lower) while impersonating = %d %s, want 200", lowerResp.StatusCode, string(lowerBody))
	}
	var roleNow string
	if err := f.pool.QueryRow(ctx, `select role::text from organisation_members where organisation_id = $1 and user_id = $2`, org, memberID).Scan(&roleNow); err != nil {
		t.Fatal(err)
	}
	if roleNow != "read_only" {
		t.Fatalf("member role after lowering while impersonating = %q, want read_only", roleNow)
	}
}

func TestImpersonationRefusedForAdoptDefaultSessionLimits(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation Session Limits Org")
	adminID := f.user("Platform Admin SessionLimits")
	ownerID := f.user("Org Owner SessionLimits")
	f.member(org, ownerID, "organisation_owner")
	f.exec(`update users set role = 'admin' where id = $1`, ownerID)

	var prevIdle, prevAbs int
	var prevSource string
	if err := f.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&prevIdle, &prevAbs, &prevSource); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `update installation_settings set session_idle_seconds = $1, session_absolute_seconds = $2, session_limits_source = $3 where id = true`, prevIdle, prevAbs, prevSource)
	})
	f.exec(`update installation_settings set session_idle_seconds = 28800, session_absolute_seconds = 43200, session_limits_source = 'legacy_preserved' where id = true`)
	f.d.Sessions.SetLimits(8*time.Hour, 12*time.Hour, session.SourceLegacy, false)

	c := f.signedIn(ownerID)
	f.exec(`update sessions set impersonated_by = $1 where user_id = $2`, adminID, ownerID)

	// Settings page should not advertise canAdoptDefaults during impersonation.
	_, setBody := c.do("GET", "/api/app/platform/settings", nil)
	var settingsResp struct {
		SessionPolicy struct {
			CanAdoptDefaults bool `json:"canAdoptDefaults"`
		} `json:"sessionPolicy"`
	}
	if err := json.Unmarshal(setBody, &settingsResp); err != nil {
		t.Fatalf("decode settings: %v (%s)", err, string(setBody))
	}
	if settingsResp.SessionPolicy.CanAdoptDefaults {
		t.Fatalf("canAdoptDefaults must be false while impersonating: %s", string(setBody))
	}

	// Direct POST to adopt-default-session-limits MUST be refused and leave installation_settings untouched.
	_, body := c.do("POST", "/api/app/platform/adopt-default-session-limits", map[string]any{})
	if !strings.Contains(strings.ToLower(string(body)), "stop impersonating") {
		t.Fatalf("adopt-default-session-limits while impersonating = %s, want refusal with stop impersonating guidance", string(body))
	}
	var gotIdle, gotAbs int
	var gotSource string
	if err := f.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&gotIdle, &gotAbs, &gotSource); err != nil {
		t.Fatal(err)
	}
	if gotIdle != 28800 || gotAbs != 43200 || gotSource != "legacy_preserved" {
		t.Fatalf("installation_settings mutated during impersonation: (%d, %d, %q)", gotIdle, gotAbs, gotSource)
	}
}

func TestNonOwnerRoleCanReadAndAdoptInstallationSettings(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	// Verify migration granted SELECT only (and revoked INSERT/UPDATE/DELETE/TRUNCATE)
	// on installation_settings for dingodocs_tenant.
	var tenantHasSelect bool
	if err := f.pool.QueryRow(ctx, `select has_table_privilege('dingodocs_tenant', 'installation_settings', 'SELECT')`).Scan(&tenantHasSelect); err != nil {
		t.Fatal(err)
	}
	if !tenantHasSelect {
		t.Fatal("expected dingodocs_tenant to have SELECT on installation_settings")
	}
	for _, priv := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		var has bool
		if err := f.pool.QueryRow(ctx, `select has_table_privilege('dingodocs_tenant', 'installation_settings', $1)`, priv).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if has {
			t.Fatalf("dingodocs_tenant must NOT have %s privilege on installation_settings", priv)
		}
	}
	// Confirm SET LOCAL ROLE dingodocs_tenant cannot UPDATE installation_settings.
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `set local role dingodocs_tenant`); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `update installation_settings set session_idle_seconds = 60 where id = true`); err == nil {
		_ = tx.Rollback(ctx)
		t.Fatal("expected dingodocs_tenant UPDATE on installation_settings to fail")
	}
	_ = tx.Rollback(ctx)

	var prevIdle, prevAbs int
	var prevSource string
	if err := f.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&prevIdle, &prevAbs, &prevSource); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `update installation_settings set session_idle_seconds = $1, session_absolute_seconds = $2, session_limits_source = $3 where id = true`, prevIdle, prevAbs, prevSource)
	})
	f.exec(`update installation_settings set session_idle_seconds = 28800, session_absolute_seconds = 43200, session_limits_source = 'legacy_preserved' where id = true`)

	org := f.org("Non-Owner Priv Org")
	ownerID := f.user("Non-Owner Priv Admin")
	f.member(org, ownerID, "organisation_owner")
	f.exec(`update users set role = 'admin' where id = $1`, ownerID)

	// Create a non-owner role with ONLY SELECT, UPDATE on installation_settings
	// (explicitly NO INSERT and NOT table owner).
	roleName := "dd_nonowner_" + strings.ReplaceAll(httpx.NewUUID(), "-", "")[:12]
	rolePass := "NonOwnerTestPass123!"
	f.exec(fmt.Sprintf(`create role %s login password '%s' nosuperuser nocreatedb nocreaterole nobypassrls`, roleName, rolePass))
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), fmt.Sprintf(`revoke all privileges on all tables in schema public from %s`, roleName))
		_, _ = f.pool.Exec(context.Background(), fmt.Sprintf(`revoke usage on schema public from %s`, roleName))
		_, _ = f.pool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, roleName))
	})
	f.exec(fmt.Sprintf(`grant usage on schema public to %s`, roleName))
	f.exec(fmt.Sprintf(`grant select, insert, update, delete on table users, sessions, organisations, organisation_members, passkeys, audit_events to %s`, roleName))
	f.exec(fmt.Sprintf(`grant select, update on table installation_settings to %s`, roleName))

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(roleName, rolePass)
	nonOwnerPool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nonOwnerPool.Close)

	// Confirm the non-owner role can SELECT installation_settings and cannot INSERT.
	var idleSec, absSec int
	var source string
	if err := nonOwnerPool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true limit 1`).Scan(&idleSec, &absSec, &source); err != nil {
		t.Fatalf("non-owner SELECT installation_settings: %v", err)
	}
	if idleSec != 28800 || absSec != 43200 || source != "legacy_preserved" {
		t.Fatalf("non-owner read = (%d, %d, %q), want (28800, 43200, legacy_preserved)", idleSec, absSec, source)
	}
	if _, err := nonOwnerPool.Exec(ctx, `insert into installation_settings (id, session_idle_seconds, session_absolute_seconds, session_limits_source) values (true, 900, 43200, 'configured') on conflict (id) do nothing`); err == nil {
		t.Fatal("expected non-owner role without INSERT privilege to fail INSERT on installation_settings")
	}

	// Wire a platform handler backed by the non-owner pool and execute adopt-default-session-limits.
	nonOwnerDB := db.New(nonOwnerPool)
	nonOwnerSessions := &session.Store{
		DB:              nonOwnerDB,
		Secret:          f.d.Config.AuthSecret,
		Names:           session.Names(false),
		IdleTimeout:     8 * time.Hour,
		AbsoluteTimeout: 12 * time.Hour,
		PolicySource:    session.SourceLegacy,
	}
	nonOwnerChecker := &authz.Checker{DB: nonOwnerDB}
	nonOwnerDeps := &app.Deps{
		Config:   f.d.Config,
		DB:       nonOwnerDB,
		Sessions: nonOwnerSessions,
		Checker:  nonOwnerChecker,
		Auth:     &authz.Resolver{DB: nonOwnerDB, Sessions: nonOwnerSessions, Checker: nonOwnerChecker},
		Audit:    &audit.Logger{DB: nonOwnerDB},
		Events:   &events.Recorder{},
		Email:    email.Noop{},
		Services: &app.Services{},
	}
	sess, err := nonOwnerSessions.Create(ctx, ownerID, "127.0.0.1", "go-test", false)
	if err != nil {
		t.Fatalf("non-owner session create: %v", err)
	}
	r := chiRouter()
	if err := Register(app.Router{Root: r, App: r}, nonOwnerDeps); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(authz.CacheMiddleware(r))
	t.Cleanup(srv.Close)

	req, _ := http.NewRequest("POST", srv.URL+"/api/app/platform/adopt-default-session-limits", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", nonOwnerSessions.Names.SessionToken+"="+session.SignCookieValue(sess.Token, f.d.Config.AuthSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var env struct {
		OK   bool        `json:"ok"`
		Data stateResult `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || !env.OK || env.Data.Error != "" || !strings.Contains(env.Data.Message, "15 minutes") {
		t.Fatalf("non-owner adopt-default-session-limits: status=%d env=%+v", resp.StatusCode, env)
	}
	if err := nonOwnerPool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&idleSec, &absSec, &source); err != nil {
		t.Fatal(err)
	}
	if idleSec != 900 || absSec != 43200 || source != "configured" {
		t.Fatalf("after non-owner adopt = (%d, %d, %q), want (900, 43200, configured)", idleSec, absSec, source)
	}
}

func TestAdoptDefaultSessionLimitsAtomicityClampingAndCaseInsensitiveAdmin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	var prevIdle, prevAbs int
	var prevSource string
	if err := f.pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&prevIdle, &prevAbs, &prevSource); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `update installation_settings set session_idle_seconds = $1, session_absolute_seconds = $2, session_limits_source = $3 where id = true`, prevIdle, prevAbs, prevSource)
	})
	f.exec(`update installation_settings set session_idle_seconds = 28800, session_absolute_seconds = 43200, session_limits_source = 'legacy_preserved' where id = true`)

	// Two organisations so only a platform admin (not a plain org owner) can adopt.
	org1 := f.org("MultiOrg Adopt 1")
	_ = f.org("MultiOrg Adopt 2")
	adminID := f.user("CaseInsensitive Admin")
	otherUserID := f.user("Clamped Session User")
	f.member(org1, adminID, "organisation_owner")
	f.member(org1, otherUserID, "consultant")

	// Configure BETTER_AUTH_ADMIN_USER_IDS with UPPERCASE UUID only (users.role stays 'user').
	upperCfg, err := config.FromEnv(func(k string) string {
		switch k {
		case "BETTER_AUTH_ADMIN_USER_IDS":
			return "  " + strings.ToUpper(adminID) + "  "
		case "BETTER_AUTH_SECRET":
			return f.d.Config.AuthSecret
		case "BETTER_AUTH_URL":
			return f.d.Config.AuthURL
		default:
			return f.d.Config.Get(k)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	f.d.Config = upperCfg
	f.d.Sessions.SetLimits(8*time.Hour, 12*time.Hour, session.SourceLegacy, false)

	// Seed 3 sessions before adoption:
	// 1. Regular 7h session -> must be clamped to <= now+15m.
	// 2. Regular 5m session -> must stay at ~5m (never extended).
	// 3. Impersonated 50m session -> must NOT be clamped.
	longTok := session.GenerateID(32)
	shortTok := session.GenerateID(32)
	impTok := session.GenerateID(32)
	longExp := time.Now().Add(7 * time.Hour).UTC().Truncate(time.Second)
	shortExp := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	impExp := time.Now().Add(50 * time.Minute).UTC().Truncate(time.Second)
	f.exec(`insert into sessions (user_id, token, expires_at, absolute_expires_at) values ($1, $2, $3, now() + interval '12 hours')`, otherUserID, longTok, longExp)
	f.exec(`insert into sessions (user_id, token, expires_at, absolute_expires_at) values ($1, $2, $3, now() + interval '12 hours')`, otherUserID, shortTok, shortExp)
	f.exec(`insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by, auth_method) values ($1, $2, $3, $3, $4, 'impersonation')`, otherUserID, impTok, impExp, adminID)

	c := f.signedIn(adminID)
	// Confirm settings recognises the uppercase BETTER_AUTH_ADMIN_USER_IDS match.
	_, setBody := c.do("GET", "/api/app/platform/settings", nil)
	var settingsResp struct {
		SessionPolicy struct {
			CanAdoptDefaults bool `json:"canAdoptDefaults"`
		} `json:"sessionPolicy"`
	}
	if err := json.Unmarshal(setBody, &settingsResp); err != nil {
		t.Fatalf("decode settings: %v (%s)", err, string(setBody))
	}
	if !settingsResp.SessionPolicy.CanAdoptDefaults {
		t.Fatalf("expected canAdoptDefaults=true for uppercase BETTER_AUTH_ADMIN_USER_IDS match: %s", string(setBody))
	}

	// Execute adoption.
	_, adoptBody := c.do("POST", "/api/app/platform/adopt-default-session-limits", map[string]any{})
	var env struct {
		OK   bool        `json:"ok"`
		Data stateResult `json:"data"`
	}
	if err := json.Unmarshal(adoptBody, &env); err != nil {
		t.Fatalf("decode adopt: %v (%s)", err, string(adoptBody))
	}
	if !env.OK || env.Data.Error != "" || !strings.Contains(env.Data.Message, "15 minutes") {
		t.Fatalf("adopt failed: %+v", env)
	}

	// Verify session clamping outcomes.
	var gotLong, gotShort, gotImp time.Time
	if err := f.pool.QueryRow(ctx, `select expires_at from sessions where token = $1`, longTok).Scan(&gotLong); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `select expires_at from sessions where token = $1`, shortTok).Scan(&gotShort); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `select expires_at from sessions where token = $1`, impTok).Scan(&gotImp); err != nil {
		t.Fatal(err)
	}
	if rem := time.Until(gotLong); rem > 16*time.Minute || rem < 14*time.Minute {
		t.Fatalf("long regular session not clamped to ~15m on adopt: remaining=%v (was 7h)", rem)
	}
	if gotShort.After(shortExp.Add(time.Second)) {
		t.Fatalf("short regular session extended on adopt: orig=%v after=%v", shortExp, gotShort)
	}
	if !gotImp.UTC().Equal(impExp) {
		t.Fatalf("impersonated session altered on adopt: orig=%v after=%v", impExp, gotImp.UTC())
	}

	// Verify exactly 1 audit event recorded with locked before values.
	var auditCount int
	var prevJSON []byte
	if err := f.pool.QueryRow(ctx, `select count(*), (select previous_values from audit_events where organisation_id = $1 and action = 'installation.session_limits.updated' order by created_at desc limit 1)
from audit_events where organisation_id = $1 and action = 'installation.session_limits.updated'`, org1).Scan(&auditCount, &prevJSON); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("audit count after first adopt = %d, want 1", auditCount)
	}
	var prevVals struct {
		IdleSeconds     int    `json:"idleSeconds"`
		AbsoluteSeconds int    `json:"absoluteSeconds"`
		Source          string `json:"source"`
	}
	if err := json.Unmarshal(prevJSON, &prevVals); err != nil {
		t.Fatalf("decode audit previous_values %s: %v", string(prevJSON), err)
	}
	if prevVals.IdleSeconds != 28800 || prevVals.AbsoluteSeconds != 43200 || prevVals.Source != "legacy_preserved" {
		t.Fatalf("unexpected audit previous_values: %+v (%s)", prevVals, string(prevJSON))
	}

	// Simulate another replica already holding a custom configured value (1800s)
	// while this instance's cache is stale (legacy_preserved). Under FOR UPDATE,
	// adoptDefaultSessionLimits MUST NOT overwrite 1800s or add a duplicate audit event.
	f.exec(`update installation_settings set session_idle_seconds = 1800, session_absolute_seconds = 43200, session_limits_source = 'configured' where id = true`)
	f.d.Sessions.SetLimits(8*time.Hour, 12*time.Hour, session.SourceLegacy, false)

	_, secondBody := c.do("POST", "/api/app/platform/adopt-default-session-limits", map[string]any{})
	var secondEnv struct {
		OK   bool        `json:"ok"`
		Data stateResult `json:"data"`
	}
	if err := json.Unmarshal(secondBody, &secondEnv); err != nil {
		t.Fatalf("decode second adopt: %v (%s)", err, string(secondBody))
	}
	if !secondEnv.OK || secondEnv.Data.Error != "" {
		t.Fatalf("second adopt unexpected error: %+v", secondEnv)
	}
	var dbIdle int
	var dbSrc string
	if err := f.pool.QueryRow(ctx, `select session_idle_seconds, session_limits_source from installation_settings where id = true`).Scan(&dbIdle, &dbSrc); err != nil {
		t.Fatal(err)
	}
	if dbIdle != 1800 || dbSrc != "configured" {
		t.Fatalf("already-adopted installation_settings was overwritten: (%d, %q)", dbIdle, dbSrc)
	}
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and action = 'installation.session_limits.updated'`, org1).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("already-adopted call wrote duplicate audit event: count=%d, want 1", auditCount)
	}
	if lim := f.d.Sessions.Limits(); lim.IdleSeconds != 1800 || lim.Source != "configured" {
		t.Fatalf("local Sessions cache did not sync to locked DB limits: %+v", lim)
	}
}
