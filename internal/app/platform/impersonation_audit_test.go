package platform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dingodocs/internal/audit"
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
