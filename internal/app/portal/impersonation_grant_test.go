package portal_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"dingodocs/internal/app/portal"
	"dingodocs/internal/audit"
)

func TestImpersonationBlocksGrantAccessWhileAllowingRevokeAccess(t *testing.T) {
	hf := setupHTTP(t)
	ctx := context.Background()
	orgA := hf.ids["orgA"]
	clientA := hf.ids["clientA"]
	engA := hf.ids["engagementA"]
	tester := hf.ids["tester"]
	contactA := hf.ids["contactA"]

	adminID := uuid.NewString()
	extraClientUserID := uuid.NewString()
	extraContactID := uuid.NewString()
	hf.fx.Exec(t, `insert into users (id, name, email, email_verified, role) values
($1, 'Portal Imp Admin', $2, true, 'user'),
($3, 'Extra Portal Client', $4, true, 'user')`,
		adminID, adminID+"@test.invalid", extraClientUserID, extraClientUserID+"@test.invalid")
	hf.fx.Exec(t, `insert into client_contacts (id, organisation_id, client_id, user_id, name, email) values
($1, $2, $3, $4, 'Extra Client Contact', $5)`,
		extraContactID, orgA, clientA, extraClientUserID, extraClientUserID+"@test.invalid")
	t.Cleanup(func() {
		_, _ = hf.d.DB.System().Exec(context.Background(), `update users set role = 'user', disabled_at = now() where id in ($1, $2)`, adminID, extraClientUserID)
		_, _ = hf.d.DB.System().Exec(context.Background(), `delete from engagement_contacts where contact_id = $1`, extraContactID)
		_, _ = hf.d.DB.System().Exec(context.Background(), `delete from client_contacts where id = $1`, extraContactID)
		_, _ = hf.d.DB.System().Exec(context.Background(), `delete from users where id in ($1, $2)`, adminID, extraClientUserID)
	})

	svc := &portal.Service{D: hf.d}

	// 1. Direct service calls: GrantAccess MUST be refused when actor.ImpersonatedBy OR audit impersonation context is set.
	impActor := portal.Actor{OrganisationID: orgA, UserID: tester, ImpersonatedBy: adminID}
	plainActor := portal.Actor{OrganisationID: orgA, UserID: tester}
	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{ImpersonatedBy: adminID, ImpersonatedUserID: tester})

	if err := hf.d.DB.WithTenant(ctx, orgA, func(txCtx context.Context) error {
		if _, err := svc.GrantAccess(txCtx, impActor, engA, extraContactID, "standard"); err == nil {
			t.Fatal("GrantAccess allowed with actor.ImpersonatedBy")
		} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
			t.Fatalf("GrantAccess err = %v, want stop impersonating guidance", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := hf.d.DB.WithTenant(impCtx, orgA, func(txCtx context.Context) error {
		if _, err := svc.GrantAccess(txCtx, plainActor, engA, extraContactID, "standard"); err == nil {
			t.Fatal("GrantAccess allowed with audit impersonation context")
		} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
			t.Fatalf("GrantAccess (ctx) err = %v, want stop impersonating guidance", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. HTTP handler check: mark tester's session as impersonated and verify grant-access is refused while revoke-access stays allowed.
	hf.fx.Exec(t, `update sessions set impersonated_by = $1, expires_at = now() + interval '1 hour', absolute_expires_at = now() + interval '1 hour' where user_id = $2`, adminID, tester)

	rec := hf.do("tester", http.MethodPost, "/api/app/portal/engagements/"+engA+"/grant-access",
		`{"contactId":"`+extraContactID+`","accessLevel":"standard"}`, true)
	if rec.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(rec.Body.String()), "stop impersonating") {
		t.Fatalf("POST grant-access while impersonating = %d %s, want 403 with stop impersonating guidance", rec.Code, rec.Body.String())
	}
	var grantedCount int
	if err := hf.d.DB.System().QueryRow(ctx, `select count(*) from engagement_contacts where engagement_id = $1 and contact_id = $2`, engA, extraContactID).Scan(&grantedCount); err != nil {
		t.Fatal(err)
	}
	if grantedCount != 0 {
		t.Fatalf("found %d engagement_contacts created during impersonation, want 0", grantedCount)
	}

	// Lowering an existing portal grant (standard -> read_only) only reduces access and MUST succeed while impersonating,
	// whereas raising it back (read_only -> standard) MUST be refused.
	lowerRec := hf.do("tester", http.MethodPost, "/api/app/portal/engagements/"+engA+"/grant-access",
		`{"contactId":"`+contactA+`","accessLevel":"read_only"}`, true)
	if lowerRec.Code != http.StatusOK {
		t.Fatalf("POST grant-access (standard -> read_only reduction) while impersonating = %d %s, want 200", lowerRec.Code, lowerRec.Body.String())
	}
	var loweredLevel string
	if err := hf.d.DB.System().QueryRow(ctx, `select access_level from engagement_contacts where engagement_id = $1 and contact_id = $2`, engA, contactA).Scan(&loweredLevel); err != nil {
		t.Fatal(err)
	}
	if loweredLevel != "read_only" {
		t.Fatalf("existing grant access_level after reduction = %q, want read_only", loweredLevel)
	}
	raiseRec := hf.do("tester", http.MethodPost, "/api/app/portal/engagements/"+engA+"/grant-access",
		`{"contactId":"`+contactA+`","accessLevel":"standard"}`, true)
	if raiseRec.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(raiseRec.Body.String()), "stop impersonating") {
		t.Fatalf("POST grant-access (read_only -> standard increase) while impersonating = %d %s, want 403 with stop impersonating guidance", raiseRec.Code, raiseRec.Body.String())
	}

	// Revoking an existing grant only takes access away and must still succeed while impersonating.
	var existingGrantID string
	if err := hf.d.DB.System().QueryRow(ctx, `select id::text from engagement_contacts where engagement_id = $1 and contact_id = $2`, engA, contactA).Scan(&existingGrantID); err != nil {
		t.Fatal(err)
	}
	rev := hf.do("tester", http.MethodPost, "/api/app/portal/engagements/"+engA+"/revoke-access",
		`{"grantId":"`+existingGrantID+`"}`, true)
	if rev.Code != http.StatusOK {
		t.Fatalf("POST revoke-access while impersonating = %d %s, want 200", rev.Code, rev.Body.String())
	}
	var remaining int
	if err := hf.d.DB.System().QueryRow(ctx, `select count(*) from engagement_contacts where id = $1`, existingGrantID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("existing grant was not revoked while impersonating")
	}
}
