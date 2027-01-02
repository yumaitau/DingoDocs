package engagements

import (
	"context"
	"testing"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

func TestRevokeContactAccessRecordsImpersonation(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	adminID := e.user("Impersonating Platform Admin")
	ownerID := e.user("Impersonated Org Owner")
	portalUserID := e.user("Portal Reader")
	e.member(org, ownerID, "organisation_owner")
	e.member(org, portalUserID, "client_user")

	clientID := e.client(org, "Impersonation Revoke Client")
	engID := e.engagement(org, clientID, "testing", "")
	contactID := httpx.NewUUID()
	e.exec(`insert into client_contacts (id, organisation_id, client_id, user_id, name, email, contact_type)
values ($1, $2, $3, $4, 'Reader Contact', $5, 'security')`, contactID, org, clientID, portalUserID, contactID+"@client.invalid")
	e.exec(`insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, 'standard')`, org, engID, contactID)

	impCtx := audit.WithImpersonation(e.ctx, audit.Impersonation{
		ImpersonatedBy:     adminID,
		ImpersonatedUserID: ownerID,
	})
	if err := e.db.WithTenant(impCtx, org, func(ctx context.Context) error {
		return (&handlers{d: e.deps, s: e.svc}).revokeContactAccess(ctx, e.db.Q(ctx), authz.Actor{OrganisationID: org, UserID: ownerID}, contactID)
	}); err != nil {
		t.Fatal(err)
	}

	var count int
	if err := e.db.Pool.QueryRow(e.ctx, `select count(*) from audit_events
where organisation_id = $1 and action = 'portal.access_revoked' and target_id = $2
  and actor_id = $3 and metadata->>'impersonatedBy' = $3::text and metadata->>'impersonatedUserId' = $4::text`,
		org, engID, adminID, ownerID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("impersonated portal.access_revoked count = %d, want 1", count)
	}
}
