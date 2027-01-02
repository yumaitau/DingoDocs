package authcore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/app/authcore"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

func TestBatchA_PlatformAdminActionsAuditedAndNotified(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email, admin2Email := unique("platadmin1"), unique("platadmin2")
	targetEmail := unique("plattarget")
	admin1ID := h.createUser(admin1Email, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Admin One' where id = $1`, admin1ID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Admin Two' where id = $1`, admin2ID)
	_, _ = h.pool.Exec(ctx, `update users set name = 'Target Member' where id = $1`, targetID)

	orgTarget := h.createOrg("Target Org")
	orgAdmin := h.createOrg("Admin Org")
	h.addMember(orgTarget, targetID, "consultant")
	h.addMember(orgAdmin, admin1ID, "organisation_owner")
	h.addMember(orgAdmin, admin2ID, "organisation_owner")

	admin1 := h.signIn(admin1Email, pw, ip(11))
	_ = h.signIn(targetEmail, pw, ip(12))

	// Exercise platform admin actions.
	if r := admin1.do("GET", "/api/auth/admin/list-users?searchValue="+url.QueryEscape(targetEmail), nil, ip(13)); r.status != 200 {
		t.Fatalf("list-users: %d %s", r.status, r.raw)
	}
	if r := admin1.do("GET", "/api/auth/admin/get-user?id="+targetID, nil, ip(14)); r.status != 200 {
		t.Fatalf("get-user: %d %s", r.status, r.raw)
	}
	createdEmail := unique("platcreated")
	cr := admin1.do("POST", "/api/auth/admin/create-user", map[string]any{
		"email": createdEmail, "name": "Created User", "password": "Admin-Created-Secret-999!",
	}, ip(15))
	if cr.status != 200 {
		t.Fatalf("create-user: %d %s", cr.status, cr.raw)
	}
	createdID := cr.body["user"].(map[string]any)["id"].(string)
	h.userIDs = append(h.userIDs, createdID)

	if r := admin1.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": targetID, "data": map[string]any{"name": "Target Renamed"},
	}, ip(16)); r.status != 200 {
		t.Fatalf("update-user: %d %s", r.status, r.raw)
	}
	if r := admin1.do("POST", "/api/auth/admin/set-role", map[string]any{
		"userId": targetID, "role": "user",
	}, ip(17)); r.status != 200 {
		t.Fatalf("set-role: %d %s", r.status, r.raw)
	}
	_ = h.signIn(targetEmail, pw, ip(18))
	ls := admin1.do("POST", "/api/auth/admin/list-user-sessions", map[string]any{"userId": targetID}, ip(19))
	if ls.status != 200 {
		t.Fatalf("list-user-sessions: %d %s", ls.status, ls.raw)
	}
	sessList := ls.body["sessions"].([]any)
	if len(sessList) == 0 {
		t.Fatal("expected at least one session")
	}
	tok := sessList[0].(map[string]any)["token"].(string)
	if r := admin1.do("POST", "/api/auth/admin/revoke-user-session", map[string]any{"sessionToken": tok}, ip(20)); r.status != 200 {
		t.Fatalf("revoke-user-session: %d %s", r.status, r.raw)
	}
	_ = h.signIn(targetEmail, pw, ip(21))
	if r := admin1.do("POST", "/api/auth/admin/revoke-user-sessions", map[string]any{"userId": targetID}, ip(22)); r.status != 200 {
		t.Fatalf("revoke-user-sessions: %d %s", r.status, r.raw)
	}
	if r := admin1.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": targetID, "banReason": "audit test"}, ip(23)); r.status != 200 {
		t.Fatalf("ban-user: %d %s", r.status, r.raw)
	}
	if r := admin1.do("POST", "/api/auth/admin/unban-user", map[string]any{"userId": targetID}, ip(24)); r.status != 200 {
		t.Fatalf("unban-user: %d %s", r.status, r.raw)
	}
	newSecret := "Admin-Reset-Secret-Password-2027!"
	if r := admin1.do("POST", "/api/auth/admin/set-user-password", map[string]any{"userId": targetID, "newPassword": newSecret}, ip(25)); r.status != 200 {
		t.Fatalf("set-user-password: %d %s", r.status, r.raw)
	}
	removableID := h.createUser(unique("platremovable"), "", true, false)
	if r := admin1.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": removableID}, ip(26)); r.status != 200 {
		t.Fatalf("remove-user: %d %s", r.status, r.raw)
	}

	// Verify every platform admin action has its own audit event attributed to admin1.
	for _, want := range []struct {
		action   string
		targetID string
		orgID    string
	}{
		{"platform_admin.users.listed", "", ""},
		{"platform_admin.user.viewed", targetID, orgTarget},
		{"platform_admin.user.created", createdID, ""},
		{"platform_admin.user.updated", targetID, orgTarget},
		{"platform_admin.user.role_changed", targetID, orgTarget},
		{"platform_admin.user_sessions.listed", targetID, orgTarget},
		{"platform_admin.session.revoked", "", orgTarget},
		{"platform_admin.sessions.revoked", targetID, orgTarget},
		{"platform_admin.user.banned", targetID, orgTarget},
		{"platform_admin.user.unbanned", targetID, orgTarget},
		{"platform_admin.user.password_set", targetID, orgTarget},
		{"platform_admin.user.removed", removableID, ""},
	} {
		var count int
		if want.orgID != "" && want.targetID != "" {
			_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where actor_id = $1 and action = $2 and target_id = $3 and organisation_id = $4`,
				admin1ID, want.action, want.targetID, want.orgID).Scan(&count)
		} else if want.orgID != "" {
			_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where actor_id = $1 and action = $2 and organisation_id = $3`,
				admin1ID, want.action, want.orgID).Scan(&count)
		} else if want.targetID != "" {
			_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where actor_id = $1 and action = $2 and target_id = $3`,
				admin1ID, want.action, want.targetID).Scan(&count)
		} else {
			_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where actor_id = $1 and action = $2`,
				admin1ID, want.action).Scan(&count)
		}
		if count < 1 {
			t.Errorf("missing audit event for %s (target=%s org=%s)", want.action, want.targetID, want.orgID)
		}
	}

	// Target's events must NOT leak into admin1's separate organisation audit log.
	var crossTenant int
	_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where organisation_id = $1 and target_id = $2`, orgAdmin, targetID).Scan(&crossTenant)
	if crossTenant != 0 {
		t.Errorf("cross-tenant leak: found %d target events in admin's separate org", crossTenant)
	}

	// No secret password material may ever appear in audit_events.
	var secretHits int
	_ = h.pool.QueryRow(ctx, `select count(*) from audit_events where metadata::text like $1 or metadata::text like $2`,
		"%Admin-Created-Secret%", "%Admin-Reset-Secret%").Scan(&secretHits)
	if secretHits != 0 {
		t.Errorf("password leaked into audit_events (%d rows)", secretHits)
	}

	// Other platform administrators must be notified of mutating admin actions (and actor does not notify self).
	authcore.WaitAdminNotificationsForTests(h.deps)
	var admin2Notifs, admin1Notifs, targetNotifs int
	_ = h.pool.QueryRow(ctx, `select count(*) from notifications where user_id = $1 and event_type like 'platform_admin.%'`, admin2ID).Scan(&admin2Notifs)
	_ = h.pool.QueryRow(ctx, `select count(*) from notifications where user_id = $1 and event_type like 'platform_admin.%'`, admin1ID).Scan(&admin1Notifs)
	_ = h.pool.QueryRow(ctx, `select count(*) from notifications where user_id = $1 and event_type like 'platform_admin.%'`, targetID).Scan(&targetNotifs)
	if admin2Notifs < 1 {
		t.Errorf("other platform administrator received 0 notifications, want >= 1")
	}
	if admin1Notifs != 0 {
		t.Errorf("acting platform administrator notified themselves (%d)", admin1Notifs)
	}
	if targetNotifs != 0 {
		t.Errorf("non-admin target received platform admin alert (%d)", targetNotifs)
	}
	// Alert emails were sent to admin2 (and never to admin1 or target, and never contain passwords).
	admin2Alerts := h.mail.alertsFor(admin2Email)
	if len(admin2Alerts) < 1 {
		t.Errorf("other platform administrator received 0 alert emails, want >= 1")
	}
	if got := len(h.mail.alertsFor(admin1Email)); got != 0 {
		t.Errorf("acting admin received %d alert emails, want 0", got)
	}
	if got := len(h.mail.alertsFor(targetEmail)); got != 0 {
		t.Errorf("non-admin target received %d alert emails, want 0", got)
	}
	for _, al := range admin2Alerts {
		if strings.Contains(al.Text, "Admin-Created-Secret") || strings.Contains(al.Text, "Admin-Reset-Secret") {
			t.Errorf("password leaked in alert email: %+v", al)
		}
	}
}

func TestBatchA_ImpersonationRecordsBothPeople(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email, admin2Email, targetEmail := unique("impadmin1"), unique("impadmin2"), unique("imptarget")
	admin1ID := h.createUser(admin1Email, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Impersonator Admin' where id = $1`, admin1ID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Observer Admin' where id = $1`, admin2ID)
	_, _ = h.pool.Exec(ctx, `update users set name = 'Target Consultant' where id = $1`, targetID)

	org := h.createOrg("Impersonation Org")
	h.addMember(org, targetID, "consultant")
	h.addMember(org, admin2ID, "organisation_owner")

	// Target has an existing device session so the impersonating admin can perform an audited action as target.
	_ = h.signIn(targetEmail, pw, ip(31))
	var targetSessID string
	if err := h.pool.QueryRow(ctx, `select id::text from sessions where user_id = $1 and impersonated_by is null limit 1`, targetID).Scan(&targetSessID); err != nil {
		t.Fatal(err)
	}

	admin1 := h.signIn(admin1Email, pw, ip(32))
	imp := admin1.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(33))
	if imp.status != 200 {
		t.Fatalf("impersonate-user: %d %s", imp.status, imp.raw)
	}
	impSessID := imp.body["session"].(map[string]any)["id"].(string)

	// 1. platform_admin.impersonation.started must record both people.
	var startedCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'platform_admin.impersonation.started'
  and target_id = $3::text and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $3::text`,
		org, admin1ID, targetID).Scan(&startedCount); err != nil {
		t.Fatal(err)
	}
	if startedCount != 1 {
		t.Errorf("platform_admin.impersonation.started count = %d, want 1", startedCount)
	}

	// 2. authentication.session.created for the impersonated session must name admin1 as actor and both in metadata.
	var createdCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'authentication.session.created'
  and target_id = $3::text and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $4::text`,
		org, admin1ID, impSessID, targetID).Scan(&createdCount); err != nil {
		t.Fatal(err)
	}
	if createdCount != 1 {
		t.Errorf("impersonated authentication.session.created with both people = %d, want 1", createdCount)
	}

	// 3. An app action performed WHILE impersonating target must record BOTH people (actor_id = admin1, metadata has impersonatedBy + impersonatedUserId).
	rv := admin1.do("POST", "/api/app/authcore/revoke-own-session", map[string]any{"sessionId": targetSessID}, ip(34))
	if rv.status != 200 {
		t.Fatalf("revoke-own-session while impersonating: %d %s", rv.status, rv.raw)
	}
	var actionCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'authentication.session.revoked'
  and target_id = $3::text and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $4::text`,
		org, admin1ID, targetSessID, targetID).Scan(&actionCount); err != nil {
		t.Fatal(err)
	}
	if actionCount != 1 {
		t.Errorf("action while impersonating did not record both people (got %d)", actionCount)
	}

	// 4. Stopping impersonation must record platform_admin.impersonation.stopped and authentication.session.ended with both people.
	stop := admin1.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, ip(35))
	if stop.status != 200 {
		t.Fatalf("stop-impersonating: %d %s", stop.status, stop.raw)
	}
	var stoppedCount, endedCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'platform_admin.impersonation.stopped'
  and target_id = $3::text and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $3::text`,
		org, admin1ID, targetID).Scan(&stoppedCount); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'authentication.session.ended'
  and target_id = $3::text and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $4::text`,
		org, admin1ID, impSessID, targetID).Scan(&endedCount); err != nil {
		t.Fatal(err)
	}
	if stoppedCount != 1 {
		t.Errorf("platform_admin.impersonation.stopped count = %d, want 1", stoppedCount)
	}
	if endedCount != 1 {
		t.Errorf("impersonated authentication.session.ended with both people = %d, want 1", endedCount)
	}

	// 5. Other platform admin was notified of impersonation start and stop.
	authcore.WaitAdminNotificationsForTests(h.deps)
	var impNotifs int
	_ = h.pool.QueryRow(ctx, `select count(*) from notifications where user_id = $1 and event_type in ('platform_admin.impersonation.started', 'platform_admin.impersonation.stopped')`, admin2ID).Scan(&impNotifs)
	if impNotifs < 2 {
		t.Errorf("other admin received %d impersonation notifications, want >= 2", impNotifs)
	}
}

func TestBatchA_SessionsEndOnRolePasswordAndSecondFactorChange(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	port := securityPort(h)

	adminEmail := unique("sessadmin")
	adminID := h.createUser(adminEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)
	admin := h.signIn(adminEmail, pw, ip(41))

	t.Run("admin set-user-password ends all sessions of the user", func(t *testing.T) {
		uEmail := unique("pwtarget")
		uID := h.createUser(uEmail, pw, true, false)
		b1 := h.signIn(uEmail, pw, ip(42))
		b2 := h.signIn(uEmail, pw, ip(43))
		if h.sessionCount(uID) != 2 {
			t.Fatalf("expected 2 sessions, got %d", h.sessionCount(uID))
		}
		newPW := "New-Admin-Set-Password-2027!"
		if r := admin.do("POST", "/api/auth/admin/set-user-password", map[string]any{"userId": uID, "newPassword": newPW}, ip(44)); r.status != 200 {
			t.Fatalf("set-user-password: %d %s", r.status, r.raw)
		}
		if h.sessionCount(uID) != 0 {
			t.Errorf("sessions survived admin set-user-password: count=%d", h.sessionCount(uID))
		}
		if g := b1.do("GET", "/api/auth/get-session", nil, ip(45)); g.raw != "null" {
			t.Errorf("browser 1 session still active after admin set-user-password: %s", g.raw)
		}
		if g := b2.do("GET", "/api/auth/get-session", nil, ip(46)); g.raw != "null" {
			t.Errorf("browser 2 session still active after admin set-user-password: %s", g.raw)
		}
		// Normal sign-in with the new password must still work.
		b3 := h.signIn(uEmail, newPW, ip(47))
		if g := b3.do("GET", "/api/auth/get-session", nil, ip(48)); g.status != 200 || g.raw == "null" {
			t.Fatalf("sign-in with new password failed: %d %s", g.status, g.raw)
		}
	})

	t.Run("admin set-role and update-user role/2FA end all sessions", func(t *testing.T) {
		uEmail := unique("roletarget")
		uID := h.createUser(uEmail, pw, true, false)
		b1 := h.signIn(uEmail, pw, ip(49))
		if r := admin.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": uID, "role": "admin"}, ip(50)); r.status != 200 {
			t.Fatalf("set-role: %d %s", r.status, r.raw)
		}
		if h.sessionCount(uID) != 0 || b1.do("GET", "/api/auth/get-session", nil, ip(51)).raw != "null" {
			t.Errorf("session survived admin set-role (count=%d)", h.sessionCount(uID))
		}

		// Demote back via update-user.
		b2 := h.signIn(uEmail, pw, ip(52))
		if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": uID, "data": map[string]any{"role": "user"}}, ip(53)); r.status != 200 {
			t.Fatalf("update-user role: %d %s", r.status, r.raw)
		}
		if h.sessionCount(uID) != 0 || b2.do("GET", "/api/auth/get-session", nil, ip(54)).raw != "null" {
			t.Errorf("session survived admin update-user role change (count=%d)", h.sessionCount(uID))
		}

		// Admin changes second factor via update-user.
		_, _ = h.pool.Exec(ctx, `update users set two_factor_enabled = true where id = $1`, uID)
		_, _ = h.pool.Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, 's', 'b', true)`, uID)
		// Create an active session directly to test disabling 2FA by admin.
		b3 := h.client()
		_, _ = h.pool.Exec(ctx, `update users set two_factor_enabled = false where id = $1`, uID)
		b3 = h.signIn(uEmail, pw, ip(55))
		_, _ = h.pool.Exec(ctx, `update users set two_factor_enabled = true where id = $1`, uID)
		if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": uID, "data": map[string]any{"twoFactorEnabled": false}}, ip(56)); r.status != 200 {
			t.Fatalf("update-user 2fa: %d %s", r.status, r.raw)
		}
		if h.sessionCount(uID) != 0 || b3.do("GET", "/api/auth/get-session", nil, ip(57)).raw != "null" {
			t.Errorf("session survived admin twoFactorEnabled change (count=%d)", h.sessionCount(uID))
		}
		var tfRows int
		_ = h.pool.QueryRow(ctx, `select count(*) from two_factor where user_id = $1`, uID).Scan(&tfRows)
		if tfRows != 0 {
			t.Errorf("two_factor rows left behind after admin disabled twoFactorEnabled (%d)", tfRows)
		}
	})

	t.Run("organisation role change ends sessions (single-org and multi-org)", func(t *testing.T) {
		orgA := h.createOrg("Role Revoke Org A")
		orgB := h.createOrg("Role Revoke Org B")
		ownerID := h.createUser(unique("roleowner"), pw, true, false)
		h.addMember(orgA, ownerID, "organisation_owner")

		// Single-org user: sessions end completely.
		singleEmail := unique("rolesingle")
		singleID := h.createUser(singleEmail, pw, true, false)
		h.addMember(orgA, singleID, "consultant")
		s1 := h.signIn(singleEmail, pw, ip(58))
		s2 := h.signIn(singleEmail, pw, ip(59))
		_, _ = h.pool.Exec(ctx, `update sessions set created_at = now() - interval '2 seconds' where user_id = $1`, singleID)

		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: orgA, UserID: ownerID}, singleID, "reviewer"); err != nil {
			t.Fatal(err)
		}
		if h.sessionCount(singleID) != 0 {
			t.Errorf("single-org sessions survived role change: count=%d", h.sessionCount(singleID))
		}
		if r := s1.do("GET", "/api/app/session", nil, ip(60)); r.status != 401 && r.body["revoked"] != true {
			t.Errorf("browser 1 still accepted after role change: %d %s", r.status, r.raw)
		}
		if r := s2.do("GET", "/api/app/session", nil, ip(61)); r.status != 401 && r.body["revoked"] != true {
			t.Errorf("browser 2 still accepted after role change: %d %s", r.status, r.raw)
		}
		// Fresh sign-in works with the new role.
		s3 := h.signIn(singleEmail, pw, ip(62))
		sess := s3.do("GET", "/api/app/session", nil, ip(63))
		if sess.status != 200 || sess.body["organisation"].(map[string]any)["role"] != "reviewer" {
			t.Fatalf("fresh sign-in after role change failed: %d %s", sess.status, sess.raw)
		}

		// Multi-org user: Org A access is revoked immediately while Org B stays working.
		multiEmail := unique("rolemulti")
		multiID := h.createUser(multiEmail, pw, true, false)
		h.addMember(orgA, multiID, "consultant")
		h.addMember(orgB, multiID, "consultant")
		mc := h.signIn(multiEmail, pw, ip(64))
		_, _ = h.pool.Exec(ctx, `update sessions set created_at = now() - interval '2 seconds' where user_id = $1`, multiID)

		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: orgA, UserID: ownerID}, multiID, "read_only"); err != nil {
			t.Fatal(err)
		}
		sA := mc.do("GET", "/api/app/session", nil, map[string]string{"Cookie": "dingodocs_active_organisation=" + orgA})
		if sA.status != 401 && sA.body["revoked"] != true {
			t.Errorf("multi-org user still accepted in Org A after role change: %d %s", sA.status, sA.raw)
		}
		sB := mc.do("GET", "/api/app/session", nil, map[string]string{"Cookie": "dingodocs_active_organisation=" + orgB})
		if sB.status != 200 || sB.body["organisation"].(map[string]any)["organisationId"] != orgB {
			t.Errorf("multi-org user lost Org B access when Org A changed role: %d %s", sB.status, sB.raw)
		}

		// Non-regression: last organisation owner cannot be demoted, and their session stays intact.
		ownerSess := h.signIn(ownerEmail(ctx, h, ownerID), pw, ip(65))
		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: orgA, UserID: singleID}, ownerID, "consultant"); err == nil {
			t.Error("expected error when trying to demote last owner")
		}
		if g := ownerSess.do("GET", "/api/auth/get-session", nil, ip(66)); g.status != 200 || g.raw == "null" {
			t.Errorf("last owner lost session after refused demotion: %d %s", g.status, g.raw)
		}

		// Non-regression: a service-account API key created by singleID stays active across staff role changes.
		svcAcctID := uuid.NewString()
		svcKeyID := uuid.NewString()
		_, err := h.pool.Exec(ctx, `insert into service_accounts (id, organisation_id, name, created_by) values ($1, $2, 'CI Scanner', $3)`, svcAcctID, orgA, singleID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.pool.Exec(ctx, `insert into api_keys (id, organisation_id, kind, service_account_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'service', $3, $4, 'Scanner Key', 'dd_svc_ok', $5, array['findings:read'])`, svcKeyID, orgA, svcAcctID, singleID, strings.Repeat("e", 64))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: orgA, UserID: ownerID}, singleID, "consultant"); err != nil {
			t.Fatal(err)
		}
		var svcRevoked bool
		if err := h.pool.QueryRow(ctx, `select revoked_at is not null from api_keys where id = $1`, svcKeyID).Scan(&svcRevoked); err != nil || svcRevoked {
			t.Errorf("service account key should not be revoked on staff role change (revoked=%v err=%v)", svcRevoked, err)
		}
	})

	t.Run("two-factor disable and passkey delete end other browser sessions", func(t *testing.T) {
		uEmail := unique("mfa2b")
		uID := h.createUser(uEmail, pw, true, false)
		b1 := h.signIn(uEmail, pw, ip(67))
		b2 := h.signIn(uEmail, pw, ip(68))
		en := b1.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(69))
		if en.status != 200 {
			t.Fatalf("2fa enable: %d %s", en.status, en.raw)
		}
		// Disable 2FA from b1 (first mark enabled) -> b2's session must end.
		_, _ = h.pool.Exec(ctx, `update users set two_factor_enabled = true where id = $1`, uID)
		_, _ = h.pool.Exec(ctx, `update two_factor set verified = true where user_id = $1`, uID)
		// Both browsers signed in with the code.
		_, _ = h.pool.Exec(ctx, `update sessions set auth_method = 'password_2fa' where user_id = $1`, uID)
		dis := b1.do("POST", "/api/auth/two-factor/disable", map[string]any{"password": pw}, ip(70))
		if dis.status != 200 {
			t.Fatalf("2fa disable: %d %s", dis.status, dis.raw)
		}
		if g := b2.do("GET", "/api/auth/get-session", nil, ip(71)); g.raw != "null" {
			t.Errorf("browser 2 session survived two-factor/disable: %s", g.raw)
		}
		if g := b1.do("GET", "/api/auth/get-session", nil, ip(72)); g.status != 200 || g.raw == "null" {
			t.Errorf("browser 1 rotated session should remain active after two-factor/disable: %d %s", g.status, g.raw)
		}

		// Register a synthetic passkey row, sign in b3, delete passkey from b1 -> b3 must end while b1 stays active.
		b3 := h.signIn(uEmail, pw, ip(73))
		pkID := uuid.NewString()
		if _, err := h.pool.Exec(ctx, `insert into passkeys (id, user_id, name, public_key, credential_id, counter) values ($1, $2, 'Key', 'pk', $3, 0)`, pkID, uID, "cred-"+pkID); err != nil {
			t.Fatal(err)
		}
		del := b1.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}, ip(74))
		if del.status != 200 {
			t.Fatalf("delete-passkey: %d %s", del.status, del.raw)
		}
		if g := b3.do("GET", "/api/auth/get-session", nil, ip(75)); g.raw != "null" {
			t.Errorf("browser 3 session survived passkey delete: %s", g.raw)
		}
		if g := b1.do("GET", "/api/auth/get-session", nil, ip(76)); g.status != 200 || g.raw == "null" {
			t.Errorf("browser 1 session should remain active after passkey delete: %d %s", g.status, g.raw)
		}
	})
}

func ownerEmail(ctx context.Context, h *harness, userID string) string {
	var email string
	if err := h.pool.QueryRow(ctx, `select email from users where id = $1`, userID).Scan(&email); err != nil {
		h.t.Fatal(err)
	}
	return email
}

func TestBatchA_ConcurrentSignInLockout(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	email := unique("lockout40")
	h.createUser(email, pw, true, false)

	const total = 40
	start := make(chan struct{})
	var wg sync.WaitGroup
	var checked401, locked429, other atomic.Int32
	var otherStatuses sync.Map

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := h.client()
			hdr := map[string]string{
				"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", (idx%250)+1),
			}
			<-start
			r := c.do("POST", "/api/auth/sign-in/email", map[string]any{
				"email": email, "password": "Wrong-Password-Attempt-2027!",
			}, hdr)
			switch r.status {
			case http.StatusUnauthorized:
				checked401.Add(1)
			case http.StatusTooManyRequests:
				if r.header.Get("Retry-After") == "900" {
					locked429.Add(1)
				} else {
					other.Add(1)
					otherStatuses.Store(idx, fmt.Sprintf("429 retry=%s body=%s", r.header.Get("Retry-After"), r.raw))
				}
			default:
				other.Add(1)
				otherStatuses.Store(idx, fmt.Sprintf("%d %s", r.status, r.raw))
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if checked401.Load() != 5 || locked429.Load() != 35 || other.Load() != 0 {
		otherStatuses.Range(func(k, v any) bool {
			t.Logf("unexpected[%v]: %v", k, v)
			return true
		})
		t.Fatalf("concurrent lockout: 401=%d (want 5), 429-lockout=%d (want 35), other=%d (want 0)",
			checked401.Load(), locked429.Load(), other.Load())
	}

	var rows int
	_ = h.pool.QueryRow(ctx, `select count(*) from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, strings.ToLower(email)).Scan(&rows)
	if rows != 5 {
		t.Errorf("login_attempts rows = %d, want 5", rows)
	}

	// 41st attempt with the RIGHT password must still be locked out (429).
	right := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, map[string]string{"X-Forwarded-For": "198.51.100.251"})
	if right.status != http.StatusTooManyRequests || right.header.Get("Retry-After") != "900" {
		t.Errorf("right password after lockout: %d retry=%s %s", right.status, right.header.Get("Retry-After"), right.raw)
	}

	// Non-regression: two browsers signing in simultaneously with the right password both succeed,
	// and invalid-origin requests do not lock out an account.
	okEmail := unique("lockoutok")
	h.createUser(okEmail, pw, true, false)
	for i := 0; i < 6; i++ {
		badOrigin := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": okEmail, "password": "wrong"}, map[string]string{
			"Origin":          "https://untrusted.invalid",
			"X-Forwarded-For": fmt.Sprintf("198.51.101.%d", i+1),
		})
		if badOrigin.status != http.StatusForbidden {
			t.Fatalf("expected 403 invalid origin, got %d %s", badOrigin.status, badOrigin.raw)
		}
	}
	bothStart := make(chan struct{})
	var bothWG sync.WaitGroup
	var bothOK atomic.Int32
	for i := 0; i < 2; i++ {
		bothWG.Add(1)
		go func(idx int) {
			defer bothWG.Done()
			c := h.client()
			<-bothStart
			r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": okEmail, "password": pw}, map[string]string{
				"X-Forwarded-For": fmt.Sprintf("198.51.102.%d", idx+1),
			})
			if r.status == http.StatusOK {
				bothOK.Add(1)
			}
		}(i)
	}
	close(bothStart)
	bothWG.Wait()
	if bothOK.Load() != 2 {
		t.Errorf("two simultaneous valid sign-ins: %d succeeded, want 2", bothOK.Load())
	}
}

func TestBatchA_OrgCreationRestrictedInInviteAndClosedModes(t *testing.T) {
	ctx := context.Background()

	for _, mode := range []string{"open", "invite", "closed"} {
		t.Run("SIGN_UP_MODE="+mode, func(t *testing.T) {
			envAdminID := uuid.NewString()
			h := newHarness(t, map[string]string{
				"SIGN_UP_MODE":               mode,
				"BETTER_AUTH_ADMIN_USER_IDS": envAdminID,
			})

			plainEmail := unique("orgplain")
			plainID := h.createUser(plainEmail, pw, true, false)

			roleAdminEmail := unique("orgroleadmin")
			roleAdminID := h.createUser(roleAdminEmail, pw, true, false)
			_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, roleAdminID)

			envAdminEmail := unique("orgenvadmin")
			if _, err := h.pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values ($1, 'Env Admin', $2, true, 'user')`, envAdminID, envAdminEmail); err != nil {
				t.Fatal(err)
			}
			h.userIDs = append(h.userIDs, envAdminID)
			hash, _ := sessionHash(pw)
			_, _ = h.pool.Exec(ctx, `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, envAdminID, hash)

			plain := h.signIn(plainEmail, pw, ip(71))
			onb := plain.do("GET", "/api/app/authcore/onboarding", nil, ip(72))
			if onb.status != 200 {
				t.Fatalf("onboarding plain: %d %s", onb.status, onb.raw)
			}
			co := plain.do("POST", "/api/app/authcore/create-organisation", map[string]any{"name": "Plain Org " + mode}, ip(73))

			if mode == "open" {
				if co.status != 200 || co.body["ok"] != true {
					t.Errorf("open mode: plain user should create org, got %d %s", co.status, co.raw)
				}
				var orgID string
				if err := h.pool.QueryRow(ctx, `select organisation_id::text from organisation_members where user_id = $1`, plainID).Scan(&orgID); err == nil {
					h.orgIDs = append(h.orgIDs, orgID)
				}
				return
			}

			// invite and closed modes: plain user (including removed member) MUST be refused.
			if onb.body["canCreateOrganisation"] != false {
				t.Errorf("%s mode: onboarding canCreateOrganisation = %v, want false", mode, onb.body["canCreateOrganisation"])
			}
			if co.status != http.StatusForbidden {
				t.Errorf("%s mode: plain user create-organisation = %d %s, want 403", mode, co.status, co.raw)
			}
			var leakedOrg string
			if err := h.pool.QueryRow(ctx, `select organisation_id::text from organisation_members where user_id = $1`, plainID).Scan(&leakedOrg); err == nil {
				h.orgIDs = append(h.orgIDs, leakedOrg)
				t.Errorf("%s mode: plain user created org %s despite restriction", mode, leakedOrg)
			}

			// Platform admin via users.role = 'admin' CAN create an organisation.
			roleAdmin := h.signIn(roleAdminEmail, pw, ip(74))
			onbAdmin := roleAdmin.do("GET", "/api/app/authcore/onboarding", nil, ip(75))
			if onbAdmin.status != 200 || onbAdmin.body["canCreateOrganisation"] != true {
				t.Errorf("%s mode: role admin onboarding canCreateOrganisation = %v, want true", mode, onbAdmin.body["canCreateOrganisation"])
			}
			coAdmin := roleAdmin.do("POST", "/api/app/authcore/create-organisation", map[string]any{"name": "Admin Org " + mode}, ip(76))
			if coAdmin.status != 200 || coAdmin.body["ok"] != true {
				t.Errorf("%s mode: role admin create-organisation = %d %s, want 200", mode, coAdmin.status, coAdmin.raw)
			}
			var adminOrgID string
			if err := h.pool.QueryRow(ctx, `select organisation_id::text from organisation_members where user_id = $1`, roleAdminID).Scan(&adminOrgID); err == nil {
				h.orgIDs = append(h.orgIDs, adminOrgID)
			}

			// Platform admin via BETTER_AUTH_ADMIN_USER_IDS CAN create an organisation.
			envAdmin := h.signIn(envAdminEmail, pw, ip(77))
			coEnv := envAdmin.do("POST", "/api/app/authcore/create-organisation", map[string]any{"name": "Env Admin Org " + mode}, ip(78))
			if coEnv.status != 200 || coEnv.body["ok"] != true {
				t.Errorf("%s mode: env admin create-organisation = %d %s, want 200", mode, coEnv.status, coEnv.raw)
			}
			var envOrgID string
			if err := h.pool.QueryRow(ctx, `select organisation_id::text from organisation_members where user_id = $1`, envAdminID).Scan(&envOrgID); err == nil {
				h.orgIDs = append(h.orgIDs, envOrgID)
			}

			// Invited users can still accept an invitation and join.
			if adminOrgID != "" {
				invToken := h.invitation(adminOrgID, plainEmail, "consultant", roleAdminID)
				acc := plain.do("POST", "/api/app/authcore/invite/"+invToken+"/accept", map[string]any{}, ip(79))
				if acc.status != 200 || acc.body["ok"] != true {
					t.Errorf("%s mode: invited user accept failed: %d %s", mode, acc.status, acc.raw)
				}
			}
		})
	}
}

func TestBatchA_AdminNotificationsAsyncNonBlockingAndSurviveDisconnect(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email, admin2Email := unique("asyncadmin1"), unique("asyncadmin2")
	targetEmail := unique("asynctarget")
	admin1ID := h.createUser(admin1Email, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Async Admin One' where id = $1`, admin1ID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Async Admin Two' where id = $1`, admin2ID)

	orgAdmin := h.createOrg("Async Admin Org")
	h.addMember(orgAdmin, admin2ID, "organisation_owner")

	admin1 := h.signIn(admin1Email, pw, ip(80))

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var ctxErrAfterRelease atomic.Value
	h.mail.setOnAlert(func(mailCtx context.Context, to, subject, text string) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		if err := mailCtx.Err(); err != nil {
			ctxErrAfterRelease.Store(err.Error())
			return err
		}
		return nil
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	// Call admin/ban-user with a bounded HTTP timeout while the mail server is blocked.
	reqBody, _ := json.Marshal(map[string]any{"userId": targetID, "banReason": "async check"})
	reqCtx, cancelReq := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancelReq()
	req, err := http.NewRequestWithContext(reqCtx, "POST", h.base+"/api/auth/admin/ban-user", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", h.base)
	req.Header.Set("X-Forwarded-For", "198.51.100.81")

	t0 := time.Now()
	resp, err := admin1.http.Do(req)
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("admin request blocked or failed while mail server hung (%v): %v", elapsed, err)
	}
	resp.Body.Close()
	// Immediately cancel the HTTP request context (simulating a closed browser tab right after receiving the response).
	cancelReq()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ban-user status = %d, want 200", resp.StatusCode)
	}
	if elapsed >= 1000*time.Millisecond {
		t.Fatalf("admin action waited on mail server: elapsed=%v", elapsed)
	}

	// Wait for the background mail delivery to start, then release it and verify it still had a live context.
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("background admin alert email did not start after response")
	}
	close(release)
	authcore.WaitAdminNotificationsForTests(h.deps)
	if got := ctxErrAfterRelease.Load(); got != nil {
		t.Fatalf("mail context was cancelled when request ended: %v", got)
	}
	if got := len(h.mail.alertsFor(admin2Email)); got < 1 {
		t.Fatalf("other admin received %d alert emails after disconnect, want >= 1", got)
	}
	var notifs int
	if err := h.pool.QueryRow(ctx, `select count(*) from notifications where user_id = $1 and event_type = 'platform_admin.user.banned'`, admin2ID).Scan(&notifs); err != nil {
		t.Fatal(err)
	}
	if notifs < 1 {
		t.Fatalf("other admin received %d in-app notifications, want >= 1", notifs)
	}

	// Verify inflight cap deterministically: hold the first delivery on an
	// explicit channel so saturation is guaranteed while the second admin
	// action dispatches, then test deadline expiry separately.
	authcore.SetAdminNotifyOptionsForTests(h.deps, 1, 5*time.Second, 5*time.Second)
	firstStarted := make(chan struct{}, 1)
	firstRelease := make(chan struct{})
	var alertAttempts atomic.Int32
	h.mail.setOnAlert(func(mailCtx context.Context, to, subject, text string) error {
		alertAttempts.Add(1)
		select {
		case firstStarted <- struct{}{}:
		default:
		}
		select {
		case <-firstRelease:
			return nil
		case <-mailCtx.Done():
			return mailCtx.Err()
		}
	})
	if r := admin1.do("POST", "/api/auth/admin/unban-user", map[string]any{"userId": targetID}, ip(82)); r.status != 200 {
		t.Fatalf("unban-user under cap: %d %s", r.status, r.raw)
	}
	select {
	case <-firstStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("first background alert under cap did not start")
	}
	if r := admin1.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": targetID, "banReason": "burst"}, ip(83)); r.status != 200 {
		t.Fatalf("second admin action under saturated notify queue: %d %s", r.status, r.raw)
	}
	close(firstRelease)
	authcore.WaitAdminNotificationsForTests(h.deps)
	if alertAttempts.Load() != 1 {
		t.Fatalf("inflight cap not enforced: alertAttempts=%d, want 1 (second burst dropped)", alertAttempts.Load())
	}

	// Separately verify bounded email deadline expiry.
	authcore.SetAdminNotifyOptionsForTests(h.deps, 1, 600*time.Millisecond, 250*time.Millisecond)
	var timedOutCount atomic.Int32
	h.mail.setOnAlert(func(mailCtx context.Context, to, subject, text string) error {
		<-mailCtx.Done()
		if mailCtx.Err() == context.DeadlineExceeded {
			timedOutCount.Add(1)
		}
		return mailCtx.Err()
	})
	if r := admin1.do("POST", "/api/auth/admin/unban-user", map[string]any{"userId": targetID}, ip(84)); r.status != 200 {
		t.Fatalf("unban-user under deadline test: %d %s", r.status, r.raw)
	}
	authcore.WaitAdminNotificationsForTests(h.deps)
	if timedOutCount.Load() != 1 {
		t.Fatalf("expected background alert mail to hit its own deadline, timedOutCount=%d, want 1", timedOutCount.Load())
	}
}

func TestBatchA_AdminNotificationTitleTruncatesByRunes(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email, admin2Email := unique("utf8admin1"), unique("utf8admin2")
	targetEmail := unique("utf8target")
	admin1ID := h.createUser(admin1Email, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	// Craft an accented display name where byte 157 falls inside a 2-byte UTF-8 rune ("é").
	// Prefix "Platform admin " is 15 ASCII bytes; 141 ASCII bytes + "é" puts the 2-byte "é" at bytes 156-157.
	accentedName := strings.Repeat("a", 141) + strings.Repeat("é", 25)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = $2 where id = $1`, admin1ID, accentedName)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', name = 'Observer Two' where id = $1`, admin2ID)

	orgAdmin := h.createOrg("UTF8 Admin Org")
	h.addMember(orgAdmin, admin2ID, "organisation_owner")

	admin1 := h.signIn(admin1Email, pw, ip(82))
	if r := admin1.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": targetID, "banReason": "utf8 check"}, ip(83)); r.status != 200 {
		t.Fatalf("ban-user: %d %s", r.status, r.raw)
	}
	authcore.WaitAdminNotificationsForTests(h.deps)

	var title string
	if err := h.pool.QueryRow(ctx, `select title from notifications where user_id = $1 and event_type = 'platform_admin.user.banned' order by created_at desc limit 1`, admin2ID).Scan(&title); err != nil {
		t.Fatalf("notification with accented admin name was not inserted: %v", err)
	}
	if !utf8.ValidString(title) {
		t.Fatalf("notification title is invalid UTF-8: %q", title)
	}
	if runes := utf8.RuneCountInString(title); runes != 160 {
		t.Fatalf("notification title rune count = %d, want 160 (%q)", runes, title)
	}
	if !strings.HasSuffix(title, "...") {
		t.Fatalf("expected truncated title ending in ..., got %q", title)
	}
}

func TestBatchA_LastPlatformAdminCannotDemoteSelf(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email := unique("lastadmin1")
	bannedAdminEmail := unique("bannedadmin")
	disabledAdminEmail := unique("disabledadmin")
	admin2Email := unique("secondadmin2")

	admin1ID := h.createUser(admin1Email, pw, true, false)
	bannedAdminID := h.createUser(bannedAdminEmail, pw, true, false)
	disabledAdminID := h.createUser(disabledAdminEmail, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)

	// Only admin1 is an active platform administrator; banned and disabled admins must NOT count.
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, admin1ID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', banned = true where id = $1`, bannedAdminID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin', disabled_at = now() where id = $1`, disabledAdminID)

	admin1 := h.signIn(admin1Email, pw, ip(84))

	// Refused via set-role.
	r1 := admin1.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin1ID, "role": "user"}, ip(85))
	if r1.status != http.StatusBadRequest || r1.body["code"] != "LAST_PLATFORM_ADMIN" {
		t.Fatalf("last admin set-role = %d %s, want 400 LAST_PLATFORM_ADMIN", r1.status, r1.raw)
	}
	// Refused via update-user.
	r2 := admin1.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": admin1ID, "data": map[string]any{"role": "user"}}, ip(86))
	if r2.status != http.StatusBadRequest || r2.body["code"] != "LAST_PLATFORM_ADMIN" {
		t.Fatalf("last admin update-user = %d %s, want 400 LAST_PLATFORM_ADMIN", r2.status, r2.raw)
	}
	// Role and session must remain intact after refused self-demotion.
	var role string
	if err := h.pool.QueryRow(ctx, `select role from users where id = $1`, admin1ID).Scan(&role); err != nil || role != "admin" {
		t.Fatalf("last admin role = %q (err=%v), want admin", role, err)
	}
	if g := admin1.do("GET", "/api/auth/get-session", nil, ip(87)); g.status != 200 || g.raw == "null" {
		t.Fatalf("last admin lost session after refused demotion: %d %s", g.status, g.raw)
	}

	// Once a second active platform admin exists, demoting one of the two succeeds (via set-role and via update-user).
	if r := admin1.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin2ID, "role": "admin"}, ip(88)); r.status != 200 {
		t.Fatalf("promote admin2: %d %s", r.status, r.raw)
	}
	if r := admin1.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin1ID, "role": "user"}, ip(89)); r.status != 200 {
		t.Fatalf("one of two admins set-role self-demotion = %d %s, want 200", r.status, r.raw)
	}
	if err := h.pool.QueryRow(ctx, `select role from users where id = $1`, admin1ID).Scan(&role); err != nil || role != "user" {
		t.Fatalf("demoted admin1 role = %q (err=%v), want user", role, err)
	}
	if h.sessionCount(admin1ID) != 0 {
		t.Errorf("demoted admin1 sessions survived: count=%d", h.sessionCount(admin1ID))
	}

	// Promote admin1 back and confirm self-demotion via update-user also works when two active admins exist.
	admin2 := h.signIn(admin2Email, pw, ip(90))
	if r := admin2.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin1ID, "role": "admin"}, ip(91)); r.status != 200 {
		t.Fatalf("re-promote admin1: %d %s", r.status, r.raw)
	}
	admin1Again := h.signIn(admin1Email, pw, ip(92))
	if r := admin1Again.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": admin1ID, "data": map[string]any{"role": "user"}}, ip(93)); r.status != 200 {
		t.Fatalf("one of two admins update-user self-demotion = %d %s, want 200", r.status, r.raw)
	}
	if err := h.pool.QueryRow(ctx, `select role from users where id = $1`, admin1ID).Scan(&role); err != nil || role != "user" {
		t.Fatalf("demoted admin1 role after update-user = %q (err=%v), want user", role, err)
	}
}

func TestBatchA_AdminCannotEnableTwoFactorWithoutVerifiedAuthenticator(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail := unique("mfaadmin")
	adminID := h.createUser(adminEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)
	admin := h.signIn(adminEmail, pw, ip(94))

	// 1. User without any two_factor row: refused, sessions stay active, sign-in still works.
	noTFEmail := unique("notfuser")
	noTFID := h.createUser(noTFEmail, pw, true, false)
	noTFSess := h.signIn(noTFEmail, pw, ip(95))

	r1 := admin.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": noTFID, "data": map[string]any{"twoFactorEnabled": true},
	}, ip(96))
	if r1.status != http.StatusBadRequest || r1.body["code"] != "TWO_FACTOR_NOT_ENROLLED" {
		t.Fatalf("update-user twoFactorEnabled=true without authenticator = %d %s, want 400 TWO_FACTOR_NOT_ENROLLED", r1.status, r1.raw)
	}
	var enabled bool
	if err := h.pool.QueryRow(ctx, `select two_factor_enabled from users where id = $1`, noTFID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("two_factor_enabled = %v (err=%v), want false", enabled, err)
	}
	if g := noTFSess.do("GET", "/api/auth/get-session", nil, ip(97)); g.status != 200 || g.raw == "null" {
		t.Fatalf("user session ended on refused twoFactorEnabled=true: %d %s", g.status, g.raw)
	}
	fresh := h.signIn(noTFEmail, pw, ip(98))
	if g := fresh.do("GET", "/api/auth/get-session", nil, ip(99)); g.status != 200 || g.raw == "null" {
		t.Fatalf("user locked out after refused twoFactorEnabled=true: %d %s", g.status, g.raw)
	}

	// 2. User with an unverified two_factor row: also refused and session stays intact.
	unverifiedEmail := unique("unverifiedtf")
	unverifiedID := h.createUser(unverifiedEmail, pw, true, false)
	unverifiedSess := h.signIn(unverifiedEmail, pw, ip(100))
	if _, err := h.pool.Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, 's', 'b', false)`, unverifiedID); err != nil {
		t.Fatal(err)
	}
	r2 := admin.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": unverifiedID, "data": map[string]any{"twoFactorEnabled": true},
	}, ip(101))
	if r2.status != http.StatusBadRequest || r2.body["code"] != "TWO_FACTOR_NOT_ENROLLED" {
		t.Fatalf("update-user twoFactorEnabled=true with unverified authenticator = %d %s, want 400 TWO_FACTOR_NOT_ENROLLED", r2.status, r2.raw)
	}
	if g := unverifiedSess.do("GET", "/api/auth/get-session", nil, ip(102)); g.status != 200 || g.raw == "null" {
		t.Fatalf("unverified user session ended on refused twoFactorEnabled=true: %d %s", g.status, g.raw)
	}

	// 3. User with a verified two_factor row: allowed, and sessions end as required.
	verifiedEmail := unique("verifiedtf")
	verifiedID := h.createUser(verifiedEmail, pw, true, false)
	verifiedSess := h.signIn(verifiedEmail, pw, ip(103))
	if _, err := h.pool.Exec(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, 's', 'b', true)`, verifiedID); err != nil {
		t.Fatal(err)
	}
	r3 := admin.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": verifiedID, "data": map[string]any{"twoFactorEnabled": true},
	}, ip(104))
	if r3.status != http.StatusOK {
		t.Fatalf("update-user twoFactorEnabled=true with verified authenticator = %d %s, want 200", r3.status, r3.raw)
	}
	if err := h.pool.QueryRow(ctx, `select two_factor_enabled from users where id = $1`, verifiedID).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("verified user two_factor_enabled = %v (err=%v), want true", enabled, err)
	}
	if g := verifiedSess.do("GET", "/api/auth/get-session", nil, ip(105)); g.raw != "null" {
		t.Fatalf("verified user session survived twoFactorEnabled=true: %s", g.raw)
	}

	// 4. create-user with data.twoFactorEnabled=true: also refused (brand new user has no verified authenticator).
	r4 := admin.do("POST", "/api/auth/admin/create-user", map[string]any{
		"email": unique("create2fa"), "name": "New 2FA", "password": "Admin-Created-Secret-999!",
		"data": map[string]any{"twoFactorEnabled": true},
	}, ip(106))
	if r4.status != http.StatusBadRequest || r4.body["code"] != "TWO_FACTOR_NOT_ENROLLED" {
		t.Fatalf("create-user twoFactorEnabled=true = %d %s, want 400 TWO_FACTOR_NOT_ENROLLED", r4.status, r4.raw)
	}
}

func TestBatchA_AdminListUsersRefusesWhenAuditFails(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail := unique("listauditadmin")
	adminID := h.createUser(adminEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)
	admin := h.signIn(adminEmail, pw, ip(107))

	closedPool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	closedPool.Close()

	origAuditDB := h.deps.Audit.DB
	h.deps.Audit.DB = db.New(closedPool)
	defer func() { h.deps.Audit.DB = origAuditDB }()

	r := admin.do("GET", "/api/auth/admin/list-users", nil, ip(108))
	if r.status < 500 {
		t.Fatalf("list-users succeeded despite failed audit write: status=%d body=%s", r.status, r.raw)
	}
	if strings.Contains(r.raw, adminEmail) {
		t.Fatalf("list-users leaked user data despite failed audit write: %s", r.raw)
	}
}

func TestBatchA_AdminUserDataRejectsWrongFieldTypes(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail := unique("typeadmin")
	targetEmail := unique("typetarget")
	adminID := h.createUser(adminEmail, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)

	admin := h.signIn(adminEmail, pw, ip(109))
	targetSess := h.signIn(targetEmail, pw, ip(110))

	// 1a: update-user with "banned": "true" on self (the sole admin) MUST be rejected.
	rSelf := admin.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": adminID, "data": map[string]any{"banned": "true"},
	}, ip(111))
	if rSelf.status != http.StatusBadRequest || rSelf.body["code"] != "VALIDATION_ERROR" {
		t.Fatalf("update-user self banned='true' = %d %s, want 400 VALIDATION_ERROR", rSelf.status, rSelf.raw)
	}
	var adminBanned bool
	if err := h.pool.QueryRow(ctx, `select banned from users where id = $1`, adminID).Scan(&adminBanned); err != nil || adminBanned {
		t.Fatalf("sole admin banned=%v (err=%v) after string banned='true'", adminBanned, err)
	}

	// update-user with non-boolean / wrong-type fields on target MUST be rejected and keep target untouched.
	for _, data := range []map[string]any{
		{"banned": "true"},
		{"banned": 1},
		{"banned": nil},
		{"emailVerified": "true"},
		{"emailVerified": 1},
		{"twoFactorEnabled": "true"},
		{"name": 123},
		{"email": 123},
		{"banReason": 123},
		{"timeZone": true},
		{"image": 123},
	} {
		r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": targetID, "data": data}, ip(112))
		if r.status != http.StatusBadRequest || r.body["code"] != "VALIDATION_ERROR" {
			t.Errorf("update-user data=%v returned %d %s, want 400 VALIDATION_ERROR", data, r.status, r.raw)
		}
	}
	var targetBanned bool
	if err := h.pool.QueryRow(ctx, `select banned from users where id = $1`, targetID).Scan(&targetBanned); err != nil || targetBanned {
		t.Fatalf("target banned=%v (err=%v) after rejected updates", targetBanned, err)
	}
	if g := targetSess.do("GET", "/api/auth/get-session", nil, ip(113)); g.status != 200 || g.raw == "null" {
		t.Fatalf("target session lost after rejected updates: %d %s", g.status, g.raw)
	}

	// create-user with wrong-type data fields MUST also be rejected.
	for _, data := range []map[string]any{
		{"banned": "true"},
		{"emailVerified": "true"},
		{"twoFactorEnabled": "true"},
		{"banReason": 123},
		{"timeZone": 123},
		{"image": 123},
	} {
		r := admin.do("POST", "/api/auth/admin/create-user", map[string]any{
			"email": unique("badtypecreate"), "name": "Bad Type", "data": data,
		}, ip(114))
		if r.status != http.StatusBadRequest || r.body["code"] != "VALIDATION_ERROR" {
			t.Errorf("create-user data=%v returned %d %s, want 400 VALIDATION_ERROR", data, r.status, r.raw)
		}
	}
}

func TestBatchA_AdminEndpointsCanonicalTargetIDAndEnvAdminCase(t *testing.T) {
	ctx := context.Background()

	// Configured BETTER_AUTH_ADMIN_USER_IDS in UPPERCASE must still grant platform admin rights
	// and prevent self-ban / self-remove / last-admin lockout when the request sends uppercase UUIDs.
	envAdminID := uuid.NewString()
	h := newHarness(t, map[string]string{
		"BETTER_AUTH_ADMIN_USER_IDS": strings.ToUpper(envAdminID),
	})
	envAdminEmail := unique("envcaseadmin")
	if _, err := h.pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values ($1, 'Env Case Admin', $2, true, 'user')`, envAdminID, envAdminEmail); err != nil {
		t.Fatal(err)
	}
	h.userIDs = append(h.userIDs, envAdminID)
	hash, _ := sessionHash(pw)
	if _, err := h.pool.Exec(ctx, `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, envAdminID, hash); err != nil {
		t.Fatal(err)
	}

	admin := h.signIn(envAdminEmail, pw, ip(115))
	upperID := strings.ToUpper(envAdminID)

	// Confirm uppercase BETTER_AUTH_ADMIN_USER_IDS grants admin access.
	if ls := admin.do("GET", "/api/auth/admin/list-users", nil, ip(116)); ls.status != 200 {
		t.Fatalf("uppercase BETTER_AUTH_ADMIN_USER_IDS not recognized: %d %s", ls.status, ls.raw)
	}

	// Self ban-user with uppercase UUID MUST be refused.
	if r := admin.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": upperID, "banReason": "self"}, ip(117)); r.status != http.StatusBadRequest || r.body["code"] != "YOU_CANNOT_BAN_YOURSELF" {
		t.Fatalf("uppercase self ban-user = %d %s, want 400 YOU_CANNOT_BAN_YOURSELF", r.status, r.raw)
	}
	// Self update-user banned=true with uppercase UUID MUST be refused.
	if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": upperID, "data": map[string]any{"banned": true}}, ip(118)); r.status != http.StatusBadRequest || r.body["code"] != "YOU_CANNOT_BAN_YOURSELF" {
		t.Fatalf("uppercase self update-user banned=true = %d %s, want 400 YOU_CANNOT_BAN_YOURSELF", r.status, r.raw)
	}
	// Self remove-user with uppercase UUID MUST be refused.
	if r := admin.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": upperID}, ip(119)); r.status != http.StatusBadRequest || r.body["code"] != "YOU_CANNOT_REMOVE_YOURSELF" {
		t.Fatalf("uppercase self remove-user = %d %s, want 400 YOU_CANNOT_REMOVE_YOURSELF", r.status, r.raw)
	}
	// Updating own email to same email with uppercase UUID MUST succeed (canonical target.ID check).
	if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": upperID, "data": map[string]any{"email": envAdminEmail}}, ip(120)); r.status != 200 {
		t.Fatalf("uppercase update-user same email = %d %s, want 200", r.status, r.raw)
	}

	// Also verify lowercase BETTER_AUTH_ADMIN_USER_IDS (the normal deployment case)
	// refuses self ban-user / update-user / remove-user when the request sends UPPERCASE userId.
	envAdmin2ID := uuid.NewString()
	hLower := newHarness(t, map[string]string{
		"BETTER_AUTH_ADMIN_USER_IDS": envAdmin2ID,
	})
	envAdmin2Email := unique("envlowercadmin")
	if _, err := hLower.pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values ($1, 'Env Lower Admin', $2, true, 'user')`, envAdmin2ID, envAdmin2Email); err != nil {
		t.Fatal(err)
	}
	hLower.userIDs = append(hLower.userIDs, envAdmin2ID)
	if _, err := hLower.pool.Exec(ctx, `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, envAdmin2ID, hash); err != nil {
		t.Fatal(err)
	}
	adminLower := hLower.signIn(envAdmin2Email, pw, ip(115))
	upperID2 := strings.ToUpper(envAdmin2ID)
	if r := adminLower.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": upperID2, "banReason": "self"}, ip(116)); r.status != http.StatusBadRequest || r.body["code"] != "YOU_CANNOT_BAN_YOURSELF" {
		t.Fatalf("lowercase-env admin uppercase self ban-user = %d %s, want 400 YOU_CANNOT_BAN_YOURSELF", r.status, r.raw)
	}
	if r := adminLower.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": upperID2}, ip(117)); r.status != http.StatusBadRequest || r.body["code"] != "YOU_CANNOT_REMOVE_YOURSELF" {
		t.Fatalf("lowercase-env admin uppercase self remove-user = %d %s, want 400 YOU_CANNOT_REMOVE_YOURSELF", r.status, r.raw)
	}

	// Verify sole role='admin' user sending uppercase own ID to set-role / update-user is also refused.
	h2 := newHarness(t, nil)
	roleAdminEmail := unique("rolecaseadmin")
	roleAdminID := h2.createUser(roleAdminEmail, pw, true, false)
	_, _ = h2.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, roleAdminID)
	roleAdmin := h2.signIn(roleAdminEmail, pw, ip(121))
	upperRoleID := strings.ToUpper(roleAdminID)
	if r := roleAdmin.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": upperRoleID, "role": "user"}, ip(122)); r.status != http.StatusBadRequest || r.body["code"] != "LAST_PLATFORM_ADMIN" {
		t.Fatalf("uppercase last-admin set-role = %d %s, want 400 LAST_PLATFORM_ADMIN", r.status, r.raw)
	}
	if r := roleAdmin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": upperRoleID, "data": map[string]any{"role": "user"}}, ip(123)); r.status != http.StatusBadRequest || r.body["code"] != "LAST_PLATFORM_ADMIN" {
		t.Fatalf("uppercase last-admin update-user = %d %s, want 400 LAST_PLATFORM_ADMIN", r.status, r.raw)
	}
}

func TestBatchA_ImpersonationSessionsEndOnAdminLossAndNeverExtend(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	admin1Email, admin2Email, targetEmail := unique("imploss1"), unique("imploss2"), unique("implosstarget")
	admin1ID := h.createUser(admin1Email, pw, true, false)
	admin2ID := h.createUser(admin2Email, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, admin1ID)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, admin2ID)

	admin2 := h.signIn(admin2Email, pw, ip(124))

	startImpersonation := func(ipOff int) (*client, string) {
		a1 := h.signIn(admin1Email, pw, ip(ipOff))
		imp := a1.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(ipOff+1))
		if imp.status != 200 {
			t.Fatalf("impersonate-user: %d %s", imp.status, imp.raw)
		}
		tok := imp.body["session"].(map[string]any)["token"].(string)
		return a1, tok
	}

	// 1. Impersonation session must NEVER be extended on activity even if dont_remember cookie is omitted.
	impClient, impToken := startImpersonation(125)
	var origExp, absExp time.Time
	if err := h.pool.QueryRow(ctx, `select expires_at, absolute_expires_at from sessions where token = $1`, impToken).Scan(&origExp, &absExp); err != nil {
		t.Fatal(err)
	}
	if time.Until(absExp) > time.Hour+time.Minute {
		t.Fatalf("impersonation absolute_expires_at = %v (more than 1h from now)", absExp)
	}
	// Strip the dont_remember cookie from the jar by copying only session_token into a fresh client.
	baseURL, _ := url.Parse(h.base)
	bare := h.client()
	var kept []*http.Cookie
	for _, ck := range impClient.http.Jar.Cookies(baseURL) {
		if strings.Contains(ck.Name, "session_token") {
			kept = append(kept, ck)
		}
	}
	bare.http.Jar.SetCookies(baseURL, kept)
	if g := bare.do("GET", "/api/auth/get-session", nil, ip(127)); g.status != 200 || g.raw == "null" {
		t.Fatalf("bare impersonation get-session: %d %s", g.status, g.raw)
	}
	var afterExp time.Time
	if err := h.pool.QueryRow(ctx, `select expires_at from sessions where token = $1`, impToken).Scan(&afterExp); err != nil {
		t.Fatal(err)
	}
	if afterExp.After(origExp.Add(time.Second)) {
		t.Fatalf("impersonation session extended without dont_remember cookie: before=%v after=%v", origExp, afterExp)
	}

	// 2. Banning admin1 ends admin1's active impersonation session immediately.
	if r := admin2.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": admin1ID, "banReason": "compromised"}, ip(128)); r.status != 200 {
		t.Fatalf("ban admin1: %d %s", r.status, r.raw)
	}
	if g := bare.do("GET", "/api/auth/get-session", nil, ip(129)); g.raw != "null" {
		t.Fatalf("banned admin kept working through impersonation session: %s", g.raw)
	}
	// Unban admin1 for next sub-checks.
	if r := admin2.do("POST", "/api/auth/admin/unban-user", map[string]any{"userId": admin1ID}, ip(130)); r.status != 200 {
		t.Fatalf("unban admin1: %d %s", r.status, r.raw)
	}

	// 3. Demoting admin1 ends admin1's impersonation session.
	impDemote, _ := startImpersonation(131)
	if r := admin2.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin1ID, "role": "user"}, ip(133)); r.status != 200 {
		t.Fatalf("demote admin1: %d %s", r.status, r.raw)
	}
	if g := impDemote.do("GET", "/api/auth/get-session", nil, ip(134)); g.raw != "null" {
		t.Fatalf("demoted admin kept working through impersonation session: %s", g.raw)
	}
	if r := admin2.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": admin1ID, "role": "admin"}, ip(135)); r.status != 200 {
		t.Fatalf("re-promote admin1: %d %s", r.status, r.raw)
	}

	// 4. Setting admin1's password ends admin1's impersonation session.
	impPW, _ := startImpersonation(136)
	newAdminPW := "Rotated-Admin-Pass-2027!"
	if r := admin2.do("POST", "/api/auth/admin/set-user-password", map[string]any{"userId": admin1ID, "newPassword": newAdminPW}, ip(138)); r.status != 200 {
		t.Fatalf("set-user-password admin1: %d %s", r.status, r.raw)
	}
	if g := impPW.do("GET", "/api/auth/get-session", nil, ip(139)); g.raw != "null" {
		t.Fatalf("admin kept working through impersonation session after password reset: %s", g.raw)
	}

	// 5. Revoking admin1's sessions (even with uppercase userId) ends admin1's impersonation session.
	a1Again := h.signIn(admin1Email, newAdminPW, ip(140))
	if r := a1Again.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(141)); r.status != 200 {
		t.Fatalf("impersonate before revoke-user-sessions: %d %s", r.status, r.raw)
	}
	if r := admin2.do("POST", "/api/auth/admin/revoke-user-sessions", map[string]any{"userId": strings.ToUpper(admin1ID)}, ip(142)); r.status != 200 {
		t.Fatalf("revoke-user-sessions admin1: %d %s", r.status, r.raw)
	}
	if g := a1Again.do("GET", "/api/auth/get-session", nil, ip(143)); g.raw != "null" {
		t.Fatalf("admin kept working through impersonation session after revoke-user-sessions: %s", g.raw)
	}

	// 6. Disabling admin1 directly in DB stops the impersonation session on next Store.Get.
	a1Disabled := h.signIn(admin1Email, newAdminPW, ip(144))
	if r := a1Disabled.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(145)); r.status != 200 {
		t.Fatalf("impersonate before disable: %d %s", r.status, r.raw)
	}
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, admin1ID); err != nil {
		t.Fatal(err)
	}
	if g := a1Disabled.do("GET", "/api/auth/get-session", nil, ip(146)); g.raw != "null" {
		t.Fatalf("disabled admin kept working through impersonation session: %s", g.raw)
	}
}

func TestBatchA_ImpersonationCannotRegisterPasskey(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail, targetEmail := unique("pkimpadmin"), unique("pkimptarget")
	adminID := h.createUser(adminEmail, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)

	// Non-regression: target's own normal session can start passkey registration.
	targetClient := h.signIn(targetEmail, pw, ip(147))
	if r := targetClient.do("GET", "/api/auth/passkey/generate-register-options", nil, ip(148)); r.status != 200 {
		t.Fatalf("normal user passkey generate-register-options = %d %s, want 200", r.status, r.raw)
	}

	// While impersonating target, BOTH passkey registration endpoints must be refused.
	admin := h.signIn(adminEmail, pw, ip(149))
	if r := admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(150)); r.status != 200 {
		t.Fatalf("impersonate-user: %d %s", r.status, r.raw)
	}
	rOpts := admin.do("GET", "/api/auth/passkey/generate-register-options", nil, ip(151))
	if rOpts.status != http.StatusForbidden || rOpts.body["code"] != "IMPERSONATION_NOT_ALLOWED" {
		t.Fatalf("impersonated generate-register-options = %d %s, want 403 IMPERSONATION_NOT_ALLOWED", rOpts.status, rOpts.raw)
	}
	rVer := admin.do("POST", "/api/auth/passkey/verify-registration", map[string]any{"response": map[string]any{}}, ip(152))
	if rVer.status != http.StatusForbidden || rVer.body["code"] != "IMPERSONATION_NOT_ALLOWED" {
		t.Fatalf("impersonated verify-registration = %d %s, want 403 IMPERSONATION_NOT_ALLOWED", rVer.status, rVer.raw)
	}
}

func TestBatchA_ConcurrentAdminActionsPreserveLastPlatformAdmin(t *testing.T) {
	ctx := context.Background()

	// Helper creating a client authenticated via a DB-inserted session (no audit_events rows
	// for the user yet, so remove-user exercises the last-admin guard rather than USER_HAS_RECORDS).
	directSessionClient := func(h *harness, userID string) *client {
		c := h.client()
		tok := "sess-" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if _, err := h.pool.Exec(ctx, `insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '4 hours')`, userID, tok); err != nil {
			t.Fatal(err)
		}
		baseURL, _ := url.Parse(h.base)
		signed := session.SignCookieValue(tok, h.deps.Sessions.Secret)
		c.http.Jar.SetCookies(baseURL, []*http.Cookie{{Name: h.deps.Sessions.Names.SessionToken, Value: signed, Path: "/"}})
		return c
	}

	activeAdmins := func(h *harness) int {
		var n int
		if err := h.pool.QueryRow(ctx, `select count(*) from users
where disabled_at is null
  and not (banned and (ban_expires is null or ban_expires > now()))
  and (',' || coalesce(role, '') || ',') like '%,admin,%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	runPair := func(t *testing.T, name string, rounds int, requireLastAdminCode bool, step func(h *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, nil)
			sawLastAdmin := 0
			for round := 0; round < rounds; round++ {
				a1ID := h.createUser(unique("racea1"), "", true, false)
				a2ID := h.createUser(unique("racea2"), "", true, false)
				_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id in ($1, $2)`, a1ID, a2ID)
				a1 := directSessionClient(h, a1ID)
				a2 := directSessionClient(h, a2ID)

				r1, r2 := step(h, a1, a2, a1ID, a2ID)
				gotActive := activeAdmins(h)
				authcore.WaitAdminNotificationsForTests(h.deps)
				// Clean up this round's users before asserting/continuing so subsequent rounds start with 0 extra admins.
				_, _ = h.pool.Exec(ctx, `delete from sessions where user_id in ($1, $2) or impersonated_by in ($1::text, $2::text)`, a1ID, a2ID)
				_, _ = h.pool.Exec(ctx, `update users set role = 'user', banned = false, disabled_at = now() where id in ($1, $2)`, a1ID, a2ID)

				if gotActive != 1 {
					t.Fatalf("round %d (%s): active platform admins = %d, want 1 (r1=%d %s, r2=%d %s)",
						round, name, gotActive, r1.status, r1.raw, r2.status, r2.raw)
				}
				okCount, refusedCount := 0, 0
				for _, r := range []resp{r1, r2} {
					if r.status == http.StatusOK {
						okCount++
					} else if r.status == http.StatusBadRequest && r.body["code"] == "LAST_PLATFORM_ADMIN" {
						refusedCount++
						sawLastAdmin++
					} else if r.status == http.StatusUnauthorized || r.status == http.StatusForbidden {
						// One admin finished first and revoked/demoted the other's session before adminSession ran.
						refusedCount++
					} else {
						t.Fatalf("round %d (%s): unexpected status %d %s", round, name, r.status, r.raw)
					}
				}
				if okCount != 1 || refusedCount != 1 {
					t.Fatalf("round %d (%s): ok=%d refused=%d, want 1 and 1 (r1=%d %s, r2=%d %s)",
						round, name, okCount, refusedCount, r1.status, r1.raw, r2.status, r2.raw)
				}
			}
			if requireLastAdminCode && sawLastAdmin == 0 {
				t.Fatalf("%s: expected at least one LAST_PLATFORM_ADMIN refusal across %d rounds", name, rounds)
			}
		})
	}

	concurrent := func(f1, f2 func() resp) (resp, resp) {
		start := make(chan struct{})
		var r1, r2 resp
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			r1 = f1()
		}()
		go func() {
			defer wg.Done()
			<-start
			r2 = f2()
		}()
		close(start)
		wg.Wait()
		return r1, r2
	}

	runPair(t, "concurrent ban-user vs ban-user", 20, false, func(_ *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp) {
		return concurrent(
			func() resp {
				return a1.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": a2ID, "banReason": "race"}, ip(160))
			},
			func() resp {
				return a2.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": a1ID, "banReason": "race"}, ip(161))
			},
		)
	})

	runPair(t, "concurrent remove-user vs remove-user", 20, false, func(_ *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp) {
		return concurrent(
			func() resp {
				return a1.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": a2ID}, ip(162))
			},
			func() resp {
				return a2.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": a1ID}, ip(163))
			},
		)
	})

	runPair(t, "concurrent set-role vs set-role", 20, true, func(_ *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp) {
		return concurrent(
			func() resp {
				return a1.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": a1ID, "role": "user"}, ip(164))
			},
			func() resp {
				return a2.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": a2ID, "role": "user"}, ip(165))
			},
		)
	})

	runPair(t, "concurrent ban-user vs update-user role demotion", 20, false, func(_ *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp) {
		return concurrent(
			func() resp {
				return a1.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": a2ID, "banReason": "race"}, ip(166))
			},
			func() resp {
				return a2.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": a1ID, "data": map[string]any{"role": "user"}}, ip(167))
			},
		)
	})

	runPair(t, "concurrent remove-user vs self demotion", 20, false, func(_ *harness, a1, a2 *client, a1ID, a2ID string) (resp, resp) {
		return concurrent(
			func() resp {
				return a1.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": a2ID}, ip(168))
			},
			func() resp {
				return a1.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": a1ID, "role": "user"}, ip(169))
			},
		)
	})
}

func TestBatchA_ImpersonationBlocksChainedAdminPasswordAnd2FA(t *testing.T) {
	ctx := context.Background()
	envAdminID := uuid.NewString()
	h := newHarness(t, map[string]string{
		"BETTER_AUTH_ADMIN_USER_IDS": envAdminID,
	})

	envAdminEmail := unique("chainenvadmin")
	if _, err := h.pool.Exec(ctx, `insert into users (id, name, email, email_verified, role) values ($1, 'Env Admin', $2, true, 'user')`, envAdminID, envAdminEmail); err != nil {
		t.Fatal(err)
	}
	h.userIDs = append(h.userIDs, envAdminID)
	hash, _ := sessionHash(pw)
	if _, err := h.pool.Exec(ctx, `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, envAdminID, hash); err != nil {
		t.Fatal(err)
	}

	adminAEmail, victimEmail := unique("chainadmina"), unique("chainvictim")
	adminAID := h.createUser(adminAEmail, pw, true, false)
	victimID := h.createUser(victimEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminAID)

	// 1. Chained impersonation and platform admin calls while impersonating another admin MUST be refused.
	envAdmin := h.signIn(envAdminEmail, pw, ip(170))
	if r := envAdmin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": adminAID}, ip(171)); r.status != 200 {
		t.Fatalf("env admin impersonate adminA: %d %s", r.status, r.raw)
	}
	for _, tc := range []struct {
		name string
		path string
		body map[string]any
	}{
		{"chained impersonate-user", "/api/auth/admin/impersonate-user", map[string]any{"userId": victimID}},
		{"admin set-role while impersonating", "/api/auth/admin/set-role", map[string]any{"userId": victimID, "role": "admin"}},
		{"admin ban-user while impersonating", "/api/auth/admin/ban-user", map[string]any{"userId": victimID}},
		{"admin create-user while impersonating", "/api/auth/admin/create-user", map[string]any{"email": unique("impcreate"), "name": "No"}},
	} {
		r := envAdmin.do("POST", tc.path, tc.body, ip(172))
		if r.status != http.StatusForbidden || r.body["code"] != "IMPERSONATION_NOT_ALLOWED" || !strings.Contains(strings.ToLower(r.raw), "stop impersonating") {
			t.Errorf("%s = %d %s, want 403 IMPERSONATION_NOT_ALLOWED with stop impersonating guidance", tc.name, r.status, r.raw)
		}
	}
	// Stopping impersonation still works normally.
	if r := envAdmin.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, ip(173)); r.status != 200 {
		t.Fatalf("stop-impersonating: %d %s", r.status, r.raw)
	}

	// 2. Password, 2FA, and passkey mutations MUST all be refused while impersonating a regular user.
	victimClient := h.signIn(victimEmail, pw, ip(174))
	en := victimClient.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(175))
	if en.status != 200 {
		t.Fatalf("victim 2fa enable setup: %d %s", en.status, en.raw)
	}
	totpURI := en.body["totpURI"].(string)
	parsedURI, _ := url.Parse(totpURI)
	totpCode := authcore.TOTPCodeForTests(parsedURI.Query().Get("secret"), time.Now())
	backupCode := en.body["backupCodes"].([]any)[0].(string)
	pkID := uuid.NewString()
	if _, err := h.pool.Exec(ctx, `insert into passkeys (id, user_id, name, public_key, credential_id, counter) values ($1, $2, 'Victim Key', 'pk', $3, 0)`, pkID, victimID, "cred-"+pkID); err != nil {
		t.Fatal(err)
	}

	if r := envAdmin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": victimID}, ip(176)); r.status != 200 {
		t.Fatalf("impersonate victim: %d %s", r.status, r.raw)
	}
	for _, tc := range []struct {
		name string
		path string
		body map[string]any
	}{
		{"change-password", "/api/auth/change-password", map[string]any{"currentPassword": pw, "newPassword": "Impersonated-New-Password-2027!", "revokeOtherSessions": true}},
		{"two-factor/enable", "/api/auth/two-factor/enable", map[string]any{"password": pw}},
		{"two-factor/verify-totp", "/api/auth/two-factor/verify-totp", map[string]any{"code": totpCode}},
		{"two-factor/verify-backup-code", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backupCode}},
		{"two-factor/get-totp-uri", "/api/auth/two-factor/get-totp-uri", map[string]any{"password": pw}},
		{"two-factor/disable", "/api/auth/two-factor/disable", map[string]any{"password": pw}},
		{"two-factor/generate-backup-codes", "/api/auth/two-factor/generate-backup-codes", map[string]any{"password": pw}},
		{"passkey/delete-passkey", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}},
		{"passkey/update-passkey", "/api/auth/passkey/update-passkey", map[string]any{"id": pkID, "name": "Renamed"}},
	} {
		r := envAdmin.do("POST", tc.path, tc.body, ip(177))
		if r.status != http.StatusForbidden || r.body["code"] != "IMPERSONATION_NOT_ALLOWED" || !strings.Contains(strings.ToLower(r.raw), "stop impersonating") {
			t.Errorf("%s while impersonating = %d %s, want 403 IMPERSONATION_NOT_ALLOWED", tc.name, r.status, r.raw)
		}
	}
}

func TestBatchA_SessionReplacementPreservesImpersonationAndExpiryLimits(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail, ownerEmail, memberEmail := unique("rotadmin"), unique("rotowner"), unique("rotmember")
	adminID := h.createUser(adminEmail, pw, true, false)
	ownerID := h.createUser(ownerEmail, pw, true, false)
	memberID := h.createUser(memberEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)

	org := h.createOrg("Rotate Impersonation Org")
	h.addMember(org, ownerID, "organisation_owner")
	if _, err := h.pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at, deleted_at, sessions_revoked_at)
values ($1, $2, 'consultant', now() - interval '2 hours', now() - interval '1 hour', now() - interval '1 minute')`, org, memberID); err != nil {
		t.Fatal(err)
	}
	invToken := h.invitation(org, memberEmail, "consultant", ownerID)

	admin := h.signIn(adminEmail, pw, ip(178))
	imp := admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": memberID}, ip(179))
	if imp.status != 200 {
		t.Fatalf("impersonate member: %d %s", imp.status, imp.raw)
	}
	origTok := imp.body["session"].(map[string]any)["token"].(string)
	origExp := time.Now().Add(35 * time.Minute).UTC().Truncate(time.Second)
	if _, err := h.pool.Exec(ctx, `update sessions set created_at = now() - interval '10 minutes', expires_at = $2, absolute_expires_at = $2 where token = $1`, origTok, origExp); err != nil {
		t.Fatal(err)
	}

	acc := admin.do("POST", "/api/app/authcore/invite/"+invToken+"/accept", map[string]any{}, ip(180))
	if acc.status != 200 || acc.body["ok"] != true {
		t.Fatalf("accept invite while impersonating: %d %s", acc.status, acc.raw)
	}

	var newTok string
	var impBy *string
	var newExp, newAbsExp time.Time
	if err := h.pool.QueryRow(ctx, `select token, impersonated_by, expires_at, absolute_expires_at from sessions where user_id = $1 order by created_at desc limit 1`, memberID).Scan(&newTok, &impBy, &newExp, &newAbsExp); err != nil {
		t.Fatal(err)
	}
	if newTok == origTok {
		t.Fatal("expected rotateSessionIfRejoinedRevoked to issue a replacement session token")
	}
	if impBy == nil || *impBy != adminID {
		t.Fatalf("rotated session lost impersonated_by: got %v, want %s", impBy, adminID)
	}
	if newExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotated impersonation session extended expires_at: orig=%v new=%v", origExp, newExp)
	}
	if newAbsExp.After(origExp.Add(time.Second)) {
		t.Fatalf("rotated impersonation session extended absolute_expires_at: orig=%v new=%v", origExp, newAbsExp)
	}
}

func TestBatchA_SelfServiceSessionEndingsAlsoEndImpersonationSessions(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail, targetEmail := unique("selfendadmin"), unique("selfendtarget")
	adminID := h.createUser(adminEmail, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)

	curPW := pw
	startImpersonation := func(ipOff int) *client {
		c := h.signIn(adminEmail, curPW, ip(ipOff))
		r := c.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(ipOff+1))
		if r.status != 200 {
			t.Fatalf("impersonate-user: %d %s", r.status, r.raw)
		}
		return c
	}

	assertEnded := func(t *testing.T, label string, impClient *client, ipOff int) {
		t.Helper()
		if g := impClient.do("GET", "/api/auth/get-session", nil, ip(ipOff)); g.raw != "null" {
			t.Fatalf("%s: impersonation session survived: %s", label, g.raw)
		}
	}

	t.Run("change-password with revokeOtherSessions", func(t *testing.T) {
		imp := startImpersonation(181)
		own := h.signIn(adminEmail, curPW, ip(183))
		nextPW := "Self-Changed-Admin-Pass-1!"
		if r := own.do("POST", "/api/auth/change-password", map[string]any{
			"currentPassword": curPW, "newPassword": nextPW, "revokeOtherSessions": true,
		}, ip(184)); r.status != 200 {
			t.Fatalf("change-password: %d %s", r.status, r.raw)
		}
		curPW = nextPW
		assertEnded(t, "change-password", imp, 185)
	})

	t.Run("reset-password", func(t *testing.T) {
		imp := startImpersonation(186)
		if r := h.client().do("POST", "/api/auth/request-password-reset", map[string]any{
			"email": adminEmail, "redirectTo": "/reset-password",
		}, ip(188)); r.status != 200 {
			t.Fatalf("request-password-reset: %d %s", r.status, r.raw)
		}
		link := h.mail.last(adminEmail)
		parts := strings.Split(strings.Split(link, "?")[0], "/reset-password/")
		if len(parts) != 2 {
			t.Fatalf("unexpected reset link: %q", link)
		}
		nextPW := "Self-Reset-Admin-Pass-2!"
		if r := h.client().do("POST", "/api/auth/reset-password", map[string]any{
			"token": parts[1], "newPassword": nextPW,
		}, ip(189)); r.status != 200 {
			t.Fatalf("reset-password: %d %s", r.status, r.raw)
		}
		curPW = nextPW
		assertEnded(t, "reset-password", imp, 190)
	})

	t.Run("two-factor verify-totp enrolment and disable", func(t *testing.T) {
		impEnroll := startImpersonation(191)
		own := h.signIn(adminEmail, curPW, ip(193))
		en := own.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": curPW}, ip(194))
		if en.status != 200 {
			t.Fatalf("2fa enable: %d %s", en.status, en.raw)
		}
		parsed, _ := url.Parse(en.body["totpURI"].(string))
		code := authcore.TOTPCodeForTests(parsed.Query().Get("secret"), time.Now())
		if r := own.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": code}, ip(195)); r.status != 200 {
			t.Fatalf("2fa verify-totp: %d %s", r.status, r.raw)
		}
		assertEnded(t, "two-factor/verify-totp", impEnroll, 196)

		impTok := "imp-2fa-" + strings.ReplaceAll(uuid.NewString(), "-", "")
		if _, err := h.pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', now() + interval '1 hour', $3)`, targetID, impTok, adminID); err != nil {
			t.Fatal(err)
		}
		impDisable := h.client()
		baseURL, _ := url.Parse(h.base)
		impDisable.http.Jar.SetCookies(baseURL, []*http.Cookie{{Name: h.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(impTok, h.deps.Sessions.Secret), Path: "/"}})

		if r := own.do("POST", "/api/auth/two-factor/disable", map[string]any{"password": curPW}, ip(197)); r.status != 200 {
			t.Fatalf("2fa disable: %d %s", r.status, r.raw)
		}
		assertEnded(t, "two-factor/disable", impDisable, 198)
	})

	t.Run("passkey delete-passkey", func(t *testing.T) {
		imp := startImpersonation(199)
		own := h.signIn(adminEmail, curPW, ip(201))
		pkID := uuid.NewString()
		if _, err := h.pool.Exec(ctx, `insert into passkeys (id, user_id, name, public_key, credential_id, counter) values ($1, $2, 'Admin Key', 'pk', $3, 0)`, pkID, adminID, "cred-"+pkID); err != nil {
			t.Fatal(err)
		}
		// Signed in with the passkey.
		if _, err := h.pool.Exec(ctx, `update sessions set auth_method = 'passkey' where user_id = $1`, adminID); err != nil {
			t.Fatal(err)
		}
		if r := own.do("POST", "/api/auth/passkey/delete-passkey", map[string]any{"id": pkID}, ip(202)); r.status != 200 {
			t.Fatalf("delete-passkey: %d %s", r.status, r.raw)
		}
		assertEnded(t, "passkey/delete-passkey", imp, 203)
	})

	t.Run("revoke-other-sessions and revoke-sessions", func(t *testing.T) {
		impOther := startImpersonation(204)
		own := h.signIn(adminEmail, curPW, ip(206))
		if r := own.do("POST", "/api/auth/revoke-other-sessions", map[string]any{}, ip(207)); r.status != 200 {
			t.Fatalf("revoke-other-sessions: %d %s", r.status, r.raw)
		}
		assertEnded(t, "revoke-other-sessions", impOther, 208)
		if g := own.do("GET", "/api/auth/get-session", nil, ip(209)); g.status != 200 || g.raw == "null" {
			t.Fatalf("own session should survive revoke-other-sessions: %d %s", g.status, g.raw)
		}

		impAll := startImpersonation(210)
		if r := own.do("POST", "/api/auth/revoke-sessions", map[string]any{}, ip(212)); r.status != 200 {
			t.Fatalf("revoke-sessions: %d %s", r.status, r.raw)
		}
		assertEnded(t, "revoke-sessions", impAll, 213)
	})
}

func TestBatchA_ImpersonationBlocksAccessGrantsInAccountSecurity(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	adminEmail, ownerEmail, memberEmail, clientAdminEmail := unique("secimpadmin"), unique("secimpowner"), unique("secimpmember"), unique("secimpcli")
	adminID := h.createUser(adminEmail, pw, true, false)
	ownerID := h.createUser(ownerEmail, pw, true, false)
	memberID := h.createUser(memberEmail, pw, true, false)
	clientAdminID := h.createUser(clientAdminEmail, pw, true, false)
	_, _ = h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID)

	org := h.createOrg("Impersonation AccountSecurity Org")
	h.addMember(org, ownerID, "organisation_owner")
	h.addMember(org, memberID, "consultant")
	h.addMember(org, clientAdminID, "client_administrator")

	svc, ok := h.deps.Services.AccountSecurity().(*authcore.AccountSecurity)
	if !ok || svc == nil {
		t.Fatal("AccountSecurity service not registered")
	}

	impActor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner", ImpersonatedBy: adminID}
	plainActor := authz.Actor{OrganisationID: org, UserID: ownerID, Role: "organisation_owner"}
	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{ImpersonatedBy: adminID, ImpersonatedUserID: ownerID})

	// 1. Creating an organisation invitation must be refused while impersonating (both actor flag and context).
	inviteAddr := unique("impersonated-invite")
	if id, err := svc.CreateSecureInvitation(ctx, impActor, inviteAddr, "organisation_owner"); err == nil || id != "" {
		t.Fatalf("CreateSecureInvitation allowed with actor.ImpersonatedBy: id=%q err=%v", id, err)
	} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
		t.Fatalf("CreateSecureInvitation err = %v, want stop impersonating guidance", err)
	}
	if id, err := svc.CreateSecureInvitation(impCtx, plainActor, inviteAddr, "consultant"); err == nil || id != "" {
		t.Fatalf("CreateSecureInvitation allowed with audit impersonation context: id=%q err=%v", id, err)
	}
	var invCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from organisation_invitations where organisation_id = $1 and email = $2`, org, inviteAddr).Scan(&invCount); err != nil {
		t.Fatal(err)
	}
	if invCount != 0 {
		t.Fatalf("found %d invitations created during impersonation, want 0", invCount)
	}

	// Revoking an existing invitation only takes access away and must still succeed while impersonating.
	existingInvID, err := svc.CreateSecureInvitation(ctx, plainActor, unique("preexisting-inv"), "consultant")
	if err != nil {
		t.Fatalf("seed invitation: %v", err)
	}
	if err := svc.RevokeSecureInvitation(impCtx, impActor, existingInvID); err != nil {
		t.Fatalf("RevokeSecureInvitation should still succeed while impersonating: %v", err)
	}

	// 2. Raising a member's role (or changing to a role with new permissions or surface) must be refused while impersonating.
	for _, targetRole := range []string{"organisation_owner", "engagement_manager", "reviewer", "client_user"} {
		if _, err := svc.UpdateOrganisationMemberRole(ctx, impActor, memberID, targetRole); err == nil {
			t.Fatalf("UpdateOrganisationMemberRole(consultant -> %s) allowed with actor.ImpersonatedBy", targetRole)
		} else if !strings.Contains(strings.ToLower(err.Error()), "stop impersonating") {
			t.Fatalf("UpdateOrganisationMemberRole(consultant -> %s) err = %v, want stop impersonating guidance", targetRole, err)
		}
		if _, err := svc.UpdateOrganisationMemberRole(impCtx, plainActor, memberID, targetRole); err == nil {
			t.Fatalf("UpdateOrganisationMemberRole(consultant -> %s) allowed with audit impersonation context", targetRole)
		}
	}
	var currentRole string
	if err := h.pool.QueryRow(ctx, `select role::text from organisation_members where organisation_id = $1 and user_id = $2`, org, memberID).Scan(&currentRole); err != nil {
		t.Fatal(err)
	}
	if currentRole != "consultant" {
		t.Fatalf("member role changed while impersonating: got %q, want consultant", currentRole)
	}

	// Lowering a role stays possible while impersonating (both staff and client reductions).
	if updated, err := svc.UpdateOrganisationMemberRole(impCtx, impActor, memberID, "read_only"); err != nil || updated != "read_only" {
		t.Fatalf("lowering consultant -> read_only while impersonating failed: updated=%q err=%v", updated, err)
	}
	if updated, err := svc.UpdateOrganisationMemberRole(impCtx, impActor, clientAdminID, "client_user"); err != nil || updated != "client_user" {
		t.Fatalf("lowering client_administrator -> client_user while impersonating failed: updated=%q err=%v", updated, err)
	}
	// Raising back from read_only -> consultant or client_user -> read_only must still be refused.
	if _, err := svc.UpdateOrganisationMemberRole(impCtx, impActor, memberID, "consultant"); err == nil {
		t.Fatal("raising read_only -> consultant allowed while impersonating")
	}
	if _, err := svc.UpdateOrganisationMemberRole(impCtx, impActor, clientAdminID, "read_only"); err == nil {
		t.Fatal("crossing client_user -> read_only allowed while impersonating")
	}

	// Ending sessions and removing a member only reduce access and must still succeed while impersonating.
	if err := svc.RevokeOrganisationUserSessions(impCtx, impActor, memberID); err != nil {
		t.Fatalf("RevokeOrganisationUserSessions should still succeed while impersonating: %v", err)
	}
	if err := svc.RemoveOrganisationMember(impCtx, impActor, memberID); err != nil {
		t.Fatalf("RemoveOrganisationMember should still succeed while impersonating: %v", err)
	}

	// Multi-organisation role change must end any impersonation sessions started by the affected user
	// while keeping their ordinary sessions for other organisations alive.
	org2 := h.createOrg("Impersonation AccountSecurity Org 2")
	multiAdminEmail := unique("multiorgadmin")
	multiAdminID := h.createUser(multiAdminEmail, pw, true, false)
	h.addMember(org, multiAdminID, "consultant")
	h.addMember(org2, multiAdminID, "organisation_owner")
	multiOwnTok := "multi-own-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	multiImpTok := "multi-imp-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := h.pool.Exec(ctx, `insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '4 hours')`, multiAdminID, multiOwnTok); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', now() + interval '1 hour', $3)`, ownerID, multiImpTok, multiAdminID); err != nil {
		t.Fatal(err)
	}
	if updated, err := svc.UpdateOrganisationMemberRole(ctx, plainActor, multiAdminID, "read_only"); err != nil || updated != "read_only" {
		t.Fatalf("multi-org UpdateOrganisationMemberRole: updated=%q err=%v", updated, err)
	}
	var multiImpCount, multiOwnCount int
	if err := h.pool.QueryRow(ctx, `select count(*) from sessions where token = $1`, multiImpTok).Scan(&multiImpCount); err != nil {
		t.Fatal(err)
	}
	if err := h.pool.QueryRow(ctx, `select count(*) from sessions where token = $1`, multiOwnTok).Scan(&multiOwnCount); err != nil {
		t.Fatal(err)
	}
	if multiImpCount != 0 {
		t.Fatalf("multi-org role change left %d started impersonation sessions alive, want 0", multiImpCount)
	}
	if multiOwnCount != 1 {
		t.Fatalf("multi-org role change deleted ordinary session for other orgs: count=%d, want 1", multiOwnCount)
	}
}
