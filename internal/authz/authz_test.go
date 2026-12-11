package authz

import (
	"slices"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/db"
)

// Ported from src/lib/permissions/matrix.test.ts.
func TestPermissionMatrix(t *testing.T) {
	if err := AssertPermissionMatrix(); err != nil {
		t.Fatal(err)
	}
	if len(Matrix) != len(Roles) {
		t.Fatal("matrix must cover every role")
	}
	for _, grants := range Matrix {
		for _, g := range grants {
			if !slices.Contains(Permissions, g) {
				t.Fatalf("undeclared permission %s", g)
			}
		}
	}
	if HasPermission(ClientUser, ReportPublish) || HasPermission(ClientUser, EvidenceViewRestricted) {
		t.Fatal("client users must not publish or view restricted evidence")
	}
	if CanGrantRole(OrganisationAdministrator, OrganisationOwner) || CanGrantRole(OrganisationAdministrator, PlatformAdministrator) || CanGrantRole(OrganisationOwner, PlatformAdministrator) {
		t.Fatal("grant escalation")
	}
	if !CanGrantRole(OrganisationOwner, OrganisationOwner) || !CanGrantRole(OrganisationAdministrator, Consultant) {
		t.Fatal("expected grants")
	}
	if got := EffectiveRoles(Consultant, "", "eng-1"); len(got) != 0 {
		t.Fatal("consultants must not inherit unassigned engagements")
	}
	if got := EffectiveRoles(Consultant, LeadConsultant, "eng-1"); !slices.Equal(got, []Role{LeadConsultant}) {
		t.Fatal(got)
	}
	if got := EffectiveRoles(OrganisationOwner, "", "eng-1"); !slices.Equal(got, []Role{OrganisationOwner}) {
		t.Fatal(got)
	}
	sa := slices.Clone(ServiceAccountPermissions)
	slices.Sort(sa)
	if !slices.Equal(sa, []Permission{EvidenceUpload, FindingCreate}) {
		t.Fatal(sa)
	}
	for _, p := range []Permission{FindingApprove, ReportPublish, ScopeManage, DataExport, EngagementCreate, EngagementEdit, TemplateManage, IntegrationConfigure, UserManage, OrganisationExport} {
		if ServiceAccountHasPermission(p) {
			t.Fatal(p)
		}
	}
}

// Ported from src/lib/auth/mfa-policy.test.ts (decision table subset).
func TestMFADecisions(t *testing.T) {
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	d := DecideMFAEnforcement(MFAInput{MFAMode: "admin_required", Role: "consultant", Now: now})
	if d.InScope || d.Blocked {
		t.Fatal("consultant out of admin scope")
	}
	d = DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "consultant", TwoFactorEnabled: true, Now: now})
	if !d.Satisfied || d.Blocked || !d.RecordEnforcedAt {
		t.Fatal("enrolled is satisfied and stamps clock")
	}
	for _, g := range []any{nil, 0.0, -1.0, "3"} {
		if !DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "consultant", GraceDays: g, Now: now}).Blocked {
			t.Fatalf("grace %v must block", g)
		}
	}
	started := now.Add(-48 * time.Hour)
	if DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "x", GraceDays: 3.0, MFAEnforcedAt: &started, Now: now}).Blocked {
		t.Fatal("within grace")
	}
	if !DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "x", GraceDays: 2.0, MFAEnforcedAt: &started, Now: now}).Blocked {
		t.Fatal("grace elapsed")
	}
	cases := []struct {
		path, method string
		want         MFAEffect
	}{
		{"/account/security", "GET", MFAAllow},
		{"/api/auth/two-factor/enable", "POST", MFAAllow},
		{"/api/v1/findings", "GET", MFADeny},
		{"/account/security", "POST", MFADeny},
		{"", "GET", MFADeny},
		{"/dashboard", "GET", MFARedirect},
		{"/account/security?x=1", "HEAD", MFAAllow},
	}
	for _, c := range cases {
		if got := MFAAccessDecision(true, c.path, c.method); got != c.want {
			t.Fatalf("%s %s => %s want %s", c.method, c.path, got, c.want)
		}
	}
	if MFAAccessDecision(false, "/api/v1/x", "POST") != MFAAllow {
		t.Fatal("unblocked allows")
	}
}

func TestVisibilityFragments(t *testing.T) {
	var a db.Args
	if EngagementVisibility(Actor{Role: "organisation_owner"}, "e.id", &a) != "" {
		t.Fatal("org-wide sees all")
	}
	if EngagementVisibility(Actor{ServiceAccountID: "x"}, "e.id", &a) != "" {
		t.Fatal("service accounts see all")
	}
	if EngagementVisibility(Actor{Role: "consultant"}, "e.id", &a) != "false" {
		t.Fatal("no user => false")
	}
	frag := EngagementVisibility(Actor{OrganisationID: "o", UserID: "u", Role: "consultant"}, "e.id", &a)
	if !strings.Contains(frag, "em.engagement_id = e.id") || len(a.Values()) != 2 {
		t.Fatal(frag)
	}
	if ClientVisibility(Actor{}, "c.id", &a) != "" {
		t.Fatal("unidentified actor is unrestricted (TS parity)")
	}
	if ClientVisibility(Actor{Role: "engagement_manager", UserID: "u"}, "c.id", &a) != "" {
		t.Fatal("client:manage lists all clients")
	}
}

func TestSessionRevokedForMembership(t *testing.T) {
	created := time.Now()
	if SessionRevokedForMembership(created, nil) {
		t.Fatal()
	}
	before := created.Add(-time.Second)
	if SessionRevokedForMembership(created, &before) {
		t.Fatal("revocation before session creation does not apply")
	}
	if !SessionRevokedForMembership(created, &created) {
		t.Fatal("revoked at creation applies")
	}
}
