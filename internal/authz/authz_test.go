package authz

import (
	"context"
	"math"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/apperr"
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
	for _, g := range []any{nil, 0.0, -1.0, "3", math.NaN(), math.Inf(1), 1e12, 36501.0} {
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
	if !strings.Contains(frag, "em.engagement_id = e.id") || !strings.Contains(frag, "ve.deleted_at is null") || !strings.Contains(frag, "vc.deleted_at is null") || len(a.Values()) != 2 {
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

func TestCanGrantRoleFailsClosedOnUnknownRoles(t *testing.T) {
	if CanGrantRole("", PlatformAdministrator) || CanGrantRole("", ReadOnly) {
		t.Fatal("empty actor must not grant any role")
	}
	if CanGrantRole("unknown_role", PlatformAdministrator) || CanGrantRole("unknown_role", Consultant) {
		t.Fatal("unknown actor must not grant any role")
	}
	if CanGrantRole(PlatformAdministrator, "") || CanGrantRole(PlatformAdministrator, "unknown_role") {
		t.Fatal("unknown target role must not be grantable")
	}
	if got := GrantableRoles(""); len(got) != 0 {
		t.Fatalf("empty actor should grant nothing, got %v", got)
	}
	if got := GrantableRoles(ReadOnly); !slices.Equal(got, []Role{ReadOnly}) {
		t.Fatalf("read_only grantable = %v", got)
	}
}

func TestEffectiveRolesMatrix(t *testing.T) {
	if got := EffectiveRoles("", Consultant, "eng-1"); got != nil {
		t.Fatalf("empty org role = %v", got)
	}
	if got := EffectiveRoles(ClientUser, LeadConsultant, "eng-1"); !slices.Equal(got, []Role{ClientUser}) {
		t.Fatalf("client role must not elevate via engagement role: %v", got)
	}
	if got := EffectiveRoles(ClientAdministrator, "", "eng-1"); !slices.Equal(got, []Role{ClientAdministrator}) {
		t.Fatalf("client admin = %v", got)
	}
	if got := EffectiveRoles(Consultant, "", ""); !slices.Equal(got, []Role{Consultant}) {
		t.Fatalf("org-level check = %v", got)
	}
	if got := EffectiveRoles(OrganisationAdministrator, LeadConsultant, "eng-1"); !slices.Equal(got, []Role{OrganisationAdministrator, LeadConsultant}) {
		t.Fatalf("org-wide + engagement role = %v", got)
	}
	if got := EffectiveRoles(OrganisationAdministrator, OrganisationAdministrator, "eng-1"); !slices.Equal(got, []Role{OrganisationAdministrator}) {
		t.Fatalf("deduped org-wide role = %v", got)
	}
}

func TestBearerTokenAndTokenHash(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v1/findings", nil)
	if BearerToken(req) != "" {
		t.Fatal("missing header must return empty")
	}
	req.Header.Set("Authorization", "Bearer dd_pat_0123456789abcdefghij")
	if got := BearerToken(req); got != "dd_pat_0123456789abcdefghij" {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{
		"Basic dXNlcjpwYXNz",
		"Bearer short",
		"Bearer has space in token 1234567890",
		"Bearer bad$char0123456789abcdef",
	} {
		req.Header.Set("Authorization", bad)
		if got := BearerToken(req); got != "" {
			t.Fatalf("%q should be rejected, got %q", bad, got)
		}
	}
	h1 := TokenHash("dd_pat_0123456789abcdefghij")
	h2 := TokenHash("dd_pat_0123456789abcdefghij")
	if len(h1) != 64 || h1 != h2 || h1 == TokenHash("dd_pat_other_0123456789abcdef") {
		t.Fatalf("unexpected token hash %q", h1)
	}
}

func TestAuthorisePrincipalServiceAccounts(t *testing.T) {
	c := &Checker{}
	svc := Actor{OrganisationID: "org-1", ServiceAccountID: "svc-1", APIKeyID: "key-1"}
	for _, allowed := range []Permission{FindingCreate, EvidenceUpload} {
		if err := c.AuthorisePrincipal(context.Background(), svc, allowed, "eng-1"); err != nil {
			t.Fatalf("expected service account allowed for %s, got %v", allowed, err)
		}
	}
	for _, denied := range ServiceAccountDeniedPermissions() {
		err := c.AuthorisePrincipal(context.Background(), svc, denied, "eng-1")
		e, ok := apperr.As(err)
		if !ok || e.Status != 403 || e.Code != "service_account_forbidden" {
			t.Fatalf("permission %s: got %v", denied, err)
		}
		if (denied == FindingApprove || denied == ReportPublish) && !strings.Contains(e.Message, "approve or publish") {
			t.Fatalf("expected approve/publish message for %s, got %q", denied, e.Message)
		}
	}
	// Non-service principal without UserID fails with 401.
	err := c.AuthorisePrincipal(context.Background(), Actor{OrganisationID: "org-1", APIKeyID: "key-2"}, FindingCreate, "eng-1")
	if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("expected 401 for missing user, got %v", err)
	}
}

func TestClientVisibilityAndVisibleToAuthor(t *testing.T) {
	var a db.Args
	if frag := ClientVisibility(Actor{OrganisationID: "o", UserID: "u", Role: "consultant"}, "c.id", &a); !strings.Contains(frag, "e.client_id = c.id") || len(a.Values()) != 2 {
		t.Fatalf("consultant client visibility: %q %v", frag, a.Values())
	}
	if frag := ClientVisibility(Actor{OrganisationID: "o", Role: "consultant"}, "c.id", &a); frag != "false" {
		t.Fatalf("userless consultant: %q", frag)
	}
	if frag := ClientVisibility(Actor{ServiceAccountID: "svc"}, "c.id", &a); frag != "" {
		t.Fatalf("service account client visibility: %q", frag)
	}

	var b db.Args
	if frag := VisibleToAuthor("n.visibility", "n.author_id", "", &b); frag != "n.visibility <> 'private'" {
		t.Fatalf("empty user: %q", frag)
	}
	if frag := VisibleToAuthor("n.visibility", "n.author_id", "user-1", &b); frag != "(n.visibility <> 'private' or n.author_id = $1)" || len(b.Values()) != 1 {
		t.Fatalf("author visibility: %q %v", frag, b.Values())
	}
}
