package authz

import (
	"context"
	"encoding/json"
	"math"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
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

func TestRoleGrantsNoNewAccess(t *testing.T) {
	allowed := [][2]Role{
		{OrganisationOwner, OrganisationOwner},
		{OrganisationOwner, OrganisationAdministrator},
		{OrganisationOwner, EngagementManager},
		{OrganisationOwner, Reviewer},
		{OrganisationOwner, ReadOnly},
		{OrganisationAdministrator, Consultant},
		{EngagementManager, LeadConsultant},
		{EngagementManager, Reviewer},
		{LeadConsultant, Consultant},
		{Consultant, ReadOnly},
		{Reviewer, ReadOnly},
		{ClientAdministrator, ClientUser},
	}
	for _, tc := range allowed {
		if !RoleGrantsNoNewAccess(tc[0], tc[1]) {
			t.Errorf("RoleGrantsNoNewAccess(%s, %s) = false, want true", tc[0], tc[1])
		}
	}
	refused := [][2]Role{
		{Consultant, OrganisationOwner},
		{Consultant, EngagementManager},
		{Consultant, LeadConsultant},
		{Consultant, Reviewer},     // grants FindingApprove / EvidenceViewRestricted / DataExport
		{LeadConsultant, Reviewer}, // grants DataExport
		{ReadOnly, Consultant},
		{ReadOnly, Reviewer},
		{ClientUser, ClientAdministrator},
		{ClientUser, ReadOnly},          // crosses client -> staff surface
		{ClientAdministrator, ReadOnly}, // crosses client -> staff surface
		{Consultant, ClientUser},        // crosses staff -> client surface
		{OrganisationOwner, ClientUser}, // crosses staff -> client surface
		{OrganisationOwner, "unknown"},  // unknown target fails closed
		{"unknown", ReadOnly},           // unknown source fails closed
	}
	for _, tc := range refused {
		if RoleGrantsNoNewAccess(tc[0], tc[1]) {
			t.Errorf("RoleGrantsNoNewAccess(%s, %s) = true, want false", tc[0], tc[1])
		}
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

func TestMFAPathCanonicalisationAndTraversal(t *testing.T) {
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	started := now.Add(-48 * time.Hour)
	for _, g := range []any{3, int64(3), float32(3), json.Number("3")} {
		if DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "consultant", GraceDays: g, MFAEnforcedAt: &started, Now: now}).Blocked {
			t.Fatalf("numeric grace %T(%v) within window must allow", g, g)
		}
	}
	for _, g := range []any{0, -1, int64(36501), json.Number("0"), json.Number("bad")} {
		if !DecideMFAEnforcement(MFAInput{MFAMode: "all_users_required", Role: "consultant", GraceDays: g, MFAEnforcedAt: &started, Now: now}).Blocked {
			t.Fatalf("invalid numeric grace %T(%v) must block", g, g)
		}
	}

	cases := []struct {
		path, method string
		want         MFAEffect
	}{
		{"/api/auth", "POST", MFAAllow},
		{"/api/auth/", "GET", MFAAllow},
		{"/account/security/", "GET", MFAAllow},
		{"/account/security/totp?step=2", "GET", MFAAllow},
		{"/api/auth/../v1/findings", "GET", MFADeny},
		{"/api/auth/../v1/findings", "POST", MFADeny},
		{"/api/auth/./../v1/findings", "GET", MFADeny},
		{"/api/auth/%2e%2e/v1/findings", "GET", MFADeny},
		{"/api/auth/%2E%2E/v1/findings", "POST", MFADeny},
		{"/api/auth/..%2fv1/findings", "GET", MFADeny},
		{"/api/auth\\..\\v1\\findings", "GET", MFADeny},
		{"/api/auth/\x00test", "GET", MFADeny},
		{"//api/auth/session", "GET", MFADeny},
		{"//api/v1/findings", "GET", MFADeny},
		{"/api", "GET", MFADeny},
		{"/api?foo=1", "GET", MFADeny},
		{"/api/auth-other", "GET", MFADeny},
		{"/account/security/../dashboard", "GET", MFARedirect},
		{"/account/security/sub/../../dashboard", "GET", MFARedirect},
		{"/account/security/../../api/v1/findings", "GET", MFADeny},
		{"/account/security/../api/v1/findings", "GET", MFARedirect}, // resolves to /account/api
		{"/account/security/%2e%2e/dashboard", "GET", MFADeny},
		{"api/v1/findings", "GET", MFADeny},
	}
	for _, c := range cases {
		if got := MFAAccessDecision(true, c.path, c.method); got != c.want {
			t.Fatalf("%s %q => %s, want %s", c.method, c.path, got, c.want)
		}
	}
}

func TestStrictBearerParsingAndLegacyBearerToken(t *testing.T) {
	if BearerToken(nil) != "" {
		t.Fatal("nil request must return empty")
	}
	if h, ok := authorizationHeader(nil); h != "" || !ok {
		t.Fatalf("nil request: header=%q ok=%v", h, ok)
	}

	// Duplicate Authorization headers are ambiguous: the strict reader used by
	// AuthenticateAPIKey refuses them (including an empty first value).
	dup := httptest.NewRequest("GET", "/api/v1/findings", nil)
	dup.Header.Add("Authorization", "Bearer dd_pat_0123456789abcdefghij")
	dup.Header.Add("Authorization", "Bearer dd_pat_other_0123456789abcdef")
	if _, ok := authorizationHeader(dup); ok {
		t.Fatal("duplicate Authorization headers must be refused by the strict reader")
	}
	emptyFirst := httptest.NewRequest("GET", "/api/v1/findings", nil)
	emptyFirst.Header.Add("Authorization", "")
	emptyFirst.Header.Add("Authorization", "Bearer dd_pat_0123456789abcdefghij")
	if _, ok := authorizationHeader(emptyFirst); ok {
		t.Fatal("empty + Bearer Authorization headers must be refused by the strict reader")
	}
	single := httptest.NewRequest("GET", "/api/v1/findings", nil)
	single.Header.Set("Authorization", "Bearer dd_pat_0123456789abcdefghij")
	if h, ok := authorizationHeader(single); !ok || h != "Bearer dd_pat_0123456789abcdefghij" {
		t.Fatalf("single header: header=%q ok=%v", h, ok)
	}

	// Strict parser: 256-character tokens are accepted, 257 are refused.
	maxTok := strings.Repeat("a", 256)
	if got := parseBearerToken("Bearer " + maxTok); got != maxTok {
		t.Fatalf("256-char token should be accepted, got len=%d", len(got))
	}
	if got := parseBearerToken("Bearer " + maxTok + "b"); got != "" {
		t.Fatalf("257-char token must be refused, got len=%d", len(got))
	}
	if got := parseBearerToken("Bearer short"); got != "" {
		t.Fatalf("short token must be refused, got %q", got)
	}

	// BearerToken keeps its legacy contract so no caller gains a new "" (and a
	// possible session fallback): first header wins and there is no upper bound.
	if got := BearerToken(dup); got != "dd_pat_0123456789abcdefghij" {
		t.Fatalf("legacy BearerToken with duplicates = %q, want first header token", got)
	}
	if got := BearerToken(emptyFirst); got != "" {
		t.Fatalf("legacy BearerToken with empty first header = %q, want empty", got)
	}
	long := httptest.NewRequest("GET", "/api/v1/findings", nil)
	long.Header.Set("Authorization", "Bearer "+maxTok+"b")
	if got := BearerToken(long); got != maxTok+"b" {
		t.Fatalf("legacy BearerToken must keep accepting long tokens, got len=%d", len(got))
	}
}

func TestValidAPIKeyPrincipal(t *testing.T) {
	user, svc := "user-1", "svc-1"
	disabled := time.Now()
	cases := []struct {
		name                string
		kind                string
		userID, saID, saRec *string
		saDisabledAt        *time.Time
		want                bool
	}{
		{"personal key", "personal", &user, nil, nil, nil, true},
		{"service key", "service", nil, &svc, &svc, nil, true},
		{"hybrid personal", "personal", &user, &svc, &svc, nil, false},
		{"hybrid service", "service", &user, &svc, &svc, nil, false},
		{"personal without user", "personal", nil, nil, nil, nil, false},
		{"personal with service only", "personal", nil, &svc, &svc, nil, false},
		{"service with user only", "service", &user, nil, nil, nil, false},
		{"service account missing in organisation", "service", nil, &svc, nil, nil, false},
		{"service account disabled", "service", nil, &svc, &svc, &disabled, false},
		{"unknown kind with user", "legacy", &user, nil, nil, nil, false},
		{"empty kind with user", "", &user, nil, nil, nil, false},
	}
	for _, c := range cases {
		if got := validAPIKeyPrincipal(c.kind, c.userID, c.saID, c.saRec, c.saDisabledAt); got != c.want {
			t.Fatalf("%s: validAPIKeyPrincipal = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVisibilityAndPrincipalIsolation(t *testing.T) {
	for _, role := range []string{string(ClientUser), string(ClientAdministrator)} {
		var a db.Args
		actor := Actor{OrganisationID: "o", UserID: "u", Role: role}
		if frag := EngagementVisibility(actor, "e.id", &a); frag != "false" {
			t.Fatalf("EngagementVisibility(%s) = %q, want false", role, frag)
		}
		if frag := ClientVisibility(actor, "c.id", &a); frag != "false" {
			t.Fatalf("ClientVisibility(%s) = %q, want false", role, frag)
		}
		hybrid := Actor{OrganisationID: "o", UserID: "u", Role: role, ServiceAccountID: "svc-1"}
		if CanSeeAllEngagements(hybrid) || CanListAllClients(hybrid) {
			t.Fatalf("hybrid client+service actor (%s) must never see all engagements or clients", role)
		}
		if frag := EngagementVisibility(hybrid, "e.id", &a); frag != "false" {
			t.Fatalf("hybrid EngagementVisibility(%s) = %q, want false", role, frag)
		}
		if frag := ClientVisibility(hybrid, "c.id", &a); frag != "false" {
			t.Fatalf("hybrid ClientVisibility(%s) = %q, want false", role, frag)
		}
		c := &Checker{}
		err := c.AuthorisePrincipal(context.Background(), hybrid, FindingCreate, "eng-1")
		if e, ok := apperr.As(err); !ok || e.Status != 403 || e.Code != "client_portal_required" {
			t.Fatalf("AuthorisePrincipal(hybrid %s) = %v, want 403 client_portal_required", role, err)
		}
	}

	// Missing organisation ID fails closed instead of binding empty string to uuid column.
	var a db.Args
	if frag := EngagementVisibility(Actor{UserID: "u", Role: "consultant"}, "e.id", &a); frag != "false" {
		t.Fatalf("missing org EngagementVisibility = %q, want false", frag)
	}
	if frag := ClientVisibility(Actor{UserID: "u", Role: "consultant"}, "c.id", &a); frag != "false" {
		t.Fatalf("missing org ClientVisibility = %q, want false", frag)
	}
	// Consultant ClientVisibility excludes soft-deleted clients.
	frag := ClientVisibility(Actor{OrganisationID: "o", UserID: "u", Role: "consultant"}, "c.id", &a)
	if !strings.Contains(frag, "vc.deleted_at is null") {
		t.Fatalf("ClientVisibility must filter soft-deleted clients: %q", frag)
	}
}

func TestMFAPasskeyAndTrustedIdPMFA(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

	// Passkey satisfies MFA requirement without TOTP.
	d := DecideMFAEnforcement(MFAInput{
		MFAMode: "all_users_required", Role: "consultant", HasPasskey: true, GraceDays: 0, Now: now,
	})
	if !d.InScope || !d.Satisfied || d.Blocked {
		t.Fatalf("passkey must satisfy MFA policy: %+v", d)
	}

	// Trusted IdP MFA satisfies MFA requirement without TOTP or passkey.
	d = DecideMFAEnforcement(MFAInput{
		MFAMode: "all_users_required", Role: "consultant", TrustedIdPMFA: true, GraceDays: 0, Now: now,
	})
	if !d.InScope || !d.Satisfied || d.Blocked {
		t.Fatalf("trusted IdP MFA must satisfy MFA policy: %+v", d)
	}

	orgA := "11111111-1111-4111-8111-111111111111"
	orgB := "22222222-2222-4222-8222-222222222222"
	samlPolicy := map[string]any{
		"mfaMode": "all_users_required",
		"sso": map[string]any{
			"protocol":       "saml",
			"issuer":         "https://idp.org-a.example/saml",
			"idpEnforcesMfa": true,
		},
	}
	if !IsTrustedIdPMFASession(orgA, samlPolicy, session.AuthProvenance{
		Method: "saml", ProviderID: "saml:" + orgA, Issuer: "https://idp.org-a.example/saml",
	}) {
		t.Fatal("matching SAML session must satisfy trusted IdP MFA")
	}
	// Cross-tenant bleed: Org A SAML session must NOT satisfy Org B.
	if IsTrustedIdPMFASession(orgB, samlPolicy, session.AuthProvenance{
		Method: "saml", ProviderID: "saml:" + orgA, Issuer: "https://idp.org-a.example/saml",
	}) {
		t.Fatal("Org A SAML session must not satisfy Org B")
	}
	// Wrong issuer must be refused.
	if IsTrustedIdPMFASession(orgA, samlPolicy, session.AuthProvenance{
		Method: "saml", ProviderID: "saml:" + orgA, Issuer: "https://other-idp.example/saml",
	}) {
		t.Fatal("mismatched SAML issuer must be refused")
	}
	// Password sign-in must NEVER satisfy trusted IdP MFA.
	if IsTrustedIdPMFASession(orgA, samlPolicy, session.AuthProvenance{Method: "password"}) {
		t.Fatal("password session must never satisfy trusted IdP MFA")
	}
	// Impersonation must NEVER satisfy trusted IdP MFA even with matching fields.
	if IsTrustedIdPMFASession(orgA, samlPolicy, session.AuthProvenance{
		Method: "impersonation", ProviderID: "saml:" + orgA, Issuer: "https://idp.org-a.example/saml",
	}) {
		t.Fatal("impersonation must never satisfy trusted IdP MFA")
	}
	// Turning off idpEnforcesMfa immediately revokes trust.
	samlPolicyOff := map[string]any{
		"sso": map[string]any{
			"protocol":       "saml",
			"issuer":         "https://idp.org-a.example/saml",
			"idpEnforcesMfa": false,
		},
	}
	if IsTrustedIdPMFASession(orgA, samlPolicyOff, session.AuthProvenance{
		Method: "saml", ProviderID: "saml:" + orgA, Issuer: "https://idp.org-a.example/saml",
	}) {
		t.Fatal("disabled idpEnforcesMfa must refuse trust")
	}

	// OIDC issuer normalisation (trailing slash + host case) + optional clientId match.
	oidcPolicy := map[string]any{
		"sso": map[string]any{
			"protocol":          "oidc",
			"issuer":            "https://Login.MicrosoftOnline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0/",
			"clientId":          "client-abc",
			"idpEnforcesMfa":    true,
			OIDCMFAConfirmedKey: true,
		},
	}
	if !IsTrustedIdPMFASession(orgA, oidcPolicy, session.AuthProvenance{
		Method: "oidc", ProviderID: "microsoft-entra-id",
		Issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", ClientID: "client-abc", Tenant: "72f988bf-86f1-41af-91ab-2d7cd011db47",
	}) {
		t.Fatal("normalised OIDC issuer + matching clientId must satisfy trusted IdP MFA")
	}
	if IsTrustedIdPMFASession(orgA, oidcPolicy, session.AuthProvenance{
		Method: "oidc", ProviderID: "microsoft-entra-id",
		Issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", ClientID: "other-client", Tenant: "72f988bf-86f1-41af-91ab-2d7cd011db47",
	}) {
		t.Fatal("mismatched OIDC clientId must be refused")
	}

	// Fail closed when SAML issuer or OIDC clientId is blank/whitespace in policy.
	for _, blank := range []string{"", "   ", "\t\n"} {
		samlBlankIssuer := map[string]any{
			"sso": map[string]any{
				"protocol":       "saml",
				"issuer":         blank,
				"idpEnforcesMfa": true,
			},
		}
		if IsTrustedIdPMFASession(orgA, samlBlankIssuer, session.AuthProvenance{
			Method: "saml", ProviderID: "saml:" + orgA, Issuer: "https://idp.org-a.example/saml",
		}) {
			t.Fatalf("SAML policy with blank issuer %q must fail closed", blank)
		}
		if IsTrustedIdPMFASession(orgA, samlBlankIssuer, session.AuthProvenance{
			Method: "saml", ProviderID: "saml:" + orgA, Issuer: blank,
		}) {
			t.Fatalf("SAML policy and provenance with blank issuer %q must fail closed", blank)
		}

		oidcBlankClientID := map[string]any{
			"sso": map[string]any{
				"protocol":          "oidc",
				"issuer":            "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
				"clientId":          blank,
				"idpEnforcesMfa":    true,
				OIDCMFAConfirmedKey: true,
			},
		}
		if IsTrustedIdPMFASession(orgA, oidcBlankClientID, session.AuthProvenance{
			Method: "oidc", ProviderID: "microsoft-entra-id",
			Issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", ClientID: "client-abc",
		}) {
			t.Fatalf("OIDC policy with blank clientId %q must fail closed", blank)
		}
		if IsTrustedIdPMFASession(orgA, oidcBlankClientID, session.AuthProvenance{
			Method: "oidc", ProviderID: "microsoft-entra-id",
			Issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", ClientID: blank,
		}) {
			t.Fatalf("OIDC policy and provenance with blank clientId %q must fail closed", blank)
		}
	}
	if IsTrustedIdPMFASession(orgA, oidcPolicy, session.AuthProvenance{
		Method: "oidc", ProviderID: "microsoft-entra-id",
		Issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", ClientID: "",
	}) {
		t.Fatal("OIDC session missing clientId must fail closed")
	}
}
