package authfederation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// --- src/lib/auth/providers.test.ts -----------------------------------------

func TestProvidersEnableOnlyCompleteConfiguration(t *testing.T) {
	c, err := AuthProviderConfiguration(envOf(map[string]string{
		"GOOGLE_CLIENT_ID": "google-id", "GOOGLE_CLIENT_SECRET": "google-secret",
		"GITHUB_CLIENT_ID": "incomplete",
		"ENTRA_CLIENT_ID":  "entra-id", "ENTRA_CLIENT_SECRET": "entra-secret", "ENTRA_TENANT_ID": "11111111-2222-3333-4444-555555555555",
		"OIDC_CLIENT_ID": "oidc-id", "OIDC_CLIENT_SECRET": "oidc-secret",
		"OIDC_DISCOVERY_URL": "https://id.example/.well-known/openid-configuration",
		"OIDC_PROVIDER_ID":   "corporate-sso", "OIDC_PROVIDER_LABEL": "Corporate SSO",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Social) != 1 || c.Social[0].ID != "google" {
		t.Fatalf("social = %+v", c.Social)
	}
	if len(c.OAuth) != 2 || c.OAuth[0].ID != "microsoft-entra-id" || c.OAuth[1].ID != "corporate-sso" {
		t.Fatalf("oauth = %+v", c.OAuth)
	}
	want := []PublicAuthProvider{{"google", "Google", "social"}, {"microsoft-entra-id", "Microsoft Entra ID", "oauth2"}, {"corporate-sso", "Corporate SSO", "oauth2"}}
	if !reflect.DeepEqual(c.Public, want) {
		t.Fatalf("public = %+v", c.Public)
	}
	o := c.OAuth[1]
	if o.DiscoveryURL != "https://id.example/.well-known/openid-configuration" || !o.RequireIDTokenVerification || !o.PKCE || !reflect.DeepEqual(o.Scopes, []string{"openid", "profile", "email"}) {
		t.Fatalf("oidc = %+v", o)
	}
	b, _ := json.Marshal(c.Public)
	if strings.Contains(string(b), "secret") {
		t.Fatal("public providers leak secrets")
	}
	if string(b) != `[{"id":"google","label":"Google","protocol":"social"},{"id":"microsoft-entra-id","label":"Microsoft Entra ID","protocol":"oauth2"},{"id":"corporate-sso","label":"Corporate SSO","protocol":"oauth2"}]` {
		t.Fatalf("json = %s", b)
	}
}

func TestProvidersRejectUnsafeCustomID(t *testing.T) {
	_, err := AuthProviderConfiguration(envOf(map[string]string{
		"OIDC_CLIENT_ID": "id", "OIDC_CLIENT_SECRET": "secret",
		"OIDC_DISCOVERY_URL": "https://id.example/.well-known/openid-configuration", "OIDC_PROVIDER_ID": "../../callback",
	}))
	if err == nil || !strings.Contains(err.Error(), "URL-safe") {
		t.Fatalf("err = %v", err)
	}
}

// --- src/server/services/domain-verification.test.ts -------------------------

func TestNormaliseScimDomain(t *testing.T) {
	for in, want := range map[string]string{"  Corp.Example.COM. ": "corp.example.com", "xn--bcher-kva.example": "xn--bcher-kva.example"} {
		got, err := NormaliseScimDomain(in)
		if err != nil || got != want {
			t.Fatalf("%q -> %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "localhost", "com", "-bad.com", "bad-.com", "exa mple.com", "user@example.com", "example.c0m", "bücher.de", strings.Repeat("a", 64) + ".com"} {
		if _, err := NormaliseScimDomain(in); err == nil || !strings.Contains(err.Error(), "valid domain") {
			t.Fatalf("%q: %v", in, err)
		}
	}
	for _, in := range []string{"com.au", "co.uk", "gov.au"} {
		if _, err := NormaliseScimDomain(in); err == nil || !strings.Contains(err.Error(), "public suffix") {
			t.Fatalf("%q: %v", in, err)
		}
	}
	for _, in := range []string{"gmail.com", "Outlook.com", "hotmail.com", "proton.me", "mail.yahoo.com"} {
		if _, err := NormaliseScimDomain(in); err == nil || !strings.Contains(err.Error(), "shared email provider") {
			t.Fatalf("%q: %v", in, err)
		}
	}
}

func TestDomainHelpers(t *testing.T) {
	if ScimDomainTxtName("example.com") != "_dingodocs-verification.example.com" || ScimDomainTxtValue("abc") != "dingodocs-domain-verification=abc" {
		t.Fatal("txt helpers")
	}
	if EmailDomain("A.Person@Example.COM") != "example.com" || EmailDomain("no-at-sign") != "" || EmailDomain("trailing@") != "" {
		t.Fatal("emailDomain")
	}
	v := "2026-01-01"
	policy := SecurityPolicy{ScimDomains: []ScimDomain{{Domain: "example.com", Token: "t", VerifiedAt: &v}, {Domain: "pending.com", Token: "t"}}}
	if !IsVerifiedScimDomain(policy, "example.com") || IsVerifiedScimDomain(policy, "sub.example.com") || IsVerifiedScimDomain(policy, "pending.com") ||
		IsVerifiedScimDomain(SecurityPolicy{}, "example.com") || IsVerifiedScimDomain(policy, "") {
		t.Fatal("isVerifiedScimDomain")
	}
}

func TestTxtRecordMatches(t *testing.T) {
	var queried []string
	ok := TxtRecordMatches(context.Background(), "example.com", "tok", func(_ context.Context, name string) ([][]string, error) {
		queried = append(queried, name)
		return [][]string{{"v=spf1 -all"}, {"dingodocs-domain-", "verification=tok"}}, nil
	})
	if !ok || !reflect.DeepEqual(queried, []string{"_dingodocs-verification.example.com"}) {
		t.Fatal("chunked match")
	}
	if TxtRecordMatches(context.Background(), "example.com", "tok", func(context.Context, string) ([][]string, error) {
		return [][]string{{"dingodocs-domain-verification=other"}}, nil
	}) {
		t.Fatal("mismatch accepted")
	}
	if TxtRecordMatches(context.Background(), "example.com", "tok", func(context.Context, string) ([][]string, error) {
		return nil, errors.New("queryTxt ENOTFOUND")
	}) {
		t.Fatal("dns error accepted")
	}
}

// --- src/server/services/saml-sso.test.ts -----------------------------------

func TestRoleForGroups(t *testing.T) {
	mapping := map[string]string{"Engineers": "consultant", "Leads": "lead_consultant", "Owners": "organisation_owner", "Platform": "platform_administrator", "Typo": "superuser"}
	if RoleForGroups(mapping, nil) != authz.ReadOnly || RoleForGroups(nil, []string{"Engineers"}) != authz.ReadOnly || RoleForGroups(mapping, []string{"Unmapped"}) != authz.ReadOnly {
		t.Fatal("defaults to read_only")
	}
	if RoleForGroups(mapping, []string{"Engineers", "Leads"}) != authz.LeadConsultant {
		t.Fatal("most privileged")
	}
	if RoleForGroups(mapping, []string{"Owners", "Platform", "Typo"}) != authz.ReadOnly || RoleForGroups(mapping, []string{"Owners", "Engineers"}) != authz.Consultant {
		t.Fatal("never owner/platform/unknown")
	}
	if SAMLProviderID("org-1") != "saml:org-1" {
		t.Fatal("provider id")
	}
}

// --- parseScimGroupRoles (scim.integration.test.ts, pure part) --------------

func TestParseScimGroupRoles(t *testing.T) {
	got, err := ParseScimGroupRoles(`{"Leads":"consultant"}`, authz.OrganisationAdministrator)
	if err != nil || !reflect.DeepEqual(got, map[string]string{"Leads": "consultant"}) {
		t.Fatal(got, err)
	}
	shape := "SCIM group roles must be a JSON object mapping group names to roles"
	for _, raw := range []string{"{nope", `["a"]`, `{"Leads":1}`} {
		if _, err := ParseScimGroupRoles(raw, authz.OrganisationOwner); err == nil || err.Error() != shape {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	for _, c := range []struct {
		raw   string
		actor authz.Role
	}{{`{"Leads":"wizard"}`, authz.OrganisationOwner}, {`{"Owners":"organisation_owner"}`, authz.OrganisationAdministrator}, {`{"Owners":"organisation_owner"}`, authz.OrganisationOwner}} {
		if _, err := ParseScimGroupRoles(c.raw, c.actor); err == nil || !strings.Contains(err.Error(), "cannot be mapped") {
			t.Fatalf("%s: %v", c.raw, err)
		}
	}
}

func TestParseScimBooleanAndGroupIDs(t *testing.T) {
	for v, want := range map[any]*bool{true: ptrBool(true), " False ": ptrBool(false), "TRUE": ptrBool(true), "yes": nil, float64(1): nil} {
		got := ParseScimBoolean(v)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Fatalf("%v -> %v", v, got)
		}
	}
	if groupID("Leads") != base64.RawURLEncoding.EncodeToString([]byte("Leads")) || decodeGroupDisplayName(groupID("Ünïcode Group")) != "Ünïcode Group" {
		t.Fatal("group ids")
	}
}

func ptrBool(b bool) *bool { return &b }

// --- Better Auth crypto / identifier parity (fixtures from the real JS) ----

type fixtures struct {
	Secret           string   `json:"secret"`
	Encrypted        string   `json:"encrypted"`
	Plaintext        string   `json:"plaintext"`
	PurposeKey       string   `json:"purposeKey"`
	PurposeEncrypted string   `json:"purposeEncrypted"`
	AccountKeys      []string `json:"accountKeys"`
	HashedIdentifier string   `json:"hashedIdentifier"`
	RelaySig         string   `json:"relaySig"`
}

func loadFixtures(t *testing.T) fixtures {
	b, err := os.ReadFile("testdata/fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixtures
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestBetterAuthCryptoFixtures(t *testing.T) {
	f := loadFixtures(t)
	got, err := SymmetricDecrypt(f.Secret, f.Encrypted)
	if err != nil || got != f.Plaintext {
		t.Fatalf("decrypt JS ciphertext: %q %v", got, err)
	}
	if DerivePurposeKey(f.Secret, "oauth-link-session-token") != f.PurposeKey {
		t.Fatal("purpose key differs from better-auth")
	}
	if got, err := SymmetricDecrypt(f.PurposeKey, f.PurposeEncrypted); err != nil || got != "session-token" {
		t.Fatalf("purpose decrypt: %q %v", got, err)
	}
	enc, err := SymmetricEncrypt(f.Secret, "round trip")
	if err != nil {
		t.Fatal(err)
	}
	if back, _ := SymmetricDecrypt(f.Secret, enc); back != "round trip" {
		t.Fatal("round trip")
	}
	if HashedIdentifier("auth-state:abc") != f.HashedIdentifier {
		t.Fatal("hashed identifier differs")
	}
	if relaySignature(f.Secret, "org-1:L2ZpbmRpbmdz.abc") != f.RelaySig {
		t.Fatal("relay signature differs")
	}
	var keys []string
	b, _ := json.Marshal(listedAccount{})
	for _, k := range regexp.MustCompile(`"([a-zA-Z]+)":`).FindAllStringSubmatch(string(b), -1) {
		keys = append(keys, k[1])
	}
	if !reflect.DeepEqual(keys, f.AccountKeys) {
		t.Fatalf("list-accounts keys %v, better-auth %v", keys, f.AccountKeys)
	}
	if dec, _ := decryptToken(f.Secret, "plain-legacy-token"); dec != "plain-legacy-token" {
		t.Fatal("legacy plaintext tokens pass through")
	}
}

// --- src/lib/auth/saml-config.test.ts ---------------------------------------

var testSSO = SSOPolicy{Protocol: "saml", Issuer: "https://idp.example/metadata", ClientID: "saml", EntryPoint: "https://idp.example/sso", Certificate: "MIIB"}

const testSecret = "test-secret-test-secret-test-secret-123"

func TestSAMLPolicy(t *testing.T) {
	sso := testSSO
	if SAMLPolicy(SecurityPolicy{SSO: &sso}) != &sso {
		t.Fatal("complete policy")
	}
	oidc := testSSO
	oidc.Protocol = "oidc"
	blank := testSSO
	blank.Certificate = " "
	if SAMLPolicy(SecurityPolicy{SSO: &oidc}) != nil || SAMLPolicy(SecurityPolicy{SSO: &blank}) != nil || SAMLPolicy(SecurityPolicy{}) != nil {
		t.Fatal("incomplete policies")
	}
}

func TestSPURLs(t *testing.T) {
	got := SAMLServiceProviderURLs("https://app.example/api/auth/", "acme-1")
	want := SPURLs{
		EntityID: "https://app.example/api/auth/sso/saml/acme-1/metadata", MetadataURL: "https://app.example/api/auth/sso/saml/acme-1/metadata",
		ACSURL: "https://app.example/api/auth/sso/saml/acme-1/acs", LoginURL: "https://app.example/api/auth/sso/saml/acme-1/login",
	}
	if got != want {
		t.Fatal(got)
	}
	if DeploymentAuthBaseURL("https://app.example") != "https://app.example/api/auth" || DeploymentAuthBaseURL("https://app.example/custom/") != "https://app.example/custom" {
		t.Fatal("deploymentAuthBaseURL")
	}
}

// "validates strictly" / "relaxes InResponseTo": the Go client takes the
// same options; these are asserted through behaviour in saml_test.go.
func TestSAMLClientOptions(t *testing.T) {
	o := &SAMLClientOptions{}
	if !o.mustValidateInResponseTo(false) || !o.mustValidateInResponseTo(true) {
		t.Fatal("always validates InResponseTo by default")
	}
	o.AllowIdpInitiated = true
	if o.mustValidateInResponseTo(false) || !o.mustValidateInResponseTo(true) {
		t.Fatal("ifPresent only with allowIdpInitiated")
	}
	if SAMLClockSkew != 60*time.Second || SAMLMaxAssertionAge != 5*time.Minute || requestIDExpiration != 10*time.Minute {
		t.Fatal("timing constants")
	}
}

func TestIdpCertificates(t *testing.T) {
	one, two := newTestIdp(t).Certificate, newTestIdp(t).Certificate
	if len(IdpCertificates(one+"\n"+two)) != 2 {
		t.Fatal("rotation blocks")
	}
	bare := regexp.MustCompile(`\s+`).ReplaceAllString(regexp.MustCompile(`-----[A-Z ]+-----`).ReplaceAllString(one, ""), "")
	got := IdpCertificates(bare)[0]
	if !strings.HasPrefix(got, "-----BEGIN CERTIFICATE-----\n") {
		t.Fatal(got)
	}
	if _, err := parseCerts(IdpCertificates(bare)); err != nil {
		t.Fatal(err)
	}
}

func TestRelayState(t *testing.T) {
	org := "11111111-1111-4111-8111-111111111111"
	now := time.Now()
	rs := SignRelayState(testSecret, org, "/findings?x=1", now)
	if VerifyRelayState(testSecret, org, rs, now) != "/findings?x=1" {
		t.Fatal("round trip")
	}
	if VerifyRelayState(testSecret, org, SignRelayState(testSecret, org, "//evil.example", now), now) != "/dashboard" {
		t.Fatal("external url")
	}
	rs = SignRelayState(testSecret, org, "/findings", now)
	if VerifyRelayState(testSecret, "22222222-2222-4222-8222-222222222222", rs, now) != "/dashboard" {
		t.Fatal("other org")
	}
	parts := strings.Split(rs, ".")
	forged := base64.RawURLEncoding.EncodeToString([]byte("/admin")) + "." + parts[1] + "." + parts[2]
	if VerifyRelayState(testSecret, org, forged, now) != "/dashboard" {
		t.Fatal("tampering")
	}
	if VerifyRelayState(testSecret, org, rs, now.Add(time.Hour)) != "/dashboard" {
		t.Fatal("expiry")
	}
	if VerifyRelayState(testSecret, org, org, now) != "/dashboard" {
		t.Fatal("junk")
	}
}

func profileOf(nameID string, attrs map[string]any, fields map[string]any) *SAMLProfile {
	if attrs == nil {
		attrs = map[string]any{}
	}
	if fields == nil {
		fields = map[string]any{}
	}
	return &SAMLProfile{Issuer: testSSO.Issuer, NameIDFormat: "x", NameID: nameID, Attributes: attrs, Fields: fields}
}

func TestSAMLIdentity(t *testing.T) {
	sso := testSSO
	sso.EmailAttribute = "mail"
	if IdentityFromProfile(profileOf("subject-1", map[string]any{"mail": "Person@Example.COM"}, nil), &sso).Email != "person@example.com" {
		t.Fatal("configured attribute")
	}
	base := testSSO
	if IdentityFromProfile(profileOf("subject-1", nil, map[string]any{"email": "a@example.com"}), &base).Email != "a@example.com" {
		t.Fatal("profile.email")
	}
	if IdentityFromProfile(profileOf("B@Example.com", nil, nil), &base).Email != "b@example.com" {
		t.Fatal("email-shaped NameID")
	}
	if IdentityFromProfile(profileOf("opaque-id", nil, nil), &base).Email != "" {
		t.Fatal("opaque NameID")
	}
	withGroups := profileOf("subject-1", map[string]any{"groups": []any{"Eng", "Ops"}, "role": "Admin"}, nil)
	if len(IdentityFromProfile(withGroups, &base).Groups) != 0 {
		t.Fatal("groups without attribute")
	}
	g := testSSO
	g.GroupsAttribute = "groups"
	if !reflect.DeepEqual(IdentityFromProfile(withGroups, &g).Groups, []string{"Eng", "Ops"}) {
		t.Fatal("groups")
	}
}

const acsURL = "https://app.example/api/auth/sso/saml/acme-1/acs"

var checkNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func at(offset time.Duration) string { return checkNow.Add(offset).Format("2006-01-02T15:04:05.000Z") }

func bearer(attrs string) string {
	return `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData ` + attrs + `/></saml:SubjectConfirmation>`
}

func assertionXML(issued time.Duration, confirmations, conditions *string) string {
	c := bearer(`NotOnOrAfter="` + at(5*time.Minute) + `" Recipient="` + acsURL + `"`)
	if confirmations != nil {
		c = *confirmations
	}
	cond := ""
	if conditions != nil {
		cond = *conditions
	}
	return `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" IssueInstant="` + at(issued) + `">` +
		`<saml:Issuer>https://idp.example/metadata</saml:Issuer><saml:Subject><saml:NameID>subject-1</saml:NameID>` + c + `</saml:Subject>` + cond + `</saml:Assertion>`
}

func sp(s string) *string { return &s }

func TestCheckSignedAssertion(t *testing.T) {
	check := func(xml, irt string) SignedAssertionCheck { return CheckSignedAssertion(xml, acsURL, irt, checkNow) }
	got := check(assertionXML(0, nil, sp(`<saml:Conditions NotOnOrAfter="`+at(10*time.Minute)+`"/>`)), "")
	if !got.OK || got.ID != "_a1" || !got.ReplayUntil.Equal(checkNow.Add(11*time.Minute)) {
		t.Fatalf("fresh: %+v", got)
	}
	// "rejects the reviewer's case"
	got = check(assertionXML(-2*time.Hour, sp(bearer(`NotOnOrAfter="`+at(-time.Hour)+`" Recipient="`+acsURL+`"`)),
		sp(`<saml:Conditions><saml:AudienceRestriction><saml:Audience>x</saml:Audience></saml:AudienceRestriction></saml:Conditions>`)), "")
	if got.OK || got.Reason != "assertion_too_old" {
		t.Fatalf("reviewer: %+v", got)
	}
	cases := []struct {
		name          string
		issued        time.Duration
		confirmations *string
		conditions    *string
		reason        string
	}{
		{"expired bearer", 0, sp(bearer(`NotOnOrAfter="` + at(-61*time.Second) + `" Recipient="` + acsURL + `"`)), nil, "bearer_expired"},
		{"bearer without expiry", 0, sp(bearer(`Recipient="` + acsURL + `"`)), nil, "bearer_without_expiry"},
		{"non-bearer", 0, sp(`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData NotOnOrAfter="` + at(time.Minute) + `" Recipient="` + acsURL + `"/></saml:SubjectConfirmation>`), nil, "missing_bearer_confirmation"},
		{"wrong recipient", 0, sp(bearer(`NotOnOrAfter="` + at(time.Minute) + `" Recipient="https://evil.example/acs"`)), nil, "recipient_mismatch"},
		{"expired conditions", 0, nil, sp(`<saml:Conditions NotOnOrAfter="` + at(-61*time.Second) + `"/>`), "conditions_expired"},
		{"not-yet-valid conditions", 0, nil, sp(`<saml:Conditions NotBefore="` + at(2*time.Minute) + `"/>`), "conditions_not_yet_valid"},
		{"old IssueInstant", -6*time.Minute - time.Millisecond, nil, nil, "assertion_too_old"},
		{"future IssueInstant", 2 * time.Minute, nil, nil, "issue_instant_in_future"},
	}
	for _, c := range cases {
		if got := check(assertionXML(c.issued, c.confirmations, c.conditions), ""); got.OK || got.Reason != c.reason {
			t.Fatalf("%s: %+v", c.name, got)
		}
	}
	if !check(assertionXML(0, sp(bearer(`NotOnOrAfter="`+at(-30*time.Second)+`" Recipient="`+acsURL+`"`)), nil), "").OK {
		t.Fatal("60s skew")
	}
	answering := sp(bearer(`NotOnOrAfter="` + at(time.Minute) + `" Recipient="` + acsURL + `" InResponseTo="_req1"`))
	if !check(assertionXML(0, answering, nil), "_req1").OK {
		t.Fatal("answers request")
	}
	if got := check(assertionXML(0, answering, nil), "_req2"); got.Reason != "in_response_to_mismatch" {
		t.Fatal(got)
	}
	if got := check(assertionXML(0, nil, nil), "_req1"); got.Reason != "in_response_to_mismatch" {
		t.Fatal(got)
	}
	if got := check(assertionXML(0, answering, nil), ""); got.Reason != "in_response_to_unexpected" {
		t.Fatal(got)
	}
	if got := check(strings.ReplaceAll(assertionXML(0, nil, nil), "urn:oasis:names:tc:SAML:2.0:assertion", "urn:x"), ""); got.Reason != "missing_assertion" {
		t.Fatal(got)
	}
	if got := check("<not-xml", ""); got.Reason != "unparseable_assertion" {
		t.Fatal(got)
	}
	if got := check("", ""); got.Reason != "missing_assertion" {
		t.Fatal(got)
	}
}

// --- paths / misc -----------------------------------------------------------

func TestSafeInternalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/findings?x=1": "/findings?x=1", "//evil.example": "/dashboard", "https://evil": "/dashboard", "": "/dashboard",
		"/a/../b": "/b", "/x#frag": "/x#frag", `/\evil`: "/dashboard",
		"/\x0bvertical": "/dashboard", "/\x7fdel": "/dashboard", "/\u0085nel": "/dashboard", "/%5cevil.example": "/dashboard",
	} {
		if got := safeInternalPath(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}

// fakeAuthSessions records what the federation endpoints delegate to
// auth-core's port.
type fakeAuthSessions struct {
	trusted   func(string, bool) bool
	rateCalls []string
	allow     bool
	guardErr  error
}

func (f *fakeAuthSessions) CreateSession(context.Context, *http.Request, app.AuthSessionCreate) (*session.Session, error) {
	return nil, &app.AuthHookError{Location: "http://localhost:3000/sign-in?error=two_factor_required"}
}
func (f *fakeAuthSessions) DeleteSessionByToken(context.Context, *http.Request, string) error {
	return nil
}
func (f *fakeAuthSessions) CheckSignUp(context.Context, *http.Request, string, string) error {
	return &app.AuthHookError{Status: 403, Code: "SIGN_UP_DISABLED", Message: "Self-service sign-up is disabled. Ask an administrator for an invitation."}
}
func (f *fakeAuthSessions) RateLimit(_ *http.Request, path string) (bool, int) {
	f.rateCalls = append(f.rateCalls, path)
	return f.allow, 42
}
func (f *fakeAuthSessions) RevokedSessionGuard(context.Context, *http.Request, string) error {
	return f.guardErr
}
func (f *fakeAuthSessions) IsTrustedOrigin(u string, rel bool) bool { return f.trusted(u, rel) }
func (f *fakeAuthSessions) SendVerificationEmail(context.Context, *http.Request, string, string, string) {
}

func TestBetterAuthWrapperUsesAuthCorePort(t *testing.T) {
	fake := &fakeAuthSessions{allow: false}
	d := &app.Deps{Services: &app.Services{}}
	d.Services.SetAuthSessions(fake)
	h := &handler{deps: d}
	called := false
	wrapped := h.betterAuth("/sso/discover", func(http.ResponseWriter, *http.Request) { called = true })

	w := httptest.NewRecorder()
	wrapped(w, httptest.NewRequest("POST", "/api/auth/sso/discover/", nil))
	if called || w.Code != 429 || w.Header().Get("Retry-After") != "42" || w.Header().Get("X-Retry-After") != "42" {
		t.Fatalf("rate limit not delegated: %d %v", w.Code, w.Header())
	}
	if len(fake.rateCalls) != 1 || fake.rateCalls[0] != "/sso/discover" {
		t.Fatalf("rate path %v", fake.rateCalls)
	}

	fake.allow = true
	fake.guardErr = &app.AuthHookError{Status: 401, Code: "SESSION_REVOKED", Message: "revoked"}
	w = httptest.NewRecorder()
	wrapped(w, httptest.NewRequest("POST", "/api/auth/sso/discover", nil))
	if called || w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"SESSION_REVOKED"`) {
		t.Fatalf("revoked guard not delegated: %d %s", w.Code, w.Body.String())
	}

	fake.guardErr = nil
	w = httptest.NewRecorder()
	wrapped(w, httptest.NewRequest("POST", "/api/auth/sso/discover", nil))
	if !called {
		t.Fatal("handler not reached")
	}
}

func TestBetterAuthWrapperFailsClosedWithoutPort(t *testing.T) {
	h := &handler{deps: &app.Deps{Services: &app.Services{}}}
	called := false
	w := httptest.NewRecorder()
	h.betterAuth("/sso/discover", func(http.ResponseWriter, *http.Request) { called = true })(w, httptest.NewRequest("POST", "/api/auth/sso/discover", nil))
	if called || w.Code != 500 {
		t.Fatalf("expected 500 without the port, got %d", w.Code)
	}
}

func TestSessionAndUserHooksMapPortErrors(t *testing.T) {
	d := &app.Deps{Services: &app.Services{}}
	d.Services.SetAuthSessions(&fakeAuthSessions{})
	h := &handler{deps: d}
	_, err := h.createSession(context.Background(), httptest.NewRequest("GET", "/", nil), "u", "/callback/:id", nil, session.AuthProvenance{})
	var guard *errSecondFactorRedirect
	if !errors.As(err, &guard) || guard.Location != "http://localhost:3000/sign-in?error=two_factor_required" {
		t.Fatalf("second-factor redirect: %v", err)
	}
	_, err = h.createUser(context.Background(), httptest.NewRequest("GET", "/", nil), "/callback/:id", "a@b.example", "A", true, "")
	var be *baError
	if !errors.As(err, &be) || be.Status != 403 || be.Code != "SIGN_UP_DISABLED" {
		t.Fatalf("sign-up refusal: %v", err)
	}
}

func TestOriginPolicyUsesAuthCoreMatcher(t *testing.T) {
	var seen []string
	o := &originPolicy{trusted: func(u string, rel bool) bool {
		seen = append(seen, u)
		return u == "https://*.example.com" || (rel && u == "/findings")
	}}
	if !o.isTrusted("/findings", true) || o.isTrusted("/findings", false) {
		t.Fatal("relative")
	}
	if (&originPolicy{}).isTrusted("http://localhost:3000", false) {
		t.Fatal("nil matcher must not trust anything")
	}
	if len(seen) != 2 {
		t.Fatal(seen)
	}
}

func TestFilterIDTokenAlgsDropsNoneAndSymmetric(t *testing.T) {
	got := filterIDTokenAlgs([]string{"none", "HS256", "HS384", "HS512", "RS256", "ES256", "EdDSA", "BOGUS"})
	want := []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if onlyUnsafe := filterIDTokenAlgs([]string{"none", "HS256"}); len(onlyUnsafe) != 0 {
		t.Fatalf("expected empty list for unsafe algs, got %v", onlyUnsafe)
	}
}

func TestClampScimPaginationBoundsOverflow(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	cases := []struct {
		name      string
		start     *float64
		count     *float64
		wantStart int
		wantCount *int
	}{
		{"defaults", nil, nil, 1, nil},
		{"negative", f(-5), f(-10), 1, ptrInt(0)},
		{"zero", f(0), f(0), 1, ptrInt(0)},
		{"fractional", f(3.9), f(10.8), 3, ptrInt(10)},
		{"nan", f(math.NaN()), f(math.NaN()), 1, nil},
		{"pos_inf", f(math.Inf(1)), f(math.Inf(1)), math.MaxInt32, ptrInt(math.MaxInt32)},
		{"neg_inf", f(math.Inf(-1)), f(math.Inf(-1)), 1, ptrInt(0)},
		{"huge_float_no_overflow", f(1e20), f(1e20), math.MaxInt32, ptrInt(math.MaxInt32)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotStart, gotCount := clampScimPagination(tc.start, tc.count)
			if gotStart != tc.wantStart {
				t.Fatalf("start = %d, want %d", gotStart, tc.wantStart)
			}
			if (gotCount == nil) != (tc.wantCount == nil) || (gotCount != nil && *gotCount != *tc.wantCount) {
				t.Fatalf("count = %v, want %v", gotCount, tc.wantCount)
			}
		})
	}
}

func ptrInt(v int) *int { return &v }

func TestWriteScimJSONSetsNoStore(t *testing.T) {
	rec := httptest.NewRecorder()
	writeScimJSON(rec, http.StatusOK, map[string]string{"ok": "true"})
	if rec.Header().Get("Content-Type") != "application/scim+json" {
		t.Fatalf("content-type = %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("cache-control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestFederationResponsesNoStoreAndForwardedProtoOrigin(t *testing.T) {
	rec := httptest.NewRecorder()
	writeBAJSON(rec, http.StatusOK, map[string]bool{"ok": true})
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("writeBAJSON cache-control = %q", rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	writeBAError(rec, errUnauthorized)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("writeBAError cache-control = %q", rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	redirect(rec, "/dashboard")
	if rec.Code != http.StatusFound || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect status=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	pol := originPolicy{trusted: func(u string, _ bool) bool { return u == "https://app.example.test" }}
	req := httptest.NewRequest(http.MethodPost, "http://app.example.test/api/auth/sign-in/social", nil)
	req.Header.Set("Cookie", "better-auth.session_token=x")
	req.Header.Set("Origin", "null")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Forwarded-Proto", "https, http")
	if err := pol.validateOrigin(req, false); err != nil {
		t.Fatalf("expected https proxy origin accepted, got %v", err)
	}

	req.Header.Set("X-Forwarded-Proto", "http, https")
	if err := pol.validateOrigin(req, false); err == nil {
		t.Fatal("expected http proxy origin rejected when only https is trusted")
	}

	req.Header.Set("X-Forwarded-Proto", "https, http")
	if got := requestOrigin(req); got != "https://app.example.test" {
		t.Fatalf("requestOrigin(https, http) = %q", got)
	}
	req.Header.Set("X-Forwarded-Proto", "http, https")
	if got := requestOrigin(req); got != "http://app.example.test" {
		t.Fatalf("requestOrigin(http, https) = %q", got)
	}
}

func TestAuthorizeURLRejectsUnsafeEntryPointSchemes(t *testing.T) {
	urls := SAMLServiceProviderURLs("https://app.example/api/auth", "acme")
	cache := &memCache{m: map[string]string{}}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, bad := range []string{"javascript:alert(1)", "data:text/html,<script>", "file:///etc/passwd", "https://", "://missing"} {
		if _, err := AuthorizeURL(context.Background(), cache, bad, urls, "_req1", "", now); err == nil {
			t.Fatalf("expected %q rejected", bad)
		}
	}
	if len(cache.m) != 0 {
		t.Fatalf("rejected entryPoint should not write cache: %v", cache.m)
	}
	got, err := AuthorizeURL(context.Background(), cache, "https://idp.example/sso", urls, "_req1", "relay", now)
	if err != nil || !strings.HasPrefix(got, "https://idp.example/sso?") || !strings.Contains(got, "SAMLRequest=") {
		t.Fatalf("valid entryPoint failed: %q %v", got, err)
	}
}

func TestTokenExpiresAtBoundsOverflowAndInvalidValues(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, raw := range []any{nil, float64(0), float64(-10), math.NaN(), math.Inf(1), math.Inf(-1), "not-a-number", "Infinity"} {
		if got := tokenExpiresAt(now, raw); got != nil {
			t.Fatalf("tokenExpiresAt(%v) = %v, want nil", raw, got)
		}
	}
	normal := tokenExpiresAt(now, float64(3600))
	if normal == nil || !normal.Equal(now.Add(time.Hour)) {
		t.Fatalf("normal = %v", normal)
	}
	clamped := tokenExpiresAt(now, float64(1e20))
	wantMax := now.Add(time.Duration(maxOAuthTokenTTLSeconds) * time.Second)
	if clamped == nil || !clamped.Equal(wantMax) {
		t.Fatalf("clamped = %v, want %v", clamped, wantMax)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBuildGenericRejectsUnsafeDiscoveryURLs(t *testing.T) {
	jsonClient := func(doc map[string]any) *oauthHTTP {
		body, _ := json.Marshal(doc)
		return newOAuthHTTP(&http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "application/json")
				_, _ = rec.Write(body)
				return rec.Result(), nil
			}),
		})
	}
	cases := []struct {
		name    string
		doc     map[string]any
		wantErr string
	}{
		{
			name: "javascript authorization endpoint",
			doc: map[string]any{
				"issuer":                 "https://idp.example",
				"authorization_endpoint": "javascript:alert(1)",
				"token_endpoint":         "https://idp.example/token",
				"jwks_uri":               "https://idp.example/jwks",
			},
			wantErr: "no usable authorization endpoint",
		},
		{
			name: "file token endpoint",
			doc: map[string]any{
				"issuer":                 "https://idp.example",
				"authorization_endpoint": "https://idp.example/auth",
				"token_endpoint":         "file:///etc/passwd",
				"jwks_uri":               "https://idp.example/jwks",
			},
			wantErr: "no usable authorization endpoint",
		},
		{
			name: "data jwks_uri",
			doc: map[string]any{
				"issuer":                 "https://idp.example",
				"authorization_endpoint": "https://idp.example/auth",
				"token_endpoint":         "https://idp.example/token",
				"jwks_uri":               "data:application/json,{}",
			},
			wantErr: "invalid jwks_uri",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ProviderConfig{
				ID:                         "custom-oidc",
				Kind:                       "oidc",
				ClientID:                   "cid",
				ClientSecret:               "csec",
				DiscoveryURL:               "https://idp.example/.well-known/openid-configuration",
				RequireIDTokenVerification: true,
			}
			_, err := buildGeneric(context.Background(), cfg, jsonClient(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %s to fail with %q, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// Non-HTTP userinfo_endpoint is cleared instead of being called.
	g, err := buildGeneric(context.Background(), ProviderConfig{
		ID:                         "custom-oidc",
		Kind:                       "oidc",
		ClientID:                   "cid",
		ClientSecret:               "csec",
		DiscoveryURL:               "https://idp.example/.well-known/openid-configuration",
		RequireIDTokenVerification: true,
	}, jsonClient(map[string]any{
		"issuer":                 "https://idp.example",
		"authorization_endpoint": "https://idp.example/auth",
		"token_endpoint":         "https://idp.example/token",
		"userinfo_endpoint":      "file:///etc/passwd",
		"jwks_uri":               "https://idp.example/jwks",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if g.userInfoURL != "" {
		t.Fatalf("expected unsafe userinfo_endpoint cleared, got %q", g.userInfoURL)
	}
}

func TestVerifyRelayStateRejectsOverflowExpiry(t *testing.T) {
	org := "11111111-1111-4111-8111-111111111111"
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	encoded := base64.RawURLEncoding.EncodeToString([]byte("/findings"))
	// 1y2p0ij32e8e7 is math.MaxInt64 in base36, which overflows exp*1000.
	payload := encoded + ".1y2p0ij32e8e7"
	signed := payload + "." + relaySignature(testSecret, org+":"+payload)
	if got := VerifyRelayState(testSecret, org, signed, now); got != "/dashboard" {
		t.Fatalf("expected overflow expiry to fall back to /dashboard, got %q", got)
	}
}

func TestOriginPolicyAndCookieJarMultiHeader(t *testing.T) {
	policy := &originPolicy{trusted: func(u string, _ bool) bool { return u == "https://app.example.com" }}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/sign-in/social", nil)
	req.Header.Add("Cookie", "")
	req.Header.Add("Cookie", "better-auth.session_token=abc")
	if err := policy.validateOrigin(req, false); err == nil {
		t.Fatal("validateOrigin bypassed when first Cookie header was empty")
	}

	jar := cookieJar{names: session.Names(false), production: true, secret: testSecret}
	signed := session.SignCookieValue("true", testSecret)
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Add("Cookie", "other=1")
	req2.Header.Add("Cookie", jar.names.DontRemember+"="+signed)
	if val, ok := jar.getSigned(req2, jar.names.DontRemember); !ok || val != "true" {
		t.Fatalf("getSigned multi-header = (%q, %v), want (true, true)", val, ok)
	}
	rec := httptest.NewRecorder()
	jar.setSessionCookie(rec, req2, "sess-tok")
	foundDontRememberSecure := false
	for _, sc := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(sc, jar.names.DontRemember+"=") && strings.Contains(sc, "; Secure") {
			foundDontRememberSecure = true
		}
	}
	if !foundDontRememberSecure {
		t.Fatalf("DontRemember Set-Cookie missing Secure in production: %v", rec.Header().Values("Set-Cookie"))
	}
}

func TestProxyFinalLocationRejectsUntrustedCallback(t *testing.T) {
	h := &handler{
		appOrigin: "https://app.example.com",
		origins: &originPolicy{trusted: func(u string, allowRelative bool) bool {
			return u == "https://app.example.com/dashboard" || (allowRelative && strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//"))
		}},
	}
	trusted := "https://app.example.com/api/auth/callback/google/oauth-proxy?callbackURL=" + encodeURIComponent("/dashboard")
	if got := h.proxyFinalLocation(trusted); got != "/dashboard" {
		t.Fatalf("trusted callback = %q, want /dashboard", got)
	}
	untrusted := "https://app.example.com/api/auth/callback/google/oauth-proxy?callbackURL=" + encodeURIComponent("https://evil.example/phish")
	if got := h.proxyFinalLocation(untrusted); got != "https://app.example.com" {
		t.Fatalf("untrusted callback = %q, want https://app.example.com", got)
	}
}

func TestGenericOIDCRequiresIDTokenAndSkipProxyRequiresTrustedOrigin(t *testing.T) {
	// Even when userinfo_endpoint returns a complete profile, custom OIDC with
	// RequireIDTokenVerification must fail closed if /token omitted id_token.
	userInfoCalled := false
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case "https://idp.example/.well-known/openid-configuration":
			raw, _ := json.Marshal(map[string]any{
				"issuer":                 "https://idp.example",
				"authorization_endpoint": "https://idp.example/auth",
				"token_endpoint":         "https://idp.example/token",
				"userinfo_endpoint":      "https://idp.example/userinfo",
				"jwks_uri":               "https://idp.example/jwks",
			})
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		case "https://idp.example/userinfo":
			userInfoCalled = true
			raw := []byte(`{"sub":"attacker","email":"victim@example.com","email_verified":true,"name":"Victim"}`)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		default:
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
	})}
	g, err := buildGeneric(context.Background(), ProviderConfig{
		ID:                         "custom-oidc",
		Kind:                       "oidc",
		ClientID:                   "cid",
		ClientSecret:               "csec",
		DiscoveryURL:               "https://idp.example/.well-known/openid-configuration",
		RequireIDTokenVerification: true,
	}, &oauthHTTP{client: client})
	if err != nil {
		t.Fatalf("buildGeneric: %v", err)
	}
	info, err := g.UserInfo(context.Background(), &OAuthTokens{AccessToken: "at-only"}, "expected-nonce")
	if err != nil || info != nil || userInfoCalled {
		t.Fatalf("expected nil userinfo without calling userinfo_endpoint when id_token missing: info=%+v err=%v called=%v", info, err, userInfoCalled)
	}

	// skipProxy must not activate OAuth proxy on untrusted hosts or schemes.
	h := &handler{
		appOrigin: "https://app.example.com",
		origins: &originPolicy{trusted: func(u string, _ bool) bool {
			return u == "https://app.example.com" || u == "https://preview.example.com"
		}},
	}
	sameOrigin := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/auth/sign-in/social", nil)
	sameOrigin.Header.Set("X-Forwarded-Proto", "https")
	if !h.skipProxy(sameOrigin) {
		t.Fatal("same origin should skip proxy")
	}
	downgradedScheme := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/auth/sign-in/social", nil)
	if !h.skipProxy(downgradedScheme) {
		t.Fatal("untrusted http scheme should skip proxy")
	}
	evilHost := httptest.NewRequest(http.MethodPost, "https://evil.example/api/auth/sign-in/social", nil)
	evilHost.Header.Set("X-Forwarded-Proto", "https")
	if !h.skipProxy(evilHost) {
		t.Fatal("untrusted host should skip proxy")
	}
	trustedPreview := httptest.NewRequest(http.MethodPost, "https://preview.example.com/api/auth/sign-in/social", nil)
	trustedPreview.Header.Set("X-Forwarded-Proto", "https")
	if h.skipProxy(trustedPreview) {
		t.Fatal("trusted preview origin should engage proxy")
	}
}

func TestLinkSessionValidChecksExpiryAbsoluteExpiryAndBan(t *testing.T) {
	now := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Minute)

	valid := &session.Result{
		Session: session.Session{UserID: "user-1", ExpiresAt: future, AbsoluteExpiresAt: future},
		User:    session.User{ID: "user-1"},
	}
	if !linkSessionValid(valid, "user-1", now) {
		t.Fatal("expected valid session to pass")
	}
	if linkSessionValid(nil, "user-1", now) {
		t.Fatal("nil session must fail")
	}
	if linkSessionValid(valid, "user-2", now) {
		t.Fatal("wrong user must fail")
	}
	expired := *valid
	expired.Session.ExpiresAt = past
	if linkSessionValid(&expired, "user-1", now) {
		t.Fatal("expired session must fail")
	}
	absExpired := *valid
	absExpired.Session.AbsoluteExpiresAt = past
	if linkSessionValid(&absExpired, "user-1", now) {
		t.Fatal("absolute-expired session must fail")
	}
	permBanned := *valid
	permBanned.User.Banned = true
	if linkSessionValid(&permBanned, "user-1", now) {
		t.Fatal("permanently banned user must fail")
	}
	tempBanned := *valid
	tempBanned.User.Banned = true
	tempBanned.User.BanExpires = &future
	if linkSessionValid(&tempBanned, "user-1", now) {
		t.Fatal("actively banned user must fail")
	}
	expiredBan := *valid
	expiredBan.User.Banned = true
	expiredBan.User.BanExpires = &past
	if !linkSessionValid(&expiredBan, "user-1", now) {
		t.Fatal("user with expired ban should pass")
	}
	disabled := *valid
	disabled.User.DisabledAt = &past
	if linkSessionValid(&disabled, "user-1", now) {
		t.Fatal("disabled user must fail")
	}
}

func TestFederationDualSecretRotationHelpers(t *testing.T) {
	secretA := "test-fed-key-alpha-" + strings.Repeat("a", 24)
	secretB := "test-fed-key-bravo-" + strings.Repeat("b", 24)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	// RelayState signed with A verifies under [B, A], expires cleanly, and fails under [B].
	relay := SignRelayState(secretA, "org-1", "/engagements/123", now)
	if got := VerifyRelayStateAny([]string{secretB, secretA}, "org-1", relay, now.Add(time.Minute)); got != "/engagements/123" {
		t.Fatalf("VerifyRelayStateAny([B,A]) = %q, want /engagements/123", got)
	}
	if got := VerifyRelayStateAny([]string{secretB}, "org-1", relay, now.Add(time.Minute)); got != "/dashboard" {
		t.Fatalf("VerifyRelayStateAny([B]) = %q, want /dashboard fallback", got)
	}
	if got := VerifyRelayStateAny([]string{secretB, secretA}, "org-1", relay, now.Add(20*time.Minute)); got != "/dashboard" {
		t.Fatalf("expired RelayState = %q, want /dashboard", got)
	}

	// SymmetricDecryptAny + decryptTokenAny + decryptPurposeAny across [B, A].
	encTok, err := encryptToken(secretA, "ya29.access-token")
	if err != nil {
		t.Fatal(err)
	}
	plain, idx, encrypted, err := decryptTokenAny([]string{secretB, secretA}, encTok)
	if err != nil || plain != "ya29.access-token" || idx != 1 || !encrypted {
		t.Fatalf("decryptTokenAny = (%q, %d, %v, %v)", plain, idx, encrypted, err)
	}
	// Legacy plaintext token (non-hex and short <80-char hex) passes through unchanged without error.
	legacy, lIdx, lEnc, err := decryptTokenAny([]string{secretB}, "gho_legacy_token")
	if err != nil || legacy != "gho_legacy_token" || lIdx != 0 || lEnc {
		t.Fatalf("legacy plaintext token = (%q, %d, %v, %v)", legacy, lIdx, lEnc, err)
	}
	shortHex := strings.Repeat("ab", 32)
	legacyHex, lhIdx, lhEnc, err := decryptTokenAny([]string{secretB}, shortHex)
	if err != nil || legacyHex != shortHex || lhIdx != 0 || lhEnc {
		t.Fatalf("legacy short hex plaintext token = (%q, %d, %v, %v)", legacyHex, lhIdx, lhEnc, err)
	}
	// Versioned "$ba$<ver>$<hex>" envelope decrypts cleanly across [B, A].
	verTok := "$ba$1$" + encTok
	vPlain, vIdx, vEnc, err := decryptTokenAny([]string{secretB, secretA}, verTok)
	if err != nil || vPlain != "ya29.access-token" || vIdx != 1 || !vEnc {
		t.Fatalf("decryptTokenAny($ba$) = (%q, %d, %v, %v)", vPlain, vIdx, vEnc, err)
	}
	// Purpose-keyed ciphertext (OAuth proxy / link session token).
	encPurpose, err := SymmetricEncrypt(DerivePurposeKey(secretA, "oauth-link-session-token"), "sess-tok")
	if err != nil {
		t.Fatal(err)
	}
	gotPurpose, pIdx, err := decryptPurposeAny([]string{secretB, secretA}, "oauth-link-session-token", encPurpose)
	if err != nil || gotPurpose != "sess-tok" || pIdx != 1 {
		t.Fatalf("decryptPurposeAny = (%q, %d, %v)", gotPurpose, pIdx, err)
	}
}
