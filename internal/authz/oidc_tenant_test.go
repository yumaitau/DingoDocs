package authz

import (
	"testing"

	"dingodocs/internal/auth/session"
)

func TestOIDCTrustStaysInsideTheOrganisation(t *testing.T) {
	const org = "11111111-1111-4111-8111-111111111111"
	const own, foreign = "72f988bf-86f1-41af-91ab-2d7cd011db47", "0b0b0b0b-86f1-41af-91ab-2d7cd011db47"
	const personal = "9188040d-6c67-4c5b-b112-36a304b66dad"
	domains := []any{
		map[string]any{"domain": "example.com", "token": "t", "verifiedAt": "2027-01-01T00:00:00Z"},
		map[string]any{"domain": "pending.example", "token": "t"},
	}
	for _, c := range []struct {
		name, issuer, tenant string
		want                 bool
	}{
		{"google, verified domain", "https://accounts.google.com", "Example.com", true},
		{"google, other domain", "https://accounts.google.com", "other.example", false},
		{"google, domain not verified yet", "https://accounts.google.com", "pending.example", false},
		{"google, personal account", "https://accounts.google.com", "", false},
		{"microsoft, own directory", "https://login.microsoftonline.com/" + own + "/v2.0", own, true},
		{"microsoft, other directory", "https://login.microsoftonline.com/" + own + "/v2.0", foreign, false},
		{"microsoft, no tid", "https://login.microsoftonline.com/" + own + "/v2.0", "", false},
		{"microsoft, any directory", "https://login.microsoftonline.com/common/v2.0", own, false},
		{"microsoft, personal accounts", "https://login.microsoftonline.com/" + personal + "/v2.0", personal, false},
		{"microsoft, older issuer", "https://sts.windows.net/" + own + "/", own, true},
		{"public provider", "https://gitlab.com", "", false},
		{"own provider", "https://sso.example.com/realms/staff", "", true},
	} {
		policy := map[string]any{"scimDomains": domains, "sso": map[string]any{
			"protocol": "oidc", "issuer": c.issuer, "clientId": "c", "idpEnforcesMfa": true, OIDCMFAConfirmedKey: true,
		}}
		prov := session.AuthProvenance{Method: "oidc", Issuer: c.issuer, ClientID: "c", Tenant: c.tenant}
		if got := IsTrustedIdPMFASession(org, policy, prov); got != c.want {
			t.Errorf("%s: trusted = %v, want %v", c.name, got, c.want)
		}
	}
}
