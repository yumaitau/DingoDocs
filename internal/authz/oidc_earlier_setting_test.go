package authz

import (
	"testing"

	"dingodocs/internal/auth/session"
)

// A setting saved by an earlier version, in which the option did nothing for
// OIDC, must go on doing nothing.
func TestOIDCOptionFromEarlierVersionHasNoEffect(t *testing.T) {
	policy := map[string]any{"sso": map[string]any{
		"protocol": "oidc", "issuer": "https://login.example.com", "clientId": "c", "idpEnforcesMfa": true,
	}}
	prov := session.AuthProvenance{Method: "oidc", ProviderID: "oidc", Issuer: "https://login.example.com", ClientID: "c"}
	org := "11111111-1111-4111-8111-111111111111"
	if IsTrustedIdPMFASession(org, policy, prov) {
		t.Fatal("the stored option took effect without being saved again")
	}
	policy["sso"].(map[string]any)["idpMfaOidcConfirmed"] = true
	if !IsTrustedIdPMFASession(org, policy, prov) {
		t.Fatal("saved again, the option must take effect")
	}
	// Google is shared by everybody: the issuer and client ID say nothing.
	google := map[string]any{"sso": map[string]any{
		"protocol": "oidc", "issuer": "https://accounts.google.com", "clientId": "c", "idpEnforcesMfa": true, "idpMfaOidcConfirmed": true,
	}}
	if IsTrustedIdPMFASession(org, google, session.AuthProvenance{Method: "oidc", ProviderID: "google", Issuer: "https://accounts.google.com", ClientID: "c"}) {
		t.Fatal("a personal Google account was trusted")
	}
}
