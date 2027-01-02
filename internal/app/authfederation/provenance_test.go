package authfederation

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestSessionProvenanceRecordsTheTenantClaim(t *testing.T) {
	token := func(claims map[string]any) string {
		raw, _ := json.Marshal(claims)
		return "e30." + base64.RawURLEncoding.EncodeToString(raw) + ".c2ln"
	}
	google := newGoogle(ProviderConfig{ClientID: "c"}, nil)
	entra := &genericProvider{cfg: ProviderConfig{ID: "microsoft-entra-id", Kind: "entra", ClientID: "c"}, issuer: "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"}
	other := &genericProvider{cfg: ProviderConfig{ID: "oidc", ClientID: "c"}, issuer: "https://sso.example.com", isOIDC: true}
	claims := token(map[string]any{"hd": "Example.com", "tid": "72F988BF-86f1-41af-91ab-2d7cd011db47"})
	for _, c := range []struct {
		provider OAuthProvider
		token    string
		want     string
	}{
		{google, claims, "example.com"},
		{google, token(map[string]any{"email": "someone@example.com"}), ""},
		{google, "", ""},
		{entra, claims, "72f988bf-86f1-41af-91ab-2d7cd011db47"},
		{other, claims, ""},
	} {
		p := sessionProvenance(c.provider, c.token)
		if p.Tenant != c.want || p.Method != "oidc" || p.ClientID != "c" || p.ProviderID != c.provider.ID() {
			t.Errorf("%s: %+v, want tenant %q", c.provider.ID(), p, c.want)
		}
	}
}
