package authcore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Ports src/lib/auth/providers.ts authProviderConfiguration checks.
func TestAuthProviderConfiguration(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	oidc := map[string]string{"OIDC_CLIENT_ID": "id", "OIDC_CLIENT_SECRET": "s", "OIDC_DISCOVERY_URL": "https://id.example/.well-known/openid-configuration"}
	c, err := authProviderConfiguration(env(oidc))
	if err != nil || len(c.public) != 1 || c.public[0] != (publicProvider{"oidc", "Single sign-on", "oauth2"}) {
		t.Fatal(c, err)
	}
	for _, bad := range []string{"../../callback", "Corp", "-corp", "corp_sso", "a234567890123456789012345678901234567890123456789012345678901234"} {
		oidc["OIDC_PROVIDER_ID"] = bad
		if _, err := authProviderConfiguration(env(oidc)); !errors.Is(err, ErrUnsafeOIDCProviderID) {
			t.Fatal("OIDC_PROVIDER_ID must be a lowercase URL-safe identifier", bad, err)
		}
	}
	oidc["OIDC_PROVIDER_ID"] = "  corp-sso "
	if c, err := authProviderConfiguration(env(oidc)); err != nil || c.public[0].ID != "corp-sso" {
		t.Fatal(c, err)
	}
	entra := map[string]string{"ENTRA_CLIENT_ID": "a", "ENTRA_CLIENT_SECRET": "b", "ENTRA_TENANT_ID": "common"}
	if _, err := authProviderConfiguration(env(entra)); !errors.Is(err, ErrEntraTenant) {
		t.Fatal(err)
	}
	entra["ENTRA_TENANT_ID"] = "0B1C2D3E-4F50-6172-8394-A5B6C7D8E9F0"
	c, err = authProviderConfiguration(env(entra))
	if err != nil || c.generic[0].DiscoveryURL != "https://login.microsoftonline.com/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/v2.0/.well-known/openid-configuration" {
		t.Fatal(c, err)
	}
	// Incomplete pairs are ignored; order is google, github, entra, oidc.
	all := map[string]string{"GOOGLE_CLIENT_ID": "g", "GOOGLE_CLIENT_SECRET": "g", "GITHUB_CLIENT_ID": "h"}
	if c, _ := authProviderConfiguration(env(all)); len(c.public) != 1 || c.public[0].ID != "google" {
		t.Fatal(c)
	}
	if c, _ := authProviderConfiguration(env(nil)); c.public == nil {
		t.Fatal("public must be [] not null")
	}
}

func TestEndSessionURL(t *testing.T) {
	cases := []struct{ endpoint, idToken, post, state, want string }{
		{"https://idp/logout", "", "", "", "https://idp/logout?client_id=cid"},
		{"https://idp/logout", "tok", "", "s", "https://idp/logout?id_token_hint=tok"},
		{"https://idp/logout?client_id=old&x=1", "", "https://app/a b", "s t", "https://idp/logout?client_id=cid&x=1&post_logout_redirect_uri=https%3A%2F%2Fapp%2Fa+b&state=s+t"},
		{"not a url", "", "", "", ""},
		{"javascript://idp/logout", "", "", "", ""},
		{"data://idp/logout", "", "", "", ""},
		{"ftp://idp/logout", "", "", "", ""},
	}
	for _, c := range cases {
		if got := endSessionURL(c.endpoint, "cid", c.idToken, c.post, c.state); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}

	// Discovery ignores non-HTTP(S) end_session_endpoint and rejects non-HTTP(S) issuer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-end":
			_, _ = w.Write([]byte(`{"issuer":"https://idp.example","authorization_endpoint":"https://idp.example/auth","token_endpoint":"https://idp.example/token","jwks_uri":"https://idp.example/jwks","end_session_endpoint":"javascript://idp.example/logout"}`))
		case "/bad-issuer":
			_, _ = w.Write([]byte(`{"issuer":"javascript://idp.example","authorization_endpoint":"https://idp.example/auth","token_endpoint":"https://idp.example/token","jwks_uri":"https://idp.example/jwks"}`))
		}
	}))
	defer srv.Close()
	res := newEndSessionResolver(srv.Client())
	if got, ok := res.discover(context.Background(), genericOAuthProvider{ID: "p1", DiscoveryURL: srv.URL + "/bad-end"}); !ok || got.endSession != "" {
		t.Fatalf("bad end_session_endpoint = %+v %v", got, ok)
	}
	if _, ok := res.discover(context.Background(), genericOAuthProvider{ID: "p2", DiscoveryURL: srv.URL + "/bad-issuer"}); ok {
		t.Fatal("non-HTTP issuer must be rejected")
	}
}
