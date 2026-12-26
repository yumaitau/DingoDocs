package authfederation

import (
	"errors"
	"regexp"
	"strings"
)

// PublicAuthProvider mirrors src/lib/auth/providers.ts PublicAuthProvider
// (what the sign-in page renders; never secrets).
type PublicAuthProvider struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Protocol string `json:"protocol"` // social | oauth2
}

// ProviderConfig is the server-side configuration of one OAuth provider.
type ProviderConfig struct {
	ID           string
	Kind         string // google | github | entra | oidc
	ClientID     string
	ClientSecret string
	TenantID     string // entra
	DiscoveryURL string // entra, oidc
	Scopes       []string
	PKCE         bool
	// RequireIDTokenVerification mirrors genericOAuth requireIdTokenVerification.
	RequireIDTokenVerification bool
}

// ProviderConfiguration mirrors authProviderConfiguration's return value.
type ProviderConfiguration struct {
	Social []ProviderConfig // google, github (socialProviders, insertion order)
	OAuth  []ProviderConfig // entra, oidc (genericOAuth config order)
	Public []PublicAuthProvider
}

var providerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ErrUnsafeProviderID mirrors the thrown error for OIDC_PROVIDER_ID.
var ErrUnsafeProviderID = errors.New("OIDC_PROVIDER_ID must be a lowercase URL-safe identifier")

var entraTenantPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var oidcScopeSplit = regexp.MustCompile(`[ ,]+`)

// AuthProviderConfiguration mirrors authProviderConfiguration(env).
func AuthProviderConfiguration(env func(string) string) (*ProviderConfiguration, error) {
	complete := func(names ...string) bool {
		for _, n := range names {
			if env(n) == "" {
				return false
			}
		}
		return true
	}
	c := &ProviderConfiguration{Social: []ProviderConfig{}, OAuth: []ProviderConfig{}, Public: []PublicAuthProvider{}}
	if complete("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET") {
		c.Social = append(c.Social, ProviderConfig{ID: "google", Kind: "google", ClientID: env("GOOGLE_CLIENT_ID"), ClientSecret: env("GOOGLE_CLIENT_SECRET"), PKCE: true})
		c.Public = append(c.Public, PublicAuthProvider{"google", "Google", "social"})
	}
	if complete("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET") {
		c.Social = append(c.Social, ProviderConfig{ID: "github", Kind: "github", ClientID: env("GITHUB_CLIENT_ID"), ClientSecret: env("GITHUB_CLIENT_SECRET"), PKCE: true})
		c.Public = append(c.Public, PublicAuthProvider{"github", "GitHub", "social"})
	}
	if complete("ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET", "ENTRA_TENANT_ID") {
		tenant := strings.ToLower(env("ENTRA_TENANT_ID"))
		if !entraTenantPattern.MatchString(tenant) {
			return nil, errors.New("The generic microsoftEntraId helper requires a concrete Microsoft Entra tenant GUID. Use the built-in Microsoft provider for common, organizations, or consumers.")
		}
		c.OAuth = append(c.OAuth, ProviderConfig{
			ID: "microsoft-entra-id", Kind: "entra", ClientID: env("ENTRA_CLIENT_ID"), ClientSecret: env("ENTRA_CLIENT_SECRET"),
			TenantID:                   tenant,
			DiscoveryURL:               "https://login.microsoftonline.com/" + tenant + "/v2.0/.well-known/openid-configuration",
			Scopes:                     []string{"openid", "profile", "email"},
			PKCE:                       true,
			RequireIDTokenVerification: true,
		})
		c.Public = append(c.Public, PublicAuthProvider{"microsoft-entra-id", "Microsoft Entra ID", "oauth2"})
	}
	if complete("OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_DISCOVERY_URL") {
		id := strings.TrimSpace(env("OIDC_PROVIDER_ID"))
		if id == "" {
			id = "oidc"
		}
		if !providerIDPattern.MatchString(id) {
			return nil, ErrUnsafeProviderID
		}
		rawScopes := env("OIDC_SCOPES")
		if rawScopes == "" {
			rawScopes = "openid profile email"
		}
		scopes := []string{}
		for _, s := range oidcScopeSplit.Split(rawScopes, -1) {
			if s != "" {
				scopes = append(scopes, s)
			}
		}
		c.OAuth = append(c.OAuth, ProviderConfig{
			ID: id, Kind: "oidc", ClientID: env("OIDC_CLIENT_ID"), ClientSecret: env("OIDC_CLIENT_SECRET"),
			DiscoveryURL: env("OIDC_DISCOVERY_URL"), Scopes: scopes, PKCE: true, RequireIDTokenVerification: true,
		})
		label := strings.TrimSpace(env("OIDC_PROVIDER_LABEL"))
		if label == "" {
			label = "Single sign-on"
		}
		c.Public = append(c.Public, PublicAuthProvider{id, label, "oauth2"})
	}
	return c, nil
}

// PublicAuthProviders mirrors publicAuthProviders(env).
func PublicAuthProviders(env func(string) string) ([]PublicAuthProvider, error) {
	c, err := AuthProviderConfiguration(env)
	if err != nil {
		return nil, err
	}
	return c.Public, nil
}
