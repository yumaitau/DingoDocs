package authcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/logx"
)

// Ports the parts of src/lib/auth/providers.ts authProviderConfiguration
// that auth-core needs: the public provider list for the SPA auth pages and
// the genericOAuth providers whose createEndSessionURL powers RP-initiated
// logout on POST /sign-out. The OAuth flows themselves are auth-federation's.

var (
	oidcProviderIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	entraTenantPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ErrUnsafeOIDCProviderID mirrors the error authProviderConfiguration throws.
var ErrUnsafeOIDCProviderID = errors.New("OIDC_PROVIDER_ID must be a lowercase URL-safe identifier")

// ErrEntraTenant mirrors the microsoftEntraId helper's tenant check.
var ErrEntraTenant = errors.New("The generic microsoftEntraId helper requires a concrete Microsoft Entra tenant GUID. Use the built-in Microsoft provider for common, organizations, or consumers.")

type publicProvider struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Protocol string `json:"protocol"`
}

// genericOAuthProvider is a genericOAuth config with discovery (Entra, OIDC).
type genericOAuthProvider struct {
	ID           string
	ClientID     string
	DiscoveryURL string
}

type providerConfiguration struct {
	public  []publicProvider
	generic []genericOAuthProvider
}

// authProviderConfiguration mirrors authProviderConfiguration(env),
// including the startup errors for an unsafe OIDC_PROVIDER_ID and a
// non-GUID ENTRA_TENANT_ID.
func authProviderConfiguration(get func(string) string) (providerConfiguration, error) {
	var c providerConfiguration
	complete := func(names ...string) bool {
		for _, n := range names {
			if get(n) == "" {
				return false
			}
		}
		return true
	}
	if complete("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET") {
		c.public = append(c.public, publicProvider{"google", "Google", "social"})
	}
	if complete("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET") {
		c.public = append(c.public, publicProvider{"github", "GitHub", "social"})
	}
	if complete("ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET", "ENTRA_TENANT_ID") {
		tenant := strings.ToLower(get("ENTRA_TENANT_ID"))
		if !entraTenantPattern.MatchString(tenant) {
			return c, ErrEntraTenant
		}
		c.generic = append(c.generic, genericOAuthProvider{"microsoft-entra-id", get("ENTRA_CLIENT_ID"),
			"https://login.microsoftonline.com/" + tenant + "/v2.0/.well-known/openid-configuration"})
		c.public = append(c.public, publicProvider{"microsoft-entra-id", "Microsoft Entra ID", "oauth2"})
	}
	if complete("OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_DISCOVERY_URL") {
		id := strings.TrimSpace(get("OIDC_PROVIDER_ID"))
		if id == "" {
			id = "oidc"
		}
		if !oidcProviderIDPattern.MatchString(id) {
			return c, ErrUnsafeOIDCProviderID
		}
		label := strings.TrimSpace(get("OIDC_PROVIDER_LABEL"))
		if label == "" {
			label = "Single sign-on"
		}
		c.generic = append(c.generic, genericOAuthProvider{id, get("OIDC_CLIENT_ID"), get("OIDC_DISCOVERY_URL")})
		c.public = append(c.public, publicProvider{id, label, "oauth2"})
	}
	if c.public == nil {
		c.public = []publicProvider{}
	}
	return c, nil
}

// ---- RP-initiated logout (genericOAuth createEndSessionURL) ----

type discoveryResult struct {
	endSession string
	usable     bool // provider built (authorization + token endpoints, verified ID tokens)
}

// endSessionResolver caches successful discovery documents per provider,
// like genericOAuth (failed discovery is retried on the next request).
type endSessionResolver struct {
	client *http.Client
	mu     sync.Mutex
	cache  map[string]discoveryResult
}

func newEndSessionResolver(client *http.Client) *endSessionResolver {
	return &endSessionResolver{client: client, cache: map[string]discoveryResult{}}
}

func (r *endSessionResolver) discover(ctx context.Context, p genericOAuthProvider) (discoveryResult, bool) {
	r.mu.Lock()
	if v, ok := r.cache[p.ID]; ok {
		r.mu.Unlock()
		return v, true
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.DiscoveryURL, nil)
	if err != nil {
		return discoveryResult{}, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		logx.Warn("auth.oidc.discovery_failed", map[string]any{"providerId": p.ID, "errorType": fmt.Sprintf("%T", err)})
		return discoveryResult{}, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return discoveryResult{}, false
	}
	var doc struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
		EndSessionEndpoint    string `json:"end_session_endpoint"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return discoveryResult{}, false
	}
	if doc.Issuer != "" {
		if u, err := url.Parse(doc.Issuer); err != nil || !isHTTPURL(u) {
			return discoveryResult{}, false
		}
	}
	endSession := ""
	if doc.EndSessionEndpoint != "" {
		if u, err := url.Parse(doc.EndSessionEndpoint); err == nil && isHTTPURL(u) {
			endSession = doc.EndSessionEndpoint
		}
	}
	// requireIdTokenVerification: the provider is skipped without a usable
	// issuer + jwks_uri; and without authorization/token endpoints.
	res := discoveryResult{endSession: endSession,
		usable: doc.AuthorizationEndpoint != "" && doc.TokenEndpoint != "" && doc.Issuer != "" && doc.JWKSURI != ""}
	r.mu.Lock()
	r.cache[p.ID] = res
	r.mu.Unlock()
	return res, true
}

func isHTTPURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return s == "http" || s == "https"
}

// endSessionURL mirrors createEndSessionURL({idToken, postLogoutRedirectURI, state}).
func endSessionURL(endpoint, clientID, idToken, postLogoutRedirectURI, state string) string {
	u, err := url.Parse(endpoint)
	if err != nil || !isHTTPURL(u) {
		return ""
	}
	params := newSearchParams(u.RawQuery)
	if idToken != "" {
		params.set("id_token_hint", idToken)
	}
	if postLogoutRedirectURI != "" {
		params.set("post_logout_redirect_uri", postLogoutRedirectURI)
		params.set("client_id", clientID)
		if state != "" {
			params.set("state", state)
		}
	} else if idToken == "" {
		params.set("client_id", clientID)
	}
	u.RawQuery = params.encode()
	return u.String()
}

// searchParams is an ordered URLSearchParams (set replaces the first entry
// and drops later duplicates; serialisation is form-encoded).
type searchParams struct{ keys, values []string }

func newSearchParams(raw string) *searchParams {
	p := &searchParams{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		k, _ = url.QueryUnescape(k)
		v, _ = url.QueryUnescape(v)
		p.keys, p.values = append(p.keys, k), append(p.values, v)
	}
	return p
}

func (p *searchParams) set(k, v string) {
	found := false
	keys, values := p.keys[:0:0], p.values[:0:0]
	for i, key := range p.keys {
		if key != k {
			keys, values = append(keys, key), append(values, p.values[i])
		} else if !found {
			found = true
			keys, values = append(keys, k), append(values, v)
		}
	}
	if !found {
		keys, values = append(keys, k), append(values, v)
	}
	p.keys, p.values = keys, values
}

func (p *searchParams) encode() string {
	parts := make([]string, len(p.keys))
	for i := range p.keys {
		parts[i] = formEncode(p.keys[i]) + "=" + formEncode(p.values[i])
	}
	return strings.Join(parts, "&")
}

// providerLogoutURL mirrors the providerLogoutResult block of signOut: the
// user's accounts with an end-session-capable provider, newest first, one
// attempt per provider.
func (e *Engine) providerLogoutURL(ctx context.Context, userID, callbackURL, state string) string {
	if len(e.providers.generic) == 0 {
		return ""
	}
	rows, err := e.d.DB.System().Query(ctx, `select provider_id, id_token from accounts where user_id = $1 order by updated_at desc, id desc`, userID)
	if err != nil {
		logx.Error("auth.sign_out.provider_logout_failed", map[string]any{"errorType": fmt.Sprintf("%T", err)})
		return ""
	}
	type account struct {
		providerID string
		idToken    *string
	}
	var accounts []account
	for rows.Next() {
		var a account
		if err := rows.Scan(&a.providerID, &a.idToken); err != nil {
			rows.Close()
			return ""
		}
		accounts = append(accounts, a)
	}
	rows.Close()
	byID := map[string]genericOAuthProvider{}
	for _, p := range e.providers.generic {
		byID[p.ID] = p
	}
	postLogout := ""
	if callbackURL != "" {
		if u := resolveAgainst(e.authBaseURL, callbackURL); u != nil {
			postLogout = u.String()
		}
	}
	seen := map[string]bool{}
	for _, a := range accounts {
		p, ok := byID[a.providerID]
		if !ok || seen[a.providerID] {
			continue
		}
		seen[a.providerID] = true
		d, ok := e.endSession.discover(ctx, p)
		if !ok || !d.usable || d.endSession == "" {
			continue
		}
		idToken := ""
		if a.idToken != nil {
			idToken = *a.idToken
		}
		if u := endSessionURL(d.endSession, p.ClientID, idToken, postLogout, state); u != "" {
			return u
		}
	}
	return ""
}
