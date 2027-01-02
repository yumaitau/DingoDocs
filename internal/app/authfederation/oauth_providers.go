package authfederation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// OAuth providers: ports of better-auth's google/github social providers
// and the genericOAuth plugin (microsoftEntraId + OIDC discovery), with the
// options src/lib/auth/providers.ts passes.

// OAuthTokens mirrors OAuth2Tokens (getOAuth2Tokens).
type OAuthTokens struct {
	TokenType             string
	AccessToken           string
	RefreshToken          string
	AccessTokenExpiresAt  *time.Time
	RefreshTokenExpiresAt *time.Time
	Scopes                []string
	IDToken               string
}

// OAuthUser is result.user (name, email, image, emailVerified).
type OAuthUser struct {
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	Image         string `json:"image,omitempty"`
	EmailVerified bool   `json:"emailVerified"`
}

// OAuthUserInfo is { user, data }.
type OAuthUserInfo struct {
	User OAuthUser
	Data map[string]any
}

// OAuthProvider is the runtime provider.
type OAuthProvider interface {
	ID() string
	// Issuer is the discovered issuer (generic OIDC); "" for social providers.
	Issuer() string
	// SessionIssuer is the issuer recorded in session provenance (including
	// Google's OIDC issuer); "" for non-OIDC social providers like GitHub.
	SessionIssuer() string
	// ClientID is the OAuth client identifier recorded in session provenance.
	ClientID() string
	// AuthMethod is "oidc" for OIDC providers and "oauth" for plain OAuth2.
	AuthMethod() string
	RequiresIDTokenNonce() bool
	AuthorizationURL(ctx context.Context, p AuthURLParams) (string, error)
	ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI string) (*OAuthTokens, error)
	UserInfo(ctx context.Context, t *OAuthTokens, expectedNonce string) (*OAuthUserInfo, error)
	AccountSubject(t *OAuthTokens, profile map[string]any) string
	Refresh(ctx context.Context, refreshToken string) (*OAuthTokens, error)
	// VerifyIDToken returns false when the provider has no ID token config.
	VerifyIDToken(ctx context.Context, token, nonce string) bool
	SupportsIDToken() bool
	UserInfoFromIDToken(ctx context.Context, token string) (*OAuthUserInfo, error)
}

// AuthURLParams are createAuthorizationURL's inputs.
type AuthURLParams struct {
	State, CodeVerifier, Nonce, RedirectURI, LoginHint string
	Scopes                                             []string
	AdditionalParams                                   map[string]string
}

var reservedAuthParams = map[string]bool{"state": true, "client_id": true, "redirect_uri": true, "response_type": true, "code_challenge": true, "code_challenge_method": true, "nonce": true, "scope": true}

type authURLInput struct {
	endpoint, clientID, state, codeVerifier, redirectURI, loginHint, nonce, prompt, accessType, hd string
	scopes                                                                                         []string
	additional                                                                                     []kv
}

type kv struct{ k, v string }

// createAuthorizationURL mirrors @better-auth/core createAuthorizationURL.
func createAuthorizationURL(in authURLInput) (string, error) {
	u, err := url.Parse(in.endpoint)
	if err != nil {
		return "", err
	}
	sp := &searchParams{}
	sp.Set("response_type", "code")
	sp.Set("client_id", in.clientID)
	sp.Set("state", in.state)
	if len(in.scopes) > 0 {
		sp.Set("scope", strings.Join(in.scopes, " "))
	}
	sp.Set("redirect_uri", in.redirectURI)
	if in.loginHint != "" {
		sp.Set("login_hint", in.loginHint)
	}
	if in.nonce != "" {
		sp.Set("nonce", in.nonce)
	}
	if in.prompt != "" {
		sp.Set("prompt", in.prompt)
	}
	if in.hd != "" {
		sp.Set("hd", in.hd)
	}
	if in.accessType != "" {
		sp.Set("access_type", in.accessType)
	}
	if in.codeVerifier != "" {
		sum := sha256.Sum256([]byte(in.codeVerifier))
		sp.Set("code_challenge_method", "S256")
		sp.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	}
	for _, p := range in.additional {
		if !reservedAuthParams[p.k] {
			sp.Set(p.k, p.v)
		}
	}
	// withoutQueryParams + appendQueryParams: keep the endpoint's other
	// query text as-is, then append ours.
	existing := ""
	if u.RawQuery != "" {
		var keep []string
		for _, pair := range strings.Split(u.RawQuery, "&") {
			name, _, _ := strings.Cut(pair, "=")
			name, _ = url.QueryUnescape(name)
			if _, dup := sp.Get(name); pair != "" && !dup {
				keep = append(keep, pair)
			}
		}
		existing = strings.Join(keep, "&")
	}
	if existing != "" {
		u.RawQuery = existing + "&" + sp.Encode()
	} else {
		u.RawQuery = sp.Encode()
	}
	return u.String(), nil
}

// httpClient refuses redirects (fetchRefusingRedirects).
type oauthHTTP struct{ client *http.Client }

func newOAuthHTTP(c *http.Client) *oauthHTTP {
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &oauthHTTP{client: &cc}
}

func (h *oauthHTTP) do(ctx context.Context, method, endpoint string, body url.Values, headers map[string]string, into any) (int, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(body.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return res.StatusCode, fmt.Errorf("The OAuth endpoint %q returned an HTTP redirect", endpoint)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode >= 400 {
		return res.StatusCode, fmt.Errorf("oauth endpoint %s: status %d", endpoint, res.StatusCode)
	}
	if into != nil {
		if err := json.Unmarshal(b, into); err != nil {
			return res.StatusCode, err
		}
	}
	return res.StatusCode, nil
}

// maxOAuthTokenTTLSeconds bounds expires_in values so huge provider numbers
// never overflow int64 time.Duration into negative timestamps.
const maxOAuthTokenTTLSeconds = 10 * 365 * 24 * 60 * 60

func tokenExpiresAt(now time.Time, raw any) *time.Time {
	s := numberOf(raw)
	if math.IsNaN(s) || math.IsInf(s, 0) || s <= 0 {
		return nil
	}
	if s > maxOAuthTokenTTLSeconds {
		s = maxOAuthTokenTTLSeconds
	}
	at := now.Add(time.Duration(s * float64(time.Second)))
	return &at
}

func isHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")
}

// tokenResponse parsing (getOAuth2Tokens).
func parseTokens(data map[string]any) *OAuthTokens {
	t := &OAuthTokens{}
	t.TokenType, _ = data["token_type"].(string)
	t.AccessToken, _ = data["access_token"].(string)
	t.RefreshToken, _ = data["refresh_token"].(string)
	t.IDToken, _ = data["id_token"].(string)
	now := time.Now()
	t.AccessTokenExpiresAt = tokenExpiresAt(now, data["expires_in"])
	t.RefreshTokenExpiresAt = tokenExpiresAt(now, data["refresh_token_expires_in"])
	switch sc := data["scope"].(type) {
	case string:
		t.Scopes = strings.Fields(sc)
	case []any:
		for _, s := range sc {
			if str, ok := s.(string); ok && strings.TrimSpace(str) != "" {
				t.Scopes = append(t.Scopes, strings.TrimSpace(str))
			}
		}
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	return t
}

func numberOf(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	}
	return 0
}

// tokenRequest: client_secret_post when a secret exists (default auth).
func (h *oauthHTTP) tokenRequest(ctx context.Context, endpoint, clientID, clientSecret string, form url.Values) (map[string]any, error) {
	if clientSecret != "" {
		form.Set("client_id", clientID)
		form.Set("client_secret", clientSecret)
	} else if clientID != "" {
		form.Set("client_id", clientID)
	}
	var data map[string]any
	if _, err := h.do(ctx, http.MethodPost, endpoint, form, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
	}, &data); err != nil {
		return nil, err
	}
	return data, nil
}

func (h *oauthHTTP) exchange(ctx context.Context, endpoint, clientID, clientSecret, code, codeVerifier, redirectURI string) (*OAuthTokens, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	form.Set("redirect_uri", redirectURI)
	data, err := h.tokenRequest(ctx, endpoint, clientID, clientSecret, form)
	if err != nil {
		return nil, err
	}
	return parseTokens(data), nil
}

func (h *oauthHTTP) refresh(ctx context.Context, endpoint, clientID, clientSecret, refreshToken string) (*OAuthTokens, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	data, err := h.tokenRequest(ctx, endpoint, clientID, clientSecret, form)
	if err != nil {
		return nil, err
	}
	return parseTokens(data), nil
}

// ---------------------------------------------------------------------------
// ID tokens.

type idTokenConfig struct {
	jwksURL     string
	issuers     []string
	audience    string
	algorithms  []jose.SignatureAlgorithm
	maxTokenAge time.Duration
	http        *oauthHTTP
	mu          sync.Mutex
	keys        *jose.JSONWebKeySet
	fetchedAt   time.Time
}

func (c *idTokenConfig) keySet(ctx context.Context, refresh bool) (*jose.JSONWebKeySet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && !refresh && time.Since(c.fetchedAt) < 10*time.Minute {
		return c.keys, nil
	}
	var set jose.JSONWebKeySet
	if _, err := c.http.do(ctx, http.MethodGet, c.jwksURL, nil, map[string]string{"Accept": "application/json"}, &set); err != nil {
		return nil, err
	}
	c.keys, c.fetchedAt = &set, time.Now()
	return c.keys, nil
}

var defaultIDTokenAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512, jose.PS256, jose.PS384, jose.PS512, jose.EdDSA}

// filterIDTokenAlgs restricts OIDC discovery id_token_signing_alg_values_supported
// to asymmetric signature algorithms in defaultIDTokenAlgs (never "none" or HS*).
func filterIDTokenAlgs(advertised []string) []jose.SignatureAlgorithm {
	var out []jose.SignatureAlgorithm
	for _, raw := range advertised {
		alg := jose.SignatureAlgorithm(raw)
		for _, allowed := range defaultIDTokenAlgs {
			if alg == allowed {
				out = append(out, alg)
				break
			}
		}
	}
	return out
}

// verify mirrors verifyIdToken: signature (JWKS), iss, aud, exp/nbf/iat
// with 30s tolerance, required claims, maxTokenAge, nonce.
func (c *idTokenConfig) verify(ctx context.Context, token, nonce string) (map[string]any, error) {
	algs := c.algorithms
	if len(algs) == 0 {
		algs = defaultIDTokenAlgs
	}
	parsed, err := jwt.ParseSigned(token, algs)
	if err != nil {
		return nil, err
	}
	var kid string
	if len(parsed.Headers) > 0 {
		kid = parsed.Headers[0].KeyID
	}
	var claims jwt.Claims
	var raw map[string]any
	verified := false
	for attempt := 0; attempt < 2 && !verified; attempt++ {
		set, err := c.keySet(ctx, attempt == 1)
		if err != nil {
			return nil, err
		}
		keys := set.Keys
		if kid != "" {
			keys = set.Key(kid)
		}
		for _, k := range keys {
			if parsed.Claims(k.Key, &claims, &raw) == nil {
				verified = true
				break
			}
		}
	}
	if !verified {
		return nil, errors.New("ID token signature verification failed")
	}
	for _, req := range []string{"iss", "sub", "aud", "exp", "iat"} {
		if _, ok := raw[req]; !ok {
			return nil, fmt.Errorf("missing required claim %s", req)
		}
	}
	issOK := false
	for _, iss := range c.issuers {
		if claims.Issuer == iss {
			issOK = true
		}
	}
	if !issOK {
		return nil, errors.New("unexpected iss claim")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{c.audience}, Time: time.Now()}, 30*time.Second); err != nil {
		return nil, err
	}
	if c.maxTokenAge > 0 && claims.IssuedAt != nil && time.Since(claims.IssuedAt.Time()) > c.maxTokenAge+30*time.Second {
		return nil, errors.New("id token too old")
	}
	if nonce != "" {
		if n, _ := raw["nonce"].(string); subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 {
			return nil, errors.New("ID token nonce does not match")
		}
	}
	return raw, nil
}

func decodeJWTClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func parseStringBoolean(v any) *bool {
	t, f := true, false
	switch x := v.(type) {
	case bool:
		return &x
	case string:
		if x == "true" {
			return &t
		}
		if x == "false" {
			return &f
		}
	}
	return nil
}

func boolOf(v any) bool {
	if b := parseStringBoolean(v); b != nil {
		return *b
	}
	return false
}

func strOf(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// ---------------------------------------------------------------------------
// Google.

type googleProvider struct {
	cfg  ProviderConfig
	http *oauthHTTP
	id   *idTokenConfig
}

func newGoogle(cfg ProviderConfig, h *oauthHTTP) *googleProvider {
	return &googleProvider{cfg: cfg, http: h, id: &idTokenConfig{
		jwksURL: "https://www.googleapis.com/oauth2/v3/certs", issuers: []string{"https://accounts.google.com", "accounts.google.com"},
		audience: cfg.ClientID, algorithms: []jose.SignatureAlgorithm{jose.RS256}, maxTokenAge: time.Hour, http: h,
	}}
}

func (g *googleProvider) ID() string                 { return "google" }
func (g *googleProvider) Issuer() string             { return "" }
func (g *googleProvider) SessionIssuer() string      { return "https://accounts.google.com" }
func (g *googleProvider) ClientID() string           { return g.cfg.ClientID }
func (g *googleProvider) AuthMethod() string         { return "oidc" }
func (g *googleProvider) RequiresIDTokenNonce() bool { return false }
func (g *googleProvider) SupportsIDToken() bool      { return true }

func (g *googleProvider) AuthorizationURL(_ context.Context, p AuthURLParams) (string, error) {
	if p.CodeVerifier == "" {
		return "", errors.New("codeVerifier is required for Google")
	}
	scopes := append([]string{"email", "profile", "openid"}, p.Scopes...)
	additional := []kv{{"include_granted_scopes", "true"}}
	for k, v := range p.AdditionalParams {
		additional = append(additional, kv{k, v})
	}
	return createAuthorizationURL(authURLInput{
		endpoint: "https://accounts.google.com/o/oauth2/v2/auth", clientID: g.cfg.ClientID, state: p.State,
		codeVerifier: p.CodeVerifier, redirectURI: p.RedirectURI, loginHint: p.LoginHint, scopes: scopes, additional: additional,
	})
}

func (g *googleProvider) ExchangeCode(ctx context.Context, code, verifier, redirectURI string) (*OAuthTokens, error) {
	return g.http.exchange(ctx, "https://oauth2.googleapis.com/token", g.cfg.ClientID, g.cfg.ClientSecret, code, verifier, redirectURI)
}

func (g *googleProvider) Refresh(ctx context.Context, rt string) (*OAuthTokens, error) {
	return g.http.refresh(ctx, "https://oauth2.googleapis.com/token", g.cfg.ClientID, g.cfg.ClientSecret, rt)
}

func (g *googleProvider) UserInfo(_ context.Context, t *OAuthTokens, _ string) (*OAuthUserInfo, error) {
	if t.IDToken == "" {
		return nil, nil
	}
	claims := decodeJWTClaims(t.IDToken)
	if claims == nil {
		return nil, errors.New("invalid id token")
	}
	return &OAuthUserInfo{User: OAuthUser{
		Name: strOf(claims["name"]), Email: strOf(claims["email"]), Image: strOf(claims["picture"]), EmailVerified: boolOf(claims["email_verified"]),
	}, Data: claims}, nil
}

func (g *googleProvider) UserInfoFromIDToken(ctx context.Context, token string) (*OAuthUserInfo, error) {
	return g.UserInfo(ctx, &OAuthTokens{IDToken: token}, "")
}

func (g *googleProvider) AccountSubject(_ *OAuthTokens, profile map[string]any) string {
	return strOf(profile["sub"])
}

func (g *googleProvider) VerifyIDToken(ctx context.Context, token, nonce string) bool {
	_, err := g.id.verify(ctx, token, nonce)
	return err == nil
}

// ---------------------------------------------------------------------------
// GitHub.

type githubProvider struct {
	cfg  ProviderConfig
	http *oauthHTTP
	api  string // https://api.github.com (tests override)
	web  string // https://github.com
}

func newGitHub(cfg ProviderConfig, h *oauthHTTP) *githubProvider {
	return &githubProvider{cfg: cfg, http: h, api: "https://api.github.com", web: "https://github.com"}
}

func (g *githubProvider) ID() string                 { return "github" }
func (g *githubProvider) Issuer() string             { return "" }
func (g *githubProvider) SessionIssuer() string      { return "" }
func (g *githubProvider) ClientID() string           { return g.cfg.ClientID }
func (g *githubProvider) AuthMethod() string         { return "oauth" }
func (g *githubProvider) RequiresIDTokenNonce() bool { return false }
func (g *githubProvider) SupportsIDToken() bool      { return false }
func (g *githubProvider) VerifyIDToken(context.Context, string, string) bool {
	return false
}
func (g *githubProvider) UserInfoFromIDToken(context.Context, string) (*OAuthUserInfo, error) {
	return nil, nil
}

func (g *githubProvider) AuthorizationURL(_ context.Context, p AuthURLParams) (string, error) {
	scopes := append([]string{"read:user", "user:email"}, p.Scopes...)
	var additional []kv
	for k, v := range p.AdditionalParams {
		additional = append(additional, kv{k, v})
	}
	return createAuthorizationURL(authURLInput{
		endpoint: g.web + "/login/oauth/authorize", clientID: g.cfg.ClientID, state: p.State, codeVerifier: p.CodeVerifier,
		redirectURI: p.RedirectURI, loginHint: p.LoginHint, scopes: scopes, additional: additional,
	})
}

func (g *githubProvider) ExchangeCode(ctx context.Context, code, verifier, redirectURI string) (*OAuthTokens, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	form.Set("redirect_uri", redirectURI)
	data, err := g.http.tokenRequest(ctx, g.web+"/login/oauth/access_token", g.cfg.ClientID, g.cfg.ClientSecret, form)
	if err != nil {
		return nil, nil // GitHub errors return null tokens -> invalid_code
	}
	if _, has := data["error"]; has {
		return nil, nil
	}
	return parseTokens(data), nil
}

func (g *githubProvider) Refresh(ctx context.Context, rt string) (*OAuthTokens, error) {
	return g.http.refresh(ctx, g.web+"/login/oauth/access_token", g.cfg.ClientID, g.cfg.ClientSecret, rt)
}

func (g *githubProvider) UserInfo(ctx context.Context, t *OAuthTokens, _ string) (*OAuthUserInfo, error) {
	var profile map[string]any
	if _, err := g.http.do(ctx, http.MethodGet, g.api+"/user", nil, map[string]string{"User-Agent": "better-auth", "Authorization": "Bearer " + t.AccessToken}, &profile); err != nil {
		return nil, nil
	}
	var emails []map[string]any
	_, _ = g.http.do(ctx, http.MethodGet, g.api+"/user/emails", nil, map[string]string{"User-Agent": "better-auth", "Authorization": "Bearer " + t.AccessToken}, &emails)
	if strOf(profile["email"]) == "" && len(emails) > 0 {
		pick := emails[0]
		for _, e := range emails {
			if boolOf(e["primary"]) {
				pick = e
				break
			}
		}
		profile["email"] = pick["email"]
	}
	verified := false
	for _, e := range emails {
		if strOf(e["email"]) == strOf(profile["email"]) {
			verified = boolOf(e["verified"])
			break
		}
	}
	name := strOf(profile["name"])
	if name == "" {
		name = strOf(profile["login"])
	}
	return &OAuthUserInfo{User: OAuthUser{Name: name, Email: strOf(profile["email"]), Image: strOf(profile["avatar_url"]), EmailVerified: verified}, Data: profile}, nil
}

func (g *githubProvider) AccountSubject(_ *OAuthTokens, profile map[string]any) string {
	return strOf(profile["id"])
}

// ---------------------------------------------------------------------------
// Generic OAuth (genericOAuth plugin): Entra ID helper and custom OIDC.

type discoveryDoc struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
}

type genericProvider struct {
	cfg              ProviderConfig
	http             *oauthHTTP
	authorizationURL string
	tokenURL         string
	userInfoURL      string
	issuer           string
	isOIDC           bool
	id               *idTokenConfig
}

// buildGeneric mirrors buildProviders for one config; nil when discovery
// leaves the provider unusable (it is retried on the next request).
func buildGeneric(ctx context.Context, cfg ProviderConfig, h *oauthHTTP) (*genericProvider, error) {
	g := &genericProvider{cfg: cfg, http: h}
	if cfg.Kind == "entra" {
		g.authorizationURL = "https://login.microsoftonline.com/" + cfg.TenantID + "/oauth2/v2.0/authorize"
		g.tokenURL = "https://login.microsoftonline.com/" + cfg.TenantID + "/oauth2/v2.0/token"
		g.userInfoURL = "https://graph.microsoft.com/oidc/userinfo"
	}
	var doc discoveryDoc
	if _, err := h.do(ctx, http.MethodGet, cfg.DiscoveryURL, nil, map[string]string{"Accept": "application/json"}, &doc); err == nil {
		if doc.Issuer != "" {
			if _, err := url.ParseRequestURI(doc.Issuer); err != nil {
				doc = discoveryDoc{}
			}
		}
		if g.authorizationURL == "" {
			g.authorizationURL = doc.AuthorizationEndpoint
		}
		if g.tokenURL == "" {
			g.tokenURL = doc.TokenEndpoint
		}
		if g.userInfoURL == "" {
			g.userInfoURL = doc.UserinfoEndpoint
		}
		g.issuer = doc.Issuer
		g.isOIDC = len(doc.SigningAlgs) > 0
		if doc.JWKSURI != "" && doc.Issuer != "" {
			base, err := url.Parse(cfg.DiscoveryURL)
			if err != nil || base == nil {
				return nil, fmt.Errorf("Provider %q: invalid discovery URL", cfg.ID)
			}
			ref, err := url.Parse(doc.JWKSURI)
			if err != nil {
				return nil, fmt.Errorf("Provider %q: invalid jwks_uri", cfg.ID)
			}
			jwksURL := base.ResolveReference(ref).String()
			if !isHTTPURL(jwksURL) {
				return nil, fmt.Errorf("Provider %q: invalid jwks_uri", cfg.ID)
			}
			var algs []jose.SignatureAlgorithm
			if g.isOIDC {
				algs = filterIDTokenAlgs(doc.SigningAlgs)
			}
			g.id = &idTokenConfig{jwksURL: jwksURL, issuers: []string{doc.Issuer}, audience: cfg.ClientID, algorithms: algs, http: h}
		}
	}
	if !isHTTPURL(g.authorizationURL) || !isHTTPURL(g.tokenURL) {
		return nil, fmt.Errorf("Provider %q: discovery left no usable authorization endpoint or token exchange. Provider skipped.", cfg.ID)
	}
	if g.userInfoURL != "" && !isHTTPURL(g.userInfoURL) {
		g.userInfoURL = ""
	}
	if cfg.RequireIDTokenVerification && g.id == nil {
		return nil, fmt.Errorf("Provider %q: requires verified ID tokens, but discovery did not provide a usable issuer and jwks_uri. Provider skipped.", cfg.ID)
	}
	return g, nil
}

func (g *genericProvider) ID() string            { return g.cfg.ID }
func (g *genericProvider) Issuer() string        { return g.issuer }
func (g *genericProvider) SessionIssuer() string { return g.issuer }
func (g *genericProvider) ClientID() string      { return g.cfg.ClientID }
func (g *genericProvider) AuthMethod() string {
	if g.isOIDC || g.issuer != "" || g.cfg.Kind == "entra" {
		return "oidc"
	}
	return "oauth"
}
func (g *genericProvider) RequiresIDTokenNonce() bool { return g.id != nil }
func (g *genericProvider) SupportsIDToken() bool      { return g.id != nil }

func (g *genericProvider) AuthorizationURL(_ context.Context, p AuthURLParams) (string, error) {
	scopes := append(append([]string{}, p.Scopes...), g.cfg.Scopes...)
	hasOpenID := false
	for _, s := range scopes {
		if s == "openid" {
			hasOpenID = true
		}
	}
	if g.isOIDC && !hasOpenID {
		scopes = append([]string{"openid"}, scopes...)
	}
	verifier := ""
	if g.cfg.PKCE {
		verifier = p.CodeVerifier
	}
	var additional []kv
	for k, v := range p.AdditionalParams {
		additional = append(additional, kv{k, v})
	}
	return createAuthorizationURL(authURLInput{
		endpoint: g.authorizationURL, clientID: g.cfg.ClientID, state: p.State, codeVerifier: verifier, scopes: scopes,
		redirectURI: p.RedirectURI, nonce: p.Nonce, loginHint: p.LoginHint, additional: additional,
	})
}

func (g *genericProvider) ExchangeCode(ctx context.Context, code, verifier, redirectURI string) (*OAuthTokens, error) {
	if !g.cfg.PKCE {
		verifier = ""
	}
	return g.http.exchange(ctx, g.tokenURL, g.cfg.ClientID, g.cfg.ClientSecret, code, verifier, redirectURI)
}

func (g *genericProvider) Refresh(ctx context.Context, rt string) (*OAuthTokens, error) {
	return g.http.refresh(ctx, g.tokenURL, g.cfg.ClientID, g.cfg.ClientSecret, rt)
}

func (g *genericProvider) VerifyIDToken(ctx context.Context, token, nonce string) bool {
	if g.id == nil || len(strings.Split(token, ".")) != 3 {
		return false
	}
	_, err := g.id.verify(ctx, token, nonce)
	return err == nil
}

// rawUserInfo mirrors c.getUserInfo (Entra helper) or fetchUserInfo.
func (g *genericProvider) rawUserInfo(ctx context.Context, t *OAuthTokens, idClaims map[string]any) map[string]any {
	if g.cfg.Kind == "entra" {
		return g.entraUserInfo(ctx, t)
	}
	if t.IDToken != "" {
		decoded := idClaims
		if decoded == nil {
			decoded = decodeJWTClaims(t.IDToken)
		}
		if decoded != nil && strOf(decoded["sub"]) != "" && strOf(decoded["email"]) != "" {
			out := map[string]any{}
			for k, v := range decoded {
				out[k] = v
			}
			if _, ok := out["id"]; !ok {
				out["id"] = decoded["sub"]
			}
			if _, ok := out["image"]; !ok {
				out["image"] = decoded["picture"]
			}
			out["emailVerified"] = boolOf(decoded["email_verified"])
			return out
		}
	}
	if g.userInfoURL == "" || t.AccessToken == "" {
		return nil
	}
	var data map[string]any
	if _, err := g.http.do(ctx, http.MethodGet, g.userInfoURL, nil, map[string]string{"Authorization": "Bearer " + t.AccessToken}, &data); err != nil || data == nil {
		return nil
	}
	data["emailVerified"] = boolOf(data["email_verified"])
	data["image"] = data["picture"]
	return data
}

func entraName(p map[string]any) string {
	if n := strOf(p["name"]); n != "" {
		return n
	}
	given := strOf(p["given_name"])
	if given == "" {
		given = strOf(p["givenname"])
	}
	family := strOf(p["family_name"])
	if family == "" {
		family = strOf(p["familyname"])
	}
	return strings.TrimSpace(given + " " + family)
}

func (g *genericProvider) entraUserInfo(ctx context.Context, t *OAuthTokens) map[string]any {
	if t.IDToken == "" {
		return nil
	}
	claims := decodeJWTClaims(t.IDToken)
	if claims == nil {
		return nil
	}
	oid := strings.TrimSpace(strOf(claims["oid"]))
	if oid == "" {
		return nil
	}
	out := map[string]any{}
	for k, v := range claims {
		out[k] = v
	}
	email := strOf(claims["email"])
	verified := false
	if email != "" {
		verified = boolOf(claims["email_verified"])
	}
	if t.AccessToken != "" && g.userInfoURL != "" {
		var profile map[string]any
		if _, err := g.http.do(ctx, http.MethodGet, g.userInfoURL, nil, map[string]string{"Authorization": "Bearer " + t.AccessToken}, &profile); err == nil && profile != nil && strOf(claims["sub"]) != "" && strOf(profile["sub"]) == strOf(claims["sub"]) {
			merged := map[string]any{}
			for k, v := range profile {
				merged[k] = v
			}
			for k, v := range claims {
				merged[k] = v
			}
			out = merged
			if email == "" {
				email = strOf(profile["email"])
			}
			if email != "" {
				if v, ok := claims["email_verified"]; ok {
					verified = boolOf(v)
				} else {
					verified = boolOf(profile["email_verified"])
				}
			}
			if out["name"] = entraName(claims); out["name"] == "" {
				out["name"] = entraName(profile)
			}
			if pic := strOf(claims["picture"]); pic != "" {
				out["image"] = pic
			} else {
				out["image"] = profile["picture"]
			}
		}
	}
	if _, set := out["name"]; !set || out["name"] == nil {
		out["name"] = entraName(claims)
	}
	if email == "" {
		email = oid + "@microsoft-entra-id.placeholder.invalid"
		verified = false
	}
	out["email"] = email
	out["emailVerified"] = verified
	if _, set := out["image"]; !set {
		out["image"] = claims["picture"]
	}
	return out
}

func (g *genericProvider) resolveUserInfo(ctx context.Context, t *OAuthTokens, idClaims map[string]any) *OAuthUserInfo {
	raw := g.rawUserInfo(ctx, t, idClaims)
	if raw == nil {
		return nil
	}
	requiresSubjectMatch := g.cfg.Kind != "entra" || raw["sub"] != nil
	if idClaims != nil && idClaims["sub"] != nil && requiresSubjectMatch && strOf(raw["sub"]) != strOf(idClaims["sub"]) {
		return nil
	}
	return &OAuthUserInfo{User: OAuthUser{
		Email: strOf(raw["email"]), EmailVerified: boolOf(raw["emailVerified"]), Image: strOf(raw["image"]), Name: strOf(raw["name"]),
	}, Data: raw}
}

func (g *genericProvider) UserInfo(ctx context.Context, t *OAuthTokens, expectedNonce string) (*OAuthUserInfo, error) {
	if (g.cfg.RequireIDTokenVerification || expectedNonce != "") && (t.IDToken == "" || g.id == nil) {
		return nil, nil
	}
	if t.IDToken == "" || g.id == nil {
		return g.resolveUserInfo(ctx, t, nil), nil
	}
	claims, err := g.id.verify(ctx, t.IDToken, expectedNonce)
	if err != nil {
		return nil, nil
	}
	return g.resolveUserInfo(ctx, t, claims), nil
}

func (g *genericProvider) UserInfoFromIDToken(ctx context.Context, token string) (*OAuthUserInfo, error) {
	var claims map[string]any
	if g.id != nil {
		claims = decodeJWTClaims(token)
		if claims == nil {
			return nil, nil
		}
	}
	return g.resolveUserInfo(ctx, &OAuthTokens{IDToken: token}, claims), nil
}

func (g *genericProvider) AccountSubject(t *OAuthTokens, profile map[string]any) string {
	if g.cfg.Kind == "entra" {
		return strOf(profile["oid"])
	}
	if !g.isOIDC {
		return strOf(profile["id"])
	}
	if g.id != nil && t != nil && t.IDToken != "" {
		return strOf(decodeJWTClaims(t.IDToken)["sub"])
	}
	return strOf(profile["sub"])
}

// ---------------------------------------------------------------------------
// Registry.

type providerRegistry struct {
	mu      sync.Mutex
	config  *ProviderConfiguration
	http    *oauthHTTP
	social  []OAuthProvider
	generic map[string]*genericProvider
}

func newProviderRegistry(cfg *ProviderConfiguration, client *http.Client) *providerRegistry {
	h := newOAuthHTTP(client)
	reg := &providerRegistry{config: cfg, http: h, generic: map[string]*genericProvider{}}
	for _, c := range cfg.Social {
		switch c.Kind {
		case "google":
			reg.social = append(reg.social, newGoogle(c, h))
		case "github":
			reg.social = append(reg.social, newGitHub(c, h))
		}
	}
	return reg
}

// get mirrors getAwaitableValue(socialProviders, id): generic providers
// first (they are prepended), discovery retried lazily when it failed.
func (reg *providerRegistry) get(ctx context.Context, id string) OAuthProvider {
	for _, c := range reg.config.OAuth {
		if c.ID != id {
			continue
		}
		reg.mu.Lock()
		g := reg.generic[id]
		reg.mu.Unlock()
		if g == nil {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			built, err := buildGeneric(dctx, c, reg.http)
			cancel()
			if err != nil {
				return nil
			}
			reg.mu.Lock()
			reg.generic[id] = built
			reg.mu.Unlock()
			g = built
		}
		return g
	}
	for _, p := range reg.social {
		if p.ID() == id {
			return p
		}
	}
	return nil
}
