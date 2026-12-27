package authfederation

import (
	"net/url"
	"regexp"
	"strings"
)

// Ports src/lib/auth/saml-paths.ts.
const (
	SAMLPathPrefix  = "/sso/saml"
	SAMLLoginPath   = "/sso/saml/:orgSlug/login"
	SAMLACSPath     = "/sso/saml/:orgSlug/acs"
	SAMLMetadata    = "/sso/saml/:orgSlug/metadata"
	SSODiscoverPath = "/sso/discover"
	SSOContinuePath = "/sso/continue"

	SSOFailedError  = "sso_failed"
	SSOErrorMethod  = "sso"
	SSOFailedMessag = "Single sign-on didn't complete. Ask your administrator to check that your account can use SSO for this organisation."
	SSOTwoFactorMsg = `This account uses an authenticator app. Sign in with your password and code, or ask your administrator to enable "IdP enforces MFA" for single sign-on.`

	// SecondFactorRequiredError mirrors second-factor-session-guard.ts.
	SecondFactorRequiredError = "two_factor_required"
)

// OrganisationSlugPattern mirrors ORGANISATION_SLUG_PATTERN.
var OrganisationSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$`)

// SPURLs are the per-organisation service-provider URLs.
type SPURLs struct {
	EntityID    string `json:"entityId"`
	MetadataURL string `json:"metadataUrl"`
	ACSURL      string `json:"acsUrl"`
	LoginURL    string `json:"loginUrl"`
}

// SAMLServiceProviderURLs mirrors samlServiceProviderUrls(authBaseURL, slug).
func SAMLServiceProviderURLs(authBaseURL, slug string) SPURLs {
	base := strings.TrimRight(authBaseURL, "/") + SAMLPathPrefix + "/" + encodeURIComponent(slug)
	return SPURLs{
		EntityID:    base + "/metadata",
		MetadataURL: base + "/metadata",
		ACSURL:      base + "/acs",
		LoginURL:    base + "/login",
	}
}

// DeploymentAuthBaseURL mirrors deploymentAuthBaseURL() (settings page).
func DeploymentAuthBaseURL(betterAuthURL string) string {
	u := strings.TrimSpace(betterAuthURL)
	if u == "" {
		u = "http://localhost:3000"
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	if parsed.Path != "/" && parsed.Path != "" {
		return strings.TrimRight(u, "/")
	}
	return parsed.Scheme + "://" + parsed.Host + "/api/auth"
}

// encodeURIComponent mirrors the JavaScript function.
func encodeURIComponent(s string) string {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hexByte(c)))
		}
	}
	return b.String()
}

func hexByte(c byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[c>>4], digits[c&15]})
}

// formEncode mirrors URLSearchParams serialisation of one component
// (application/x-www-form-urlencoded: space -> +, *-._ and alnum kept).
func formEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '*', c == '-', c == '.', c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteString("%" + strings.ToUpper(hexByte(c)))
		}
	}
	return b.String()
}

// searchParams is an ordered URLSearchParams.
type searchParams struct{ keys, values []string }

func parseSearchParams(raw string) *searchParams {
	sp := &searchParams{}
	raw = strings.TrimPrefix(raw, "?")
	if raw == "" {
		return sp
	}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		k, _ = url.QueryUnescape(k)
		v, _ = url.QueryUnescape(v)
		sp.keys = append(sp.keys, k)
		sp.values = append(sp.values, v)
	}
	return sp
}

// Set mirrors URLSearchParams.set: replaces the first occurrence and drops
// the rest, or appends.
func (sp *searchParams) Set(key, value string) {
	found := false
	keys, values := sp.keys[:0:0], sp.values[:0:0]
	for i, k := range sp.keys {
		if k == key {
			if found {
				continue
			}
			found = true
			keys, values = append(keys, k), append(values, value)
			continue
		}
		keys, values = append(keys, k), append(values, sp.values[i])
	}
	if !found {
		keys, values = append(keys, key), append(values, value)
	}
	sp.keys, sp.values = keys, values
}

func (sp *searchParams) Get(key string) (string, bool) {
	for i, k := range sp.keys {
		if k == key {
			return sp.values[i], true
		}
	}
	return "", false
}

func (sp *searchParams) Delete(key string) {
	keys, values := sp.keys[:0:0], sp.values[:0:0]
	for i, k := range sp.keys {
		if k != key {
			keys, values = append(keys, k), append(values, sp.values[i])
		}
	}
	sp.keys, sp.values = keys, values
}

func (sp *searchParams) Encode() string {
	parts := make([]string, len(sp.keys))
	for i, k := range sp.keys {
		parts[i] = formEncode(k) + "=" + formEncode(sp.values[i])
	}
	return strings.Join(parts, "&")
}

// withSearchParams returns rawURL with its query replaced by sp (URL.search
// assignment after searchParams mutation).
func withSearchParams(u *url.URL, sp *searchParams) string {
	c := *u
	c.RawQuery = sp.Encode()
	c.ForceQuery = false
	return c.String()
}

// appendQueryParams mirrors @better-auth/core appendQueryParams.
func appendQueryParams(input string, sp *searchParams) string {
	query := sp.Encode()
	if query == "" {
		return input
	}
	u, err := url.Parse(input)
	if err != nil {
		return input
	}
	sep := "&"
	if strings.HasSuffix(u.RawQuery, "&") {
		sep = ""
	}
	if u.RawQuery != "" {
		u.RawQuery = u.RawQuery + sep + query
	} else {
		u.RawQuery = query
	}
	return u.String()
}

const safePathOrigin = "https://dingodocs.invalid"

// isSafeInternalPath mirrors src/lib/security/internal-path.ts.
func isSafeInternalPath(value string) bool {
	if !strings.HasPrefix(value, "/") || len(value) > 2048 {
		return false
	}
	if strings.Contains(value, `\`) || strings.Contains(value, "://") {
		return false
	}
	for _, r := range value {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	pathPart := value
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		pathPart = value[:i]
	}
	if strings.Contains(strings.ToLower(pathPart), "%5c") {
		return false
	}
	base, _ := url.Parse(safePathOrigin + "/")
	ref, err := url.Parse(value)
	if err != nil {
		return false
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme+"://"+resolved.Host != safePathOrigin || resolved.User != nil {
		return false
	}
	p := resolved.EscapedPath()
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

// safeInternalPath mirrors safeInternalPath(value, fallback="/dashboard").
func safeInternalPath(value string) string { return safeInternalPathOr(value, "/dashboard") }

func safeInternalPathOr(value, fallback string) string {
	if value == "" || !isSafeInternalPath(value) {
		return fallback
	}
	base, _ := url.Parse(safePathOrigin + "/")
	ref, _ := url.Parse(value)
	r := base.ResolveReference(ref)
	out := r.EscapedPath()
	if r.RawQuery != "" || r.ForceQuery {
		out += "?" + r.RawQuery
	}
	if r.Fragment != "" {
		out += "#" + r.EscapedFragment()
	}
	return out
}
