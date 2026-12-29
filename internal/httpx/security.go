package httpx

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"dingodocs/internal/apperr"
)

// Content-Security-Policy values from next.config.ts.
const (
	cspDefault = "default-src 'self'; script-src 'self' 'unsafe-inline'%s; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	// /api/v1/evidence/:id/preview
	CSPEvidencePreview = "default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox"
	// /api/(v1|portal)/reports/:id/preview
	CSPReportPreview = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; sandbox"
)

var (
	evidencePreviewPath = regexp.MustCompile(`^/api/v1/evidence/[^/]+/preview$`)
	reportPreviewPath   = regexp.MustCompile(`^/api/(v1|portal)/reports/[^/]+/preview$`)
)

// SecurityHeaders sets the global headers from next.config.ts headers() on
// every response, with the preview CSP overrides. development adds
// 'unsafe-eval' to script-src exactly like NODE_ENV=development did.
// Handlers may still overwrite Content-Security-Policy for their own path,
// but must not weaken it.
func SecurityHeaders(development bool) func(http.Handler) http.Handler {
	eval := ""
	if development {
		eval = " 'unsafe-eval'"
	}
	csp := strings.Replace(cspDefault, "%s", eval, 1)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
			switch {
			case evidencePreviewPath.MatchString(r.URL.Path):
				h.Set("Content-Security-Policy", CSPEvidencePreview)
			case reportPreviewPath.MatchString(r.URL.Path):
				h.Set("Content-Security-Policy", CSPReportPreview)
			default:
				h.Set("Content-Security-Policy", csp)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SameOrigin guards cookie-authenticated mutations (the /api/app/* JSON
// endpoints that replace server actions). Next.js rejected server actions
// whose Origin did not match the host; we require, for every non-GET/HEAD/
// OPTIONS request:
//
//  1. an Origin header equal to the request's own origin, BETTER_AUTH_URL's
//     origin, or one of TRUSTED_ORIGINS; or, when Origin is absent,
//     Sec-Fetch-Site: same-origin; and
//  2. the header X-DingoDocs-Action: 1 (set by web/src/lib/api.ts), which a
//     cross-site HTML form cannot send.
//
// Failure is 403 {"error":{"code":"csrf_failed",...}}.
func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

func canonicalOrigin(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChar(trimmed) || strings.Contains(trimmed, `\`) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, true
}

func SameOrigin(allowed []string) func(http.Handler) http.Handler {
	set := originSet(allowed)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			actionValues := r.Header.Values(ActionHeader)
			if !sameOriginRequest(r, set) || len(actionValues) != 1 || actionValues[0] != "1" {
				WriteError(w, r, &apperr.Error{Status: 403, Code: "csrf_failed", Message: "Cross-site request blocked", Name: "CsrfError"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CrossOriginCookie guards the routes that take a session cookie outside the
// SPA's own API (/api/v1 and friends). SameSite=Lax still sends the cookie from
// another port or a sibling subdomain, so a browser there could otherwise act
// as the signed-in user. API keys (an Authorization header) and clients that
// are not browsers are unaffected. /api/app and /api/auth have their own
// guards.
func CrossOriginCookie(allowed []string, sessionCookie string) func(http.Handler) http.Handler {
	set := originSet(allowed)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet, r.Method == http.MethodHead, r.Method == http.MethodOptions,
				!strings.HasPrefix(r.URL.Path, "/api/"), strings.HasPrefix(r.URL.Path, "/api/app/"), strings.HasPrefix(r.URL.Path, "/api/auth/"),
				r.Header.Get("Authorization") != "",
				r.Header.Get("Origin") == "" && r.Header.Get("Sec-Fetch-Site") == "":
			default:
				if _, err := r.Cookie(sessionCookie); err == nil && !sameOriginRequest(r, set) {
					WriteError(w, r, &apperr.Error{Status: 403, Code: "csrf_failed", Message: "Cross-site request blocked", Name: "CsrfError"})
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ActionHeader marks SPA-originated mutations.
const ActionHeader = "X-DingoDocs-Action"

func originSet(allowed []string) map[string]bool {
	set := map[string]bool{}
	for _, o := range allowed {
		if norm, ok := canonicalOrigin(o); ok {
			set[norm] = true
		}
	}
	return set
}

func sameOriginRequest(r *http.Request, allowed map[string]bool) bool {
	originHeaders := r.Header.Values("Origin")
	if len(originHeaders) > 1 {
		return false
	}
	origin := ""
	if len(originHeaders) == 1 {
		origin = strings.TrimSpace(originHeaders[0])
	}
	if origin == "" {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin")
	}
	// An Origin header must be a bare scheme://host[:port] with no path, query, fragment or userinfo.
	u, err := url.Parse(origin)
	if err != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	o, ok := canonicalOrigin(origin)
	if !ok {
		return false
	}
	if allowed[o] {
		return true
	}
	host := strings.TrimSpace(r.Host)
	if host == "" || hasControlChar(host) || strings.ContainsAny(host, " \t/?#@\\") {
		return false
	}
	scheme := "http"
	xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if r.TLS != nil || strings.EqualFold(xfp, "https") {
		scheme = "https"
	}
	selfOrigin, ok := canonicalOrigin(scheme + "://" + host)
	return ok && o == selfOrigin
}
