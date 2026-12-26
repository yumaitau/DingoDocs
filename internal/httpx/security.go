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
	CSPEvidencePreview = "default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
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
func SameOrigin(allowed []string) func(http.Handler) http.Handler {
	set := map[string]bool{}
	for _, o := range allowed {
		if u, err := url.Parse(o); err == nil && u.Host != "" && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
			set[strings.ToLower(u.Scheme+"://"+u.Host)] = true
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if !sameOriginRequest(r, set) || r.Header.Get(ActionHeader) != "1" {
				WriteError(w, r, &apperr.Error{Status: 403, Code: "csrf_failed", Message: "Cross-site request blocked", Name: "CsrfError"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ActionHeader marks SPA-originated mutations.
const ActionHeader = "X-DingoDocs-Action"

func sameOriginRequest(r *http.Request, allowed map[string]bool) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin")
	}
	o := strings.ToLower(origin)
	if allowed[o] {
		return true
	}
	scheme := "http"
	xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if r.TLS != nil || strings.EqualFold(xfp, "https") {
		scheme = "https"
	}
	return o == strings.ToLower(scheme+"://"+r.Host)
}
