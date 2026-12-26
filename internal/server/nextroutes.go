package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
)

// nextHTTPMethods is HTTP_METHODS in next/dist/server/web/http.js.
var nextHTTPMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost,
	http.MethodPut, http.MethodDelete, http.MethodPatch,
}

// nextPathRedirects mirrors Next's two path redirects, both 308 and both
// before routing, for every method and path:
//
//  1. a raw URL path containing "//" or "\\" goes to the path with
//     backslashes turned into slashes and slash runs collapsed
//     (router-utils/resolve-routes.js, normalizeRepeatedSlashes);
//  2. with trailingSlash unset in next.config.ts, "/:path+/" goes to
//     "/:path+" (dist/lib/load-custom-routes.js).
//
// The response matches router-server.js: Location and
// `Refresh: 0;url=<dest>`, the destination as the body, no Content-Type.
// The query string is kept.
func nextPathRedirects(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath, rawQuery, hasQuery := strings.Cut(r.RequestURI, "?")
		if !strings.HasPrefix(rawPath, "/") {
			rawPath, rawQuery, hasQuery = r.URL.EscapedPath(), r.URL.RawQuery, r.URL.RawQuery != ""
		}
		dest := ""
		switch {
		case strings.Contains(rawPath, "//") || strings.Contains(rawPath, `\`):
			dest = repeatedSlashes.ReplaceAllString(strings.ReplaceAll(rawPath, `\`, "/"), "/")
		case len(rawPath) > 1 && strings.HasSuffix(rawPath, "/"):
			dest = strings.TrimSuffix(rawPath, "/")
		}
		if dest == "" {
			next.ServeHTTP(w, r)
			return
		}
		if hasQuery && rawQuery != "" {
			dest += "?" + rawQuery
		}
		h := w.Header()
		h.Set("Location", dest)
		h.Set("Refresh", "0;url="+dest)
		h["Content-Type"] = nil // no sniffed text/plain
		w.WriteHeader(http.StatusPermanentRedirect)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(dest))
		}
	})
}

var repeatedSlashes = regexp.MustCompile(`/{2,}`)

// nextRouteMethods mirrors Next's per-route method handling for /api paths
// (route-modules/app-route/helpers/auto-implement-methods.js and
// AppRouteRouteModule.resolveHandler) on an existing route:
//
//   - a method outside HTTP_METHODS (TRACE, CONNECT, QUERY, FOO) → 400,
//     empty body;
//   - HEAD on a route without HEAD but with GET → the GET handler;
//   - OPTIONS on a route without OPTIONS → 204 with a sorted Allow header;
//   - any other method the route does not implement → 405, empty body, no
//     Allow header.
//
// Paths that exist for no method fall through to the JSON 404. Paths under
// /api/auth/ are the [...all] route.ts and saml/acs route.ts, which export
// exactly GET and POST; the Go auth engine is registered for every method,
// so their method set is fixed here instead of read from the router.
func nextRouteMethods(mux *chi.Mux) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				next.ServeHTTP(w, r)
				return
			}
			routePath := r.URL.Path
			if r.URL.RawPath != "" {
				routePath = r.URL.RawPath
			}
			var implemented []string
			if strings.HasPrefix(r.URL.Path, "/api/auth/") {
				implemented = []string{http.MethodGet, http.MethodPost}
				if slices.Contains(implemented, r.Method) {
					next.ServeHTTP(w, r)
					return
				}
			} else {
				if mux.Match(chi.NewRouteContext(), r.Method, routePath) {
					next.ServeHTTP(w, r)
					return
				}
				for _, m := range nextHTTPMethods {
					if mux.Match(chi.NewRouteContext(), m, routePath) {
						implemented = append(implemented, m)
					}
				}
				if len(implemented) == 0 {
					next.ServeHTTP(w, r) // JSON 404
					return
				}
			}
			switch {
			case !slices.Contains(nextHTTPMethods, r.Method):
				w.WriteHeader(http.StatusBadRequest)
			case r.Method == http.MethodHead && slices.Contains(implemented, http.MethodGet):
				if strings.HasPrefix(r.URL.Path, "/api/auth/") {
					// Next passed the HEAD request to the GET export unchanged;
					// the auth engine answers it as Better Auth did.
					next.ServeHTTP(w, r)
					return
				}
				if rctx := chi.RouteContext(r.Context()); rctx != nil {
					rctx.RouteMethod = http.MethodGet
				}
				next.ServeHTTP(w, r)
			case r.Method == http.MethodOptions:
				allow := append([]string{http.MethodOptions}, implemented...)
				if !slices.Contains(allow, http.MethodHead) && slices.Contains(allow, http.MethodGet) {
					allow = append(allow, http.MethodHead)
				}
				slices.Sort(allow)
				w.Header().Set("Allow", strings.Join(allow, ", "))
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		})
	}
}
