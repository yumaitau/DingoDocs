// Package webui serves the embedded Vite build (web/dist, copied into
// internal/webui/static by scripts/build-web.sh) with SPA fallback and
// the src/proxy.ts sign-in redirect for protected paths.
package webui

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/auth/session"
)

// dist holds the built SPA. Only static/.gitkeep is committed (so the embed
// pattern always matches); scripts/build-web.sh copies web/dist here. Without
// a build, a placeholder page is served.
//
//go:embed all:static
var dist embed.FS

// PublicPaths mirrors publicPaths in src/proxy.ts ("/" is also public).
var PublicPaths = []string{"/sign-in", "/sign-up", "/forgot-password", "/reset-password", "/invite", "/icon"}

var publicFile = regexp.MustCompile(`(?i)\.(?:avif|css|gif|ico|jpe?g|js|map|png|svg|txt|webp|woff2?)$`)

var placeholderIndex = []byte(`<!doctype html>
<html lang="en">
  <head><meta charset="UTF-8" /><title>DingoDocs</title></head>
  <body><div id="root">Web UI not built. Run scripts/build-web.sh.</div></body>
</html>
`)

// IsPublic mirrors isPublic() plus the proxy's static-file exemptions.
func IsPublic(p string) bool {
	if p == "/" || strings.HasPrefix(p, "/assets/") || publicFile.MatchString(p) {
		return true
	}
	for _, prefix := range PublicPaths {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

// Handler serves static files from the embedded build (and optional extra
// public dir for /brand, /fonts) and falls back to index.html for client
// routes. Protected paths without a session cookie redirect to
// /sign-in?next=<path+query> exactly like src/proxy.ts (cookie presence only;
// the SPA and API validate the session itself).
type Handler struct {
	files  fs.FS
	index  []byte
	static http.Handler
}

// New builds the handler. Files from ../public (brand, fonts) are already
// in dist because Vite uses it as publicDir.
func New() (*Handler, error) {
	sub, err := fs.Sub(dist, "static")
	if err != nil {
		return nil, err
	}
	index, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		index = placeholderIndex
	}
	return &Handler{files: sub, index: index, static: http.FileServerFS(sub)}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean("/" + strings.ReplaceAll(r.URL.Path, `\`, "/"))
	if !IsPublic(p) && !session.HasSessionCookie(r) {
		w.Header().Set("Cache-Control", "no-store")
		dest := "/sign-in?next=" + url.QueryEscape(p+querySuffix(r))
		http.Redirect(w, r, dest, http.StatusTemporaryRedirect)
		return
	}
	if p != "/" {
		name := strings.TrimPrefix(p, "/")
		if !hasDotSegment(name) {
			if st, err := fs.Stat(h.files, name); err == nil && !st.IsDir() {
				if strings.HasPrefix(p, "/assets/") {
					// Vite content-hashes /assets/* file names.
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				h.static.ServeHTTP(w, r)
				return
			}
		}
		if publicFile.MatchString(p) {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !IsPage(p) {
		// Next rendered src/app/not-found.tsx with HTTP 404 for a path no
		// page.tsx matched. The SPA router renders the same NotFound page
		// from index.html; only the status differs from a known page.
		w.WriteHeader(http.StatusNotFound)
		if r.Method != http.MethodHead {
			_, _ = w.Write(h.index)
		}
		return
	}
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(h.index))
}

// Pages lists every SPA route path (web/src/routes/*.tsx, which mirror the
// Next page.tsx files with [param] → :param). TestPagesMatchWebRoutes keeps
// it in sync.
var Pages = []string{
	"/",
	"/account/preferences",
	"/account/security",
	"/analytics",
	"/audit",
	"/clients",
	"/clients/:id",
	"/clients/new",
	"/dashboard",
	"/engagements",
	"/engagements/:id",
	"/engagements/new",
	"/findings-library",
	"/forgot-password",
	"/imports",
	"/imports/:id",
	"/integrations",
	"/invite/:token",
	"/onboarding",
	"/opportunities",
	"/portal",
	"/portal/engagements/:id",
	"/portal/security",
	"/programs",
	"/reports",
	"/reports/:id",
	"/reports/:id/edit",
	"/reset-password",
	"/runbooks",
	"/schedule",
	"/settings",
	"/sign-in",
	"/sign-in/two-factor",
	"/sign-up",
	"/tasks",
	"/team",
	"/templates",
	"/templates/:id",
	"/templates/new",
}

// IsPage reports whether a cleaned path matches a page route. A ":param"
// segment matches any one non-empty segment, like a Next [param].
func IsPage(p string) bool {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for _, route := range Pages {
		if route == p {
			return true
		}
		rs := strings.Split(strings.Trim(route, "/"), "/")
		if len(rs) != len(segs) || route == "/" {
			continue
		}
		ok := true
		for i, s := range rs {
			if segs[i] == "" || (!strings.HasPrefix(s, ":") && s != segs[i]) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func hasDotSegment(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func querySuffix(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}
