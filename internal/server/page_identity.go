package server

import (
	"net/http"
	"strings"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

// The SPA sends who a page was opened as with every change.
const (
	pageUserHeader         = "X-DingoDocs-User"
	pageOrganisationHeader = "X-DingoDocs-Organisation"
)

// accountActions change whichever account the cookie names. The rest of
// /api/auth signs people in and out, which is how identity is meant to change.
var accountActions = map[string]bool{
	"/api/auth/change-email": true, "/api/auth/change-password": true, "/api/auth/delete-user": true,
	"/api/auth/link-social": true, "/api/auth/unlink-account": true, "/api/auth/update-user": true,
	"/api/auth/passkey/delete-passkey": true, "/api/auth/passkey/update-passkey": true, "/api/auth/passkey/verify-registration": true,
	"/api/auth/revoke-other-sessions": true, "/api/auth/revoke-session": true, "/api/auth/revoke-sessions": true,
	"/api/auth/two-factor/disable": true, "/api/auth/two-factor/enable": true, "/api/auth/two-factor/generate-backup-codes": true,
}

// pageIdentity refuses a change from a page opened by someone else. Cookies are
// shared by every tab, so signing in as another account elsewhere, or joining
// another organisation, would otherwise save this page's text under that name.
// Requests without the headers (API clients) are unaffected.
func pageIdentity(d *app.Deps) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := r.Header.Get(pageUserHeader)
			if user == "" || d.Auth == nil || r.Method == http.MethodGet || r.Method == http.MethodHead ||
				r.Method == http.MethodOptions || !strings.HasPrefix(r.URL.Path, "/api/") ||
				(strings.HasPrefix(r.URL.Path, "/api/auth/") && !accountActions[r.URL.Path]) {
				next.ServeHTTP(w, r)
				return
			}
			// A missing or revoked session is left for the handler to refuse.
			s, err := d.Auth.RequireSession(w, r)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			changed := s.User.ID != user
			if organisation := r.Header.Get(pageOrganisationHeader); !changed && organisation != "" {
				hinted := ""
				if c, err := r.Cookie(authz.ActiveOrganisationCookie); err == nil {
					hinted = c.Value
				}
				current, err := authz.ResolveActiveOrganisation(r.Context(), d.Auth.DB, s.User.ID, s.Session.CreatedAt, hinted)
				changed = err == nil && current != nil && current.OrganisationID != organisation
			}
			if changed {
				httpx.WriteError(w, r, &apperr.Error{Status: http.StatusConflict, Code: "account_changed", Name: "AccountChangedError",
					Message: "You are now signed in as a different account or organisation than when this page was opened. Copy anything you need, then reload the page."})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
