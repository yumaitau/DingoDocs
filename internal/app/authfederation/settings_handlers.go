package authfederation

import (
	"net/http"

	"dingodocs/internal/httpx"
)

// The settings page's SCIM/SAML sections and their server actions
// (src/server/actions/security.ts) are platform's: /api/app/platform/* call
// this package through app.ScimAdmin (scim_admin.go). This file only keeps
// the provider list the sign-in page renders.

// publicProviders mirrors publicAuthProviders() for the sign-in page.
func (h *handler) publicProviders(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, h.providerConfig.Public)
}
