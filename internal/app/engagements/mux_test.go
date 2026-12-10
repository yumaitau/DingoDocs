package engagements

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

func newMux() chi.Router { return chi.NewRouter() }

// wrap adds the global middleware server.New installs.
func wrap(h http.Handler) http.Handler {
	return httpx.RequestIDMiddleware(authz.CacheMiddleware(h))
}
