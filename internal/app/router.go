package app

import "github.com/go-chi/chi/v5"

// Router is what a domain's Register receives. Both fields share ONE chi
// tree, so always register FULL paths ("/api/v1/clients"), and never call
// Route()/Mount() on a prefix you do not exclusively own (Mount on an
// existing prefix panics; two domains mounting "/api/v1" would collide).
//
//   - Root: global middleware only (request id, recovery, security headers,
//     per-request session cache). Use for /api/v1/*, /api/portal/*,
//     /api/auth/* (Better Auth does its own origin check), /api/scim/*,
//     /api/mcp, /api/search, /api/notifications, exports, openapi.
//   - App: Root + httpx.SameOrigin (Origin/Sec-Fetch-Site + the
//     X-DingoDocs-Action header on every non-GET). Use for /api/app/*: the
//     JSON endpoints that replace Next server actions and server-component
//     data loading.
//
// Path parameter names are fixed by the ownership table
// (internal/server/ownership.go): {id}, {stepId}, {format}, {versionId},
// {token}, {orgSlug}, {providerId}.
type Router struct {
	Root chi.Router
	App  chi.Router
}
