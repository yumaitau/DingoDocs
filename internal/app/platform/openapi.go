package platform

import (
	_ "embed"
	"net/http"
)

// openAPIDocument is the byte-exact output of src/app/api/openapi/route.ts
// GET() (generated with `npx tsx` from the TS route; key order preserved).
// Regenerate it whenever the TS document or apiScopes/importAdapterNames
// change; TestOpenAPIDocument checks its invariants.
//
//go:embed openapi/openapi.json
var openAPIDocument []byte

// serveOpenAPI mirrors GET /api/openapi (public, NextResponse.json).
func serveOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPIDocument)
}
