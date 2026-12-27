package platform

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/http"
)

// openAPISource is the public API contract, maintained by hand and kept
// indented so changes can be reviewed. Update it with the handlers whenever
// an /api/v1 route, scope, request field or response changes.
// internal/server's TestOpenAPIMatchesRegisteredV1Routes and
// TestOpenAPIDocumentsRealScopes compare it with the router and
// integrationsops.APIScopes.
//
//go:embed openapi/openapi.json
var openAPISource []byte

// openAPIDocument is openAPISource without its whitespace, as served.
var openAPIDocument = compactJSON(openAPISource)

func compactJSON(source []byte) []byte {
	var out bytes.Buffer
	if err := json.Compact(&out, source); err != nil {
		panic("openapi.json is not valid JSON: " + err.Error())
	}
	return out.Bytes()
}

// serveOpenAPI mirrors GET /api/openapi (public, NextResponse.json).
func serveOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPIDocument)
}
