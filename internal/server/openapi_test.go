package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app/integrationsops"
)

const v1Prefix = "/api/v1"

// sessionOnlyV1 lists the /api/v1 operations whose handlers accept only a
// browser session (InternalContext or OrganisationContext, never
// APIRead/APIWrite), so they have no API key scope to document.
var sessionOnlyV1 = []string{
	"GET /evidence/{id}/preview",
	"GET /reports/{id}/preview",
	"POST /evidence/{id}/download",
	"POST /reports/{id}/exports/{format}",
}

type openAPIOperation struct {
	Security []map[string][]string `json:"security"`
}

type openAPIDoc struct {
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		SecuritySchemes map[string]struct {
			Description string `json:"description"`
		} `json:"securitySchemes"`
	} `json:"components"`
}

// servedOpenAPI reads the document the way a client does.
func servedOpenAPI(t *testing.T, h http.Handler) openAPIDoc {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/openapi", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/openapi = %d", rec.Code)
	}
	var doc openAPIDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Servers) != 1 || doc.Servers[0].URL != v1Prefix {
		t.Fatalf("servers = %+v, want only %s", doc.Servers, v1Prefix)
	}
	return doc
}

// documentedOperations returns the document's operations as "METHOD /path".
func documentedOperations(t *testing.T, doc openAPIDoc) map[string]openAPIOperation {
	t.Helper()
	methods := []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	out := map[string]openAPIOperation{}
	for path, item := range doc.Paths {
		for key, raw := range item {
			if !slices.Contains(methods, key) {
				continue // path-level fields such as "parameters"
			}
			var op openAPIOperation
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Fatalf("%s %s: %v", key, path, err)
			}
			out[strings.ToUpper(key)+" "+path] = op
		}
	}
	return out
}

// registeredV1Operations walks the assembled router for /api/v1 routes, with
// the prefix removed like the document's server URL.
func registeredV1Operations(t *testing.T, h http.Handler) map[string]bool {
	t.Helper()
	routes, ok := h.(chi.Routes)
	if !ok {
		t.Fatalf("root handler is %T, not a chi router", h)
	}
	out := map[string]bool{}
	err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if path, isV1 := strings.CutPrefix(route, v1Prefix); isV1 {
			out[method+" "+path] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The public API document and the router must list the same operations.
func TestOpenAPIMatchesRegisteredV1Routes(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	documented := documentedOperations(t, servedOpenAPI(t, h))
	registered := registeredV1Operations(t, h)
	if len(registered) == 0 {
		t.Fatal("no /api/v1 routes were found; the router walk is broken")
	}
	for op := range registered {
		if _, ok := documented[op]; !ok {
			t.Errorf("%s is registered but missing from internal/app/platform/openapi/openapi.json", op)
		}
	}
	for op := range documented {
		if !registered[op] {
			t.Errorf("%s is in internal/app/platform/openapi/openapi.json but no handler is registered for it", op)
		}
	}
}

// Every documented operation names an API key scope that exists, or is a known
// session-only operation.
func TestOpenAPIDocumentsRealScopes(t *testing.T) {
	h := newHandler(t, testDeps(t, nil), Domains)
	doc := servedOpenAPI(t, h)
	operations := documentedOperations(t, doc)
	for name, op := range operations {
		var scopes []string
		bearer := false
		for _, requirement := range op.Security {
			for scheme, required := range requirement {
				if _, ok := doc.Components.SecuritySchemes[scheme]; !ok {
					t.Errorf("%s uses undefined security scheme %q", name, scheme)
				}
				if scheme == "bearerAuth" {
					bearer = true
					scopes = append(scopes, required...)
				}
			}
		}
		if slices.Contains(sessionOnlyV1, name) {
			if bearer {
				t.Errorf("%s documents bearerAuth but is listed in sessionOnlyV1", name)
			}
			if len(op.Security) == 0 {
				t.Errorf("%s documents no security requirement", name)
			}
			continue
		}
		if len(scopes) == 0 {
			t.Errorf("%s documents no bearerAuth scope", name)
		}
		for _, scope := range scopes {
			if !slices.Contains(integrationsops.APIScopes, scope) {
				t.Errorf("%s documents scope %q, which is not in integrationsops.APIScopes", name, scope)
			}
		}
	}
	for _, name := range sessionOnlyV1 {
		if _, ok := operations[name]; !ok {
			t.Errorf("sessionOnlyV1 lists %s, which is not documented", name)
		}
	}
	if want := "Available scopes: " + strings.Join(integrationsops.APIScopes, ", "); doc.Components.SecuritySchemes["bearerAuth"].Description != want {
		t.Errorf("bearerAuth description = %q, want %q", doc.Components.SecuritySchemes["bearerAuth"].Description, want)
	}
}
