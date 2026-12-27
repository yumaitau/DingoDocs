package mcp

import (
	"testing"

	"dingodocs/internal/authz"
)

// A key created with the recommended scopes must be able to call every tool.
func TestRecommendedScopesCoverEveryTool(t *testing.T) {
	for _, tool := range Tools {
		if missing := hasScopes(authz.MCPRecommendedScopes, tool.RequiredScopes); len(missing) > 0 {
			t.Errorf("%s needs %v, which authz.MCPRecommendedScopes omits", tool.Name, missing)
		}
	}
	for _, scope := range authz.MCPRecommendedScopes {
		if !contains(authz.APIScopes, scope) {
			t.Errorf("recommended scope %q is not a grantable API scope", scope)
		}
	}
}
