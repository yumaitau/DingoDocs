package authz

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
)

func TestRecordInBandRefusalMarksOnlyPermissionRefusals(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"permission denied", apperr.PermissionDenied("finding:create", "no"), true},
		{"wrapped permission denied", fmt.Errorf("wrapped: %w", apperr.PermissionDenied("finding:create", "no")), true},
		{"API key without the scope", apperr.APIAuth("no", 403, "insufficient_scope"), true},
		{"validation", apperr.ValidationField("name", "too short"), false},
		{"not found", apperr.NotFound(""), false},
		{"domain", apperr.Domain("no"), false},
		{"untyped", errors.New("no"), false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/app/x", nil)
			r = r.WithContext(audit.EnsureContext(r.Context()))
			RecordInBandRefusal(nil, r, Actor{}, c.err)
			if got := audit.IsRefusalAudited(r.Context()); got != c.want {
				t.Fatalf("marked = %v, want %v", got, c.want)
			}
		})
	}
	// The mark also reaches the request when the impersonation is known only
	// from the actor, so the middleware does not add a second entry.
	r := httptest.NewRequest("POST", "/api/app/x", nil)
	r = r.WithContext(audit.EnsureContext(r.Context()))
	RecordInBandRefusal(nil, r, Actor{UserID: "user", ImpersonatedBy: "admin"}, apperr.PermissionDenied("x", "no"))
	if !audit.IsRefusalAudited(r.Context()) {
		t.Fatal("request not marked")
	}
}
