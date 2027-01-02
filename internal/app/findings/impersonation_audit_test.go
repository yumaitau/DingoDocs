package findings

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
)

func TestRequestFindingAssistRecordsImpersonation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	org := f.org("Impersonation Assist Org")
	adminID := f.user("Impersonating Platform Admin")
	ownerID := f.user("Impersonated Owner")
	f.member(org, ownerID, "organisation_owner")

	clientID := f.client(org)
	engID := f.engagement(org, clientID)
	finding := must(tenant(f, org, func(ctx context.Context) (Finding, error) {
		return f.svc.CreateDraft(ctx, Actor{OrganisationID: org, UserID: ownerID}, DraftInput{
			EngagementID: engID,
			Identifier:   "IMP-AI-1",
			NarrativeInput: NarrativeInput{
				Title:           "Impersonated AI Draft Test",
				Severity:        "medium",
				TechnicalDetail: strp("Technical notes for AI draft test"),
			},
		})
	}))

	f.env["AI_ENABLED"] = "true"
	defer delete(f.env, "AI_ENABLED")
	f.exec(`insert into ai_configurations (organisation_id, provider, model, enabled) values ($1, 'ollama', 'llama3', true)`, org)

	assist := &Assist{
		svc:      f.svc,
		evidence: f.ev,
		HTTPClient: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":{"content":"Draft remediation text"}}`)),
			}, nil
		})},
	}

	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{
		ImpersonatedBy:     adminID,
		ImpersonatedUserID: ownerID,
	})
	res, err := assist.RequestFindingAssist(impCtx, authz.Actor{OrganisationID: org, UserID: ownerID}, finding.ID, "remediation", "", AIConfirmation)
	if err != nil {
		t.Fatalf("RequestFindingAssist: %v", err)
	}

	var count int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and action = 'ai.draft.generated' and target_id = $2
  and actor_id = $3 and metadata->>'impersonatedBy' = $3::text and metadata->>'impersonatedUserId' = $4::text`,
		org, res.ID, adminID, ownerID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("impersonated ai.draft.generated count = %d, want 1", count)
	}
}
