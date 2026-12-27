package engagements

import (
	"context"
	"encoding/json"
	"time"

	"dingodocs/internal/app"
)

// ClientDefaultsPort extends app.EngagementWorkspace (ARCHITECTURE.md §4:
// an owner may add methods in its own port.go; consumers type-assert).
// It exposes src/server/services/client-defaults.ts and
// src/lib/clients/policy.ts#applyClientReportPreferences, which
// src/server/services/{evidence,reports}.ts consumed, so findings and
// reports do not need to copy them. Signatures use only stdlib types, so a
// consumer declares the same interface locally and does:
//
//	type clientDefaults interface {
//		ReadClientReportDefaults(ctx context.Context, clientID string) (reportPreferences, retentionPolicy map[string]any, err error)
//		RetentionUntilFromPolicy(policy map[string]any, from time.Time) *time.Time
//		ApplyClientReportPreferences(definition json.RawMessage, preferences map[string]any) (json.RawMessage, bool)
//	}
//	cd, ok := d.Services.EngagementWorkspace().(clientDefaults)
//
// ReadClientReportDefaults must run inside the caller's tenant transaction
// (Auth.RunInOrganisation); like the TS function it looks the client up by
// id only (no organisation predicate), so RLS scopes it.
type ClientDefaultsPort interface {
	app.EngagementWorkspace
	ReadClientReportDefaults(ctx context.Context, clientID string) (reportPreferences, retentionPolicy map[string]any, err error)
	RetentionUntilFromPolicy(policy map[string]any, from time.Time) *time.Time
	ApplyClientReportPreferences(definition json.RawMessage, preferences map[string]any) (json.RawMessage, bool)
}

var _ ClientDefaultsPort = Port{}

// ReadClientReportDefaults implements ClientDefaultsPort. A missing client
// is the plain Error "Client was not found" (userFacingError shows it).
func (p Port) ReadClientReportDefaults(ctx context.Context, clientID string) (map[string]any, map[string]any, error) {
	d, err := p.S.ReadClientReportDefaults(ctx, clientID)
	return d.ReportPreferences, d.RetentionPolicy, err
}

// RetentionUntilFromPolicy implements ClientDefaultsPort.
func (Port) RetentionUntilFromPolicy(policy map[string]any, from time.Time) *time.Time {
	return RetentionUntilFromPolicy(policy, from)
}

// ApplyClientReportPreferences implements ClientDefaultsPort.
func (Port) ApplyClientReportPreferences(definition json.RawMessage, preferences map[string]any) (json.RawMessage, bool) {
	return ApplyClientReportPreferences(definition, preferences)
}

// CurrentHealthPort extends app.EngagementWorkspace with health scored now
// rather than when somebody last opened the engagement. Consumers (platform's
// dashboard) declare the same interface locally and type-assert.
type CurrentHealthPort interface {
	app.EngagementWorkspace
	CurrentHealth(ctx context.Context, organisationID string, ids []string) (health map[string]string, progress map[string]int, err error)
}

var _ CurrentHealthPort = Port{}

// CurrentHealth implements CurrentHealthPort. It writes nothing and must run
// inside the caller's tenant scope; unknown ids are absent from the result.
func (p Port) CurrentHealth(ctx context.Context, organisationID string, ids []string) (map[string]string, map[string]int, error) {
	health, progress := map[string]string{}, map[string]int{}
	if len(ids) == 0 {
		return health, progress, nil
	}
	rows, err := p.S.d.DB.Q(ctx).Query(ctx, `select `+engagementColumns+` from engagements e
where e.organisation_id = $1 and e.id = any($2::uuid[]) and e.deleted_at is null`, organisationID, ids)
	engagements, err := collect(rows, err, scanEngagement)
	if err != nil {
		return nil, nil, err
	}
	if err := p.S.applyCurrentHealth(ctx, organisationID, engagements); err != nil {
		return nil, nil, err
	}
	for _, e := range engagements {
		health[e.ID], progress[e.ID] = e.Health, e.Progress
	}
	return health, progress, nil
}
