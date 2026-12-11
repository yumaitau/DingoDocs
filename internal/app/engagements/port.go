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
