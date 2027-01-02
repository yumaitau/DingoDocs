package portal

import (
	"context"
	"encoding/json"

	"dingodocs/internal/audit"
)

// insertAudit mirrors the TS portal code's `db.insert(auditEvents).values(...)`
// (client-portal.ts, jira.ts pushFindingToJira, account-security.ts
// revokeOwnSession). Those rows were NOT written through recordAudit, so:
//   - no redaction (e.g. metadata.jiraKey keeps the real issue key; the
//     shared redaction regex would turn it into "[REDACTED]"),
//   - no SIEM forwarding,
//   - no ip address / user agent / request id.
//
// metadata defaults to {} (the column default); previous/new values stay
// null when absent. The row goes through Q(ctx), so inside a tenant
// transaction it commits atomically with the change, like `tx.insert`.
func (s *Service) insertAudit(ctx context.Context, e audit.Event) error {
	e.Metadata = audit.ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	metadata := e.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	meta, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = s.q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, metadata, previous_values, new_values)
values ($1, $2, $3, $4, $5, $6, $7, $8)`,
		nullableString(e.OrganisationID), nullableString(e.ActorID), e.Action, e.TargetType, nullableString(e.TargetID),
		meta, jsonOrNull(e.PreviousValues), jsonOrNull(e.NewValues))
	return err
}

func jsonOrNull(m map[string]any) any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	return b
}
