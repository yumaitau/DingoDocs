package authfederation

import (
	"bytes"
	"context"
	"encoding/json"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// jsonMarshal mirrors JSON.stringify (no HTML escaping, no trailing newline).
func jsonMarshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// auditRow is a raw audit_events insert, mirroring the services that wrote
// `db.insert(auditEvents)` directly (saml-sso, scim, domain-verification):
// no redaction and no SIEM forwarding, exactly like TS.
type auditRow struct {
	OrganisationID string
	ActorID        string
	Action         string
	TargetType     string
	TargetID       string
	IPAddress      string
	UserAgent      string
	RequestID      string
	Metadata       map[string]any
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func insertAudit(ctx context.Context, q db.Querier, row auditRow) error {
	row.Metadata = audit.ApplyImpersonation(ctx, &row.ActorID, row.Metadata)
	metadata := row.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	b, err := jsonMarshal(metadata)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, ip_address, user_agent, request_id, metadata)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		nullable(row.OrganisationID), nullable(row.ActorID), row.Action, row.TargetType, nullable(row.TargetID),
		nullable(row.IPAddress), nullable(row.UserAgent), nullable(row.RequestID), b)
	return err
}
