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

func loggerOrFallback(logger *audit.Logger, database *db.DB) *audit.Logger {
	if logger != nil {
		return logger
	}
	return &audit.Logger{DB: database}
}

func insertAudit(ctx context.Context, logger *audit.Logger, database *db.DB, row auditRow) error {
	return loggerOrFallback(logger, database).Record(ctx, audit.RequestMeta{
		IPAddress: row.IPAddress,
		UserAgent: row.UserAgent,
		RequestID: row.RequestID,
	}, audit.Event{
		OrganisationID: row.OrganisationID,
		ActorID:        row.ActorID,
		Action:         row.Action,
		TargetType:     row.TargetType,
		TargetID:       row.TargetID,
		Metadata:       row.Metadata,
	})
}
