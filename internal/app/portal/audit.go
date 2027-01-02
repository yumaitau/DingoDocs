package portal

import (
	"context"

	"dingodocs/internal/audit"
)

func (s *Service) auditLogger() *audit.Logger {
	if s.D != nil && s.D.Audit != nil {
		return s.D.Audit
	}
	return &audit.Logger{DB: s.D.DB}
}

// insertAudit writes portal audit events through the shared audit logger so
// request metadata, attribution, redaction and SIEM queueing apply uniformly.
func (s *Service) insertAudit(ctx context.Context, e audit.Event) error {
	return s.auditLogger().Record(ctx, audit.RequestMeta{}, e)
}
