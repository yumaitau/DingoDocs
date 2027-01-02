package audit

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/db"
	"dingodocs/internal/logx"
)

// SanitiseRefusalPath returns a token-safe path for refusal logs and audit
// events. It prefers a matched non-wildcard chi route pattern and scrubs any
// literal path segment following /invite/, /invitations/, or /reset-password/
// with [redacted] so live invitation or password-reset tokens are never
// written to logs, audit_events, or SIEM payloads.
func SanitiseRefusalPath(pattern, rawPath string) string {
	path := rawPath
	if pattern != "" && !strings.Contains(pattern, "*") {
		path = pattern
	}
	if path == "" {
		return ""
	}
	segs := strings.Split(path, "/")
	scrubNext := false
	for i := 1; i < len(segs); i++ {
		seg := segs[i]
		if scrubNext {
			if seg == "" {
				continue
			}
			if !(strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) {
				segs[i] = "[redacted]"
			}
			scrubNext = false
			continue
		}
		lower := strings.ToLower(seg)
		if lower == "invite" || lower == "invitations" || lower == "reset-password" {
			scrubNext = true
		}
	}
	return strings.Join(segs, "/")
}

// SanitiseRequestPath extracts any matched chi route pattern from r and
// returns the token-scrubbed path.
func SanitiseRequestPath(r *http.Request) string {
	if r == nil {
		return ""
	}
	pattern := ""
	if rctx := chi.RouteContext(r.Context()); rctx != nil {
		pattern = rctx.RoutePattern()
	}
	return SanitiseRefusalPath(pattern, r.URL.Path)
}

// RecordInBandRefusal logs http.refused and records an access.refused audit
// row for endpoints that return a refusal inside an HTTP 200 response (such as
// useActionState forms returning {ok:true, data:{error:...}} or MCP JSON-RPC
// tool refusals). It detaches cancellation with a 5-second timeout and marks
// the request refusal-audited so middleware never duplicates it.
func RecordInBandRefusal(logger *Logger, r *http.Request, orgID, actorID, serviceAccountID, targetType, targetID string, status int, extra map[string]any) {
	if r == nil {
		return
	}
	ctx := r.Context()
	MarkRefusalAudited(ctx)
	cleanPath := SanitiseRequestPath(r)
	meta := MetaFrom(r)
	p := PrincipalFrom(ctx)
	if orgID == "" {
		orgID = p.OrganisationID
	}
	if actorID == "" {
		actorID = p.ActorID
	}
	if serviceAccountID == "" {
		serviceAccountID = p.ServiceAccountID
	}

	logFields := map[string]any{
		"status":    status,
		"method":    r.Method,
		"path":      cleanPath,
		"requestId": meta.RequestID,
		"ipAddress": meta.IPAddress,
	}
	if orgID != "" {
		logFields["organisationId"] = orgID
	}
	if imp, ok := ImpersonationFrom(ctx); ok {
		logFields["actorId"] = imp.ImpersonatedBy
		logFields["impersonatedBy"] = imp.ImpersonatedBy
		logFields["impersonatedUserId"] = imp.ImpersonatedUserID
	} else if actorID != "" {
		logFields["actorId"] = actorID
	}
	if serviceAccountID != "" {
		logFields["serviceAccountId"] = serviceAccountID
	}
	for k, v := range extra {
		logFields[k] = v
	}
	logx.Warn("http.refused", logFields)

	if logger == nil || logger.DB == nil || logger.DB.Pool == nil {
		return
	}
	if targetType == "" {
		targetType = "http_endpoint"
	}
	if targetID == "" {
		targetID = r.Method + " " + cleanPath
	}
	eventMeta := map[string]any{
		"status": status,
		"method": r.Method,
		"path":   cleanPath,
	}
	for k, v := range extra {
		eventMeta[k] = v
	}
	refCtx, cancel := context.WithTimeout(context.WithoutCancel(db.WithoutScope(ctx)), 5*time.Second)
	defer cancel()
	if err := logger.Record(refCtx, meta, Event{
		OrganisationID: orgID,
		ActorID:        actorID,
		Action:         "access.refused",
		TargetType:     targetType,
		TargetID:       targetID,
		Metadata:       eventMeta,
	}); err != nil {
		logx.Warn("audit.refused.write_failed", map[string]any{
			"requestId": meta.RequestID,
			"status":    status,
			"path":      cleanPath,
			"errorType": fmt.Sprintf("%T", err),
		})
	}
}
