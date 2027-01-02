// Package audit ports src/lib/audit/log.ts (recordAudit) and the shared
// redaction rule. Every domain writes audit_events through Record so the
// request metadata (ip, user agent, request id) and redaction stay uniform.
//
// audit_events has no RLS: Record uses Q(ctx), so inside a tenant/owner
// transaction the row commits atomically with the change (the TS code often
// inserted audit rows inside db.transaction); outside one it uses the pool.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/outbound"
)

var sensitiveKeys = regexp.MustCompile(`(?i)password|secret|token|key|cookie|authorization|credential|payload|body`)

// Redact mirrors redactAuditValues and also redacts sensitive keys nested
// inside slices so array metadata cannot leak secrets.
func Redact(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	out := make(map[string]any, len(value))
	for k, v := range value {
		if sensitiveKeys.MatchString(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactStringMap(value map[string]string) map[string]string {
	if value == nil {
		return nil
	}
	out := make(map[string]string, len(value))
	for k, v := range value {
		if sensitiveKeys.MatchString(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = v
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return Redact(t)
	case map[string]string:
		return redactStringMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = redactValue(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(t))
		for i, item := range t {
			out[i] = Redact(item)
		}
		return out
	case []map[string]string:
		out := make([]map[string]string, len(t))
		for i, item := range t {
			out[i] = redactStringMap(item)
		}
		return out
	default:
		return v
	}
}

// Event is one audit row (AuditInput).
type Event struct {
	OrganisationID string // "" = null
	ActorID        string // "" = null
	Action         string
	TargetType     string
	TargetID       string // "" = null
	Metadata       map[string]any
	PreviousValues map[string]any
	NewValues      map[string]any
}

// RequestMeta is the request-derived audit columns.
type RequestMeta struct {
	IPAddress string
	UserAgent string
	RequestID string
}

// MetaFrom extracts audit metadata from a request (x-forwarded-for first
// entry, user-agent, x-request-id).
func MetaFrom(r *http.Request) RequestMeta {
	if r == nil {
		return RequestMeta{}
	}
	return RequestMeta{IPAddress: httpx.ClientIP(r), UserAgent: r.UserAgent(), RequestID: httpx.RequestID(r)}
}

const maxSIEMInflight = 16

// Logger writes audit rows and forwards them to SIEM_WEBHOOK_URL.
type Logger struct {
	DB *db.DB
	// SIEMWebhookURL is SIEM_WEBHOOK_URL ("" disables forwarding).
	SIEMWebhookURL string

	siemOnce     sync.Once
	siemClient   *http.Client
	siemInflight atomic.Int32
}

func (l *Logger) httpClient() *http.Client {
	l.siemOnce.Do(func() {
		l.siemClient = outbound.Client(outbound.Options{}, 3*time.Second)
	})
	return l.siemClient
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func jsonOrNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	return b
}

// Record mirrors recordAudit(). Forwarding to SIEM is best-effort and
// asynchronous with a 3s timeout (TS awaited it; failures were swallowed).
func (l *Logger) Record(ctx context.Context, meta RequestMeta, e Event) error {
	e.Metadata = ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	metadata := Redact(e.Metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	prev, next := Redact(e.PreviousValues), Redact(e.NewValues)
	_, err := l.DB.Q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, ip_address, user_agent, request_id, metadata, previous_values, new_values)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		nullable(e.OrganisationID), nullable(e.ActorID), e.Action, e.TargetType, nullable(e.TargetID),
		nullable(meta.IPAddress), nullable(meta.UserAgent), nullable(meta.RequestID),
		jsonOrNil(metadata), jsonOrNil(prev), jsonOrNil(next))
	if err != nil {
		return err
	}
	if l.SIEMWebhookURL != "" {
		payload := map[string]any{
			"organisationId": nullable(e.OrganisationID), "actorId": nullable(e.ActorID),
			"action": e.Action, "targetType": e.TargetType, "targetId": nullable(e.TargetID),
			"ipAddress": nullable(meta.IPAddress), "userAgent": nullable(meta.UserAgent),
			"requestId": nullable(meta.RequestID), "metadata": metadata,
			"previousValues": prev, "newValues": next,
			"emittedAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		if l.siemInflight.Add(1) <= maxSIEMInflight {
			go func() {
				defer l.siemInflight.Add(-1)
				l.forward(payload)
			}()
		} else {
			l.siemInflight.Add(-1)
		}
	}
	return nil
}

func (l *Logger) forward(payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	u, err := outbound.AssertPublicHTTPURL(ctx, l.SIEMWebhookURL, outbound.Options{})
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DingoDocs-SIEM/1.0")
	resp, err := l.httpClient().Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

// RecordAuthentication mirrors insertAuthenticationAudit(): one row per
// active organisation membership of userID, or a single org-less row.
func (l *Logger) RecordAuthentication(ctx context.Context, meta RequestMeta, userID string, e Event) error {
	var orgIDs []string
	if userID != "" {
		rows, err := l.DB.System().Query(ctx, `select m.organisation_id from organisation_members m
join organisations o on o.id = m.organisation_id
where m.user_id = $1 and m.deleted_at is null and o.deleted_at is null`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			orgIDs = append(orgIDs, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	if len(orgIDs) == 0 {
		e.OrganisationID = ""
		return l.insertRaw(ctx, meta, e)
	}
	for _, id := range orgIDs {
		e.OrganisationID = id
		if err := l.insertRaw(ctx, meta, e); err != nil {
			return err
		}
	}
	return nil
}

// insertRaw writes an authentication audit row with redacted metadata.
func (l *Logger) insertRaw(ctx context.Context, meta RequestMeta, e Event) error {
	e.Metadata = ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	metadata := Redact(e.Metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	_, err := l.DB.Q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, ip_address, user_agent, request_id, metadata)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		nullable(e.OrganisationID), nullable(e.ActorID), e.Action, e.TargetType, nullable(e.TargetID),
		nullable(meta.IPAddress), nullable(meta.UserAgent), nullable(meta.RequestID), jsonOrNil(metadata))
	return err
}
