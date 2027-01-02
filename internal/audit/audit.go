// Package audit ports src/lib/audit/log.ts (recordAudit) and the shared
// redaction rule. Every domain writes audit_events through Record so the
// request metadata (ip, user agent, request id), impersonation/API-key
// attribution, redaction and SIEM queueing stay uniform.
//
// audit_events has no RLS: Record uses Q(ctx), so inside a tenant/owner
// transaction the audit row and any queued siem_deliveries row commit
// atomically with the change; outside one it uses the pool.
package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/outbound"
)

var sensitiveKeys = regexp.MustCompile(`(?i)password|secret|token|key|cookie|authorization|credential|payload|body`)

// safeIdentifierKeys names exact metadata keys that hold non-secret
// identifiers even though their names contain "key". All secret-bearing keys
// (apiKey, secretKey, keyHash, password, token, etc.) remain redacted.
var safeIdentifierKeys = map[string]bool{
	"jiraKey":      true,
	"stableKey":    true,
	"apiKeyId":     true,
	"apiKeyKind":   true,
	"apiKeyPrefix": true,
}

func isSensitiveKey(k string) bool {
	if safeIdentifierKeys[k] {
		return false
	}
	return sensitiveKeys.MatchString(k)
}

// Longest texts kept in an audit row. The write-up fields, whose old and new
// values are recorded, hold up to 20,000 characters.
const (
	// target_id is part of an index, whose entries hold about 2,700 bytes.
	maxColumnBytes  = 2_048
	maxMetadataText = 20_000
)

// clean makes everything in the row storable, whatever a client sent: an audit
// entry that PostgreSQL refuses would be missing, and would fail the change it
// belongs to. Redact cleans the texts inside the metadata.
func clean(meta RequestMeta, e Event) (RequestMeta, Event) {
	for _, text := range []*string{&meta.IPAddress, &meta.UserAgent, &meta.RequestID, &e.Action, &e.TargetType, &e.TargetID} {
		*text = httpx.CleanBytes(*text, maxColumnBytes)
	}
	return meta, e
}

// Redact mirrors redactAuditValues and also redacts sensitive keys nested
// inside slices so array metadata cannot leak secrets.
func Redact(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	out := make(map[string]any, len(value))
	for k, v := range value {
		k = httpx.CleanBytes(k, maxColumnBytes)
		if isSensitiveKey(k) {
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
		k = httpx.CleanBytes(k, maxColumnBytes)
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = httpx.CleanText(v, maxMetadataText)
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return httpx.CleanText(t, maxMetadataText)
	case nil, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64,
		time.Time, *time.Time:
		return v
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
	case []string:
		out := make([]string, len(t))
		for i, item := range t {
			out[i] = httpx.CleanText(item, maxMetadataText)
		}
		return out
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Bool,
			reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
			reflect.Float32, reflect.Float64:
			return v
		case reflect.String:
			return httpx.CleanText(rv.String(), maxMetadataText)
		case reflect.Ptr:
			if rv.IsNil() {
				return nil
			}
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "[REDACTED]"
		}
		var normalized any
		if err := json.Unmarshal(b, &normalized); err != nil {
			return "[REDACTED]"
		}
		return redactValue(normalized)
	}
}

// MetadataMap converts an arbitrary JSON-serialisable value (map or struct)
// into a map[string]any suitable for Event.Metadata/PreviousValues/NewValues.
func MetadataMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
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
	return RequestMeta{IPAddress: httpx.ClientIP(r), UserAgent: httpx.UserAgent(r), RequestID: httpx.RequestID(r)}
}

func mergeMeta(explicit, fromCtx RequestMeta) RequestMeta {
	if explicit.IPAddress == "" {
		explicit.IPAddress = fromCtx.IPAddress
	}
	if explicit.UserAgent == "" {
		explicit.UserAgent = fromCtx.UserAgent
	}
	if explicit.RequestID == "" {
		explicit.RequestID = fromCtx.RequestID
	}
	return explicit
}

// Logger writes audit rows and queues them for durable delivery to
// SIEM_WEBHOOK_URL when configured.
type Logger struct {
	DB *db.DB
	// SIEMWebhookURL is SIEM_WEBHOOK_URL ("" disables SIEM queueing/delivery).
	SIEMWebhookURL string
	// Production controls operator SIEM URL policy (HTTPS required in production).
	Production bool
	// SIEMClient overrides the operator HTTP client (tests).
	SIEMClient *http.Client
	// Now overrides the clock for SIEM delivery retries/leases (tests).
	Now func() time.Time

	siemOnce   sync.Once
	siemClient *http.Client
}

func (l *Logger) now() time.Time {
	if l != nil && l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Logger) httpClient() *http.Client {
	if l.SIEMClient != nil {
		return l.SIEMClient
	}
	l.siemOnce.Do(func() {
		l.siemClient = outbound.OperatorClient(!l.Production, siemRequestTimeout)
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

// Record writes one audit_events row using Q(ctx) (so it commits atomically
// with any surrounding transaction), applying context request metadata,
// impersonation attribution, API key attribution and redaction. When
// SIEMWebhookURL is configured, it inserts the delivery payload into
// siem_deliveries in the same transaction so rolled-back events are never
// shipped and committed events are durably queued for retryable delivery.
func (l *Logger) Record(ctx context.Context, meta RequestMeta, e Event) error {
	meta = mergeMeta(meta, MetaFromContext(ctx))
	e.Metadata = ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	e.Metadata = ApplyAPIKey(ctx, e.Metadata)
	meta, e = clean(meta, e)
	metadata := Redact(e.Metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	prev, next := Redact(e.PreviousValues), Redact(e.NewValues)
	wantSIEM := strings.TrimSpace(l.SIEMWebhookURL) != ""

	insert := func(writeCtx context.Context) error {
		q := l.DB.Q(writeCtx)
		var (
			eventID   string
			createdAt time.Time
		)
		err := q.QueryRow(writeCtx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, ip_address, user_agent, request_id, metadata, previous_values, new_values)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
returning id, created_at`,
			nullable(e.OrganisationID), nullable(e.ActorID), e.Action, e.TargetType, nullable(e.TargetID),
			nullable(meta.IPAddress), nullable(meta.UserAgent), nullable(meta.RequestID),
			jsonOrNil(metadata), jsonOrNil(prev), jsonOrNil(next)).Scan(&eventID, &createdAt)
		if err != nil {
			return err
		}
		if wantSIEM {
			payload := map[string]any{
				"id":             eventID,
				"organisationId": nullable(e.OrganisationID),
				"actorId":        nullable(e.ActorID),
				"action":         e.Action,
				"targetType":     e.TargetType,
				"targetId":       nullable(e.TargetID),
				"ipAddress":      nullable(meta.IPAddress),
				"userAgent":      nullable(meta.UserAgent),
				"requestId":      nullable(meta.RequestID),
				"metadata":       metadata,
				"previousValues": prev,
				"newValues":      next,
				"emittedAt":      createdAt.UTC().Format("2006-01-02T15:04:05.000Z"),
			}
			payloadJSON, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			if _, err := q.Exec(writeCtx, `insert into siem_deliveries (audit_event_id, organisation_id, payload) values ($1, $2, $3)`,
				eventID, nullable(e.OrganisationID), payloadJSON); err != nil {
				return err
			}
		}
		return nil
	}
	if wantSIEM && !db.HasTx(ctx) {
		return l.DB.Tx(ctx, insert)
	}
	return insert(ctx)
}

// RecordAuthentication mirrors insertAuthenticationAudit(): one row per
// active organisation membership of userID, or a single org-less row, routed
// through Record so authentication events receive full metadata, redaction and
// SIEM queueing.
func (l *Logger) RecordAuthentication(ctx context.Context, meta RequestMeta, userID string, e Event) error {
	var orgIDs []string
	if userID != "" {
		rows, err := l.DB.Q(ctx).Query(ctx, `select m.organisation_id from organisation_members m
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
		return l.Record(ctx, meta, e)
	}
	for _, id := range orgIDs {
		e.OrganisationID = id
		if err := l.Record(ctx, meta, e); err != nil {
			return err
		}
	}
	return nil
}
