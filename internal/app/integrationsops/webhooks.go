package integrationsops

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/jobs"
	"dingodocs/internal/logx"
)

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

func trimSpace(s string) string { return strings.TrimSpace(s) }

// SignWebhookPayload mirrors signWebhookPayload ("v1=" + hex HMAC).
func SignWebhookPayload(secret string, timestamp int64, body string) string {
	return jobs.SignWebhookPayload(secret, timestamp, []byte(body))
}

// VerifyWebhookSignature mirrors verifyWebhookSignature (5 minute window by
// default, constant-time comparison).
func VerifyWebhookSignature(secret string, timestamp int64, body, signature string, now int64, toleranceSeconds int64) bool {
	if toleranceSeconds <= 0 {
		toleranceSeconds = 5 * 60
	}
	if now >= timestamp {
		if uint64(now)-uint64(timestamp) > uint64(toleranceSeconds) {
			return false
		}
	} else {
		if uint64(timestamp)-uint64(now) > uint64(toleranceSeconds) {
			return false
		}
	}
	expected := SignWebhookPayload(secret, timestamp, body)
	return len(signature) == len(expected) && subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1
}

// WebhookInput mirrors createWebhook's input.
type WebhookInput struct {
	Name   string
	URL    string
	Events []string
}

// CreatedWebhook is createWebhook's result ({id, secret}).
type CreatedWebhook struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

func newWebhookSecret() string { return "whsec_" + randomToken(32) }

// CreateWebhook mirrors createWebhook: DNS validation first, then its own
// tenant transaction.
func (s *Service) CreateWebhook(ctx context.Context, a authz.Actor, in WebhookInput) (CreatedWebhook, error) {
	if err := authz.RefuseImpersonation(ctx, a, "webhook:manage", "create webhooks or rotate webhook secrets"); err != nil {
		return CreatedWebhook{}, err
	}
	name := trimSpace(in.Name)
	if name == "" {
		return CreatedWebhook{}, apperr.Domain("Webhook name is required")
	}
	if utf8.RuneCountInString(name) > 100 {
		return CreatedWebhook{}, apperr.Domain("Webhook name must be at most 100 characters")
	}
	if len(in.Events) == 0 || len(in.Events) > 50 {
		return CreatedWebhook{}, apperr.Domain("Webhook must subscribe to between 1 and 50 events")
	}
	cleaned := make([]string, 0, len(in.Events))
	for _, ev := range in.Events {
		ev = trimSpace(ev)
		if ev == "" || utf8.RuneCountInString(ev) > 80 {
			return CreatedWebhook{}, apperr.Domain("Webhook events must be between 1 and 80 characters")
		}
		cleaned = append(cleaned, ev)
	}
	secret := newWebhookSecret()
	target, err := assertPublicURL(ctx, in.URL, s.outboundOptions())
	if err != nil {
		return CreatedWebhook{}, domainURLError(err)
	}
	if !db.IsUUID(a.OrganisationID) {
		return CreatedWebhook{}, apperr.Domain("Organisation was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return CreatedWebhook{}, apperr.Domain("API key does not have an attributable owner")
	}
	encrypted, err := s.encrypt(secret)
	if err != nil {
		return CreatedWebhook{}, err
	}
	events := uniqueStrings(cleaned)
	out := CreatedWebhook{Secret: secret}
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		if err := q.QueryRow(ctx, `insert into webhooks (organisation_id, name, url, events, secret_encrypted, created_by)
values ($1, $2, $3, $4, $5, $6) returning id::text`,
			a.OrganisationID, name, target, events, encrypted, nullable(a.UserID)).Scan(&out.ID); err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "webhook.created", "webhook", out.ID,
			map[string]any{"events": events})
	})
	return out, err
}

// RotateWebhookSecret mirrors rotateWebhookSecret (caller provides the
// tenant scope, as the TS route/action did via runInOrganisation or plain db).
func (s *Service) RotateWebhookSecret(ctx context.Context, a authz.Actor, webhookID string) (CreatedWebhook, error) {
	if err := authz.RefuseImpersonation(ctx, a, "webhook:manage", "create webhooks or rotate webhook secrets"); err != nil {
		return CreatedWebhook{}, err
	}
	if !db.IsUUID(webhookID) || !db.IsUUID(a.OrganisationID) {
		return CreatedWebhook{}, apperr.NotFound("Webhook was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return CreatedWebhook{}, apperr.Domain("API key does not have an attributable owner")
	}
	var out CreatedWebhook
	err := s.D.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var current string
		err := q.QueryRow(ctx, `select secret_encrypted from webhooks where id = $1 and organisation_id = $2 limit 1 for update`,
			webhookID, a.OrganisationID).Scan(&current)
		if isNoRows(err) {
			return apperr.NotFound("Webhook was not found")
		}
		if err != nil {
			return err
		}
		secret := newWebhookSecret()
		encrypted, err := s.encrypt(secret)
		if err != nil {
			return err
		}
		now := s.now()
		if _, err := q.Exec(ctx, `update webhooks set
  previous_secret_encrypted = $2,
  previous_secret_expires_at = $3,
  secret_encrypted = $4,
  secret_version = secret_version + 1,
  rotated_at = $5
where id = $1 and organisation_id = $6`, webhookID, current, now.Add(24*time.Hour), encrypted, now, a.OrganisationID); err != nil {
			return err
		}
		if err := s.auditRaw(ctx, a.OrganisationID, a.UserID, "webhook.secret_rotated", "webhook", webhookID, nil); err != nil {
			return err
		}
		out = CreatedWebhook{ID: webhookID, Secret: secret}
		return nil
	})
	return out, err
}

// SetWebhookEnabled pauses or resumes outbound deliveries for a webhook.
func (s *Service) SetWebhookEnabled(ctx context.Context, a authz.Actor, webhookID string, enabled bool) error {
	if !db.IsUUID(webhookID) || !db.IsUUID(a.OrganisationID) {
		return apperr.NotFound("Webhook was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var id string
		err := q.QueryRow(ctx, `update webhooks set enabled = $3
where id = $1 and organisation_id = $2 returning id::text`,
			webhookID, a.OrganisationID, enabled).Scan(&id)
		if isNoRows(err) {
			return apperr.NotFound("Webhook was not found")
		}
		if err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "webhook.updated", "webhook", webhookID,
			map[string]any{"enabled": enabled})
	})
}

// DeleteWebhook permanently removes a webhook and cascades its delivery history.
func (s *Service) DeleteWebhook(ctx context.Context, a authz.Actor, webhookID string) error {
	if !db.IsUUID(webhookID) || !db.IsUUID(a.OrganisationID) {
		return apperr.NotFound("Webhook was not found")
	}
	if a.UserID != "" && !db.IsUUID(a.UserID) {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		var id string
		err := q.QueryRow(ctx, `delete from webhooks where id = $1 and organisation_id = $2 returning id::text`,
			webhookID, a.OrganisationID).Scan(&id)
		if isNoRows(err) {
			return apperr.NotFound("Webhook was not found")
		}
		if err != nil {
			return err
		}
		return s.auditRaw(ctx, a.OrganisationID, a.UserID, "webhook.deleted", "webhook", webhookID, nil)
	})
}

// EnqueueResult is enqueueWebhookEvent's result.
type EnqueueResult struct {
	EventID    string
	Deliveries int
}

// EnqueueWebhookEvent mirrors enqueueWebhookEvent: one delivery row and one
// webhook.deliver job (max 5 attempts) per matching enabled subscription,
// with the payload redacted.
func (s *Service) EnqueueWebhookEvent(ctx context.Context, organisationID, eventType string, payload map[string]any) (EnqueueResult, error) {
	if !db.IsUUID(organisationID) {
		return EnqueueResult{}, apperr.Domain("Organisation was not found")
	}
	eventID := uuid.NewString()
	safe, _ := logx.Redact(payload).(map[string]any)
	if safe == nil {
		safe = map[string]any{}
	}
	body, err := marshalJS(safe)
	if err != nil {
		return EnqueueResult{}, err
	}
	deliveries := 0
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		txq := s.D.DB.Q(ctx)
		rows, err := txq.Query(ctx, `select w.id::text from webhooks w
join organisations o on o.id = w.organisation_id
where w.organisation_id = $1 and o.deleted_at is null and w.enabled = true and ($2 = any(w.events) or '*' = any(w.events))
order by w.created_at asc, w.id asc for key share of w`, organisationID, eventType)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, webhookID := range ids {
			var deliveryID string
			if err := txq.QueryRow(ctx, `insert into webhook_deliveries (organisation_id, webhook_id, event_id, event_type, payload)
values ($1, $2, $3, $4, $5) returning id::text`, organisationID, webhookID, eventID, eventType, body).Scan(&deliveryID); err != nil {
				return err
			}
			if err := insertJob(ctx, txq, organisationID, "webhook.deliver", map[string]any{"deliveryId": deliveryID}, "webhook:"+deliveryID, 5, false); err != nil {
				return err
			}
		}
		deliveries = len(ids)
		return nil
	})
	if err != nil {
		return EnqueueResult{}, err
	}
	return EnqueueResult{EventID: eventID, Deliveries: deliveries}, nil
}

// WebhookFailure is one listWebhookFailures row.
type WebhookFailure struct {
	ID             string  `json:"id"`
	WebhookID      string  `json:"webhookId"`
	EventType      string  `json:"eventType"`
	Status         string  `json:"status"`
	Attempts       int     `json:"attempts"`
	ResponseStatus *string `json:"responseStatus"`
	LastError      *string `json:"lastError"`
	CreatedAt      db.Time `json:"createdAt"`
}

// ListWebhookFailures mirrors listWebhookFailures.
func (s *Service) ListWebhookFailures(ctx context.Context, organisationID string) ([]WebhookFailure, error) {
	if !db.IsUUID(organisationID) {
		return []WebhookFailure{}, nil
	}
	rows, err := s.D.DB.Q(ctx).Query(ctx, `select id::text, webhook_id::text, event_type, status, attempts, response_status, last_error, created_at
from webhook_deliveries
where organisation_id = $1 and status in ('failed', 'retrying') and completed_at is null
order by created_at desc, id desc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebhookFailure{}
	for rows.Next() {
		var f WebhookFailure
		if err := rows.Scan(&f.ID, &f.WebhookID, &f.EventType, &f.Status, &f.Attempts, &f.ResponseStatus, &f.LastError, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// insertJob inserts a background_jobs row through q (the caller's
// transaction). onConflictDoNothing mirrors .onConflictDoNothing().
func insertJob(ctx context.Context, q db.Querier, organisationID, jobType string, payload map[string]any, idempotencyKey string, maxAttempts int, onConflictDoNothing bool) error {
	body, err := marshalJS(payload)
	if err != nil {
		return err
	}
	var key any
	if idempotencyKey != "" {
		key = idempotencyKey
	}
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	sql := `insert into background_jobs (organisation_id, type, payload, idempotency_key, max_attempts) values ($1, $2, $3, $4, $5)`
	if onConflictDoNothing {
		sql += " on conflict do nothing"
	}
	_, err = q.Exec(ctx, sql, nullable(organisationID), jobType, body, key, maxAttempts)
	return err
}
