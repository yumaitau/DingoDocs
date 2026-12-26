package integrationsops

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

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
	secret := newWebhookSecret()
	target, err := assertPublicURL(ctx, in.URL, s.outboundOptions())
	if err != nil {
		return CreatedWebhook{}, domainURLError(err)
	}
	encrypted, err := s.encrypt(secret)
	if err != nil {
		return CreatedWebhook{}, err
	}
	events := uniqueStrings(in.Events)
	out := CreatedWebhook{Secret: secret}
	err = s.D.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		if err := q.QueryRow(ctx, `insert into webhooks (organisation_id, name, url, events, secret_encrypted, created_by)
values ($1, $2, $3, $4, $5, $6) returning id::text`,
			a.OrganisationID, trimSpace(in.Name), target, events, encrypted, a.UserID).Scan(&out.ID); err != nil {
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

// EnqueueResult is enqueueWebhookEvent's result.
type EnqueueResult struct {
	EventID    string
	Deliveries int
}

// EnqueueWebhookEvent mirrors enqueueWebhookEvent: one delivery row and one
// webhook.deliver job (max 5 attempts) per matching enabled subscription,
// with the payload redacted.
func (s *Service) EnqueueWebhookEvent(ctx context.Context, organisationID, eventType string, payload map[string]any) (EnqueueResult, error) {
	q := s.D.DB.Q(ctx)
	rows, err := q.Query(ctx, `select id::text from webhooks
where organisation_id = $1 and enabled = true and ($2 = any(events) or '*' = any(events))`, organisationID, eventType)
	if err != nil {
		return EnqueueResult{}, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return EnqueueResult{}, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return EnqueueResult{}, err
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
	if len(ids) == 0 {
		return EnqueueResult{EventID: eventID, Deliveries: 0}, nil
	}
	err = s.D.DB.Tx(ctx, func(ctx context.Context) error {
		txq := s.D.DB.Q(ctx)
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
		return nil
	})
	if err != nil {
		return EnqueueResult{}, err
	}
	return EnqueueResult{EventID: eventID, Deliveries: len(ids)}, nil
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
	rows, err := s.D.DB.Q(ctx).Query(ctx, `select id::text, webhook_id::text, event_type, status, attempts, response_status, last_error, created_at
from webhook_deliveries
where organisation_id = $1 and status in ('failed', 'retrying') and completed_at is null`, organisationID)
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
