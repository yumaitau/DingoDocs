package jobs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/integrationcrypto"
	"dingodocs/internal/outbound"
)

var uuidPattern = regexp.MustCompile(`^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func isUUID(s string) bool { return uuidPattern.MatchString(s) }

const deliveryTimeout = 10 * time.Second

// Delivery holds what the delivery handlers need. Outbound is swapped in
// tests; production uses the DNS-pinned SSRF-safe client.
type Delivery struct {
	Pool     *pgxpool.Pool
	Outbound outbound.Options
	Decrypt  func(string) (string, error)
	SendMail func(ctx context.Context, to, subject, text string) error
	Now      func() time.Time
	// Client overrides the DNS-pinned outbound client (tests).
	Client *http.Client

	clientOnce sync.Once
	client     *http.Client
}

// httpClient is shared across deliveries so connections are reused.
func (d *Delivery) httpClient() *http.Client {
	d.clientOnce.Do(func() {
		if d.Client != nil {
			d.client = d.Client
			return
		}
		d.client = outbound.Client(d.Outbound, deliveryTimeout)
	})
	return d.client
}

// Install registers webhook.deliver and notification.deliver (runJob).
func (d *Delivery) Install(r *Registry) {
	r.Register("webhook.deliver", func(ctx context.Context, job Job) error {
		id, ok := job.Payload["deliveryId"].(string)
		if !ok || !isUUID(strings.TrimSpace(id)) {
			return errors.New("Webhook job payload is invalid")
		}
		return d.deliverWebhook(ctx, job.OrganisationID, strings.TrimSpace(id))
	})
	r.Register("notification.deliver", func(ctx context.Context, job Job) error {
		id, ok := job.Payload["deliveryId"].(string)
		if !ok || !isUUID(strings.TrimSpace(id)) {
			return errors.New("Notification job payload is invalid")
		}
		return d.deliverNotification(ctx, job.OrganisationID, strings.TrimSpace(id))
	})
}

// NewDelivery builds production delivery settings from the environment.
func NewDelivery(pool *pgxpool.Pool) *Delivery {
	return &Delivery{
		Pool:     pool,
		Outbound: outbound.Options{AllowHTTP: os.Getenv("NODE_ENV") != "production"},
		Decrypt:  integrationcrypto.Decrypt,
		SendMail: sendSMTP,
		Now:      time.Now,
	}
}

// SignWebhookPayload is "v1=" + hex(HMAC-SHA256(secret, "<ts>.<body>")),
// the scheme receivers verify (verifyWebhookSignature in webhooks.ts).
func SignWebhookPayload(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", timestamp)
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// marshal encodes like JSON.stringify: compact, with no HTML escaping.
func marshal(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func isoMillis(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func backoffSeconds(attempts int) int {
	return int(math.Min(3600, math.Pow(2, float64(attempts))*15))
}

func (d *Delivery) post(ctx context.Context, target string, headers map[string]string, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	defer cancel()
	u, err := outbound.AssertPublicHTTPURL(ctx, target, d.Outbound)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := d.httpClient().Do(request)
	if err != nil {
		return 0, err
	}
	// Drain a bounded amount so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	response.Body.Close()
	return response.StatusCode, nil
}

// DeliverWebhook sends one signed webhook delivery and records the attempt.
func (d *Delivery) DeliverWebhook(ctx context.Context, deliveryID string) error {
	return d.deliverWebhook(ctx, "", deliveryID)
}

func (d *Delivery) deliverWebhook(ctx context.Context, organisationID, deliveryID string) error {
	if !isUUID(deliveryID) || (organisationID != "" && !isUUID(organisationID)) {
		return errors.New("Webhook job payload is invalid")
	}
	var (
		eventID, eventType, url, secretEncrypted string
		deliveryStatus                           string
		completedAt                              *time.Time
		payload                                  json.RawMessage
		attempts                                 int
		enabled                                  bool
		previousSecret                           *string
		previousExpires                          *time.Time
	)
	err := d.Pool.QueryRow(ctx, `
		select d.event_id::text, d.event_type, d.payload, d.attempts, d.status, d.completed_at,
		  w.url, w.enabled, w.secret_encrypted,
		  w.previous_secret_encrypted, w.previous_secret_expires_at
		from webhook_deliveries d
		join webhooks w on w.id = d.webhook_id and w.organisation_id = d.organisation_id
		join organisations o on o.id = w.organisation_id
		where d.id = $1 and o.deleted_at is null and ($2 = '' or d.organisation_id = $2::uuid)
		limit 1`, deliveryID, organisationID).Scan(&eventID, &eventType, &payload, &attempts, &deliveryStatus, &completedAt,
		&url, &enabled, &secretEncrypted, &previousSecret, &previousExpires)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
		return errors.New("Webhook is unavailable")
	}
	if err != nil {
		return err
	}
	// Lease-expiry replays must not re-send a delivery already recorded as delivered.
	if deliveryStatus == "delivered" || completedAt != nil {
		return nil
	}
	now := d.Now()
	timestamp := now.Unix()
	body, err := marshal(struct {
		ID        string          `json:"id"`
		Type      string          `json:"type"`
		CreatedAt string          `json:"createdAt"`
		Data      json.RawMessage `json:"data"`
	}{eventID, eventType, isoMillis(time.Unix(timestamp, 0)), payload})
	if err != nil {
		return err
	}
	secret, err := d.Decrypt(secretEncrypted)
	if err != nil {
		return err
	}
	headers := map[string]string{
		"content-type":          "application/json",
		"user-agent":            "DingoDocs-Webhooks/1.0",
		"x-dingodocs-event-id":  eventID,
		"x-dingodocs-timestamp": fmt.Sprint(timestamp),
		"x-dingodocs-signature": SignWebhookPayload(secret, timestamp, body),
	}
	if previousSecret != nil && previousExpires != nil && previousExpires.After(now) {
		previous, err := d.Decrypt(*previousSecret)
		if err != nil {
			return err
		}
		headers["x-dingodocs-signature-previous"] = SignWebhookPayload(previous, timestamp, body)
	}
	attempts++
	record := func(status int, failure string) error {
		ok := status >= 200 && status < 300
		var responseStatus *string
		if status != 0 {
			text := fmt.Sprint(status)
			responseStatus = &text
		}
		state := "retrying"
		switch {
		case ok:
			state = "delivered"
		case attempts >= 5:
			state = "failed"
		}
		var lastError *string
		if !ok {
			if failure == "" {
				failure = fmt.Sprintf("HTTP %d", status)
			}
			failure = truncate(failure, 2000)
			lastError = &failure
		}
		_, err := d.Pool.Exec(ctx, `
			update webhook_deliveries set
			  attempts = $2, attempted_at = now(), signature_timestamp = to_timestamp($3),
			  response_status = $4, status = $5,
			  completed_at = case when $6 then now() else completed_at end,
			  next_attempt_at = case when $6 then next_attempt_at
			    else now() + ($7 * interval '1 second') end,
			  last_error = $8
			where id = $1 and ($9 = '' or organisation_id = $9::uuid)
			  and status <> 'delivered' and completed_at is null`,
			deliveryID, attempts, timestamp, responseStatus, state, ok, backoffSeconds(attempts), lastError, organisationID)
		return err
	}
	status, err := d.post(ctx, url, headers, body)
	if err != nil {
		// Store only a generic category: the raw error would tell a tenant
		// whether an internal port refused or timed out.
		category := outbound.ErrorCategory(err)
		Log("warn", "webhook.delivery_failed", map[string]any{
			"deliveryId": deliveryID, "errorType": fmt.Sprintf("%T", err), "category": category,
		})
		if recordErr := record(0, category); recordErr != nil {
			return errors.Join(err, recordErr)
		}
		return err
	}
	if err := record(status, ""); err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Webhook returned HTTP %d", status)
	}
	return nil
}

type channelConfiguration struct {
	URL    string `json:"url"`
	To     string `json:"to"`
	UserID string `json:"userId"`
}

type notificationMessage struct {
	organisationID string
	eventType      string
	title          string
	actionURL      *string
	recipient      *string
}

// DeliverNotification sends one notification delivery through its channel.
func (d *Delivery) DeliverNotification(ctx context.Context, deliveryID string) error {
	return d.deliverNotification(ctx, "", deliveryID)
}

func (d *Delivery) deliverNotification(ctx context.Context, organisationID, deliveryID string) error {
	if !isUUID(deliveryID) || (organisationID != "" && !isUUID(organisationID)) {
		return errors.New("Notification job payload is invalid")
	}
	var (
		message                          notificationMessage
		deliveryStatus                   string
		deliveredAt                      *time.Time
		attempts                         int
		provider, configurationEncrypted string
		enabled                          bool
	)
	err := d.Pool.QueryRow(ctx, `
		select d.organisation_id::text, d.event_type, d.recipient, d.title, d.action_url,
		  d.attempts, d.status, d.delivered_at, c.provider, c.configuration_encrypted, c.enabled
		from notification_deliveries d
		join notification_channels c on c.id = d.channel_id and c.organisation_id = d.organisation_id
		join organisations o on o.id = c.organisation_id
		where d.id = $1 and o.deleted_at is null and ($2 = '' or d.organisation_id = $2::uuid)
		limit 1`, deliveryID, organisationID).Scan(&message.organisationID, &message.eventType, &message.recipient,
		&message.title, &message.actionURL, &attempts, &deliveryStatus, &deliveredAt, &provider, &configurationEncrypted, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
		return errors.New("Notification delivery is unavailable")
	}
	if err != nil {
		return err
	}
	// Lease-expiry replays must not re-send a notification already delivered.
	if deliveryStatus == "delivered" || deliveredAt != nil {
		return nil
	}
	plaintext, err := d.Decrypt(configurationEncrypted)
	if err != nil {
		return err
	}
	var configuration channelConfiguration
	if err := json.Unmarshal([]byte(plaintext), &configuration); err != nil {
		return err
	}
	if sendErr := d.providerSend(ctx, provider, configuration, message); sendErr != nil {
		// Store only a generic category so the delivery log cannot be used
		// to probe internal ports.
		category := outbound.ErrorCategory(sendErr)
		Log("warn", "notification.delivery_failed", map[string]any{
			"deliveryId": deliveryID, "errorType": fmt.Sprintf("%T", sendErr), "category": category,
		})
		state := "retrying"
		if attempts+1 >= 5 {
			state = "failed"
		}
		if _, err := d.Pool.Exec(ctx, `
			update notification_deliveries set status = $2, attempts = $3, last_error = $4
			where id = $1 and ($5 = '' or organisation_id = $5::uuid)
			  and status <> 'delivered' and delivered_at is null`, deliveryID, state, attempts+1, category, organisationID); err != nil {
			return errors.Join(sendErr, err)
		}
		return sendErr
	}
	_, err = d.Pool.Exec(ctx, `
		update notification_deliveries set
		  status = 'delivered', attempts = $2, delivered_at = now(), last_error = null
		where id = $1 and ($3 = '' or organisation_id = $3::uuid)
		  and status <> 'delivered' and delivered_at is null`, deliveryID, attempts+1, organisationID)
	return err
}

func (d *Delivery) providerSend(ctx context.Context, provider string, configuration channelConfiguration, message notificationMessage) error {
	actionURL := ""
	if message.actionURL != nil {
		actionURL = *message.actionURL
	}
	switch provider {
	case "in_app":
		if !isUUID(configuration.UserID) {
			return errors.New("in-app notifications require a member")
		}
		tag, err := d.Pool.Exec(ctx, `
			insert into notifications (organisation_id, user_id, event_type, title, action_url)
			select $1, $2, $3, $4, $5
			where exists (
			  select 1 from organisation_members m join users u on u.id = m.user_id
			  where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
			    and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())))`,
			message.organisationID, configuration.UserID, message.eventType, message.title, message.actionURL)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("in-app notifications require an organisation member")
		}
		return nil
	case "smtp":
		to := configuration.To
		if message.recipient != nil && strings.TrimSpace(*message.recipient) != "" {
			to = *message.recipient
		}
		text := message.title
		if actionURL != "" {
			text += "\n\nOpen DingoDocs: " + actionURL
		}
		text += "\n\nSensitive finding and evidence content is intentionally omitted."
		return d.SendMail(ctx, to, message.title, text)
	}
	text := message.title
	if actionURL != "" {
		text += "\n" + actionURL
	}
	var payload any
	switch provider {
	case "discord":
		payload = map[string]string{"content": text}
	case "teams":
		payload = struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{"message", text}
	case "slack":
		payload = map[string]string{"text": text}
	default:
		payload = struct {
			Type      string  `json:"type"`
			Title     string  `json:"title"`
			ActionURL *string `json:"actionUrl,omitempty"`
		}{message.eventType, message.title, message.actionURL}
	}
	body, err := marshal(payload)
	if err != nil {
		return err
	}
	status, err := d.post(ctx, configuration.URL, map[string]string{"content-type": "application/json"}, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return &outbound.HTTPError{Status: status, Message: fmt.Sprintf("Notification provider returned HTTP %d", status)}
	}
	return nil
}
