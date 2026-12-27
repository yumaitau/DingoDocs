package integrationsops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/jobs"
	"dingodocs/internal/outbound"
)

func bearerRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/engagements", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func apiErr(err error) *apperr.Error {
	e, _ := apperr.As(err)
	return e
}

// delivery builds a jobs.Delivery using the fixture's key and stub client.
func (f *fixture) delivery() *jobs.Delivery {
	return &jobs.Delivery{
		Pool:     f.pool,
		Outbound: outbound.Options{Lookup: f.svc.Lookup},
		Decrypt:  f.svc.decrypt,
		Client:   f.svc.HTTPClient,
		SendMail: func(context.Context, string, string, string) error { return errors.New("smtp disabled") },
		Now:      time.Now,
	}
}

// integrations.integration.test.ts
func TestCredentialsShownOnceHashedScopedAndRevalidated(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	in := CredentialInput{Name: "Automation PAT", Kind: "personal", Scopes: []string{"engagements:read"}, ExpiresAt: time.Now().Add(24 * time.Hour)}
	personal, err := f.svc.CreateAPICredential(ctx, f.actor(), in)
	if err != nil || !strings.HasPrefix(personal.Plaintext, "dd_pat_") {
		t.Fatalf("%+v %v", personal, err)
	}
	var hash, prefix string
	f.pool.QueryRow(ctx, `select key_hash, key_prefix from api_keys where id = $1`, personal.ID).Scan(&hash, &prefix)
	if len(hash) != 64 || strings.Contains(hash+prefix, personal.Plaintext) || prefix != personal.Plaintext[:15] {
		t.Fatalf("stored hash %q prefix %q", hash, prefix)
	}
	actor, err := authz.AuthenticateAPIKey(ctx, f.deps.DB, bearerRequest(personal.Plaintext), "engagements:read")
	if err != nil || actor.OrganisationID != f.org || actor.UserID != f.owner {
		t.Fatalf("%+v %v", actor, err)
	}
	_, err = authz.AuthenticateAPIKey(ctx, f.deps.DB, bearerRequest(personal.Plaintext), "reports:read")
	if e := apiErr(err); e == nil || e.Status != 403 || e.Code != "insufficient_scope" {
		t.Fatalf("got %v", err)
	}
	service, err := f.svc.CreateAPICredential(ctx, f.actor(), CredentialInput{
		Name: "CI service credential", Kind: "service", ServiceAccountName: "CI publisher",
		Scopes: []string{"reports:read"}, ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err != nil || !strings.HasPrefix(service.Plaintext, "dd_svc_") {
		t.Fatalf("%+v %v", service, err)
	}
	if actor, err := authz.AuthenticateAPIKey(ctx, f.deps.DB, bearerRequest(service.Plaintext), "reports:read"); err != nil || actor.OrganisationID != f.org {
		t.Fatalf("%+v %v", actor, err)
	}
	if err := f.svc.RevokeAPICredential(ctx, f.actor(), personal.ID); err != nil {
		t.Fatal(err)
	}
	_, err = authz.AuthenticateAPIKey(ctx, f.deps.DB, bearerRequest(personal.Plaintext), "engagements:read")
	if e := apiErr(err); e == nil || e.Status != 401 {
		t.Fatalf("revoked key accepted: %v", err)
	}
	if err := f.svc.RevokeAPICredential(ctx, f.actor(), personal.ID); err == nil || err.Error() != "Active API key was not found" {
		t.Fatalf("double revoke: %v", err)
	}
	var actions []string
	rows, _ := f.pool.Query(ctx, `select action from audit_events where organisation_id = $1 and target_type = 'api_key' order by created_at`, f.org)
	for rows.Next() {
		var a string
		rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	if strings.Join(actions, ",") != "api_key.created,api_key.created,api_key.revoked" {
		t.Fatalf("audit %v", actions)
	}
}

func TestPersonalWritesRecheckedAfterDemotionServiceScopesKept(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	expires := time.Now().Add(24 * time.Hour)
	personal, _ := f.svc.CreateAPICredential(ctx, f.actor(), CredentialInput{Name: "Demotion test", Kind: "personal", Scopes: []string{"findings:write"}, ExpiresAt: expires})
	service, _ := f.svc.CreateAPICredential(ctx, f.actor(), CredentialInput{Name: "Independent service", Kind: "service", ServiceAccountName: "Test service", Scopes: []string{"findings:write"}, ExpiresAt: expires})
	f.exec(`update organisation_members set role = 'read_only' where user_id = $1`, f.owner)
	_, err := f.deps.Auth.APIWrite(nil, bearerRequest(personal.Plaintext), "findings:write", authz.FindingCreate, "")
	if err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("demoted personal key: %v", err)
	}
	a, err := f.deps.Auth.APIWrite(nil, bearerRequest(service.Plaintext), "findings:write", authz.FindingCreate, "")
	if err != nil || a.ServiceAccountID == "" {
		t.Fatalf("service key: %+v %v", a, err)
	}
}

func TestWebhooksSignRedactLogAndRotate(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	var mu sync.Mutex
	var body, signature, previous string
	var timestamp int64
	f.stubServer(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		signature = r.Header.Get("x-dingodocs-signature")
		previous = r.Header.Get("x-dingodocs-signature-previous")
		timestamp, _ = strconv.ParseInt(r.Header.Get("x-dingodocs-timestamp"), 10, 64)
		w.WriteHeader(http.StatusNoContent)
	})
	hook, err := f.svc.CreateWebhook(ctx, f.actor(), WebhookInput{Name: "Delivery hook", URL: "https://8.8.8.8/dingodocs", Events: []string{"finding.published"}})
	if err != nil {
		t.Fatal(err)
	}
	var stored, storedURL string
	f.pool.QueryRow(ctx, `select secret_encrypted, url from webhooks where id = $1`, hook.ID).Scan(&stored, &storedURL)
	if strings.Contains(stored, hook.Secret) || storedURL != "https://8.8.8.8/dingodocs" {
		t.Fatalf("stored %q %q", stored, storedURL)
	}
	if plain, _ := f.svc.decrypt(stored); plain != hook.Secret {
		t.Fatal("secret does not decrypt")
	}
	queued, err := f.svc.EnqueueWebhookEvent(ctx, f.org, "finding.published", map[string]any{"findingId": uuid.NewString(), "password": "must-not-leak"})
	if err != nil || queued.Deliveries != 1 {
		t.Fatalf("%+v %v", queued, err)
	}
	var deliveryID string
	f.pool.QueryRow(ctx, `select id::text from webhook_deliveries where event_id = $1`, queued.EventID).Scan(&deliveryID)
	var jobs int
	f.pool.QueryRow(ctx, `select count(*) from background_jobs where idempotency_key = $1 and type = 'webhook.deliver' and max_attempts = 5`, "webhook:"+deliveryID).Scan(&jobs)
	if jobs != 1 {
		t.Fatalf("jobs %d", jobs)
	}
	if err := f.delivery().DeliverWebhook(ctx, deliveryID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"password":"[REDACTED]"`) || strings.Contains(body, "must-not-leak") {
		t.Fatalf("body %s", body)
	}
	if !VerifyWebhookSignature(hook.Secret, timestamp, body, signature, timestamp, 0) ||
		VerifyWebhookSignature(hook.Secret, timestamp, body+"tampered", signature, timestamp, 0) ||
		VerifyWebhookSignature(hook.Secret, timestamp, body, signature, timestamp+301, 0) {
		t.Fatal("signature verification")
	}
	var rotated CreatedWebhook
	err = f.deps.DB.WithTenant(ctx, f.org, func(ctx context.Context) (err error) {
		rotated, err = f.svc.RotateWebhookSecret(ctx, f.actor(), hook.ID)
		return err
	})
	if err != nil || rotated.Secret == hook.Secret {
		t.Fatalf("%+v %v", rotated, err)
	}
	var version int
	var expires time.Time
	f.pool.QueryRow(ctx, `select secret_version, previous_secret_expires_at from webhooks where id = $1`, hook.ID).Scan(&version, &expires)
	if version != 2 || !expires.After(time.Now()) {
		t.Fatalf("version %d expires %v", version, expires)
	}
	again, _ := f.svc.EnqueueWebhookEvent(ctx, f.org, "finding.published", map[string]any{"findingId": uuid.NewString()})
	f.pool.QueryRow(ctx, `select id::text from webhook_deliveries where event_id = $1`, again.EventID).Scan(&deliveryID)
	if err := f.delivery().DeliverWebhook(ctx, deliveryID); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(previous, "v1=") || !VerifyWebhookSignature(hook.Secret, timestamp, body, previous, timestamp, 0) ||
		!VerifyWebhookSignature(rotated.Secret, timestamp, body, signature, timestamp, 0) {
		t.Fatal("previous-secret signature")
	}
	err = f.deps.DB.WithTenant(ctx, f.org, func(ctx context.Context) error {
		_, err := f.svc.RotateWebhookSecret(ctx, f.actor(), uuid.NewString())
		return err
	})
	if err == nil || err.Error() != "Webhook was not found" {
		t.Fatalf("missing webhook: %v", err)
	}
}

func TestNotificationContentMinimalAndQueued(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	var mu sync.Mutex
	var body string
	f.stubServer(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusAccepted)
	})
	channel, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "Generic delivery", Provider: "webhook", Configuration: ChannelConfiguration{URL: "https://8.8.8.8/hook"}})
	if err != nil {
		t.Fatal(err)
	}
	// deliverySchema is strict: the Go type has no body field, and an
	// unsafe action URL is refused.
	bad := "https://evil.example/x"
	if _, err := f.svc.QueueNotification(ctx, f.org, channel.ID, NotificationMessage{EventType: "finding.published", Title: "A report is ready", ActionURL: &bad}); err == nil {
		t.Fatal("absolute action URL accepted")
	}
	action := "/reports/example"
	deliveryID, err := f.svc.QueueNotification(ctx, f.org, channel.ID, NotificationMessage{EventType: "report.published", Title: "A report is ready", ActionURL: &action})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.delivery().DeliverNotification(ctx, deliveryID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "A report is ready") || strings.Contains(body, "finding detail") {
		t.Fatalf("body %s", body)
	}
	var encrypted, status string
	f.pool.QueryRow(ctx, `select configuration_encrypted from notification_channels where id = $1`, channel.ID).Scan(&encrypted)
	f.pool.QueryRow(ctx, `select status from notification_deliveries where id = $1`, deliveryID).Scan(&status)
	if strings.Contains(encrypted, "8.8.8.8") || status != "delivered" {
		t.Fatalf("encrypted %q status %q", encrypted, status)
	}
	// Validation parity with the route/actions.
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "x in-app", Provider: "in_app", Configuration: ChannelConfiguration{UserID: uuid.NewString()}}); err == nil ||
		err.Error() != "in-app notifications require an organisation member" {
		t.Fatalf("non-member in-app: %v", err)
	}
	disabled := f.user()
	f.member(f.org, disabled, "consultant")
	f.exec(`update users set disabled_at = now() where id = $1`, disabled)
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "disabled in-app", Provider: "in_app", Configuration: ChannelConfiguration{UserID: disabled}}); err == nil ||
		err.Error() != "in-app notifications require an organisation member" {
		t.Fatalf("disabled member in-app accepted: %v", err)
	}
	banned := f.user()
	f.member(f.org, banned, "consultant")
	f.exec(`update users set banned = true where id = $1`, banned)
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "banned in-app", Provider: "in_app", Configuration: ChannelConfiguration{UserID: banned}}); err == nil ||
		err.Error() != "in-app notifications require an organisation member" {
		t.Fatalf("banned member in-app accepted: %v", err)
	}
	expiredBan := f.user()
	f.member(f.org, expiredBan, "consultant")
	f.exec(`update users set banned = true, ban_expires = now() - interval '1 hour' where id = $1`, expiredBan)
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "expired-ban in-app", Provider: "in_app", Configuration: ChannelConfiguration{UserID: expiredBan}}); err != nil {
		t.Fatalf("expired-ban member in-app rejected: %v", err)
	}
	if _, err := f.svc.CreateNotificationChannel(ctx, f.actor(), ChannelInput{Name: "private", Provider: "slack", Configuration: ChannelConfiguration{URL: "https://10.0.0.1/hook"}}); err == nil {
		t.Fatal("private URL accepted")
	}
}

func TestAIRequiresDeploymentOrganisationAndRequestOptIn(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	calls := 0
	f.stubServer(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("authorization") != "Bearer test-api-key" || r.URL.Path != "/v1/responses" {
			t.Errorf("auth %q path %q", r.Header.Get("authorization"), r.URL.Path)
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["store"] != false {
			t.Errorf("store %v", body["store"])
		}
		w.Header().Set("content-type", "application/json")
		io.WriteString(w, `{"output_text":"Review this untrusted suggestion."}`)
	})
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{Provider: "openai", Model: "test-model", Enabled: true}); err == nil ||
		err.Error() != "An API key is required for this provider" {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{Provider: "openai", Model: "test-model", APIKey: "test-api-key", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	purpose, prompt := "remediation wording", "Rewrite this remediation guidance for clarity."
	f.setEnv("AI_ENABLED", "false")
	if _, err := f.svc.RequestAIDraft(ctx, f.actor(), purpose, prompt, AIConfirmation); err == nil || !strings.Contains(err.Error(), "deployment level") || calls != 0 {
		t.Fatalf("deployment gate: %v calls %d", err, calls)
	}
	f.setEnv("AI_ENABLED", "true")
	if _, err := f.svc.RequestAIDraft(ctx, f.actor(), purpose, prompt, "yes"); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Fatalf("confirmation gate: %v", err)
	}
	result, err := f.svc.RequestAIDraft(ctx, f.actor(), purpose, prompt, AIConfirmation)
	if err != nil || result.Draft != "Review this untrusted suggestion." || result.Trusted || result.ID == "" {
		t.Fatalf("%+v %v", result, err)
	}
	var hash, status string
	f.pool.QueryRow(ctx, `select input_hash, status from ai_assist_runs where id = $1`, result.ID).Scan(&hash, &status)
	if len(hash) != 64 || strings.Contains(hash, prompt) || status != "untrusted_draft" {
		t.Fatalf("run %q %q", hash, status)
	}
}

// delivery-retention.integration.test.ts: "records a webhook attempt when
// fetch throws". (The two retention-ordering cases test platform's
// retention.ts and are ported by the platform domain.)
func TestWebhookAttemptRecordedWhenFetchFails(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	server := f.stubServer(func(w http.ResponseWriter, r *http.Request) {})
	server.Close() // connection refused
	if _, err := f.svc.CreateWebhook(ctx, f.actor(), WebhookInput{Name: "Unreachable hook", URL: "https://8.8.8.8/dingodocs", Events: []string{"finding.published"}}); err != nil {
		t.Fatal(err)
	}
	queued, _ := f.svc.EnqueueWebhookEvent(ctx, f.org, "finding.published", map[string]any{"findingId": uuid.NewString()})
	var deliveryID string
	f.pool.QueryRow(ctx, `select id::text from webhook_deliveries where event_id = $1`, queued.EventID).Scan(&deliveryID)
	if err := f.delivery().DeliverWebhook(ctx, deliveryID); err == nil {
		t.Fatal("delivery to a closed server succeeded")
	}
	var attempts int
	var status string
	var responseStatus, lastError *string
	var next *time.Time
	f.pool.QueryRow(ctx, `select attempts, status, response_status, last_error, next_attempt_at from webhook_deliveries where id = $1`, deliveryID).
		Scan(&attempts, &status, &responseStatus, &lastError, &next)
	if attempts != 1 || status != "retrying" || responseStatus != nil || lastError == nil || *lastError != "Connection failed" || next == nil {
		t.Fatalf("attempts %d status %s response %v error %v next %v", attempts, status, responseStatus, lastError, next)
	}
}

func TestConfigureAIProviderPreservesSameProviderKeyAndClearsOnSwitch(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(func(w http.ResponseWriter, r *http.Request) {})
	ctx := context.Background()

	// Unsupported providers are rejected before persistence.
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "unknown-provider", Model: "gpt-4o", APIKey: "sk-good-key", Enabled: true,
	}); err == nil || !strings.Contains(userFacingError(err, ""), "ollama") {
		t.Fatalf("expected unsupported provider rejection, got %v (%q)", err, userFacingError(err, ""))
	}

	// Control characters in API keys are rejected before persistence.
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "openai", Model: "gpt-4o", APIKey: "sk-good\r\nX-Injected: 1", Enabled: true,
	}); err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("expected control-character rejection, got %v", err)
	}

	// Save OpenAI with an API key, then update model with blank APIKey: stored key is kept.
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "openai", Model: "gpt-4o", APIKey: "sk-openai-initial", Enabled: true,
	}); err != nil {
		t.Fatalf("initial openai save: %v", err)
	}
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "openai", Model: "gpt-4o-mini", APIKey: "", Enabled: true,
	}); err != nil {
		t.Fatalf("same-provider update with blank key: %v", err)
	}
	var encrypted *string
	if err := f.pool.QueryRow(ctx, `select api_key_encrypted from ai_configurations where organisation_id = $1`, f.org).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if encrypted == nil {
		t.Fatal("expected stored openai key to be preserved")
	}
	if plain, err := f.svc.decrypt(*encrypted); err != nil || plain != "sk-openai-initial" {
		t.Fatalf("decrypted key = %q err = %v", plain, err)
	}

	// Switching to a different key-requiring provider without a new key must fail.
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "anthropic", Model: "claude-sonnet", APIKey: "", Enabled: true,
	}); err == nil || err.Error() != "An API key is required for this provider" {
		t.Fatalf("cross-provider blank key switch: %v", err)
	}

	// Switching to Ollama without an API key clears the stale OpenAI key.
	if _, err := f.svc.ConfigureAIProvider(ctx, f.actor(), AIConfigInput{
		Provider: "ollama", Model: "llama3.1", APIKey: "", Enabled: true,
	}); err != nil {
		t.Fatalf("switch to ollama: %v", err)
	}
	encrypted = nil
	if err := f.pool.QueryRow(ctx, `select api_key_encrypted from ai_configurations where organisation_id = $1`, f.org).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if encrypted != nil {
		t.Fatalf("expected api_key_encrypted to be cleared when switching to ollama, got non-nil")
	}
}
