package integrationsops

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/outbound"
)

// /api/app/integrationsops/* : the /integrations page data and the
// server actions of src/server/actions/integrations.ts.

type appHandlers struct{ s *Service }

// SecretActionState mirrors SecretActionState.
type SecretActionState struct {
	Secret  string `json:"secret,omitempty"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// userFacingError mirrors src/lib/errors.ts: validation errors give their
// first issue, database errors the fallback, and domain errors their message.
func userFacingError(err error, fallback string) string {
	if httpx.IsDatabaseError(err) {
		return fallback
	}
	if e, ok := apperr.As(err); ok {
		if e.Code == "validation_error" {
			if issues := issuesOf(err); len(issues) > 0 {
				return issues[0].Message
			}
			return fallback
		}
		if e.Message != "" {
			return e.Message
		}
		return fallback
	}
	var urlErr *outbound.URLError
	if errors.As(err, &urlErr) {
		return urlErr.Message
	}
	return fallback
}

func writeState(w http.ResponseWriter, state SecretActionState) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		OK   bool              `json:"ok"`
		Data SecretActionState `json:"data"`
	}{true, state})
}

func readForm(r *http.Request) (form, error) {
	var body map[string]any
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return nil, err
	}
	if body == nil {
		body = map[string]any{}
	}
	return form(body), nil
}

// stateAction wraps a useActionState action: authenticates before reading the
// request body so unauthenticated callers cannot trigger 1 MiB JSON decoding,
// and maps domain/validation failures to {error}.
func (h appHandlers) stateAction(perm authz.Permission, fallback string, run func(w http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		var (
			a   authz.Actor
			err error
		)
		if perm != "" {
			a, _, err = h.s.D.Auth.RequirePermission(w, r, perm, "")
		} else {
			a, err = h.s.D.Auth.InternalContext(w, r)
		}
		if err != nil {
			if e, ok := apperr.As(err); ok && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required") {
				httpx.WriteError(w, r, err)
				return
			}
			authz.RecordInBandRefusal(h.s.auditLogger(), r, a, err)
			writeState(w, SecretActionState{Error: userFacingError(err, fallback)})
			return
		}
		f, err := readForm(r)
		if err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		state, err := run(w, r, a, f)
		if e, ok := apperr.As(err); ok && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required") {
			// Signed out / revoked / MFA-blocked: the SPA guard redirects.
			httpx.WriteError(w, r, err)
			return
		}
		if err != nil {
			authz.RecordInBandRefusal(h.s.auditLogger(), r, a, err)
			writeState(w, SecretActionState{Error: userFacingError(err, fallback)})
			return
		}
		writeState(w, state)
	}
}

func parseScopes(f form) ([]string, error) {
	values := f.getAll("scopes")
	if len(values) < 1 {
		return nil, fieldError([]any{}, "too_small", "Too small: expected array to have >=1 items")
	}
	if len(values) > 50 {
		return nil, fieldError([]any{}, "too_big", "Too big: expected array to have <=50 items")
	}
	out := make([]string, len(values))
	for i, v := range values {
		s, err := checkEnum([]any{i}, v, true, APIScopes)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func (h appHandlers) createAPIKey(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("kind")
	kind, err := checkEnum([]any{}, v, present, []string{"personal", "service"})
	if err != nil {
		return SecretActionState{}, err
	}
	expires := ""
	if v, present := f.getOptional("expiresAt"); present {
		if expires, err = checkString([]any{}, v, true, strRule{format: "date"}); err != nil {
			return SecretActionState{}, err
		}
	}
	v, present = f.getNull("name")
	name, err := checkString([]any{}, v, present, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return SecretActionState{}, err
	}
	serviceAccountName := ""
	if kind == "service" {
		v, present := f.getNull("serviceAccountName")
		if serviceAccountName, err = checkString([]any{}, v, present, strRule{trim: true, min: 2, max: 100}); err != nil {
			return SecretActionState{}, err
		}
	}
	scopes, err := parseScopes(f)
	if err != nil {
		return SecretActionState{}, err
	}
	expiresAt, err := APIKeyExpiryFromDate(expires, h.s.now())
	if err != nil {
		return SecretActionState{}, err
	}
	credential, err := h.s.CreateAPICredential(r.Context(), a, CredentialInput{
		Name: name, Kind: kind, ServiceAccountName: serviceAccountName, Scopes: scopes, ExpiresAt: expiresAt,
	})
	if err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Secret: credential.Plaintext, Message: "Copy this API key now. It cannot be shown again."}, nil
}

// revokeAPIKey is a plain form action (no state): errors use the action
// error envelope.
func (h appHandlers) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not revoke API key")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	v, present := f.getNull("apiKeyId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	if err == nil {
		err = h.s.RevokeAPICredential(r.Context(), a, id)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not revoke API key")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h appHandlers) createWebhook(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("name")
	name, err := checkString([]any{}, v, present, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return SecretActionState{}, err
	}
	v, present = f.getNull("url")
	target, err := checkString([]any{}, v, present, strRule{format: "url"})
	if err != nil {
		return SecretActionState{}, err
	}
	raw := f.getAll("events")
	if len(raw) < 1 {
		return SecretActionState{}, fieldError([]any{}, "too_small", "Too small: expected array to have >=1 items")
	}
	if len(raw) > 50 {
		return SecretActionState{}, fieldError([]any{}, "too_big", "Too big: expected array to have <=50 items")
	}
	events := make([]string, len(raw))
	for i, e := range raw {
		if events[i], err = checkString([]any{i}, e, true, strRule{trim: true, min: 1, max: 80}); err != nil {
			return SecretActionState{}, err
		}
	}
	created, err := h.s.CreateWebhook(r.Context(), a, WebhookInput{Name: name, URL: target, Events: events})
	if err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Secret: created.Secret, Message: "Copy the signing secret now."}, nil
}

func (h appHandlers) rotateWebhook(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("webhookId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	if err != nil {
		return SecretActionState{}, err
	}
	var out CreatedWebhook
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		out, err = h.s.RotateWebhookSecret(ctx, a, id)
		return err
	})
	if err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Secret: out.Secret, Message: "Copy the new secret. The previous secret remains valid for 24 hours."}, nil
}

func (h appHandlers) createChannel(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("provider")
	provider, err := checkEnum([]any{}, v, present, NotificationProviders)
	if err != nil {
		return SecretActionState{}, err
	}
	v, present = f.getNull("name")
	name, err := checkString([]any{}, v, present, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return SecretActionState{}, err
	}
	var cfg ChannelConfiguration
	for _, field := range []struct {
		key  string
		rule strRule
		dst  *string
	}{{"url", strRule{format: "url"}, &cfg.URL}, {"to", strRule{format: "email"}, &cfg.To}, {"userId", strRule{format: "uuid"}, &cfg.UserID}} {
		if v, present := f.getOptional(field.key); present {
			if *field.dst, err = checkString([]any{}, v, true, field.rule); err != nil {
				return SecretActionState{}, err
			}
		}
	}
	if _, err := h.s.CreateNotificationChannel(r.Context(), a, ChannelInput{Name: name, Provider: provider, Configuration: cfg}); err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Message: "Notification channel created."}, nil
}

func parseEnabled(f form) (bool, error) {
	v, present := f.get("enabled")
	if !present {
		return false, fieldError([]any{"enabled"}, "invalid_type", "Enabled must be true or false")
	}
	switch val := v.(type) {
	case bool:
		return val, nil
	case string:
		if val == "true" {
			return true, nil
		}
		if val == "false" {
			return false, nil
		}
	}
	return false, fieldError([]any{"enabled"}, "invalid_type", "Enabled must be true or false")
}

func (h appHandlers) toggleWebhook(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not update webhook")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	v, present := f.getNull("webhookId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	var enabled bool
	if err == nil {
		enabled, err = parseEnabled(f)
	}
	if err == nil {
		err = h.s.SetWebhookEnabled(r.Context(), a, id, enabled)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not update webhook")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h appHandlers) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not remove webhook")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	v, present := f.getNull("webhookId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	if err == nil {
		err = h.s.DeleteWebhook(r.Context(), a, id)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not remove webhook")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h appHandlers) toggleChannel(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not update notification channel")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	v, present := f.getNull("channelId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	var enabled bool
	if err == nil {
		enabled, err = parseEnabled(f)
	}
	if err == nil {
		err = h.s.SetNotificationChannelEnabled(r.Context(), a, id, enabled)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not update notification channel")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h appHandlers) deleteChannel(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not remove notification channel")
		return
	}
	f, err := readForm(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	v, present := f.getNull("channelId")
	id, err := checkString([]any{}, v, present, strRule{format: "uuid"})
	if err == nil {
		err = h.s.DeleteNotificationChannel(r.Context(), a, id)
	}
	if err != nil {
		httpx.WriteActionError(w, r, err, "Could not remove notification channel")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h appHandlers) configureAI(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("provider")
	provider, err := checkEnum([]any{}, v, present, AIProviders)
	if err != nil {
		return SecretActionState{}, err
	}
	v, present = f.getNull("model")
	model, err := checkString([]any{}, v, present, strRule{trim: true, min: 1, max: 100})
	if err != nil {
		return SecretActionState{}, err
	}
	in := AIConfigInput{Provider: provider, Model: model, Enabled: f.str("enabled") == "on"}
	if v, present := f.getOptional("baseUrl"); present {
		if in.BaseURL, err = checkString([]any{}, v, true, strRule{format: "url"}); err != nil {
			return SecretActionState{}, err
		}
	}
	if v, present := f.getOptional("apiKey"); present {
		if in.APIKey, err = checkString([]any{}, v, true, strRule{trim: true}); err != nil {
			return SecretActionState{}, err
		}
	}
	if _, err := h.s.ConfigureAIProvider(r.Context(), a, in); err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Message: "AI provider configuration saved."}, nil
}

func (h appHandlers) requestAIDraft(_ http.ResponseWriter, r *http.Request, a authz.Actor, f form) (SecretActionState, error) {
	v, present := f.getNull("purpose")
	purpose, err := checkString([]any{}, v, present, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return SecretActionState{}, err
	}
	v, present = f.getNull("prompt")
	prompt, err := checkString([]any{}, v, present, strRule{trim: true, min: 10, max: 50000})
	if err != nil {
		return SecretActionState{}, err
	}
	v, present = f.getNull("confirmation")
	confirmation, err := checkEnum([]any{}, v, present, []string{AIConfirmation})
	if err != nil {
		return SecretActionState{}, err
	}
	result, err := h.s.RequestAIDraft(r.Context(), a, purpose, prompt, confirmation)
	if err != nil {
		return SecretActionState{}, err
	}
	return SecretActionState{Secret: result.Draft, Message: "Untrusted draft generated. Review before use."}, nil
}

// ---- page data ------------------------------------------------------------

type pageKey struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Prefix         string   `json:"prefix"`
	Scopes         []string `json:"scopes"`
	ExpiresAt      *db.Time `json:"expiresAt"`
	ServiceAccount *string  `json:"serviceAccount"`
}

type pageHook struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Events  []string `json:"events"`
	Enabled bool     `json:"enabled"`
	Version int      `json:"version"`
}

type pageChannel struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Enabled  bool   `json:"enabled"`
}

type pageAI struct {
	Provider  string  `json:"provider"`
	Model     string  `json:"model"`
	BaseURL   *string `json:"baseUrl,omitempty"`
	HasAPIKey bool    `json:"hasApiKey"`
	Enabled   bool    `json:"enabled"`
}

// IntegrationsPage is what src/app/(app)/integrations/page.tsx rendered from.
type IntegrationsPage struct {
	Keys     []pageKey        `json:"keys"`
	Hooks    []pageHook       `json:"hooks"`
	Channels []pageChannel    `json:"channels"`
	AI       *pageAI          `json:"ai"`
	Failures []WebhookFailure `json:"failures"`
	// Constants the client components imported.
	Scopes                    []string `json:"scopes"`
	NotificationProviders     []string `json:"notificationProviders"`
	AIProviders               []string `json:"aiProviders"`
	AIConfirmation            string   `json:"aiConfirmation"`
	DefaultAPIKeyLifetimeDays int      `json:"defaultApiKeyLifetimeDays"`
	MaxAPIKeyLifetimeDays     int      `json:"maxApiKeyLifetimeDays"`
}

func (h appHandlers) page(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	a, _, err := h.s.D.Auth.RequirePermission(w, r, authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	page, err := h.s.LoadIntegrationsPage(r.Context(), a)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, page)
}

// LoadIntegrationsPage runs the page's five queries in one tenant scope.
func (s *Service) LoadIntegrationsPage(ctx context.Context, a authz.Actor) (IntegrationsPage, error) {
	page := IntegrationsPage{
		Keys: []pageKey{}, Hooks: []pageHook{}, Channels: []pageChannel{},
		Scopes: APIScopes, NotificationProviders: NotificationProviders, AIProviders: AIProviders,
		AIConfirmation: AIConfirmation, DefaultAPIKeyLifetimeDays: DefaultAPIKeyLifetimeDays, MaxAPIKeyLifetimeDays: MaxAPIKeyLifetimeDays,
	}
	err := s.D.Auth.RunInOrganisation(ctx, a, func(ctx context.Context) error {
		q := s.D.DB.Q(ctx)
		rows, err := q.Query(ctx, `select k.id::text, k.name, k.kind, k.key_prefix, k.scopes, k.expires_at, sa.name
from api_keys k left join service_accounts sa on sa.id = k.service_account_id and sa.organisation_id = k.organisation_id
where k.organisation_id = $1 and k.revoked_at is null order by k.created_at desc, k.id desc`, a.OrganisationID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k pageKey
			if err := rows.Scan(&k.ID, &k.Name, &k.Kind, &k.Prefix, &k.Scopes, &k.ExpiresAt, &k.ServiceAccount); err != nil {
				rows.Close()
				return err
			}
			if k.Scopes == nil {
				k.Scopes = []string{}
			}
			page.Keys = append(page.Keys, k)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = q.Query(ctx, `select id::text, name, url, events, enabled, secret_version from webhooks where organisation_id = $1 order by created_at desc, id desc`, a.OrganisationID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var hk pageHook
			if err := rows.Scan(&hk.ID, &hk.Name, &hk.URL, &hk.Events, &hk.Enabled, &hk.Version); err != nil {
				rows.Close()
				return err
			}
			if hk.Events == nil {
				hk.Events = []string{}
			}
			page.Hooks = append(page.Hooks, hk)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = q.Query(ctx, `select id::text, name, provider, enabled from notification_channels where organisation_id = $1 order by created_at desc, id desc`, a.OrganisationID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c pageChannel
			if err := rows.Scan(&c.ID, &c.Name, &c.Provider, &c.Enabled); err != nil {
				rows.Close()
				return err
			}
			page.Channels = append(page.Channels, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var ai pageAI
		err = q.QueryRow(ctx, `select provider, model, base_url, api_key_encrypted is not null, enabled from ai_configurations where organisation_id = $1 limit 1`, a.OrganisationID).Scan(&ai.Provider, &ai.Model, &ai.BaseURL, &ai.HasAPIKey, &ai.Enabled)
		if err == nil {
			page.AI = &ai
		} else if !isNoRows(err) {
			return err
		}
		page.Failures, err = s.ListWebhookFailures(ctx, a.OrganisationID)
		return err
	})
	return page, err
}

var _ = slices.Contains[[]string]
var _ = time.Now

// UserFacingError is userFacingError for other domains' action handlers
// (src/lib/errors.ts): first zod issue, domain message, or fallback. Port
// callers that run in an action (portal pushFindingToJiraAction, platform
// save/testJiraConnectionAction) use it so a jiraConfigSchema ZodError still
// shows its first issue message.
func UserFacingError(err error, fallback string) string { return userFacingError(err, fallback) }
