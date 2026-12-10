package integrationsops

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// /api/v1/webhooks, /api/v1/webhooks/{id}/rotate and
// /api/v1/notification-channels (src/app/api/v1/**).

type v1Handlers struct{ s *Service }

func (h v1Handlers) write(w http.ResponseWriter, r *http.Request, status int, data any) {
	httpx.WriteJSON(w, status, struct {
		Data      any `json:"data"`
		RequestID any `json:"requestId"`
	}{data, httpx.RequestIDOrNil(r)})
}

// attributableOwner mirrors `if (!principal.userId) throw new Error(...)`.
func attributableOwner(a authz.Actor) error {
	if a.UserID == "" {
		return apperr.Domain("API key does not have an attributable owner")
	}
	return nil
}

// decodeObject reads the body as a JSON object (zod object schemas reject
// non-objects with an invalid_type issue).
func decodeObject(r *http.Request) (map[string]any, error) {
	var raw any
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		return nil, err
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fieldError([]any{}, "invalid_type", "Invalid input: expected object, received "+typeName(raw, true))
	}
	return obj, nil
}

type webhookRow struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	URL           string   `json:"url"`
	Events        []string `json:"events"`
	Enabled       bool     `json:"enabled"`
	SecretVersion int      `json:"secretVersion"`
	CreatedAt     db.Time  `json:"createdAt"`
	RotatedAt     *db.Time `json:"rotatedAt"`
}

func (h v1Handlers) listWebhooks(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "webhooks:manage", authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := []webhookRow{}
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		rows, err := h.s.D.DB.Q(ctx).Query(ctx, `select id::text, name, url, events, enabled, secret_version, created_at, rotated_at
from webhooks where organisation_id = $1 order by created_at desc`, a.OrganisationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row webhookRow
			if err := rows.Scan(&row.ID, &row.Name, &row.URL, &row.Events, &row.Enabled, &row.SecretVersion, &row.CreatedAt, &row.RotatedAt); err != nil {
				return err
			}
			if row.Events == nil {
				row.Events = []string{}
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.write(w, r, http.StatusOK, out)
}

// parseWebhookBody mirrors the route's createSchema.
func parseWebhookBody(body map[string]any) (WebhookInput, error) {
	name, present := body["name"]
	n, err := checkString([]any{"name"}, name, present, strRule{trim: true, min: 2, max: 100})
	if err != nil {
		return WebhookInput{}, err
	}
	target, present := body["url"]
	u, err := checkString([]any{"url"}, target, present, strRule{format: "url"})
	if err != nil {
		return WebhookInput{}, err
	}
	rawEvents, present := body["events"]
	list, ok := rawEvents.([]any)
	if !ok || !present {
		return WebhookInput{}, fieldError([]any{"events"}, "invalid_type", "Invalid input: expected array, received "+typeName(rawEvents, present))
	}
	if len(list) < 1 {
		return WebhookInput{}, fieldError([]any{"events"}, "too_small", "Too small: expected array to have >=1 items")
	}
	if len(list) > 50 {
		return WebhookInput{}, fieldError([]any{"events"}, "too_big", "Too big: expected array to have <=50 items")
	}
	events := make([]string, len(list))
	for i, e := range list {
		if events[i], err = checkString([]any{"events", i}, e, true, strRule{trim: true, min: 1, max: 80}); err != nil {
			return WebhookInput{}, err
		}
	}
	return WebhookInput{Name: n, URL: u, Events: events}, nil
}

func (h v1Handlers) createWebhook(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "webhooks:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	body, err := decodeObject(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	in, err := parseWebhookBody(body)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	created, err := h.s.CreateWebhook(r.Context(), a, in)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.write(w, r, http.StatusCreated, created)
}

func (h v1Handlers) rotateWebhook(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !uuidPattern.MatchString(id) {
		httpx.WriteError(w, r, fieldError([]any{}, "invalid_format", "Invalid UUID"))
		return
	}
	a, err := h.s.D.Auth.APIWrite(w, r, "webhooks:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var out CreatedWebhook
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		out, err = h.s.RotateWebhookSecret(ctx, a, id)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.write(w, r, http.StatusOK, out)
}

type channelRow struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Provider  string  `json:"provider"`
	Enabled   bool    `json:"enabled"`
	CreatedAt db.Time `json:"createdAt"`
}

func (h v1Handlers) listChannels(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "notifications:manage", authz.IntegrationConfigure, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := []channelRow{}
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		rows, err := h.s.D.DB.Q(ctx).Query(ctx, `select id::text, name, provider, enabled, created_at
from notification_channels where organisation_id = $1 order by created_at desc`, a.OrganisationID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row channelRow
			if err := rows.Scan(&row.ID, &row.Name, &row.Provider, &row.Enabled, &row.CreatedAt); err != nil {
				return err
			}
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.write(w, r, http.StatusOK, out)
}

// parseChannelBody mirrors the route's createSchema + superRefine (all
// issues collected, like zod).
func parseChannelBody(body map[string]any) (ChannelInput, error) {
	var issues []apperr.Issue
	add := func(err error) {
		if e, ok := apperr.As(err); ok {
			if list, ok := e.Details.([]apperr.Issue); ok {
				issues = append(issues, list...)
			}
		}
	}
	name, present := body["name"]
	n, err := checkString([]any{"name"}, name, present, strRule{trim: true, min: 2, max: 100})
	add(err)
	p, present := body["provider"]
	provider, err := checkEnum([]any{"provider"}, p, present, NotificationProviders)
	add(err)
	var cfg ChannelConfiguration
	optional := func(key string, rule strRule) string {
		v, present := body[key]
		if !present || v == nil {
			if present {
				add(fieldError([]any{key}, "invalid_type", "Invalid input: expected string, received null"))
			}
			return ""
		}
		s, err := checkString([]any{key}, v, true, rule)
		add(err)
		return s
	}
	cfg.UserID = optional("userId", strRule{format: "uuid"})
	cfg.To = optional("to", strRule{format: "email"})
	cfg.URL = optional("url", strRule{format: "url"})
	if len(issues) == 0 {
		switch {
		case provider == "in_app" && cfg.UserID == "":
			issues = append(issues, apperr.Issue{Code: "custom", Path: []any{"userId"}, Message: "in_app channels require userId"})
		case provider == "smtp" && cfg.To == "":
			issues = append(issues, apperr.Issue{Code: "custom", Path: []any{"to"}, Message: "smtp channels require to"})
		case provider != "in_app" && provider != "smtp" && cfg.URL == "":
			issues = append(issues, apperr.Issue{Code: "custom", Path: []any{"url"}, Message: "this provider requires url"})
		}
	}
	if len(issues) > 0 {
		return ChannelInput{}, apperr.Validation(issues...)
	}
	return ChannelInput{Name: n, Provider: provider, Configuration: cfg}, nil
}

func (h v1Handlers) createChannel(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "notifications:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	body, err := decodeObject(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	in, err := parseChannelBody(body)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	created, err := h.s.CreateNotificationChannel(r.Context(), a, in)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.write(w, r, http.StatusCreated, created)
}

var _ = json.Marshal
