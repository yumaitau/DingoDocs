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
	httpx.NoStore(w)
	httpx.WriteJSON(w, status, struct {
		Data      any `json:"data"`
		RequestID any `json:"requestId"`
	}{data, httpx.RequestIDOrNil(r)})
}

func (h v1Handlers) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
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
		var v validator
		v.invalidType([]any{}, "object", raw, true)
		return nil, v.err()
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
		h.writeErr(w, r, err)
		return
	}
	out := []webhookRow{}
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		rows, err := h.s.D.DB.Q(ctx).Query(ctx, `select id::text, name, url, events, enabled, secret_version, created_at, rotated_at
from webhooks where organisation_id = $1 order by created_at desc, id desc`, a.OrganisationID)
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
		h.writeErr(w, r, err)
		return
	}
	h.write(w, r, http.StatusOK, out)
}

// parseWebhookBody mirrors the route's createSchema.parse: every field
// reports its issues (zod object semantics).
func parseWebhookBody(body map[string]any) (WebhookInput, error) {
	var v validator
	raw, present := body["name"]
	name, _ := v.str([]any{"name"}, raw, present, strRule{trim: true, min: 2, max: 100})
	raw, present = body["url"]
	target, _ := v.str([]any{"url"}, raw, present, strRule{format: "url"})
	raw, present = body["events"]
	events, _ := v.strArray([]any{"events"}, raw, present, 1, 50, func(path []any, item any) (string, bool) {
		return v.str(path, item, true, strRule{trim: true, min: 1, max: 80})
	})
	if err := v.err(); err != nil {
		return WebhookInput{}, err
	}
	return WebhookInput{Name: name, URL: target, Events: events}, nil
}

func (h v1Handlers) createWebhook(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "webhooks:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body, err := decodeObject(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	in, err := parseWebhookBody(body)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	created, err := h.s.CreateWebhook(r.Context(), a, in)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.write(w, r, http.StatusCreated, created)
}

func (h v1Handlers) rotateWebhook(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "webhooks:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := checkString([]any{}, id, true, strRule{format: "uuid"}); err != nil {
		h.writeErr(w, r, err)
		return
	}
	var out CreatedWebhook
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		var err error
		out, err = h.s.RotateWebhookSecret(ctx, a, id)
		return err
	})
	if err != nil {
		h.writeErr(w, r, err)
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
		h.writeErr(w, r, err)
		return
	}
	out := []channelRow{}
	err = h.s.D.Auth.RunInOrganisation(r.Context(), a, func(ctx context.Context) error {
		rows, err := h.s.D.DB.Q(ctx).Query(ctx, `select id::text, name, provider, enabled, created_at
from notification_channels where organisation_id = $1 order by created_at desc, id desc`, a.OrganisationID)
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
		h.writeErr(w, r, err)
		return
	}
	h.write(w, r, http.StatusOK, out)
}

// parseChannelBody mirrors the route's createSchema + superRefine. zod 4
// runs the refinement unless an aborting issue (invalid_type /
// invalid_value) was recorded, so length and format issues are reported
// together with the "requires" issue.
func parseChannelBody(body map[string]any) (ChannelInput, error) {
	var v validator
	raw, present := body["name"]
	name, _ := v.str([]any{"name"}, raw, present, strRule{trim: true, min: 2, max: 100})
	raw, present = body["provider"]
	provider, _ := v.enum([]any{"provider"}, raw, present, NotificationProviders)
	var cfg ChannelConfiguration
	optional := func(key string, rule strRule) string {
		raw, present := body[key]
		if !present {
			return ""
		}
		s, _ := v.str([]any{key}, raw, true, rule)
		return s
	}
	cfg.UserID = optional("userId", strRule{format: "uuid"})
	cfg.To = optional("to", strRule{format: "email"})
	cfg.URL = optional("url", strRule{format: "url"})
	if !v.aborted {
		if provider == "in_app" && cfg.UserID == "" {
			v.add(zodIssue{Code: "custom", Path: []any{"userId"}, Message: "in_app channels require userId"}, false)
		}
		if provider == "smtp" && cfg.To == "" {
			v.add(zodIssue{Code: "custom", Path: []any{"to"}, Message: "smtp channels require to"}, false)
		}
		if provider != "in_app" && provider != "smtp" && cfg.URL == "" {
			v.add(zodIssue{Code: "custom", Path: []any{"url"}, Message: "this provider requires url"}, false)
		}
	}
	if err := v.err(); err != nil {
		return ChannelInput{}, err
	}
	return ChannelInput{Name: name, Provider: provider, Configuration: cfg}, nil
}

func (h v1Handlers) createChannel(w http.ResponseWriter, r *http.Request) {
	a, err := h.s.D.Auth.APIWrite(w, r, "notifications:manage", authz.IntegrationConfigure, "")
	if err == nil {
		err = attributableOwner(a)
	}
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	body, err := decodeObject(r)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	in, err := parseChannelBody(body)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	created, err := h.s.CreateNotificationChannel(r.Context(), a, in)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.write(w, r, http.StatusCreated, created)
}

var _ = json.Marshal
