package platform

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports src/app/api/notifications/route.ts (the inbox behind the bell).

type inboxItem struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	EventType string   `json:"eventType"`
	ActionURL *string  `json:"actionUrl"`
	ReadAt    *db.Time `json:"readAt"`
	CreatedAt db.Time  `json:"createdAt"`
}

type inbox struct {
	Notifications []inboxItem `json:"notifications"`
	UnreadCount   int         `json:"unreadCount"`
}

// portalLink is where a client reads what a notification is about. Events link
// to staff pages, which clients cannot open.
const portalLink = `case when action_url like '/portal%' then action_url else coalesce('/portal/engagements/' || coalesce(
  substring(action_url from '^/engagements/([0-9a-f-]{36})'),
  (select r.engagement_id::text from reports r where r.organisation_id = notifications.organisation_id
    and r.id::text = substring(action_url from '^/reports/([0-9a-f-]{36})'))), '/portal') end`

func (h *handler) loadInbox(ctx context.Context, actor authz.Actor) (inbox, error) {
	userID, organisationID := actor.UserID, actor.OrganisationID
	link := "action_url"
	if actor.IsClient() {
		link = portalLink
	}
	q := h.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select id, title, event_type, `+link+`, read_at, created_at
from notifications where organisation_id = $1 and user_id = $2
order by created_at desc, id desc limit 20`, organisationID, userID)
	if err != nil {
		return inbox{}, err
	}
	defer rows.Close()
	out := inbox{Notifications: []inboxItem{}}
	for rows.Next() {
		var it inboxItem
		var readAt *time.Time
		if err := rows.Scan(&it.ID, &it.Title, &it.EventType, &it.ActionURL, &readAt, &it.CreatedAt.Time); err != nil {
			return inbox{}, err
		}
		if readAt != nil {
			it.ReadAt = &db.Time{Time: *readAt}
		}
		out.Notifications = append(out.Notifications, it)
	}
	if err := rows.Err(); err != nil {
		return inbox{}, err
	}
	err = q.QueryRow(ctx, `select count(*)::int from notifications
where organisation_id = $1 and user_id = $2 and read_at is null`, organisationID, userID).Scan(&out.UnreadCount)
	return out, err
}

func (h *handler) listNotifications(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var result inbox
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		result, err = h.loadInbox(ctx, actor)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, result)
}

// markBody mirrors markSchema (strict: unknown keys are rejected).
type markBody struct {
	ID  *string `json:"id"`
	All *bool   `json:"all"`
}

func parseMarkBody(raw map[string]json.RawMessage) (markBody, error) {
	var body markBody
	var issues []apperr.Issue
	for key, value := range raw {
		switch key {
		case "id":
			var s string
			// json.Unmarshal treats null as a no-op; zod's .optional() only
			// accepts undefined, so null is an invalid_type like a number.
			if zodTypeName(value) != "string" || json.Unmarshal(value, &s) != nil {
				issues = append(issues, apperr.Issue{Code: "invalid_type", Path: []any{"id"}, Message: "Invalid input: expected string, received " + zodTypeName(value)})
			} else if !db.IsUUID(s) {
				issues = append(issues, apperr.Issue{Code: "invalid_format", Path: []any{"id"}, Message: "Invalid UUID"})
			} else {
				body.ID = &s
			}
		case "all":
			var b bool
			if json.Unmarshal(value, &b) != nil || !b {
				issues = append(issues, apperr.Issue{Code: "invalid_value", Path: []any{"all"}, Message: "Invalid input: expected true"})
			} else {
				body.All = &b
			}
		default:
			issues = append(issues, apperr.Issue{Code: "unrecognized_keys", Path: []any{}, Message: `Unrecognized key: "` + key + `"`})
		}
	}
	if len(issues) > 0 {
		return markBody{}, apperr.Validation(issues...)
	}
	if body.All == nil && body.ID == nil {
		return markBody{}, apperr.Validation(apperr.Issue{Code: "custom", Path: []any{}, Message: "Provide a notification id or all"})
	}
	return body, nil
}

func (h *handler) markNotifications(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var raw map[string]json.RawMessage
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if raw == nil {
		httpx.WriteError(w, r, apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected object"}))
		return
	}
	body, err := parseMarkBody(raw)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	now := time.Now()
	var result inbox
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		if body.All != nil && *body.All {
			_, err = q.Exec(ctx, `update notifications set read_at = $3
where organisation_id = $1 and user_id = $2 and read_at is null`, actor.OrganisationID, actor.UserID, now)
		} else {
			_, err = q.Exec(ctx, `update notifications set read_at = $4
where organisation_id = $1 and user_id = $2 and read_at is null and id = $3`, actor.OrganisationID, actor.UserID, *body.ID, now)
		}
		if err != nil {
			return err
		}
		result, err = h.loadInbox(ctx, actor)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, result)
}
