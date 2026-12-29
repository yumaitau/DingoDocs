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
  lower(substring(action_url from '^/engagements/([0-9a-fA-F-]{36})')),
  (select r.engagement_id::text from reports r where r.organisation_id = notifications.organisation_id
    and r.id::text = lower(substring(action_url from '^/reports/([0-9a-fA-F-]{36})')))), '/portal') end`

const (
	notifEngagementRef = `lower(substring(notifications.action_url from '^/(?:portal/)?engagements/([0-9a-fA-F-]{36})'))`
	notifReportRef     = `lower(substring(notifications.action_url from '^/reports/([0-9a-fA-F-]{36})'))`
	notifClientRef     = `lower(substring(notifications.action_url from '^/clients/([0-9a-fA-F-]{36})'))`
)

// notificationVisibilitySQL ensures inbox queries never expose historical
// notifications for engagements, reports, or clients the actor can no longer
// access (for example after being removed from an engagement team or having a
// client portal grant revoked).
func notificationVisibilitySQL(actor authz.Actor, args *db.Args) string {
	org := args.Add(actor.OrganisationID)
	if actor.IsClient() {
		usr := args.Add(actor.UserID)
		return `(` +
			`notifications.action_url is null or notifications.action_url = '/portal' or notifications.action_url = '/portal/security' ` +
			`or (notifications.action_url ~* '^/(?:portal/)?engagements/[0-9a-f-]{36}' and exists (` +
			`select 1 from client_contacts cc ` +
			`join engagement_contacts ec on ec.contact_id = cc.id and ec.organisation_id = cc.organisation_id ` +
			`join engagements e on e.id = ec.engagement_id and e.organisation_id = ec.organisation_id and e.client_id = cc.client_id ` +
			`join clients c on c.id = cc.client_id and c.organisation_id = cc.organisation_id ` +
			`where cc.organisation_id = ` + org + ` and cc.user_id = ` + usr + ` and e.id::text = ` + notifEngagementRef + ` ` +
			`and cc.deleted_at is null and c.deleted_at is null and e.deleted_at is null and e.archived_at is null` +
			`)) ` +
			`or (notifications.action_url ~* '^/reports/[0-9a-f-]{36}' and exists (` +
			`select 1 from reports r ` +
			`join engagement_contacts ec on ec.engagement_id = r.engagement_id and ec.organisation_id = r.organisation_id ` +
			`join client_contacts cc on cc.id = ec.contact_id and cc.organisation_id = ec.organisation_id ` +
			`join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id and e.client_id = cc.client_id ` +
			`join clients c on c.id = cc.client_id and c.organisation_id = cc.organisation_id ` +
			`where r.organisation_id = ` + org + ` and r.id::text = ` + notifReportRef + ` and cc.user_id = ` + usr + ` ` +
			`and r.status <> 'archived' ` +
			`and exists (select 1 from report_versions rv where rv.report_id = r.id and rv.organisation_id = r.organisation_id ` +
			`and rv.client_visible = true and rv.status::text in ('client_review', 'approved', 'published', 'superseded')) ` +
			`and cc.deleted_at is null and c.deleted_at is null and e.deleted_at is null and e.archived_at is null` +
			`)))`
	}

	engVis := authz.EngagementVisibility(actor, "e.id", args)
	engWhere := `e.organisation_id = ` + org + ` and e.deleted_at is null and c.deleted_at is null`
	if engVis != "" {
		engWhere += ` and ` + engVis
	}
	clientVis := authz.ClientVisibility(actor, "c.id", args)
	clientWhere := `c.organisation_id = ` + org + ` and c.deleted_at is null`
	if clientVis != "" {
		clientWhere += ` and ` + clientVis
	}
	return `case ` +
		`when notifications.action_url ~* '^/(?:portal/)?engagements/' then ` +
		`(` + notifEngagementRef + ` is not null and exists (` +
		`select 1 from engagements e join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id ` +
		`where e.id::text = ` + notifEngagementRef + ` and ` + engWhere + `)) ` +
		`when notifications.action_url ~* '^/reports/' then ` +
		`(` + notifReportRef + ` is not null and exists (` +
		`select 1 from reports r join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id ` +
		`join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id ` +
		`where r.organisation_id = ` + org + ` and r.id::text = ` + notifReportRef + ` and ` + engWhere + `)) ` +
		`when notifications.action_url ~* '^/clients/[0-9a-f-]{36}' then ` +
		`exists (select 1 from clients c where c.id::text = ` + notifClientRef + ` and ` + clientWhere + `) ` +
		`else true end`
}

func (h *handler) loadInbox(ctx context.Context, actor authz.Actor) (inbox, error) {
	link := "action_url"
	if actor.IsClient() {
		link = portalLink
	}
	q := h.d.DB.Q(ctx)
	var listArgs db.Args
	listWhere := db.And(
		"organisation_id = "+listArgs.Add(actor.OrganisationID),
		"user_id = "+listArgs.Add(actor.UserID),
		notificationVisibilitySQL(actor, &listArgs),
	)
	rows, err := q.Query(ctx, `select id, title, event_type, `+link+`, read_at, created_at
from notifications where `+listWhere+`
order by created_at desc, id desc limit 20`, listArgs.Values()...)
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
	var countArgs db.Args
	countWhere := db.And(
		"organisation_id = "+countArgs.Add(actor.OrganisationID),
		"user_id = "+countArgs.Add(actor.UserID),
		"read_at is null",
		notificationVisibilitySQL(actor, &countArgs),
	)
	err = q.QueryRow(ctx, `select count(*)::int from notifications where `+countWhere, countArgs.Values()...).Scan(&out.UnreadCount)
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
		var args db.Args
		readAtParam := args.Add(now)
		conds := []string{
			"organisation_id = " + args.Add(actor.OrganisationID),
			"user_id = " + args.Add(actor.UserID),
			"read_at is null",
			notificationVisibilitySQL(actor, &args),
		}
		if body.All == nil || !*body.All {
			conds = append(conds, "id = "+args.Add(*body.ID))
		}
		_, err = q.Exec(ctx, `update notifications set read_at = `+readAtParam+` where `+db.And(conds...), args.Values()...)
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
