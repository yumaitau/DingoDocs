package integrationsops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
	"dingodocs/internal/logx"
)

const recipientCap = 50

// Emitter implements events.Emitter (emitDomainEvent): inbox notifications
// for the resolved audience, webhook deliveries and channel deliveries.
// Each step is guarded (savepoint when scoped) so a failure never aborts
// the caller's transaction or request.
type Emitter struct{ S *Service }

var _ events.Emitter = (*Emitter)(nil)

// IsClientVisibleEventType mirrors isClientVisibleEventType.
func IsClientVisibleEventType(eventType string) bool {
	return slices.Contains(events.ClientVisibleEventTypes, eventType)
}

func truncateRunes(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xffff {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// Emit mirrors emitDomainEvent.
func (e *Emitter) Emit(ctx context.Context, in events.Event) {
	defer func() {
		if r := recover(); r != nil {
			logx.Error("domain_event.failed", map[string]any{
				"organisationId": in.OrganisationID, "eventType": in.EventType, "error": fmt.Sprintf("%T", r),
			})
		}
	}()
	s := e.S
	eventType := strings.TrimSpace(in.EventType)
	title := truncateRunes(singleLine(in.Title), 160)
	if !db.IsUUID(in.OrganisationID) || !eventTypePattern.MatchString(eventType) || len([]rune(title)) < 2 {
		logx.Error("domain_event.invalid", map[string]any{"organisationId": in.OrganisationID, "eventType": eventType})
		return
	}
	var actionURL *string
	if in.ActionURL != "" {
		if IsSafeInternalPath(in.ActionURL) && utf8.RuneCountInString(in.ActionURL) <= 500 {
			u := in.ActionURL
			actionURL = &u
		} else {
			logx.Warn("domain_event.action_url_dropped", map[string]any{"organisationId": in.OrganisationID, "eventType": eventType})
		}
	}
	internal, client := resolveAudience(in, eventType)
	guard := func(event string, work func(ctx context.Context) error) {
		if err := s.D.DB.SavepointIfScoped(ctx, work); err != nil {
			logx.Error(event, map[string]any{"organisationId": in.OrganisationID, "eventType": eventType, "error": fmt.Sprintf("%T", err)})
		}
	}
	if len(in.Recipients) > 0 {
		guard("domain_event.inbox_failed", func(ctx context.Context) error {
			return s.insertPersonal(ctx, in, eventType, title, actionURL)
		})
		return
	}
	if !in.WebhookOnly {
		guard("domain_event.inbox_failed", func(ctx context.Context) error {
			return s.insertInbox(ctx, in.OrganisationID, in.ActorUserID, in.EngagementID, eventType, title, actionURL, internal, client)
		})
	}
	if in.InboxOnly {
		return
	}
	guard("domain_event.webhook_failed", func(ctx context.Context) error {
		payload := in.Payload
		if payload == nil {
			payload = map[string]any{"title": title}
		}
		_, err := s.EnqueueWebhookEvent(ctx, in.OrganisationID, eventType, payload)
		return err
	})
	if in.WebhookOnly {
		return
	}
	guard("domain_event.channels_failed", func(ctx context.Context) error {
		return s.queueChannels(ctx, in.OrganisationID, eventType, title, actionURL)
	})
}

// singleLine collapses whitespace runs and control characters to single spaces.
// Event titles embed user-authored names, and QueueNotification refuses titles
// containing line breaks, so an unnormalised title would skip every channel.
func singleLine(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
}

func resolveAudience(in events.Event, eventType string) (internal, client bool) {
	audience := in.Audience
	if audience == "" {
		audience = events.AudienceInternal
	}
	engagementScoped := in.EngagementID != ""
	autoClient := IsClientVisibleEventType(eventType)
	if in.ClientSafe != nil {
		autoClient = *in.ClientSafe
	}
	switch audience {
	case events.AudienceClient:
		return false, engagementScoped
	case events.AudienceAll:
		return true, engagementScoped
	}
	return true, autoClient && engagementScoped
}

// insertPersonal notifies named staff who can still see the engagement. Nobody
// is told about what they did themselves.
func (s *Service) insertPersonal(ctx context.Context, in events.Event, eventType, title string, actionURL *string) error {
	ids := []string{}
	for _, id := range in.Recipients {
		if db.IsUUID(id) && id != in.ActorUserID {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || !db.IsUUID(in.EngagementID) {
		return nil
	}
	wide := make([]string, len(authz.OrganisationWideRoles))
	for i, role := range authz.OrganisationWideRoles {
		wide[i] = string(role)
	}
	_, err := s.D.DB.Q(ctx).Exec(ctx, `insert into notifications (organisation_id, user_id, event_type, title, action_url)
select m.organisation_id, m.user_id, $3, $4, $5 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = any($2::uuid[]) and m.deleted_at is null and m.role <> all($6)
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
  and (m.role = any($7) or exists (select 1 from engagement_members em where em.organisation_id = m.organisation_id
    and em.engagement_id = $8 and em.user_id = m.user_id and em.deleted_at is null))`,
		in.OrganisationID, ids, eventType, title, actionURL, []string{string(authz.ClientUser), string(authz.ClientAdministrator)}, wide, in.EngagementID)
	return err
}

func (s *Service) insertInbox(ctx context.Context, organisationID, actorUserID, engagementID, eventType, title string, actionURL *string, internal, client bool) error {
	if !db.IsUUID(organisationID) || (engagementID != "" && !db.IsUUID(engagementID)) {
		return nil
	}
	var args db.Args
	org := args.Add(organisationID)
	var audience []string
	clientRoles := args.Add([]string{string(authz.ClientUser), string(authz.ClientAdministrator)})
	if internal {
		cond := "m.role <> all(" + clientRoles + ")"
		if engagementID != "" {
			wide := make([]string, len(authz.OrganisationWideRoles))
			for i, r := range authz.OrganisationWideRoles {
				wide[i] = string(r)
			}
			eng := args.Add(engagementID)
			cond += " and exists (select 1 from engagements e join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id" +
				" where e.id = " + eng + " and e.organisation_id = " + org + " and e.deleted_at is null and c.deleted_at is null)" +
				" and (m.role = any(" + args.Add(wide) + ") or exists (select 1 from engagement_members em" +
				" where em.organisation_id = " + org + " and em.engagement_id = " + eng +
				" and em.user_id = m.user_id and em.deleted_at is null))"
		}
		audience = append(audience, "("+cond+")")
	}
	if client && engagementID != "" {
		eng := args.Add(engagementID)
		audience = append(audience, "(m.role = any("+clientRoles+") and exists (select 1 from client_contacts cc"+
			" join engagement_contacts ec on ec.contact_id = cc.id and ec.organisation_id = cc.organisation_id"+
			" join engagements e on e.id = ec.engagement_id and e.organisation_id = ec.organisation_id and e.client_id = cc.client_id"+
			" join clients c on c.id = cc.client_id and c.organisation_id = cc.organisation_id"+
			" where cc.organisation_id = "+org+" and cc.user_id = m.user_id and ec.engagement_id = "+eng+
			" and cc.deleted_at is null and c.deleted_at is null and e.deleted_at is null and e.archived_at is null and e.status not in ('archived', 'cancelled')))")
	}
	if len(audience) == 0 {
		return nil
	}
	where := "m.organisation_id = " + org + " and m.deleted_at is null and o.deleted_at is null and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) and (" + strings.Join(audience, " or ") + ")"
	if db.IsUUID(actorUserID) {
		where += " and m.user_id <> " + args.Add(actorUserID)
	}
	q := s.D.DB.Q(ctx)
	_, err := q.Exec(ctx, `insert into notifications (organisation_id, user_id, event_type, title, action_url)
select `+org+`, r.user_id, `+args.Add(eventType)+`, `+args.Add(title)+`, `+args.Add(actionURL)+`
from (select m.user_id from organisation_members m join organisations o on o.id = m.organisation_id join users u on u.id = m.user_id where `+where+` order by m.created_at asc, m.user_id asc limit `+fmt.Sprint(recipientCap)+`) r`,
		args.Values()...)
	return err
}

func canQueueWithoutExtraConfig(provider string) bool {
	switch provider {
	case "smtp", "teams", "slack", "discord", "webhook":
		return true
	}
	return false
}

func (s *Service) queueChannels(ctx context.Context, organisationID, eventType, title string, actionURL *string) error {
	if !db.IsUUID(organisationID) {
		return nil
	}
	q := s.D.DB.Q(ctx)
	rows, err := q.Query(ctx, `select c.id::text, c.provider from notification_channels c
join organisations o on o.id = c.organisation_id
where c.organisation_id = $1 and o.deleted_at is null and c.enabled = true order by c.created_at asc, c.id asc limit $2`, organisationID, recipientCap)
	if err != nil {
		return err
	}
	type channel struct{ id, provider string }
	var channels []channel
	for rows.Next() {
		var c channel
		if err := rows.Scan(&c.id, &c.provider); err != nil {
			rows.Close()
			return err
		}
		channels = append(channels, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range channels {
		if c.provider == "in_app" || !canQueueWithoutExtraConfig(c.provider) {
			continue
		}
		err := s.D.DB.SavepointIfScoped(ctx, func(ctx context.Context) error {
			_, err := s.QueueNotification(ctx, organisationID, c.id, NotificationMessage{EventType: eventType, Title: title, ActionURL: actionURL})
			return err
		})
		if err != nil {
			logx.Error("domain_event.channel_skipped", map[string]any{
				"organisationId": organisationID, "eventType": eventType, "channelId": c.id, "error": fmt.Sprintf("%T", err),
			})
		}
	}
	return nil
}
