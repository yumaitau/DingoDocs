package audit

import (
	"context"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// RevokeMemberPortalAccess removes all portal engagement grants for userID in
// organisationID and records each revocation through logger.Record in the
// caller's membership transaction. SCIM passes an empty actorID.
func RevokeMemberPortalAccess(ctx context.Context, logger *Logger, organisationID, userID, actorID string) error {
	rows, err := logger.DB.Q(ctx).Query(ctx, `delete from engagement_contacts ec using client_contacts cc
where ec.organisation_id = $1 and cc.id = ec.contact_id and cc.organisation_id = ec.organisation_id and cc.user_id = $2
returning ec.organisation_id, ec.engagement_id, ec.contact_id, ec.access_level, cc.user_id`, organisationID, userID)
	if err != nil {
		return err
	}
	type revokedGrant struct {
		organisationID string
		engagementID   string
		contactID      string
		accessLevel    string
		portalUserID   *string
	}
	var revoked []revokedGrant
	for rows.Next() {
		var r revokedGrant
		if err := rows.Scan(&r.organisationID, &r.engagementID, &r.contactID, &r.accessLevel, &r.portalUserID); err != nil {
			rows.Close()
			return err
		}
		revoked = append(revoked, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, r := range revoked {
		meta := map[string]any{
			"contactId":   r.contactID,
			"accessLevel": r.accessLevel,
		}
		if r.portalUserID != nil {
			meta["portalUserId"] = *r.portalUserID
		} else {
			meta["portalUserId"] = nil
		}
		if actorID == "" {
			meta["source"] = "scim"
		}
		if err := logger.Record(ctx, RequestMeta{}, Event{
			OrganisationID: r.organisationID,
			ActorID:        actorID,
			Action:         "portal.access_revoked",
			TargetType:     "engagement",
			TargetID:       r.engagementID,
			Metadata:       meta,
		}); err != nil {
			return err
		}
	}
	return nil
}

type EngagementEvent struct {
	ID           string  `json:"id"`
	CreatedAt    db.Time `json:"createdAt"`
	Action       string  `json:"action"`
	TargetType   string  `json:"targetType"`
	ActorName    *string `json:"actorName"`
	PortalAccess *string `json:"portalAccess,omitempty"`
}

// EngagementEvents serves both engagement history endpoints after their
// access checks. Older events name only a contact. Never attribute these to
// its current account, which may have changed since the grant.
func EngagementEvents(ctx context.Context, q db.Querier, organisationID, engagementID string) ([]EngagementEvent, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return []EngagementEvent{}, nil
	}
	rows, err := q.Query(ctx, `select a.id, a.created_at, a.action, a.target_type,
  case when imp_u.id is not null and u.name is not null then u.name || ' (acting as ' || coalesce(nullif(imp_u.name, ''), imp_u.email) || ')'
       when imp_u.id is not null then 'Platform admin (acting as ' || coalesce(nullif(imp_u.name, ''), imp_u.email) || ')'
       when a.metadata->>'apiKeyKind' = 'service' then
         coalesce(nullif(a.metadata->>'serviceAccountName', ''), 'Service account') ||
         coalesce(' (' || nullif(a.metadata->>'apiKeyPrefix', '') || ')', '') ||
         coalesce(' · created by ' || u.name, '')
       else u.name end,
  case when reader.id is not null then 'Portal account · ' || reader.name || ' (' || reader.email || ')' || coalesce(' · ' || replace(a.metadata->>'accessLevel','_',' '),'')
       when cc.id is not null then 'Contact · ' || cc.email end
from audit_events a left join users u on u.id = a.actor_id
left join users imp_u on imp_u.id::text = a.metadata->>'impersonatedUserId'
left join client_contacts cc on a.action in ('portal.access_granted','portal.access_revoked')
  and a.target_type = 'engagement' and a.target_id = $2::uuid::text and cc.organisation_id = a.organisation_id
  and cc.id::text = a.metadata->>'contactId'
  and cc.client_id = (select client_id from engagements where id = $2::uuid and organisation_id = $1)
left join users reader on cc.id is not null and reader.id::text = a.metadata->>'portalUserId'
  and exists (select 1 from organisation_members m where m.organisation_id = a.organisation_id and m.user_id = reader.id)
where a.organisation_id = $1
  and exists (
    select 1 from engagements e
    join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
    where e.id = $2::uuid and e.organisation_id = $1::uuid and e.deleted_at is null and c.deleted_at is null
  )
  and (
  a.target_id = $2::uuid::text
  or (a.target_type = 'finding' and a.target_id in (select id::text from findings where organisation_id = $1::uuid and engagement_id = $2::uuid))
  or (a.target_type = 'report' and a.target_id in (select id::text from reports where organisation_id = $1::uuid and engagement_id = $2::uuid))
  or (a.target_type = 'evidence' and a.target_id in (select id::text from evidence where organisation_id = $1::uuid and engagement_id = $2::uuid))
  or (a.target_type = 'task' and a.target_id in (select id::text from tasks where organisation_id = $1::uuid and engagement_id = $2::uuid))
  or (a.target_type = 'asset' and a.target_id in (select id::text from assets where organisation_id = $1::uuid and engagement_id = $2::uuid))
) order by a.created_at desc, a.id desc limit 100`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (EngagementEvent, error) {
		var e EngagementEvent
		return e, row.Scan(&e.ID, &e.CreatedAt.Time, &e.Action, &e.TargetType, &e.ActorName, &e.PortalAccess)
	})
}
