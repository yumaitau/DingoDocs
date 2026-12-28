package engagements

import (
	"context"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// carryOver copies what a repeat engagement starts from: the latest scope, as
// a draft that must be approved again, the current assets with their links to
// that scope, and the team. Client portal access is not copied, because it is
// granted for one engagement at a time. It returns the members it added.
func (s *Service) carryOver(ctx context.Context, organisationID, fromID, fromReference, toID, actorUserID string) (added []string, err error) {
	q := s.d.DB.Q(ctx)
	var versionID, draftID *string
	err = q.QueryRow(ctx, `select id::text from scope_versions v where organisation_id = $1 and engagement_id = $2
  and exists (select 1 from scope_items i where i.scope_version_id = v.id and i.organisation_id = v.organisation_id)
order by (status = 'approved') desc, version desc limit 1`, organisationID, fromID).Scan(&versionID)
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	if versionID != nil {
		if err := q.QueryRow(ctx, `insert into scope_versions (organisation_id, engagement_id, version, status, change_summary, created_by)
values ($1, $2, 1, 'draft', $3, $4) returning id::text`, organisationID, toID, "Carried over from "+fromReference, actorUserID).Scan(&draftID); err != nil {
			return nil, err
		}
	}
	if _, err := q.Exec(ctx, `with items as materialized (
  select id as old_id, gen_random_uuid() as new_id from scope_items where organisation_id = $1 and scope_version_id = $3::uuid
), new_items as (
  insert into scope_items (id, organisation_id, engagement_id, scope_version_id, name, type, value, environment, owner, business_criticality,
    technical_criticality, scope_status, exclusion_reason, testing_restrictions, approved_methods, tags, notes)
  select m.new_id, i.organisation_id, $4, $5::uuid, i.name, i.type, i.value, i.environment, i.owner, i.business_criticality,
    i.technical_criticality, i.scope_status, i.exclusion_reason, i.testing_restrictions, i.approved_methods, i.tags, i.notes
  from scope_items i join items m on m.old_id = i.id
), hosts as materialized (
  select id as old_id, gen_random_uuid() as new_id from assets where organisation_id = $1 and engagement_id = $2 and deleted_at is null
), new_hosts as (
  insert into assets (id, organisation_id, engagement_id, name, type, identifier, environment, owner, criticality, notes)
  select h.new_id, a.organisation_id, $4, a.name, a.type, a.identifier, a.environment, a.owner, a.criticality, a.notes
  from assets a join hosts h on h.old_id = a.id
)
insert into asset_scope_items (organisation_id, asset_id, scope_item_id)
select $1, h.new_id, m.new_id from asset_scope_items l join hosts h on h.old_id = l.asset_id join items m on m.old_id = l.scope_item_id
where l.organisation_id = $1`, organisationID, fromID, versionID, toID, draftID); err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
select em.organisation_id, $3, em.user_id, em.role from engagement_members em
join organisation_members m on m.organisation_id = em.organisation_id and m.user_id = em.user_id and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
join users u on u.id = em.user_id and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
where em.organisation_id = $1 and em.engagement_id = $2 and em.deleted_at is null and em.user_id <> $4
on conflict do nothing returning user_id::text`, organisationID, fromID, toID, actorUserID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
