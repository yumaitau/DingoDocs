package integrationsops

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/authz"
)

// RemindDueTasks tells each assignee, in their inbox, about open tasks due in
// the next day or overdue by less than a week. A task is raised once for each
// due date, so running it again, or on several replicas, adds nothing.
func RemindDueTasks(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	wide := make([]string, len(authz.OrganisationWideRoles))
	for i, role := range authz.OrganisationWideRoles {
		wide[i] = string(role)
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtext('dingodocs:task-reminders'))`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into notifications (organisation_id, user_id, event_type, title, action_url, created_at)
select t.organisation_id, t.assignee_id, 'task.due', left((case when t.due_at < $1 then 'Task overdue: ' else 'Task due: ' end) || t.title, 160), link.url, $1
from tasks t
join organisations o on o.id = t.organisation_id and o.deleted_at is null
join organisation_members m on m.organisation_id = t.organisation_id and m.user_id = t.assignee_id and m.deleted_at is null and m.role::text <> all($2)
join users u on u.id = t.assignee_id and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
cross join lateral (select case when t.engagement_id is null then '/tasks?task=' else '/engagements/' || t.engagement_id || '?view=tasks&task=' end || t.id as url) link
where t.status in ('todo', 'in_progress', 'blocked') and t.due_at <= $1::timestamptz + interval '1 day' and t.due_at > $1::timestamptz - interval '7 days'
  and (t.engagement_id is null or (e.deleted_at is null and e.archived_at is null and e.status not in ('archived', 'cancelled') and c.deleted_at is null
    and (m.role::text = any($3) or exists (select 1 from engagement_members em where em.organisation_id = t.organisation_id
      and em.engagement_id = t.engagement_id and em.user_id = t.assignee_id and em.deleted_at is null))))
  and not exists (select 1 from notifications n where n.organisation_id = t.organisation_id and n.user_id = t.assignee_id
    and n.event_type = 'task.due' and n.action_url = link.url and n.created_at >= t.due_at - interval '1 day')`,
			now, []string{string(authz.ClientUser), string(authz.ClientAdministrator)}, wide)
		return err
	})
}
