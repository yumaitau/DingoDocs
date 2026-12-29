package platform

import (
	"context"
	"net/http"
	"time"

	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports src/server/services/dashboard.ts and the data the dashboard page
// rendered (greeting + formatted dates are computed client side from the
// session time zone; we also return them so the SPA needs no tz database).

type dashboardMetrics struct {
	ActiveEngagements int `json:"activeEngagements"`
	ReportsInReview   int `json:"reportsInReview"`
	HighRiskFindings  int `json:"highRiskFindings"`
	OverdueTasks      int `json:"overdueTasks"`
}

type dashboardUpcoming struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Reference string   `json:"reference"`
	Status    string   `json:"status"`
	Health    string   `json:"health"`
	Progress  int      `json:"progress"`
	StartDate *db.Date `json:"startDate"`
	EndDate   *db.Date `json:"endDate"`
	Client    string   `json:"client"`
	// StartDateLabel is formatDate(startDate).
	StartDateLabel string `json:"startDateLabel"`
}

type dashboardFinding struct {
	ID             string  `json:"id"`
	EngagementID   string  `json:"engagementId"`
	EngagementName string  `json:"engagementName,omitempty"`
	ClientName     string  `json:"clientName,omitempty"`
	Identifier     string  `json:"identifier"`
	Title          string  `json:"title"`
	Severity       string  `json:"severity"`
	Status         string  `json:"status"`
	UpdatedAt      db.Time `json:"updatedAt"`
	// UpdatedAtLabel is formatDateTime(updatedAt, context.timeZone).
	UpdatedAtLabel string `json:"updatedAtLabel"`
}

type dashboardTask struct {
	ID             string   `json:"id"`
	EngagementID   *string  `json:"engagementId,omitempty"`
	EngagementName *string  `json:"engagementName,omitempty"`
	Title          string   `json:"title"`
	Status         string   `json:"status"`
	Priority       string   `json:"priority"`
	DueAt          *db.Time `json:"dueAt"`
	// DueLabel is "Due <formatDateTime>" or "No due date".
	DueLabel string `json:"dueLabel"`
	Overdue  bool   `json:"overdue"`
}

type dashboardData struct {
	Greeting            string              `json:"greeting"`
	CanCreateEngagement bool                `json:"canCreateEngagement"`
	Metrics             dashboardMetrics    `json:"metrics"`
	Upcoming            []dashboardUpcoming `json:"upcoming"`
	RecentFindings      []dashboardFinding  `json:"recentFindings"`
	AssignedTasks       []dashboardTask     `json:"assignedTasks"`
}

func (h *handler) dashboardData(ctx context.Context, actor authz.Actor, now time.Time) (dashboardData, error) {
	q := h.d.DB.Q(ctx)
	org := actor.OrganisationID
	out := dashboardData{
		Greeting:            Greeting(actor.TimeZone, now),
		CanCreateEngagement: authz.HasPermission(authz.Role(actor.Role), authz.EngagementCreate),
		Upcoming:            []dashboardUpcoming{},
		RecentFindings:      []dashboardFinding{},
		AssignedTasks:       []dashboardTask{},
	}
	{
		var a db.Args
		where := db.And("e.organisation_id = "+a.Add(org),
			"e.status in ('ready','testing','reporting','peer_review','quality_assurance','client_review','retesting')",
			"e.archived_at is null",
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &a))
		if err := q.QueryRow(ctx, `select count(*)::int from engagements e
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, a.Values()...).Scan(&out.Metrics.ActiveEngagements); err != nil {
			return out, err
		}
	}
	{
		var a db.Args
		where := db.And("reports.organisation_id = "+a.Add(org),
			"reports.status in ('internal_review','client_review','qa_approved')",
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(actor, "reports.engagement_id", &a))
		if err := q.QueryRow(ctx, `select count(*)::int from reports
inner join engagements e on e.id = reports.engagement_id and e.organisation_id = reports.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, a.Values()...).Scan(&out.Metrics.ReportsInReview); err != nil {
			return out, err
		}
	}
	{
		var a db.Args
		where := db.And("findings.organisation_id = "+a.Add(org),
			"findings.severity in ('high','critical')",
			"findings.status in ('published','remediation_in_progress','ready_for_retest')",
			"findings.deleted_at is null",
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(actor, "findings.engagement_id", &a))
		if err := q.QueryRow(ctx, `select count(*)::int from findings
inner join engagements e on e.id = findings.engagement_id and e.organisation_id = findings.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, a.Values()...).Scan(&out.Metrics.HighRiskFindings); err != nil {
			return out, err
		}
	}
	{
		var a db.Args
		taskVis := authz.EngagementVisibility(actor, "tasks.engagement_id", &a)
		if taskVis != "" {
			taskVis = "((tasks.engagement_id is null and tasks.assignee_id = " + a.Add(actor.UserID) + ") or " + taskVis + ")"
		}
		where := db.And("tasks.organisation_id = "+a.Add(org), "tasks.due_at <= "+a.Add(now),
			"tasks.status in ('todo','in_progress','blocked')",
			"(tasks.engagement_id is null or (e.id is not null and e.deleted_at is null and c.id is not null and c.deleted_at is null))",
			taskVis)
		if err := q.QueryRow(ctx, `select count(*)::int from tasks
left join engagements e on e.id = tasks.engagement_id and e.organisation_id = tasks.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, a.Values()...).Scan(&out.Metrics.OverdueTasks); err != nil {
			return out, err
		}
	}

	// Upcoming engagements: start date within the next 30 days (UTC dates).
	{
		var a db.Args
		today := now.UTC().Format("2006-01-02")
		inThirty := now.Add(30 * 24 * time.Hour).UTC().Format("2006-01-02")
		where := db.And("e.organisation_id = "+a.Add(org), "e.start_date >= "+a.Add(today)+"::date",
			"e.start_date <= "+a.Add(inThirty)+"::date", "e.archived_at is null", "e.status not in ('archived','cancelled')",
			"e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &a))
		rows, err := q.Query(ctx, `select e.id, e.name, e.reference, e.status::text, e.health::text, e.progress, e.start_date, e.end_date, c.name
from engagements e inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by e.start_date asc, e.id asc limit 5`, a.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var u dashboardUpcoming
			var start, end *time.Time
			if err := rows.Scan(&u.ID, &u.Name, &u.Reference, &u.Status, &u.Health, &u.Progress, &start, &end, &u.Client); err != nil {
				rows.Close()
				return out, err
			}
			u.StartDate, u.EndDate = dateOrNil(start), dateOrNil(end)
			u.StartDateLabel = FormatDate(start)
			out.Upcoming = append(out.Upcoming, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		if err := h.applyCurrentHealth(ctx, org, out.Upcoming); err != nil {
			return out, err
		}
	}

	{
		var a db.Args
		where := db.And("f.organisation_id = "+a.Add(org), "f.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null", authz.EngagementVisibility(actor, "f.engagement_id", &a))
		rows, err := q.Query(ctx, `select f.id, f.engagement_id, e.name, c.name, f.identifier, f.title, f.severity::text, f.status::text, f.updated_at
from findings f
inner join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by f.updated_at desc, f.id desc limit 5`, a.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var f dashboardFinding
			if err := rows.Scan(&f.ID, &f.EngagementID, &f.EngagementName, &f.ClientName, &f.Identifier, &f.Title, &f.Severity, &f.Status, &f.UpdatedAt.Time); err != nil {
				rows.Close()
				return out, err
			}
			f.UpdatedAtLabel = FormatDateTime(&f.UpdatedAt.Time, actor.TimeZone)
			out.RecentFindings = append(out.RecentFindings, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	{
		var a db.Args
		taskVis := authz.EngagementVisibility(actor, "t.engagement_id", &a)
		if taskVis != "" {
			taskVis = "(t.engagement_id is null or " + taskVis + ")"
		}
		where := db.And("t.organisation_id = "+a.Add(org), "t.status in ('todo','in_progress','blocked')", "t.assignee_id = "+a.Add(actor.UserID),
			"(t.engagement_id is null or (e.id is not null and e.deleted_at is null and c.id is not null and c.deleted_at is null))",
			taskVis)
		rows, err := q.Query(ctx, `select t.id, t.engagement_id::text, e.name, t.title, t.status::text, t.priority::text, t.due_at
from tasks t
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by t.due_at asc nulls last, t.id asc limit 5`, a.Values()...)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var t dashboardTask
			var due *time.Time
			if err := rows.Scan(&t.ID, &t.EngagementID, &t.EngagementName, &t.Title, &t.Status, &t.Priority, &due); err != nil {
				rows.Close()
				return out, err
			}
			t.DueLabel = "No due date"
			if due != nil {
				t.DueAt = &db.Time{Time: *due}
				t.DueLabel = "Due " + FormatDateTime(due, actor.TimeZone)
				t.Overdue = due.Before(now) // these tasks are all open
			}
			out.AssignedTasks = append(out.AssignedTasks, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}
	return out, nil
}

func dateOrNil(t *time.Time) *db.Date {
	if t == nil {
		return nil
	}
	return &db.Date{Time: *t}
}

// dashboard is the page data for /dashboard (requireOrganisationContext).
// dashboard is the /dashboard page data. The page called
// requireOrganisationContext, but it sat under the (app) layout, which sent
// client roles to /portal before the page ran; InternalContext keeps client
// accounts away from this data the same way.
func (h *handler) dashboard(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var data dashboardData
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		data, err = h.dashboardData(ctx, actor, time.Now())
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

// currentHealth is engagements' CurrentHealthPort.
type currentHealth interface {
	CurrentHealth(ctx context.Context, organisationID string, ids []string) (health map[string]string, progress map[string]int, err error)
}

// applyCurrentHealth replaces stored health, which goes stale as due dates
// pass, with the value the engagement page would show.
func (h *handler) applyCurrentHealth(ctx context.Context, organisationID string, rows []dashboardUpcoming) error {
	port, ok := h.d.Services.EngagementWorkspace().(currentHealth)
	if !ok || len(rows) == 0 {
		return nil
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	health, progress, err := port.CurrentHealth(ctx, organisationID, ids)
	if err != nil {
		return err
	}
	for i, r := range rows {
		if value, found := health[r.ID]; found {
			rows[i].Health, rows[i].Progress = value, progress[r.ID]
		}
	}
	return nil
}
