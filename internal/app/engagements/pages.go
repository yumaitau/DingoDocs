package engagements

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Page-data endpoints: GET /api/app/engagements/... return what the Next
// server components queried (ARCHITECTURE.md §8 "Page data"). Guards are the
// ones each page called (requireOrganisationContext,
// requireInternalOrganisationContext or requirePermission).

const pagePrefix = "/api/app/engagements"

func (h *handlers) registerPages(r appRouter) {
	g := r.App
	g.Get(pagePrefix+"/clients", h.pageClients)
	g.Get(pagePrefix+"/clients/{id}", h.pageClient)
	g.Get(pagePrefix+"/new-client", h.pageNewClient)
	g.Get(pagePrefix+"/engagements", h.pageEngagements)
	g.Get(pagePrefix+"/new-engagement", h.pageNewEngagement)
	g.Get(pagePrefix+"/engagements/{id}", h.pageEngagement)
	g.Get(pagePrefix+"/engagements/{id}/workspace", h.pageWorkspace)
	g.Get(pagePrefix+"/engagements/{id}/methodology", h.pageMethodology)
	g.Get(pagePrefix+"/engagements/{id}/reports", h.pageEngagementReports)
	g.Get(pagePrefix+"/engagements/{id}/time.csv", h.exportTime)
	g.Get(pagePrefix+"/engagements/{id}/oplog.csv", h.exportOplog)
	g.Get(pagePrefix+"/engagements/{id}/qa", h.pageEngagementQA)
	g.Get(pagePrefix+"/engagements/{id}/audit", h.pageEngagementAudit)
	g.Get(pagePrefix+"/schedule", h.pageSchedule)
	g.Get(pagePrefix+"/programs", h.pagePrograms)
	g.Get(pagePrefix+"/opportunities", h.pageOpportunities)
	g.Get(pagePrefix+"/runbooks", h.pageRunbooks)
	g.Get(pagePrefix+"/tasks", h.pageTasks)
	g.Get(pagePrefix+"/views", h.listViewsEndpoint)
	g.Get(pagePrefix+"/sla-policies", h.listSLAPoliciesEndpoint)
}

// appContext is the guard for every page-data endpoint. The pages sat under
// src/app/(app)/layout.tsx, which redirected client_user and
// client_administrator to /portal before any page ran, so a client-role
// session never reached requireOrganisationContext's data. Refusing client
// roles here (requireInternalOrganisationContext semantics: 403
// permission_denied) keeps that boundary on the server instead of relying
// on the SPA GroupGuard redirect.
func (h *handlers) appContext(w http.ResponseWriter, r *http.Request) (authz.Actor, error) {
	return h.d.Auth.InternalContext(w, r)
}

// appPermission is appContext plus requirePermission(p) (pages that called
// requirePermission inside the (app) layout).
func (h *handlers) appPermission(w http.ResponseWriter, r *http.Request, p authz.Permission) (authz.Actor, error) {
	actor, err := h.appContext(w, r)
	if err != nil {
		return actor, err
	}
	if _, err := h.d.Checker.RequireActorPermission(r.Context(), actor.UserID, actor.OrganisationID, p, ""); err != nil {
		return actor, err
	}
	return actor, nil
}

func (h *handlers) pageError(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

func (h *handlers) writePage(w http.ResponseWriter, v any) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, v)
}

// ---- clients -------------------------------------------------------------

const clientsPageSize = 25

type clientsPage struct {
	Rows            []Client `json:"rows"`
	Total           int      `json:"total"`
	Query           string   `json:"query"`
	Pagination      pageMeta `json:"pagination"`
	CanCreateClient bool     `json:"canCreateClient"`
}

func (h *handlers) pageClients(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	reqPage := parsePageParam(r.URL.Query().Get("page"))
	var out []Client
	var totalAll, filteredTotal, pageNum int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var baseArgs db.Args
		baseWhere := db.And("c.organisation_id = "+baseArgs.Add(actor.OrganisationID), "c.deleted_at is null",
			authz.ClientVisibility(actor, "c.id", &baseArgs))
		if err := q.QueryRow(ctx, `select count(*) from clients c where `+baseWhere, baseArgs.Values()...).Scan(&totalAll); err != nil {
			return err
		}
		var args db.Args
		parts := []string{
			"c.organisation_id = " + args.Add(actor.OrganisationID),
			"c.deleted_at is null",
			authz.ClientVisibility(actor, "c.id", &args),
		}
		if query != "" {
			pat := args.Add(ilikePattern(query))
			parts = append(parts, "(c.name ilike "+pat+` escape '\' or coalesce(c.legal_name, '') ilike `+pat+` escape '\' or coalesce(c.industry, '') ilike `+pat+` escape '\')`)
		}
		where := db.And(parts...)
		if query == "" {
			filteredTotal = totalAll
		} else if err := q.QueryRow(ctx, `select count(*) from clients c where `+where, args.Values()...).Scan(&filteredTotal); err != nil {
			return err
		}
		pageNum = clampPage(reqPage, filteredTotal, clientsPageSize)
		offset := (pageNum - 1) * clientsPageSize
		limitArg := args.Add(clientsPageSize)
		offsetArg := args.Add(offset)
		rows, err := q.Query(ctx, `select `+clientColumns+` from clients c where `+where+
			` order by c.name asc, c.id asc limit `+limitArg+` offset `+offsetArg, args.Values()...)
		out, err = collect(rows, err, scanClient)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, clientsPage{
		Rows:            out,
		Total:           totalAll,
		Query:           query,
		Pagination:      pageMeta{Page: pageNum, PageSize: clientsPageSize, Total: filteredTotal},
		CanCreateClient: authz.HasPermission(authz.Role(actor.Role), authz.ClientManage),
	})
}

type contactRow struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Email            string  `json:"email"`
	ContactType      string  `json:"contactType"`
	Role             *string `json:"role,omitempty"`
	Phone            *string `json:"phone,omitempty"`
	UserID           *string `json:"userId,omitempty"`
	PortalUserLinked bool    `json:"portalUserLinked,omitempty"`
}

type clientPortalUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

type clientEngagementSummary struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Reference string   `json:"reference"`
	Type      string   `json:"type"`
	Status    string   `json:"status"`
	StartDate *db.Date `json:"startDate"`
	EndDate   *db.Date `json:"endDate"`
	Progress  int      `json:"progress"`
}

type clientPage struct {
	Erasure             *ErasureScope             `json:"erasure,omitempty"`
	Client              Client                    `json:"client"`
	Contacts            []contactRow              `json:"contacts"`
	ContactCount        int                       `json:"contactCount"`
	Engagements         []clientEngagementSummary `json:"engagements"`
	EngagementCount     int                       `json:"engagementCount"`
	PortalUsers         []clientPortalUser        `json:"portalUsers,omitempty"`
	CanManageContacts   bool                      `json:"canManageContacts"`
	CanCreateEngagement bool                      `json:"canCreateEngagement"`
}

func (h *handlers) pageClient(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if !db.IsUUID(id) {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	var page *clientPage
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var args db.Args
		where := db.And("c.organisation_id = "+args.Add(actor.OrganisationID), "c.id = "+args.Add(id), "c.deleted_at is null",
			authz.ClientVisibility(actor, "c.id", &args))
		c, err := scanClient(q.QueryRow(ctx, `select `+clientColumns+` from clients c where `+where+` limit 1`, args.Values()...))
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		p := clientPage{Client: c}
		if authz.Role(actor.Role) == authz.OrganisationOwner {
			scope, err := clientScope(ctx, q, actor.OrganisationID, id)
			if err != nil {
				return err
			}
			p.Erasure = &scope
		}
		if err := q.QueryRow(ctx, `select count(*)::int from client_contacts
where organisation_id = $1 and client_id = $2 and deleted_at is null`, actor.OrganisationID, id).Scan(&p.ContactCount); err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select id, name, email, contact_type, role, phone, user_id::text from client_contacts
where organisation_id = $1 and client_id = $2 and deleted_at is null order by name asc, id asc limit 50`, actor.OrganisationID, id)
		if p.Contacts, err = collect(rows, err, func(row pgx.Row) (contactRow, error) {
			var c contactRow
			if err := row.Scan(&c.ID, &c.Name, &c.Email, &c.ContactType, &c.Role, &c.Phone, &c.UserID); err != nil {
				return c, err
			}
			c.PortalUserLinked = c.UserID != nil && *c.UserID != ""
			return c, nil
		}); err != nil {
			return err
		}
		var cargs db.Args
		cwhere := db.And("e.organisation_id = "+cargs.Add(actor.OrganisationID), "e.client_id = "+cargs.Add(id),
			"e.deleted_at is null", authz.EngagementVisibility(actor, "e.id", &cargs))
		if err := q.QueryRow(ctx, `select count(*)::int from engagements e where `+cwhere, cargs.Values()...).Scan(&p.EngagementCount); err != nil {
			return err
		}
		eRows, err := q.Query(ctx, `select e.id::text, e.name, e.reference, e.type, e.status::text, e.start_date, e.end_date, e.progress
from engagements e where `+cwhere+` order by e.start_date desc nulls last, e.id desc limit 20`, cargs.Values()...)
		if p.Engagements, err = collect(eRows, err, func(row pgx.Row) (clientEngagementSummary, error) {
			var e clientEngagementSummary
			return e, row.Scan(&e.ID, &e.Name, &e.Reference, &e.Type, &e.Status, &e.StartDate, &e.EndDate, &e.Progress)
		}); err != nil {
			return err
		}
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.EngagementCreate, ""); permErr == nil {
			p.CanCreateEngagement = true
		}
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.ClientManage, ""); permErr == nil {
			p.CanManageContacts = true
			uRows, err := q.Query(ctx, `select u.id, u.name, u.email, m.role::text from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
  and m.role in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by u.name asc, u.id asc limit 100`, actor.OrganisationID)
			if p.PortalUsers, err = collect(uRows, err, func(row pgx.Row) (clientPortalUser, error) {
				var u clientPortalUser
				return u, row.Scan(&u.ID, &u.Name, &u.Email, &u.Role)
			}); err != nil {
				return err
			}
		} else {
			for i := range p.Contacts {
				p.Contacts[i].UserID = nil
			}
		}
		page = &p
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if page == nil {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, page)
}

func (h *handlers) pageNewClient(w http.ResponseWriter, r *http.Request) {
	if _, err := h.appPermission(w, r, authz.ClientManage); err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]bool{"ok": true})
}

// ---- engagements list / new ----------------------------------------------

const (
	engagementsPageSize = 25
	tasksPageSize       = 25
	taskBoardColumnCap  = 25
)

type pageMeta struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}

func parsePageParam(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func clampPage(page, total, pageSize int) int {
	last := max(1, (total+pageSize-1)/pageSize)
	if page > last {
		return last
	}
	return page
}

func ilikePattern(q string) string {
	return "%" + escapeLike(q) + "%"
}

var activeStatusList = []string{"scoping", "ready", "testing", "reporting", "peer_review", "quality_assurance", "client_review", "retesting"}

type engagementListRow struct {
	Engagement
	ClientName string `json:"clientName"`
}

type engagementsPage struct {
	Rows                []engagementListRow `json:"rows"`
	Query               string              `json:"query"`
	Filter              string              `json:"filter"`
	Pagination          pageMeta            `json:"pagination"`
	CanCreateEngagement bool                `json:"canCreateEngagement"`
}

func scanEngagementListRow(row pgx.Row) (engagementListRow, error) {
	var e engagementListRow
	var window *string
	err := row.Scan(&e.ID, &e.OrganisationID, &e.ClientID, &e.Name, &e.Reference, &e.Type, &e.Status,
		&e.StartDate, &e.EndDate, &e.ReportingDeadline, &window, &e.Objectives, &e.Assumptions,
		&e.Constraints, &e.Dependencies, &e.SecurityClassification, &e.Health, &e.Progress, &e.Tags, &e.ProgramID,
		&e.Recurrence, &e.RetainUntil, &e.Version, &e.CreatedAt, &e.UpdatedAt, &e.ArchivedAt, &e.DeletedAt,
		&e.ClientName)
	e.TestingWindow = jsonOrNull(window)
	e.Tags = nonNil(e.Tags)
	return e, err
}

func (h *handlers) applyHealthToListRows(ctx context.Context, organisationID string, rows []engagementListRow) error {
	if len(rows) == 0 {
		return nil
	}
	engs := make([]Engagement, len(rows))
	for i := range rows {
		engs[i] = rows[i].Engagement
	}
	if err := h.s.applyCurrentHealth(ctx, organisationID, engs); err != nil {
		return err
	}
	for i := range rows {
		rows[i].Engagement = engs[i]
	}
	return nil
}

// listEngagements mirrors server/repositories/tenant.ts listEngagements.
func (h *handlers) listEngagements(ctx context.Context, actor authz.Actor) ([]Engagement, error) {
	var args db.Args
	where := db.And("e.organisation_id = "+args.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null",
		authz.EngagementVisibility(actor, "e.id", &args))
	rows, err := h.d.DB.Q(ctx).Query(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by e.start_date asc, e.id asc`, args.Values()...)
	out, err := collect(rows, err, scanEngagement)
	if err != nil {
		return nil, err
	}
	return out, h.s.applyCurrentHealth(ctx, actor.OrganisationID, out)
}

func (h *handlers) pageEngagements(w http.ResponseWriter, r *http.Request) {
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))
	if !slices.Contains([]string{"active", "at_risk", "mine"}, filter) {
		filter = ""
	}
	reqPage := parsePageParam(r.URL.Query().Get("page"))
	var out []engagementListRow
	var total int
	var pageNum int
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var args db.Args
		parts := []string{
			"e.organisation_id = " + args.Add(actor.OrganisationID),
			"e.deleted_at is null",
			"c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &args),
		}
		if query != "" {
			pat := args.Add(ilikePattern(query))
			parts = append(parts, "(e.name ilike "+pat+` escape '\' or e.reference ilike `+pat+` escape '\' or e.type ilike `+pat+` escape '\' or c.name ilike `+pat+` escape '\')`)
		}
		switch filter {
		case "active":
			parts = append(parts, "e.status::text = any("+args.Add(activeStatusList)+")")
		case "mine":
			parts = append(parts, "exists (select 1 from engagement_members em where em.organisation_id = e.organisation_id and em.engagement_id = e.id and em.user_id = "+args.Add(actor.UserID)+" and em.deleted_at is null)")
		}
		where := db.And(parts...)
		from := ` from engagements e join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id where ` + where

		if filter == "at_risk" {
			rows, err := q.Query(ctx, `select `+engagementColumns+`, c.name`+from+` order by e.start_date asc, e.id asc`, args.Values()...)
			all, err := collect(rows, err, scanEngagementListRow)
			if err != nil {
				return err
			}
			if err := h.applyHealthToListRows(ctx, actor.OrganisationID, all); err != nil {
				return err
			}
			atRisk := make([]engagementListRow, 0, len(all))
			for _, row := range all {
				if row.Health == "at_risk" {
					atRisk = append(atRisk, row)
				}
			}
			total = len(atRisk)
			pageNum = clampPage(reqPage, total, engagementsPageSize)
			start := (pageNum - 1) * engagementsPageSize
			if start >= total {
				out = []engagementListRow{}
				return nil
			}
			end := min(start+engagementsPageSize, total)
			out = atRisk[start:end]
			return nil
		}

		if err := q.QueryRow(ctx, `select count(*)`+from, args.Values()...).Scan(&total); err != nil {
			return err
		}
		pageNum = clampPage(reqPage, total, engagementsPageSize)
		offset := (pageNum - 1) * engagementsPageSize
		limitArg := args.Add(engagementsPageSize)
		offsetArg := args.Add(offset)
		rows, err := q.Query(ctx, `select `+engagementColumns+`, c.name`+from+` order by e.start_date asc, e.id asc limit `+limitArg+` offset `+offsetArg, args.Values()...)
		if out, err = collect(rows, err, scanEngagementListRow); err != nil {
			return err
		}
		return h.applyHealthToListRows(ctx, actor.OrganisationID, out)
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, engagementsPage{
		Rows:                out,
		Query:               query,
		Filter:              filter,
		Pagination:          pageMeta{Page: pageNum, PageSize: engagementsPageSize, Total: total},
		CanCreateEngagement: authz.HasPermission(authz.Role(actor.Role), authz.EngagementCreate),
	})
}

type idName struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func scanIDName(row pgx.Row) (idName, error) {
	var x idName
	return x, row.Scan(&x.ID, &x.Name)
}

func (h *handlers) pageNewEngagement(w http.ResponseWriter, r *http.Request) {
	actor, err := h.appPermission(w, r, authz.EngagementCreate)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	var clients []idName
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select id, name from clients where organisation_id = $1 and deleted_at is null order by name asc, id asc`, actor.OrganisationID)
		clients, err = collect(rows, err, scanIDName)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{"clients": clients})
}

// ---- engagement detail ---------------------------------------------------

type engagementCounts struct {
	Findings int `json:"findings"`
	Evidence int `json:"evidence"`
	Tasks    int `json:"tasks"`
	Members  int `json:"members"`
}

type engagementPage struct {
	Engagement     Engagement       `json:"engagement"`
	ClientName     *string          `json:"clientName"`
	Counts         engagementCounts `json:"counts"`
	OrganisationID string           `json:"organisationId"`
	UserID         string           `json:"userId"`
	TimeZone       string           `json:"timeZone"`
	NextStatuses   []string         `json:"nextStatuses"`
	CanViewAudit   bool             `json:"canViewAudit"`
	CanEditDetails bool             `json:"canEditDetails"`
}

func (h *handlers) pageEngagement(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if !db.IsUUID(id) {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	var page *engagementPage
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var args db.Args
		where := db.And("e.id = "+args.Add(id), "e.organisation_id = "+args.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &args))
		e, err := scanEngagement(q.QueryRow(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...))
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		scored, err := h.s.refreshHealth(ctx, actor.OrganisationID, e.ID)
		if err != nil {
			return err
		}
		if scored != nil {
			e.Health, e.Progress, e.UpdatedAt = scored.Health, scored.Progress, db.Time{Time: scored.UpdatedAt}
		}
		roles, err := h.d.Checker.AssertEngagementAccess(ctx, actor.UserID, actor.OrganisationID, e.ID)
		if err != nil {
			if ae, ok := apperr.As(err); ok && ae.Name == "EngagementAccessError" {
				return nil
			}
			return err
		}
		canEdit := false
		canArchive := false
		for _, role := range roles {
			if authz.HasPermission(role, authz.EngagementEdit) {
				canEdit = true
			}
			if authz.HasPermission(role, authz.EngagementArchive) {
				canArchive = true
			}
		}
		nextStatuses := make([]string, 0, len(TransitionGraph[e.Status]))
		for _, next := range TransitionGraph[e.Status] {
			if next == "archived" || next == "cancelled" {
				if canArchive {
					nextStatuses = append(nextStatuses, next)
				}
			} else if canEdit {
				nextStatuses = append(nextStatuses, next)
			}
		}
		p := engagementPage{
			Engagement:     e,
			OrganisationID: actor.OrganisationID,
			UserID:         actor.UserID,
			TimeZone:       actor.TimeZone,
			NextStatuses:   nextStatuses,
			CanEditDetails: canEdit && IsEngagementWritable(string(e.Status), timePtr(e.ArchivedAt)),
			CanViewAudit:   authz.HasPermission(authz.Role(actor.Role), authz.AuditView),
		}
		var name string
		err = q.QueryRow(ctx, `select name from clients where organisation_id = $1 and id = $2 and deleted_at is null limit 1`, actor.OrganisationID, e.ClientID).Scan(&name)
		if err == nil {
			p.ClientName = &name
		} else if !db.IsNoRows(err) {
			return err
		}
		if err := q.QueryRow(ctx, `select
 (select count(*)::int from findings where organisation_id = $1 and engagement_id = $2 and deleted_at is null),
 (select count(*)::int from evidence where organisation_id = $1 and engagement_id = $2 and deleted_at is null),
 (select count(*)::int from tasks where organisation_id = $1 and engagement_id = $2 and status not in ('done', 'cancelled')),
 (select count(*)::int from engagement_members where organisation_id = $1 and engagement_id = $2 and deleted_at is null)`,
			actor.OrganisationID, id).Scan(&p.Counts.Findings, &p.Counts.Evidence, &p.Counts.Tasks, &p.Counts.Members); err != nil {
			return err
		}
		page = &p
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if page == nil {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, page)
}

// ---- workspace (getEngagementWorkspace) ----------------------------------

type memberRow struct {
	ID         string  `json:"id"`
	UserID     string  `json:"userId"`
	Role       string  `json:"role"`
	AssignedAt db.Time `json:"assignedAt"`
	Name       string  `json:"name"`
	Email      string  `json:"email"`
}

type availableMember struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
	Name   string `json:"name"`
	Email  string `json:"email"`
}

// formerMember names someone who appears in the engagement's records but can
// no longer be assigned, so their work still says who did it.
type formerMember struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`
}

type ackRow struct {
	RulesID        string  `json:"rulesId"`
	UserID         string  `json:"userId"`
	AcknowledgedAt db.Time `json:"acknowledgedAt"`
}

// Workspace mirrors getEngagementWorkspace's result.
type Workspace struct {
	Engagement           Engagement        `json:"engagement"`
	ScopeVersions        []ScopeVersion    `json:"scopeVersions"`
	CurrentScope         *ScopeVersion     `json:"currentScope"`
	CurrentScopeItems    []ScopeItem       `json:"currentScopeItems"`
	Assets               []Asset           `json:"assets"`
	Rules                []Rules           `json:"rules"`
	Members              []memberRow       `json:"members"`
	AvailableMembers     []availableMember `json:"availableMembers"`
	FormerMembers        []formerMember    `json:"formerMembers"`
	RuleAcknowledgements []ackRow          `json:"ruleAcknowledgements"`
	Notes                []Note            `json:"notes"`
	Timeline             []TimelineEvent   `json:"timeline"`
	Tasks                []Task            `json:"tasks"`
	TimeEntries          []TimeEntry       `json:"timeEntries"`
	CanManageMembers     bool              `json:"canManageMembers"`
	CanManageScope       bool              `json:"canManageScope"`
	CanEditEngagement    bool              `json:"canEditEngagement"`
	CanApproveFindings   bool              `json:"canApproveFindings"`
}

// HasEngagementAccess reports whether the actor can view the non-deleted
// engagement without loading the full workspace payload.
func (s *Service) HasEngagementAccess(ctx context.Context, a Actor, engagementID string) (bool, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) || !db.IsUUID(a.UserID) {
		return false, nil
	}
	if _, err := s.d.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID); err != nil {
		if e, ok := apperr.As(err); ok && e.Name == "EngagementAccessError" {
			return false, nil
		}
		return false, err
	}
	var id string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select e.id from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, engagementID, a.OrganisationID).Scan(&id)
	if db.IsNoRows(err) {
		return false, nil
	}
	return err == nil, err
}

// GetEngagementWorkspace mirrors getEngagementWorkspace (nil = not visible).
func (s *Service) GetEngagementWorkspace(ctx context.Context, a Actor, engagementID string) (*Workspace, error) {
	if !db.IsUUID(a.OrganisationID) || !db.IsUUID(engagementID) || !db.IsUUID(a.UserID) {
		return nil, nil
	}
	roles, err := s.d.Checker.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID)
	if err != nil {
		if e, ok := apperr.As(err); ok && e.Name == "EngagementAccessError" {
			return nil, nil
		}
		return nil, err
	}
	canManageMembers := false
	canManageScope := false
	canEditEngagement := false
	canApproveFindings := false
	for _, role := range roles {
		if authz.HasPermission(role, authz.EngagementManageMembers) {
			canManageMembers = true
		}
		if authz.HasPermission(role, authz.ScopeManage) {
			canManageScope = true
		}
		if authz.HasPermission(role, authz.EngagementEdit) {
			canEditEngagement = true
		}
		if authz.HasPermission(role, authz.FindingApprove) {
			canApproveFindings = true
		}
	}
	q := s.d.DB.Q(ctx)
	e, err := scanEngagement(q.QueryRow(ctx, `select `+engagementColumns+` from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, engagementID, a.OrganisationID))
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ws := &Workspace{
		Engagement:         e,
		CanManageMembers:   canManageMembers,
		CanManageScope:     canManageScope,
		CanEditEngagement:  canEditEngagement,
		CanApproveFindings: canApproveFindings,
	}
	org := a.OrganisationID
	rows, err := q.Query(ctx, `select `+scopeVersionColumns+` from scope_versions where organisation_id = $1 and engagement_id = $2
order by version desc, id desc`, org, engagementID)
	if ws.ScopeVersions, err = collect(rows, err, scanScopeVersion); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select `+assetColumns+` from assets where organisation_id = $1 and engagement_id = $2
and deleted_at is null order by name asc, id asc`, org, engagementID)
	if ws.Assets, err = collect(rows, err, scanAsset); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select `+rulesColumns+` from rules_of_engagement where organisation_id = $1 and engagement_id = $2
order by version desc, id desc`, org, engagementID)
	if ws.Rules, err = collect(rows, err, scanRules); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select m.id, m.user_id, m.role::text, m.assigned_at, u.name, u.email from engagement_members m
join users u on u.id = m.user_id where m.organisation_id = $1 and m.engagement_id = $2 and m.deleted_at is null
order by u.name asc, m.id asc`, org, engagementID)
	if ws.Members, err = collect(rows, err, func(row pgx.Row) (memberRow, error) {
		var m memberRow
		return m, row.Scan(&m.ID, &m.UserID, &m.Role, &m.AssignedAt, &m.Name, &m.Email)
	}); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select m.user_id, m.role::text, u.name, u.email from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by u.name asc, m.user_id asc`, org)
	if ws.AvailableMembers, err = collect(rows, err, func(row pgx.Row) (availableMember, error) {
		var m availableMember
		return m, row.Scan(&m.UserID, &m.Role, &m.Name, &m.Email)
	}); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select u.id::text, u.name from users u where u.id in (
  select author_id from notes where organisation_id = $1 and engagement_id = $2 and deleted_at is null
  union select consultant_id from timeline_events where organisation_id = $1 and engagement_id = $2
  union select assignee_id from tasks where organisation_id = $1 and engagement_id = $2
  union select user_id from time_entries where organisation_id = $1 and engagement_id = $2
  union select s.completed_by from engagement_runbook_steps s join engagement_runbooks r on r.id = s.engagement_runbook_id
    where r.organisation_id = $1 and r.engagement_id = $2)
and not exists (select 1 from organisation_members m where m.organisation_id = $1 and m.user_id = u.id and m.deleted_at is null
  and m.role not in ('client_user', 'client_administrator')
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())))
order by u.name asc, u.id asc`, org, engagementID)
	if ws.FormerMembers, err = collect(rows, err, func(row pgx.Row) (formerMember, error) {
		var m formerMember
		return m, row.Scan(&m.UserID, &m.Name)
	}); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select a.rules_id, a.user_id, a.acknowledged_at from rule_acknowledgements a
join rules_of_engagement r on r.id = a.rules_id and r.organisation_id = a.organisation_id where a.organisation_id = $1 and r.engagement_id = $2
order by a.acknowledged_at asc, a.id asc`, org, engagementID)
	if ws.RuleAcknowledgements, err = collect(rows, err, func(row pgx.Row) (ackRow, error) {
		var x ackRow
		return x, row.Scan(&x.RulesID, &x.UserID, &x.AcknowledgedAt)
	}); err != nil {
		return nil, err
	}
	noteViewer := a.UserID
	if a.ServiceAccountID != "" {
		noteViewer = ""
	}
	var args db.Args
	where := db.And("organisation_id = "+args.Add(org), "engagement_id = "+args.Add(engagementID),
		authz.VisibleToAuthor("visibility", "author_id", noteViewer, &args), "deleted_at is null")
	rows, err = q.Query(ctx, `select `+noteColumns+` from notes where `+where+` order by created_at desc, id desc`, args.Values()...)
	if ws.Notes, err = collect(rows, err, scanNote); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select `+timelineColumns+` from timeline_events where organisation_id = $1 and engagement_id = $2
order by occurred_at desc, id desc`, org, engagementID)
	if ws.Timeline, err = collect(rows, err, scanTimeline); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select `+taskColumns+` from tasks where organisation_id = $1 and engagement_id = $2
order by created_at desc, id desc`, org, engagementID)
	if ws.Tasks, err = collect(rows, err, scanTask); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `select `+timeEntryColumns+` from time_entries where organisation_id = $1 and engagement_id = $2
order by started_at desc, id desc`, org, engagementID)
	if ws.TimeEntries, err = collect(rows, err, scanTimeEntry); err != nil {
		return nil, err
	}
	ws.CurrentScopeItems = []ScopeItem{}
	if len(ws.ScopeVersions) > 0 {
		cur := ws.ScopeVersions[0]
		ws.CurrentScope = &cur
		rows, err = q.Query(ctx, `select `+scopeItemColumns+` from scope_items where organisation_id = $1 and engagement_id = $2 and scope_version_id = $3
order by name asc, id asc`, org, engagementID, cur.ID)
		if ws.CurrentScopeItems, err = collect(rows, err, scanScopeItem); err != nil {
			return nil, err
		}
	}
	return ws, nil
}

func (h *handlers) engagementID(w http.ResponseWriter, r *http.Request) (authz.Actor, string, bool) {
	id := chi.URLParam(r, "id")
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return actor, "", false
	}
	if !db.IsUUID(id) {
		h.pageError(w, r, apperr.NotFound(""))
		return actor, "", false
	}
	return actor, id, true
}

func (h *handlers) pageWorkspace(w http.ResponseWriter, r *http.Request) {
	actor, id, ok := h.engagementID(w, r)
	if !ok {
		return
	}
	var ws *Workspace
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var err error
		ws, err = h.s.GetEngagementWorkspace(ctx, actorOf(actor), id)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if ws == nil {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, ws)
}

type methodologyPage struct {
	Runbooks  []EngagementRunbook `json:"runbooks"`
	Templates []RunbookTemplate   `json:"templates"`
	Links     LinkOptions         `json:"links"`
}

// pageMethodology mirrors MethodologySection's data (rendered after
// HasEngagementAccess confirmed access).
func (h *handlers) pageMethodology(w http.ResponseWriter, r *http.Request) {
	actor, id, ok := h.engagementID(w, r)
	if !ok {
		return
	}
	var page *methodologyPage
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		allowed, err := h.s.HasEngagementAccess(ctx, actorOf(actor), id)
		if err != nil || !allowed {
			return err
		}
		p := methodologyPage{}
		if p.Runbooks, err = h.s.ListEngagementRunbooks(ctx, actor.OrganisationID, id); err != nil {
			return err
		}
		if p.Templates, err = h.s.ListRunbookTemplates(ctx, actor.OrganisationID, true); err != nil {
			return err
		}
		if p.Links, err = h.s.GetRunbookLinkOptionsForActor(ctx, actorOf(actor), id); err != nil {
			return err
		}
		page = &p
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if page == nil {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, page)
}

// ---- engagement panels (engagement-panels.ts) ----------------------------
// The section components live in other domains (reports, findings,
// platform); the data services are owned here.

type reportRow struct {
	ID             string  `json:"id"`
	Title          string  `json:"title"`
	Status         string  `json:"status"`
	CurrentVersion int     `json:"currentVersion"`
	ClientVisible  bool    `json:"clientVisible,omitempty"`
	CreatedAt      db.Time `json:"createdAt"`
	UpdatedAt      db.Time `json:"updatedAt"`
}

// ListEngagementReports mirrors listEngagementReports.
func (s *Service) ListEngagementReports(ctx context.Context, organisationID, engagementID string) ([]reportRow, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return []reportRow{}, nil
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select r.id, r.title, r.status::text, r.current_version,
  exists (
    select 1 from report_versions rv
    where rv.organisation_id = r.organisation_id and rv.report_id = r.id and rv.client_visible = true
  ) as client_visible,
  r.created_at, r.updated_at from reports r
inner join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where r.organisation_id = $1 and r.engagement_id = $2 and e.deleted_at is null and c.deleted_at is null order by r.updated_at desc, r.id desc`, organisationID, engagementID)
	return collect(rows, err, func(row pgx.Row) (reportRow, error) {
		var x reportRow
		return x, row.Scan(&x.ID, &x.Title, &x.Status, &x.CurrentVersion, &x.ClientVisible, &x.CreatedAt, &x.UpdatedAt)
	})
}

type qaRow struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Status     string `json:"status"`
}

// ListEngagementQAFindings mirrors listEngagementQaFindings.
func (s *Service) ListEngagementQAFindings(ctx context.Context, organisationID, engagementID string) ([]qaRow, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return []qaRow{}, nil
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select f.id, f.identifier, f.title, f.severity::text, f.status::text from findings f
inner join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
inner join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where f.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and e.deleted_at is null and c.deleted_at is null
and f.status in ('ready_for_review', 'changes_requested', 'peer_reviewed', 'qa_approved') order by f.updated_at desc, f.id desc`, organisationID, engagementID)
	return collect(rows, err, func(row pgx.Row) (qaRow, error) {
		var x qaRow
		return x, row.Scan(&x.ID, &x.Identifier, &x.Title, &x.Severity, &x.Status)
	})
}

type auditRow struct {
	ID         string  `json:"id"`
	CreatedAt  db.Time `json:"createdAt"`
	Action     string  `json:"action"`
	TargetType string  `json:"targetType"`
	ActorName  *string `json:"actorName"`
}

// ListEngagementAuditEvents mirrors listEngagementAuditEvents.
func (s *Service) ListEngagementAuditEvents(ctx context.Context, organisationID, engagementID string) ([]auditRow, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(engagementID) {
		return []auditRow{}, nil
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select a.id, a.created_at, a.action, a.target_type, u.name
from audit_events a left join users u on u.id = a.actor_id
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
	return collect(rows, err, func(row pgx.Row) (auditRow, error) {
		var x auditRow
		return x, row.Scan(&x.ID, &x.CreatedAt, &x.Action, &x.TargetType, &x.ActorName)
	})
}

// panel loads a panel after HasEngagementAccess confirmed access (the
// section only rendered when the workspace was visible).
func panel[T any](h *handlers, w http.ResponseWriter, r *http.Request, load func(ctx context.Context, org, id string) ([]T, error)) {
	actor, id, ok := h.engagementID(w, r)
	if !ok {
		return
	}
	var out []T
	found := false
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		allowed, err := h.s.HasEngagementAccess(ctx, actorOf(actor), id)
		if err != nil || !allowed {
			return err
		}
		found = true
		out, err = load(ctx, actor.OrganisationID, id)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if !found {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, map[string]any{"rows": out})
}

func (h *handlers) pageEngagementReports(w http.ResponseWriter, r *http.Request) {
	actor, id, ok := h.engagementID(w, r)
	if !ok {
		return
	}
	var out []reportRow
	found := false
	canCreateReport := false
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		allowed, err := h.s.HasEngagementAccess(ctx, actorOf(actor), id)
		if err != nil || !allowed {
			return err
		}
		found = true
		out, err = h.s.ListEngagementReports(ctx, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		var writable bool
		if err := h.d.DB.Q(ctx).QueryRow(ctx, `select (e.archived_at is null and e.status not in ('archived', 'cancelled'))
from engagements e where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null`, id, actor.OrganisationID).Scan(&writable); err != nil {
			return err
		}
		if writable {
			roles, err := h.d.Checker.RolesForOperation(ctx, actor.UserID, actor.OrganisationID, id)
			if err != nil {
				return err
			}
			for _, role := range roles {
				if authz.HasPermission(role, authz.FindingCreate) {
					canCreateReport = true
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	if !found {
		h.pageError(w, r, apperr.NotFound(""))
		return
	}
	h.writePage(w, map[string]any{"rows": out, "canCreateReport": canCreateReport})
}

func (h *handlers) pageEngagementQA(w http.ResponseWriter, r *http.Request) {
	panel(h, w, r, h.s.ListEngagementQAFindings)
}

func (h *handlers) pageEngagementAudit(w http.ResponseWriter, r *http.Request) {
	panel(h, w, r, h.s.ListEngagementAuditEvents)
}

// ---- schedule ------------------------------------------------------------

type scheduleRow struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	StartDate  *db.Date `json:"startDate"`
	EndDate    *db.Date `json:"endDate"`
	Recurrence *string  `json:"recurrence"`
	ClientName string   `json:"clientName"`
	Archived   bool     `json:"archived,omitempty"`
	CanEdit    bool     `json:"canEdit"`
}

func (h *handlers) pageSchedule(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	orgCanEdit := authz.IsOrganisationWideRole(actor.Role) && authz.HasPermission(authz.Role(actor.Role), authz.EngagementEdit)
	canCreateOccurrence := authz.HasPermission(authz.Role(actor.Role), authz.EngagementCreate)
	var rows []scheduleRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		engRoles := map[string]string{}
		if !orgCanEdit {
			mRows, err := q.Query(ctx, `select engagement_id::text, role::text from engagement_members
where organisation_id = $1 and user_id = $2 and deleted_at is null`, actor.OrganisationID, actor.UserID)
			if err != nil {
				return err
			}
			for mRows.Next() {
				var eid, role string
				if err := mRows.Scan(&eid, &role); err != nil {
					mRows.Close()
					return err
				}
				engRoles[eid] = role
			}
			mRows.Close()
			if err := mRows.Err(); err != nil {
				return err
			}
		}
		var args db.Args
		org := args.Add(actor.OrganisationID)
		where := db.And("e.organisation_id = "+org, "e.deleted_at is null", "c.deleted_at is null", authz.EngagementVisibility(actor, "e.id", &args))
		res, err := q.Query(ctx, `select e.id, e.name, e.status::text, e.start_date, e.end_date, e.recurrence, c.name, e.archived_at
from engagements e join clients c on c.id = e.client_id and c.organisation_id = `+org+`
where `+where+` order by e.start_date asc, e.id asc`, args.Values()...)
		rows, err = collect(res, err, func(row pgx.Row) (scheduleRow, error) {
			var x scheduleRow
			var archivedAt *time.Time
			if err := row.Scan(&x.ID, &x.Name, &x.Status, &x.StartDate, &x.EndDate, &x.Recurrence, &x.ClientName, &archivedAt); err != nil {
				return x, err
			}
			x.Archived = !IsEngagementWritable(x.Status, archivedAt)
			x.CanEdit = orgCanEdit || authz.HasPermission(authz.Role(engRoles[x.ID]), authz.EngagementEdit)
			return x, nil
		})
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{
		"rows":                rows,
		"today":               time.Now().UTC().Format("2006-01-02"),
		"canCreateOccurrence": canCreateOccurrence,
	})
}

// ---- programs ------------------------------------------------------------

type programRow struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Year            *int   `json:"year"`
	ClientID        string `json:"clientId"`
	ClientName      string `json:"clientName"`
	EngagementCount int    `json:"engagementCount"`
	FindingCount    int    `json:"findingCount"`
}

type programEngagementRow struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	ProgramID  *string `json:"programId"`
	ClientID   string  `json:"clientId"`
	ClientName string  `json:"clientName"`
	Archived   bool    `json:"archived,omitempty"`
	CanEdit    bool    `json:"canEdit"`
}

type programsPage struct {
	Programs    []programRow           `json:"programs"`
	Clients     []idName               `json:"clients"`
	Engagements []programEngagementRow `json:"engagements"`
	CanManage   bool                   `json:"canManage"`
}

func (h *handlers) pagePrograms(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	var page programsPage
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		org := actor.OrganisationID
		var pargs db.Args
		pOrg := pargs.Add(org)
		pWhere := db.And("p.organisation_id = "+pOrg, "p.deleted_at is null", "c.deleted_at is null",
			authz.ClientVisibility(actor, "p.client_id", &pargs))
		rows, err := q.Query(ctx, `select p.id, p.name, p.year, p.client_id, c.name from programs p
join clients c on c.id = p.client_id and c.organisation_id = `+pOrg+`
where `+pWhere+` order by p.name asc, p.id asc`, pargs.Values()...)
		if page.Programs, err = collect(rows, err, func(row pgx.Row) (programRow, error) {
			var x programRow
			return x, row.Scan(&x.ID, &x.Name, &x.Year, &x.ClientID, &x.ClientName)
		}); err != nil {
			return err
		}
		var cargs db.Args
		cWhere := db.And("c.organisation_id = "+cargs.Add(org), "c.deleted_at is null",
			authz.ClientVisibility(actor, "c.id", &cargs))
		rows, err = q.Query(ctx, `select c.id, c.name from clients c where `+cWhere+` order by c.name asc, c.id asc`, cargs.Values()...)
		if page.Clients, err = collect(rows, err, scanIDName); err != nil {
			return err
		}
		orgCanEdit := authz.IsOrganisationWideRole(actor.Role) && authz.HasPermission(authz.Role(actor.Role), authz.EngagementEdit)
		engRoles := map[string]string{}
		if !orgCanEdit {
			mRows, err := q.Query(ctx, `select engagement_id::text, role::text from engagement_members
where organisation_id = $1 and user_id = $2 and deleted_at is null`, org, actor.UserID)
			if err != nil {
				return err
			}
			for mRows.Next() {
				var eid, role string
				if err := mRows.Scan(&eid, &role); err != nil {
					mRows.Close()
					return err
				}
				engRoles[eid] = role
			}
			mRows.Close()
			if err := mRows.Err(); err != nil {
				return err
			}
		}
		var args db.Args
		o := args.Add(org)
		where := db.And("e.organisation_id = "+o, "e.deleted_at is null", "c.deleted_at is null", authz.EngagementVisibility(actor, "e.id", &args))
		rows, err = q.Query(ctx, `select e.id, e.name, case when p.id is not null then e.program_id else null end, e.client_id, c.name, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = `+o+`
left join programs p on p.id = e.program_id and p.organisation_id = `+o+` and p.deleted_at is null
where `+where+` order by e.name asc, e.id asc`, args.Values()...)
		if page.Engagements, err = collect(rows, err, func(row pgx.Row) (programEngagementRow, error) {
			var x programEngagementRow
			var status string
			var archivedAt *time.Time
			if err := row.Scan(&x.ID, &x.Name, &x.ProgramID, &x.ClientID, &x.ClientName, &status, &archivedAt); err != nil {
				return x, err
			}
			x.Archived = !IsEngagementWritable(status, archivedAt)
			x.CanEdit = !x.Archived && (orgCanEdit || authz.HasPermission(authz.Role(engRoles[x.ID]), authz.EngagementEdit))
			return x, nil
		}); err != nil {
			return err
		}
		// Scope finding roll-ups to visible engagements so scoped members
		// cannot infer finding counts from unassigned engagements.
		counts := map[string]int{}
		var fargs db.Args
		fOrg := fargs.Add(org)
		fWhere := db.And("e.organisation_id = "+fOrg, "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &fargs))
		res, err := q.Query(ctx, `select e.program_id, count(f.id)::int from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
left join findings f on f.engagement_id = e.id and f.organisation_id = `+fOrg+` and f.deleted_at is null
where `+fWhere+` group by e.program_id`, fargs.Values()...)
		if err != nil {
			return err
		}
		for res.Next() {
			var pid *string
			var n int
			if err := res.Scan(&pid, &n); err != nil {
				res.Close()
				return err
			}
			if pid != nil {
				counts[*pid] = n
			}
		}
		res.Close()
		if err := res.Err(); err != nil {
			return err
		}
		engagementCounts := map[string]int{}
		for _, e := range page.Engagements {
			if e.ProgramID != nil {
				engagementCounts[*e.ProgramID]++
			}
		}
		for i := range page.Programs {
			page.Programs[i].FindingCount = counts[page.Programs[i].ID]
			page.Programs[i].EngagementCount = engagementCounts[page.Programs[i].ID]
		}
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.EngagementCreate, ""); permErr == nil {
			page.CanManage = true
		}
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, page)
}

// ---- opportunities -------------------------------------------------------

type opportunityRow struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Stage       string  `json:"stage"`
	Value       *string `json:"value"`
	SowTemplate *string `json:"sowTemplate"`
	ClientID    *string `json:"clientId"`
	ClientName  *string `json:"clientName"`
	CreatedAt   db.Time `json:"createdAt"`
}

func (h *handlers) pageOpportunities(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	var rows []opportunityRow
	var clients []idName
	var canManage bool
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.EngagementCreate, ""); permErr == nil {
			canManage = true
		}
		var oargs db.Args
		oOrg := oargs.Add(actor.OrganisationID)
		oConds := []string{"o.organisation_id = " + oOrg, "o.deleted_at is null", "(o.client_id is null or c.id is not null)"}
		if vis := authz.ClientVisibility(actor, "o.client_id", &oargs); vis != "" {
			oConds = append(oConds, "(o.client_id is null or "+vis+")")
		}
		res, err := q.Query(ctx, `select o.id, o.name, o.stage, o.value, o.sow_template, o.client_id, c.name, o.created_at
from opportunities o left join clients c on c.id = o.client_id and c.organisation_id = `+oOrg+` and c.deleted_at is null
where `+db.And(oConds...)+` order by o.name asc, o.id asc`, oargs.Values()...)
		if rows, err = collect(res, err, func(row pgx.Row) (opportunityRow, error) {
			var x opportunityRow
			return x, row.Scan(&x.ID, &x.Name, &x.Stage, &x.Value, &x.SowTemplate, &x.ClientID, &x.ClientName, &x.CreatedAt)
		}); err != nil {
			return err
		}
		var cargs db.Args
		cWhere := db.And("c.organisation_id = "+cargs.Add(actor.OrganisationID), "c.deleted_at is null",
			authz.ClientVisibility(actor, "c.id", &cargs))
		res, err = q.Query(ctx, `select c.id, c.name from clients c where `+cWhere+` order by c.name asc, c.id asc`, cargs.Values()...)
		clients, err = collect(res, err, scanIDName)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{"rows": rows, "clients": clients, "canManage": canManage})
}

// ---- runbooks ------------------------------------------------------------

func (h *handlers) pageRunbooks(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	var templates []RunbookTemplate
	var canManage bool
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		templates, err = h.s.ListRunbookTemplates(ctx, actor.OrganisationID, false)
		if err != nil {
			return err
		}
		if _, permErr := h.d.Checker.RequireActorPermission(ctx, actor.UserID, actor.OrganisationID, authz.TemplateManage, ""); permErr == nil {
			canManage = true
		}
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{"templates": templates, "canManageTemplates": canManage})
}

// ---- tasks ---------------------------------------------------------------

type savedView struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Filters   rawJSON `json:"filters"`
	CreatedAt db.Time `json:"createdAt"`
}

func (h *handlers) listViews(ctx context.Context, actor authz.Actor, resource string) ([]savedView, error) {
	rows, err := h.d.DB.Q(ctx).Query(ctx, `select id, name, filters::text, created_at from saved_views
where organisation_id = $1 and user_id = $2 and resource = $3 order by name asc, id asc`, actor.OrganisationID, actor.UserID, resource)
	return collect(rows, err, func(row pgx.Row) (savedView, error) {
		var x savedView
		var filters string
		err := row.Scan(&x.ID, &x.Name, &filters, &x.CreatedAt)
		x.Filters = rawJSON(filters)
		return x, err
	})
}

var openTaskStatuses = []string{"backlog", "todo", "in_progress", "blocked"}
var boardTaskStatuses = []string{"backlog", "todo", "in_progress", "blocked", "done"}

type taskListRow struct {
	Task
	EngagementName *string `json:"engagementName,omitempty"`
	AssigneeName   *string `json:"assigneeName"`
	CanEdit        bool    `json:"canEdit"`
	engWritable    bool
}

func scanTaskListRow(row pgx.Row) (taskListRow, error) {
	var t taskListRow
	var engStatus *string
	var engArchivedAt *time.Time
	err := row.Scan(&t.ID, &t.OrganisationID, &t.EngagementID, &t.FindingID, &t.Title, &t.Description, &t.Status,
		&t.Priority, &t.AssigneeID, &t.DueAt, &t.ClientVisible, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
		&t.EngagementName, &engStatus, &engArchivedAt, &t.AssigneeName)
	if err != nil {
		return t, err
	}
	t.engWritable = t.EngagementID == nil || IsEngagementWritable(deref(engStatus), engArchivedAt)
	return t, nil
}

func rolesWithPermission(p authz.Permission) []string {
	var out []string
	for _, r := range authz.Roles {
		if authz.HasPermission(r, p) {
			out = append(out, string(r))
		}
	}
	return out
}

type tasksPage struct {
	Board          bool           `json:"board"`
	Rows           []taskListRow  `json:"rows"`
	Views          []savedView    `json:"views"`
	NewTaskHref    string         `json:"newTaskHref"`
	Statuses       []string       `json:"statuses"`
	Priorities     []string       `json:"priorities"`
	Query          string         `json:"query"`
	StatusFilter   string         `json:"status"`
	PriorityFilter string         `json:"priority"`
	Filter         string         `json:"filter"`
	Pagination     *pageMeta      `json:"pagination,omitempty"`
	ColumnCounts   map[string]int `json:"columnCounts,omitempty"`
	ColumnLimit    int            `json:"columnLimit,omitempty"`
	TimeZone       string         `json:"timeZone"`
}

func (h *handlers) pageTasks(w http.ResponseWriter, r *http.Request) {
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	board := r.URL.Query().Get("view") == "board"
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	priorityFilter := strings.TrimSpace(r.URL.Query().Get("priority"))
	if !slices.Contains(taskPriorities, priorityFilter) {
		priorityFilter = ""
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	if board || !slices.Contains(openTaskStatuses, statusFilter) {
		statusFilter = ""
	}
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))
	if filter != "mine" {
		filter = ""
	}
	reqPage := parsePageParam(r.URL.Query().Get("page"))
	page := tasksPage{
		Board:          board,
		Statuses:       taskStatuses,
		Priorities:     taskPriorities,
		Query:          query,
		StatusFilter:   statusFilter,
		PriorityFilter: priorityFilter,
		Filter:         filter,
		TimeZone:       actor.TimeZone,
	}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		statuses := openTaskStatuses
		if board {
			statuses = boardTaskStatuses
		} else if statusFilter != "" {
			statuses = []string{statusFilter}
		}
		var args db.Args
		parts := []string{
			"t.organisation_id = " + args.Add(actor.OrganisationID),
			"t.status::text = any(" + args.Add(statuses) + ")",
			"(t.engagement_id is null or (e.id is not null and e.deleted_at is null and c.id is not null and c.deleted_at is null))",
			authz.EngagementVisibility(actor, "t.engagement_id", &args),
		}
		if priorityFilter != "" {
			parts = append(parts, "t.priority::text = "+args.Add(priorityFilter))
		}
		if filter == "mine" {
			parts = append(parts, "t.assignee_id = "+args.Add(actor.UserID))
		}
		if query != "" {
			pat := args.Add(ilikePattern(query))
			parts = append(parts, "(t.title ilike "+pat+` escape '\' or coalesce(t.description, '') ilike `+pat+` escape '\' or coalesce(e.name, '') ilike `+pat+` escape '\')`)
		}
		where := db.And(parts...)
		from := ` from tasks t
left join engagements e on e.id = t.engagement_id and e.organisation_id = t.organisation_id
left join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
left join users u on u.id = t.assignee_id
where ` + where

		if board {
			counts := make(map[string]int, len(boardTaskStatuses))
			for _, s := range boardTaskStatuses {
				counts[s] = 0
			}
			cRows, err := q.Query(ctx, `select t.status::text, count(*)`+from+` group by t.status`, args.Values()...)
			if err != nil {
				return err
			}
			for cRows.Next() {
				var st string
				var cnt int
				if err := cRows.Scan(&st, &cnt); err != nil {
					cRows.Close()
					return err
				}
				counts[st] = cnt
			}
			cRows.Close()
			if err := cRows.Err(); err != nil {
				return err
			}
			page.ColumnCounts = counts
			page.ColumnLimit = taskBoardColumnCap

			capArg := args.Add(taskBoardColumnCap)
			rows, err := q.Query(ctx, `select id, organisation_id, engagement_id, finding_id, title, description, status, priority,
assignee_id, due_at, client_visible, created_by, created_at, updated_at, engagement_name, engagement_status, engagement_archived_at, assignee_name
from (
	select t.id, t.organisation_id, t.engagement_id, t.finding_id, t.title, t.description, t.status::text as status, t.priority::text as priority,
		t.assignee_id, t.due_at, t.client_visible, t.created_by, t.created_at, t.updated_at, e.name as engagement_name,
		e.status::text as engagement_status, e.archived_at as engagement_archived_at, u.name as assignee_name,
		row_number() over (
			partition by t.status
			order by
				case when t.status = 'done' then t.updated_at end desc nulls last,
				t.due_at asc nulls last,
				t.id asc
		) as col_rank`+from+`
) ranked
where col_rank <= `+capArg+`
order by case when status = 'done' then updated_at end desc nulls last, due_at asc nulls last, id asc`, args.Values()...)
			if page.Rows, err = collect(rows, err, scanTaskListRow); err != nil {
				return err
			}
		} else {
			var total int
			if err := q.QueryRow(ctx, `select count(*)`+from, args.Values()...).Scan(&total); err != nil {
				return err
			}
			pageNum := clampPage(reqPage, total, tasksPageSize)
			offset := (pageNum - 1) * tasksPageSize
			limitArg := args.Add(tasksPageSize)
			offsetArg := args.Add(offset)
			rows, err := q.Query(ctx, `select `+prefixColumns("t", taskColumns)+`, e.name, e.status::text, e.archived_at, u.name`+from+
				` order by t.due_at asc nulls last, t.id asc limit `+limitArg+` offset `+offsetArg, args.Values()...)
			if page.Rows, err = collect(rows, err, scanTaskListRow); err != nil {
				return err
			}
			page.Pagination = &pageMeta{Page: pageNum, PageSize: tasksPageSize, Total: total}
		}
		orgWideScope := authz.IsOrganisationWideRole(actor.Role) && authz.HasPermission(authz.Role(actor.Role), authz.ScopeManage)
		engRoles := map[string]string{}
		if !orgWideScope {
			mRows, err := q.Query(ctx, `select engagement_id::text, role::text from engagement_members
where organisation_id = $1 and user_id = $2 and deleted_at is null`, actor.OrganisationID, actor.UserID)
			if err != nil {
				return err
			}
			for mRows.Next() {
				var eid, role string
				if err := mRows.Scan(&eid, &role); err != nil {
					mRows.Close()
					return err
				}
				engRoles[eid] = role
			}
			mRows.Close()
			if err := mRows.Err(); err != nil {
				return err
			}
		}
		for i := range page.Rows {
			row := &page.Rows[i]
			isAssignee := row.AssigneeID != nil && *row.AssigneeID == actor.UserID
			hasScope := orgWideScope || (row.EngagementID != nil && authz.HasPermission(authz.Role(engRoles[*row.EngagementID]), authz.ScopeManage))
			row.CanEdit = row.engWritable && (isAssignee || hasScope)
		}
		if page.Views, err = h.listViews(ctx, actor, "tasks"); err != nil {
			return err
		}
		var eargs db.Args
		eparts := []string{
			"e.organisation_id = " + eargs.Add(actor.OrganisationID),
			"e.deleted_at is null",
			"c.deleted_at is null",
			"e.archived_at is null",
			"e.status not in ('archived', 'cancelled')",
			authz.EngagementVisibility(actor, "e.id", &eargs),
		}
		if !orgWideScope {
			eparts = append(eparts, `exists (
  select 1 from engagement_members em
  where em.organisation_id = e.organisation_id
    and em.engagement_id = e.id
    and em.user_id = `+eargs.Add(actor.UserID)+`
    and em.deleted_at is null
    and em.role::text = any(`+eargs.Add(rolesWithPermission(authz.ScopeManage))+`::text[])
)`)
		}
		ewhere := db.And(eparts...)
		var first string
		err = q.QueryRow(ctx, `select e.id from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+ewhere+` order by e.start_date asc, e.id asc limit 1`, eargs.Values()...).Scan(&first)
		switch {
		case err == nil:
			page.NewTaskHref = "/engagements/" + first + "?view=tasks"
		case db.IsNoRows(err):
			if authz.HasPermission(authz.Role(actor.Role), authz.EngagementCreate) {
				page.NewTaskHref = "/engagements/new"
			}
		default:
			return err
		}
		return nil
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, page)
}

// listViewsEndpoint mirrors listViews(resource) (a server function called
// by the tasks and analytics pages).
func (h *handlers) listViewsEndpoint(w http.ResponseWriter, r *http.Request) {
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	resource := r.URL.Query().Get("resource")
	if resource != "tasks" && resource != "analytics" {
		h.pageError(w, r, apperr.ValidationField("resource", enumMessage([]string{"tasks", "analytics"})))
		return
	}
	var views []savedView
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		views, err = h.listViews(ctx, actor, resource)
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{"rows": views})
}

type slaPolicyRow struct {
	ID         string  `json:"id"`
	Severity   string  `json:"severity"`
	Days       int     `json:"days"`
	ClientID   *string `json:"clientId"`
	ClientName *string `json:"clientName"`
}

// listSLAPoliciesEndpoint mirrors listSlaPolicies.
func (h *handlers) listSLAPoliciesEndpoint(w http.ResponseWriter, r *http.Request) {
	actor, err := h.appContext(w, r)
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	var rows []slaPolicyRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var args db.Args
		conds := []string{"s.organisation_id = " + args.Add(actor.OrganisationID), "(s.client_id is null or c.id is not null)"}
		if vis := authz.ClientVisibility(actor, "s.client_id", &args); vis != "" {
			conds = append(conds, "(s.client_id is null or "+vis+")")
		}
		res, err := h.d.DB.Q(ctx).Query(ctx, `select s.id, s.severity, s.days, s.client_id, c.name from sla_policies s
left join clients c on c.id = s.client_id and c.organisation_id = s.organisation_id and c.deleted_at is null where `+db.And(conds...)+` order by s.severity asc, c.name asc, s.id asc`, args.Values()...)
		rows, err = collect(res, err, func(row pgx.Row) (slaPolicyRow, error) {
			var x slaPolicyRow
			return x, row.Scan(&x.ID, &x.Severity, &x.Days, &x.ClientID, &x.ClientName)
		})
		return err
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	h.writePage(w, map[string]any{"rows": rows})
}
