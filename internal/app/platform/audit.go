package platform

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Ports src/app/(app)/audit/page.tsx (loadAuditEvents, CSV helpers),
// src/app/api/exports/audit/route.ts and listEngagementAuditEvents
// (src/server/services/engagement-panels.ts, for the "Audit History"
// workspace section platform exports to engagements).

// AuditListFilters mirrors AuditListFilters.
type AuditListFilters struct {
	Q          string `json:"q"`
	Action     string `json:"action"`
	TargetType string `json:"targetType"`
	Format     string `json:"format"`
}

// ReadAuditListFilters mirrors readAuditListFilters (first value, trimmed).
func ReadAuditListFilters(v url.Values) AuditListFilters {
	first := func(k string) string {
		if vals := v[k]; len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}
		return ""
	}
	return AuditListFilters{Q: first("q"), Action: first("action"), TargetType: first("targetType"), Format: first("format")}
}

// AuditCSVHref mirrors auditCsvHref.
func AuditCSVHref(f AuditListFilters) string {
	var parts []string
	if f.Q != "" {
		parts = append(parts, "q="+formEncode(f.Q))
	}
	if f.Action != "" {
		parts = append(parts, "action="+formEncode(f.Action))
	}
	if f.TargetType != "" {
		parts = append(parts, "targetType="+formEncode(f.TargetType))
	}
	parts = append(parts, "format=csv")
	return "/api/exports/audit?" + strings.Join(parts, "&")
}

type auditRow struct {
	ID             string     `json:"id"`
	OrganisationID *string    `json:"organisationId"`
	ActorID        *string    `json:"actorId"`
	ActorName      *string    `json:"actorName,omitempty"`
	ActorEmail     *string    `json:"actorEmail,omitempty"`
	Action         string     `json:"action"`
	TargetType     string     `json:"targetType"`
	TargetID       *string    `json:"targetId"`
	IPAddress      *string    `json:"ipAddress"`
	UserAgent      *string    `json:"userAgent"`
	RequestID      *string    `json:"requestId"`
	Metadata       rawOrEmpty `json:"metadata"`
	PreviousValues rawOrNull  `json:"previousValues"`
	NewValues      rawOrNull  `json:"newValues"`
	CreatedAt      db.Time    `json:"createdAt"`
	// CreatedAtLabel is formatDateTime(createdAt, context.timeZone).
	CreatedAtLabel string `json:"createdAtLabel"`
}

const (
	auditPageSize    = 50
	auditExportLimit = 10_000
)

type auditPageMeta struct {
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
	Total    int `json:"total"`
}

func parseAuditPage(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func clampAuditPage(page, total, pageSize int) int {
	last := max(1, (total+pageSize-1)/pageSize)
	if page > last {
		return last
	}
	return page
}

type rawOrEmpty []byte

func (r rawOrEmpty) MarshalJSON() ([]byte, error) {
	if len(r) == 0 {
		return []byte("{}"), nil
	}
	return r, nil
}

type rawOrNull []byte

func (r rawOrNull) MarshalJSON() ([]byte, error) {
	if len(r) == 0 {
		return []byte("null"), nil
	}
	return r, nil
}

func buildAuditQuery(organisationID string, f AuditListFilters, a *db.Args) string {
	conditions := []string{"ae.organisation_id = " + a.Add(organisationID)}
	if f.Action != "" {
		conditions = append(conditions, "ae.action = "+a.Add(f.Action))
	}
	if f.TargetType != "" {
		conditions = append(conditions, "ae.target_type = "+a.Add(f.TargetType))
	}
	if f.Q != "" {
		p := a.Add("%" + f.Q + "%")
		conditions = append(conditions, "(ae.action ilike "+p+" or ae.target_type ilike "+p+" or ae.target_id ilike "+p+" or coalesce(u.name, '') ilike "+p+" or coalesce(u.email, '') ilike "+p+")")
	}
	return ` from audit_events ae left join users u on u.id = ae.actor_id where ` + db.And(conditions...)
}

func queryAuditRows(ctx context.Context, q db.Querier, from string, a *db.Args, limit, offset int, timeZone string) ([]auditRow, error) {
	limitArg := a.Add(limit)
	offsetArg := a.Add(offset)
	rows, err := q.Query(ctx, `select ae.id, ae.organisation_id, ae.actor_id, u.name, u.email, ae.action, ae.target_type, ae.target_id, ae.ip_address,
  ae.user_agent, ae.request_id, ae.metadata, ae.previous_values, ae.new_values, ae.created_at`+from+
		` order by ae.created_at desc, ae.id desc limit `+limitArg+` offset `+offsetArg, a.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []auditRow{}
	for rows.Next() {
		var r auditRow
		var meta, prev, next []byte
		if err := rows.Scan(&r.ID, &r.OrganisationID, &r.ActorID, &r.ActorName, &r.ActorEmail, &r.Action, &r.TargetType, &r.TargetID,
			&r.IPAddress, &r.UserAgent, &r.RequestID, &meta, &prev, &next, &r.CreatedAt.Time); err != nil {
			return nil, err
		}
		r.Metadata, r.PreviousValues, r.NewValues = meta, prev, next
		r.CreatedAtLabel = FormatDateTime(&r.CreatedAt.Time, timeZone)
		out = append(out, r)
	}
	return out, rows.Err()
}

// escapeLike escapes nothing: drizzle ilike passed `%${q}%` verbatim, so
// % and _ in q stay wildcards exactly as before.
func loadAuditEvents(ctx context.Context, q db.Querier, organisationID string, f AuditListFilters, timeZone string) ([]auditRow, error) {
	var a db.Args
	from := buildAuditQuery(organisationID, f, &a)
	return queryAuditRows(ctx, q, from, &a, auditExportLimit, 0, timeZone)
}

func loadAuditEventsPage(ctx context.Context, q db.Querier, organisationID string, f AuditListFilters, reqPage int, timeZone string) ([]auditRow, auditPageMeta, error) {
	var a db.Args
	from := buildAuditQuery(organisationID, f, &a)
	var total int
	if err := q.QueryRow(ctx, `select count(*)`+from, a.Values()...).Scan(&total); err != nil {
		return nil, auditPageMeta{}, err
	}
	pageNum := clampAuditPage(reqPage, total, auditPageSize)
	offset := (pageNum - 1) * auditPageSize
	rows, err := queryAuditRows(ctx, q, from, &a, auditPageSize, offset, timeZone)
	if err != nil {
		return nil, auditPageMeta{}, err
	}
	return rows, auditPageMeta{Page: pageNum, PageSize: auditPageSize, Total: total}, nil
}

var csvFormulaPrefix = regexp.MustCompile(`^([=+\-@\t\r\n]|[ \t\r\n]+[=+\-@])`)
var csvNeedsQuotes = regexp.MustCompile(`[",\r\n]`)

// CSVCell mirrors csvCell (formula-injection guard + RFC 4180 quoting).
func CSVCell(value string) string {
	text := value
	if csvFormulaPrefix.MatchString(text) {
		text = "'" + text
	}
	if csvNeedsQuotes.MatchString(text) {
		return `"` + strings.ReplaceAll(text, `"`, `""`) + `"`
	}
	return text
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// AuditEventsToCSV mirrors auditEventsToCsv (CRLF line endings).
func auditEventsToCSV(rows []auditRow, timeZone string) string {
	lines := []string{"action,targetType,targetId,actorId,createdAt,requestId"}
	for _, r := range rows {
		cells := []string{r.Action, r.TargetType, deref(r.TargetID), deref(r.ActorID), FormatDateTime(&r.CreatedAt.Time, timeZone), deref(r.RequestID)}
		for i, c := range cells {
			cells[i] = CSVCell(c)
		}
		lines = append(lines, strings.Join(cells, ","))
	}
	return strings.Join(lines, "\r\n")
}

func (h *handler) exportAudit(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.AuditView, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	filters := ReadAuditListFilters(r.URL.Query())
	if filters.Format != "csv" {
		privateNoStore(w)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("format=csv is required"))
		return
	}
	var rows []auditRow
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		// audit_events has no RLS; the organisation predicate scopes it.
		rows, err = loadAuditEvents(ctx, h.d.DB.Q(ctx), actor.OrganisationID, filters, actor.TimeZone)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-events.csv"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(auditEventsToCSV(rows, actor.TimeZone)))
}

type auditPageData struct {
	Filters    AuditListFilters `json:"filters"`
	CSVHref    string           `json:"csvHref"`
	Rows       []auditRow       `json:"rows"`
	Pagination auditPageMeta    `json:"pagination"`
}

// auditPage is the /audit page data (requirePermission("audit:view")).
// format=csv on the page redirected to the export; the SPA does that itself
// using csvHref.
func (h *handler) auditPage(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.AuditView, "")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	filters := ReadAuditListFilters(r.URL.Query())
	reqPage := parseAuditPage(r.URL.Query().Get("page"))
	data := auditPageData{Filters: filters, CSVHref: AuditCSVHref(filters)}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		data.Rows, data.Pagination, err = loadAuditEventsPage(ctx, h.d.DB.Q(ctx), actor.OrganisationID, filters, reqPage, actor.TimeZone)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

type engagementAuditEvent struct {
	ID         string  `json:"id"`
	CreatedAt  db.Time `json:"createdAt"`
	Action     string  `json:"action"`
	TargetType string  `json:"targetType"`
	ActorName  *string `json:"actorName"`
	// CreatedAtLabel is formatDateTime(createdAt, timeZone).
	CreatedAtLabel string `json:"createdAtLabel"`
}

// listEngagementAuditEvents mirrors listEngagementAuditEvents.
func listEngagementAuditEvents(ctx context.Context, q db.Querier, organisationID, engagementID, timeZone string) ([]engagementAuditEvent, error) {
	// $2 is the engagement id as text (audit_events.target_id is text) and
	// $3 the same id as uuid for the per-table subqueries; one parameter
	// cannot be both (Postgres infers text, then uuid = text fails).
	rows, err := q.Query(ctx, `select a.id, a.created_at, a.action, a.target_type, u.name
from audit_events a left join users u on u.id = a.actor_id
where a.organisation_id = $1 and (
  a.target_id = $2
  or (a.target_type = 'finding' and a.target_id in (select id::text from findings where organisation_id = $1 and engagement_id = $3))
  or (a.target_type = 'report' and a.target_id in (select id::text from reports where organisation_id = $1 and engagement_id = $3))
  or (a.target_type = 'evidence' and a.target_id in (select id::text from evidence where organisation_id = $1 and engagement_id = $3))
  or (a.target_type = 'task' and a.target_id in (select id::text from tasks where organisation_id = $1 and engagement_id = $3))
  or (a.target_type = 'asset' and a.target_id in (select id::text from assets where organisation_id = $1 and engagement_id = $3))
)
order by a.created_at desc, a.id desc limit 100`, organisationID, engagementID, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []engagementAuditEvent{}
	for rows.Next() {
		var e engagementAuditEvent
		if err := rows.Scan(&e.ID, &e.CreatedAt.Time, &e.Action, &e.TargetType, &e.ActorName); err != nil {
			return nil, err
		}
		e.CreatedAtLabel = FormatDateTime(&e.CreatedAt.Time, timeZone)
		out = append(out, e)
	}
	return out, rows.Err()
}

// engagementAudit is the data for the engagement "Audit History" section.
// The engagement page itself ran requireOrganisationContext + getEngagement
// (visibility); we mirror that with AssertActorEngagementAccess.
func (h *handler) engagementAudit(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.OrganisationContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if actor.IsClient() {
		httpx.WriteError(w, r, apperr.EngagementAccess())
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		httpx.WriteError(w, r, apperr.EngagementAccess())
		return
	}
	var events []engagementAuditEvent
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var exists bool
		var a db.Args
		where := db.And("e.id = "+a.Add(engagementID), "e.organisation_id = "+a.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &a))
		if err := h.d.DB.Q(ctx).QueryRow(ctx, "select exists(select 1 from engagements e join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id where "+where+")", a.Values()...).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return apperr.EngagementAccess()
		}
		events, err = listEngagementAuditEvents(ctx, h.d.DB.Q(ctx), actor.OrganisationID, engagementID, actor.TimeZone)
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Events []engagementAuditEvent `json:"events"`
	}{events})
}

var _ = time.Now
