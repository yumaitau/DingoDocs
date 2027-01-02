package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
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
	ID                    string     `json:"id"`
	OrganisationID        *string    `json:"organisationId"`
	ActorID               *string    `json:"actorId"`
	ActorName             *string    `json:"actorName,omitempty"`
	ActorEmail            *string    `json:"actorEmail,omitempty"`
	ImpersonatedUserID    *string    `json:"impersonatedUserId,omitempty"`
	ImpersonatedUserName  *string    `json:"impersonatedUserName,omitempty"`
	ImpersonatedUserEmail *string    `json:"impersonatedUserEmail,omitempty"`
	APIKeyID              *string    `json:"apiKeyId,omitempty"`
	APIKeyKind            *string    `json:"apiKeyKind,omitempty"`
	APIKeyPrefix          *string    `json:"apiKeyPrefix,omitempty"`
	ServiceAccountID      *string    `json:"serviceAccountId,omitempty"`
	ServiceAccountName    *string    `json:"serviceAccountName,omitempty"`
	Action                string     `json:"action"`
	TargetType            string     `json:"targetType"`
	TargetID              *string    `json:"targetId"`
	IPAddress             *string    `json:"ipAddress"`
	UserAgent             *string    `json:"userAgent"`
	RequestID             *string    `json:"requestId"`
	Metadata              rawOrEmpty `json:"metadata"`
	PreviousValues        rawOrNull  `json:"previousValues"`
	NewValues             rawOrNull  `json:"newValues"`
	CreatedAt             db.Time    `json:"createdAt"`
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
		conditions = append(conditions, "(ae.action ilike "+p+
			" or ae.target_type ilike "+p+
			" or ae.target_id ilike "+p+
			" or coalesce(u.name, '') ilike "+p+
			" or coalesce(u.email, '') ilike "+p+
			" or coalesce(imp_u.name, '') ilike "+p+
			" or coalesce(imp_u.email, '') ilike "+p+
			" or coalesce(ae.metadata->>'serviceAccountId', '') ilike "+p+
			" or coalesce(ae.metadata->>'serviceAccountName', '') ilike "+p+
			" or coalesce(ae.metadata->>'apiKeyPrefix', '') ilike "+p+
			" or coalesce(ae.metadata->>'apiKeyId', '') ilike "+p+
			" or coalesce(ae.metadata->>'apiKeyKind', '') ilike "+p+")")
	}
	return ` from audit_events ae left join users u on u.id = ae.actor_id left join users imp_u on imp_u.id = case when (ae.metadata->>'impersonatedUserId') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then (ae.metadata->>'impersonatedUserId')::uuid end where ` + db.And(conditions...)
}

func queryAuditRowsWithTotal(ctx context.Context, q db.Querier, from string, a *db.Args, limit, offset int, timeZone string) ([]auditRow, int, error) {
	limitArg := a.Add(limit)
	offsetArg := a.Add(offset)
	rows, err := q.Query(ctx, `select ae.id, ae.organisation_id, ae.actor_id, u.name, u.email,
  nullif(ae.metadata->>'impersonatedUserId', ''), imp_u.name, imp_u.email,
  nullif(ae.metadata->>'apiKeyId', ''), nullif(ae.metadata->>'apiKeyKind', ''), nullif(ae.metadata->>'apiKeyPrefix', ''),
  case when ae.metadata->>'apiKeyKind' = 'service' then nullif(ae.metadata->>'serviceAccountId', '') end,
  case when ae.metadata->>'apiKeyKind' = 'service' then nullif(ae.metadata->>'serviceAccountName', '') end,
  ae.action, ae.target_type, ae.target_id, ae.ip_address,
  ae.user_agent, ae.request_id, ae.metadata, ae.previous_values, ae.new_values, ae.created_at,
  count(*) over()::int`+from+
		` order by ae.created_at desc, ae.id desc limit `+limitArg+` offset `+offsetArg, a.Values()...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []auditRow{}
	total := 0
	for rows.Next() {
		var r auditRow
		var meta, prev, next []byte
		var rowTotal int
		if err := rows.Scan(&r.ID, &r.OrganisationID, &r.ActorID, &r.ActorName, &r.ActorEmail,
			&r.ImpersonatedUserID, &r.ImpersonatedUserName, &r.ImpersonatedUserEmail,
			&r.APIKeyID, &r.APIKeyKind, &r.APIKeyPrefix, &r.ServiceAccountID, &r.ServiceAccountName,
			&r.Action, &r.TargetType, &r.TargetID,
			&r.IPAddress, &r.UserAgent, &r.RequestID, &meta, &prev, &next, &r.CreatedAt.Time, &rowTotal); err != nil {
			return nil, 0, err
		}
		r.Metadata, r.PreviousValues, r.NewValues = meta, prev, next
		r.CreatedAtLabel = FormatDateTime(&r.CreatedAt.Time, timeZone)
		total = rowTotal
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// loadAuditEvents loads up to auditExportLimit rows plus the total matching
// count from a single SQL snapshot so CSV exports cannot report inconsistent
// row vs total counts under concurrent audit writes.
func loadAuditEvents(ctx context.Context, q db.Querier, organisationID string, f AuditListFilters, timeZone string) ([]auditRow, int, error) {
	var a db.Args
	from := buildAuditQuery(organisationID, f, &a)
	return queryAuditRowsWithTotal(ctx, q, from, &a, auditExportLimit, 0, timeZone)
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
	rows, _, err := queryAuditRowsWithTotal(ctx, q, from, &a, auditPageSize, offset, timeZone)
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

func compactAuditJSON(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return string(trimmed)
	}
	return buf.String()
}

const auditCSVHeader = "action,targetType,targetId,actorId,createdAt,requestId,actorName,actorEmail,ipAddress,apiKeyId,apiKeyKind,serviceAccountName,details"

// auditEventsToCSV builds the RFC 4180 CSV with CRLF line endings. When total
// exceeds the export limit, it appends a clear audit.export.truncated marker
// row at the end so downstream consumers never mistake a partial file for the
// full audit trail.
func auditEventsToCSV(rows []auditRow, timeZone string, total int, requestID string) string {
	lines := []string{auditCSVHeader}
	for _, r := range rows {
		cells := []string{
			r.Action,
			r.TargetType,
			deref(r.TargetID),
			deref(r.ActorID),
			FormatDateTime(&r.CreatedAt.Time, timeZone),
			deref(r.RequestID),
			deref(r.ActorName),
			deref(r.ActorEmail),
			deref(r.IPAddress),
			deref(r.APIKeyID),
			deref(r.APIKeyKind),
			deref(r.ServiceAccountName),
			compactAuditJSON(r.Metadata),
		}
		for i, c := range cells {
			cells[i] = CSVCell(c)
		}
		lines = append(lines, strings.Join(cells, ","))
	}
	if total > len(rows) {
		notice := fmt.Sprintf("Export truncated: exported %d of %d matching events (limit %d). Narrow filters to export all events.", len(rows), total, auditExportLimit)
		cells := []string{
			"audit.export.truncated",
			"audit_export",
			"",
			"",
			"",
			requestID,
			"",
			"",
			"",
			"",
			"",
			"",
			notice,
		}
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
	var (
		rows  []auditRow
		total int
	)
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		// audit_events has no RLS; the organisation predicate scopes it.
		var loadErr error
		rows, total, loadErr = loadAuditEvents(ctx, h.d.DB.Q(ctx), actor.OrganisationID, filters, actor.TimeZone)
		if loadErr != nil {
			return loadErr
		}
		truncated := total > len(rows)
		meta := map[string]any{
			"format":      "csv",
			"rowCount":    len(rows),
			"totalCount":  total,
			"exportLimit": auditExportLimit,
			"truncated":   truncated,
		}
		if filters.Q != "" {
			meta["q"] = filters.Q
		}
		if filters.Action != "" {
			meta["action"] = filters.Action
		}
		if filters.TargetType != "" {
			meta["targetType"] = filters.TargetType
		}
		return h.auditLogger().Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: actor.OrganisationID,
			ActorID:        actor.UserID,
			Action:         "audit.exported",
			TargetType:     "organisation",
			TargetID:       actor.OrganisationID,
			Metadata:       meta,
		})
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	truncated := total > len(rows)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-events.csv"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Audit-Export-Truncated", strconv.FormatBool(truncated))
	w.Header().Set("X-Audit-Export-Limit", strconv.Itoa(auditExportLimit))
	w.Header().Set("X-Audit-Export-Row-Count", strconv.Itoa(len(rows)))
	w.Header().Set("X-Audit-Export-Total-Count", strconv.Itoa(total))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(auditEventsToCSV(rows, actor.TimeZone, total, httpx.RequestID(r))))
}

type auditPageData struct {
	Filters     AuditListFilters  `json:"filters"`
	CSVHref     string            `json:"csvHref"`
	ExportLimit int               `json:"exportLimit"`
	SIEM        *audit.SIEMStatus `json:"siem,omitempty"`
	Rows        []auditRow        `json:"rows"`
	Pagination  auditPageMeta     `json:"pagination"`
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
	data := auditPageData{Filters: filters, CSVHref: AuditCSVHref(filters), ExportLimit: auditExportLimit}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var loadErr error
		data.Rows, data.Pagination, loadErr = loadAuditEventsPage(ctx, h.d.DB.Q(ctx), actor.OrganisationID, filters, reqPage, actor.TimeZone)
		return loadErr
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if siemStatus, siemErr := h.auditLogger().SIEMStatusForOrganisation(r.Context(), actor.OrganisationID); siemErr == nil {
		data.SIEM = &siemStatus
	}
	privateNoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

type engagementAuditEvent struct {
	audit.EngagementEvent
	CreatedAtLabel string `json:"createdAtLabel"`
}

func listEngagementAuditEvents(ctx context.Context, q db.Querier, organisationID, engagementID, timeZone string) ([]engagementAuditEvent, error) {
	events, err := audit.EngagementEvents(ctx, q, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]engagementAuditEvent, 0, len(events))
	for _, e := range events {
		out = append(out, engagementAuditEvent{EngagementEvent: e, CreatedAtLabel: FormatDateTime(&e.CreatedAt.Time, timeZone)})
	}
	return out, nil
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
