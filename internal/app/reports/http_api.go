package reports

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/text/unicode/norm"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
	"dingodocs/internal/storage"
)

// /api/v1/reports/** — ports of src/app/api/v1/reports/**/route.ts.

type handlers struct {
	d   *app.Deps
	svc *Service
}

func actorOf(a authz.Actor) Actor { return Actor{OrganisationID: a.OrganisationID, UserID: a.UserID} }

// zodUUID mirrors a bare z.string().uuid().parse(value) (route params and
// action ids): the issue path is empty. field is documentation only.
func zodUUID(_ string, value string) error {
	if !zodUUIDPattern.MatchString(value) {
		return apperr.Validation(apperr.Issue{Code: "invalid_format", Path: []any{}, Message: "Invalid UUID"})
	}
	return nil
}

type listResponse struct {
	Data       []*ReportRow `json:"data"`
	Pagination struct {
		Page     int `json:"page"`
		PageSize int `json:"pageSize"`
		Total    int `json:"total"`
	} `json:"pagination"`
	RequestID any `json:"requestId"`
}

// lastQuery mirrors Object.fromEntries(searchParams): the last value of a
// repeated key wins.
func lastQuery(r *http.Request, name string) (string, bool) {
	values, ok := r.URL.Query()[name]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[len(values)-1], true
}

// listQuery mirrors querySchema.parse (all issues, in schema key order).
func listQuery(r *http.Request) (page, size int, engagementID, status string, err error) {
	page, size = 1, 25
	var issues []apperr.Issue
	if raw, ok := lastQuery(r, "page"); ok {
		var bad []apperr.Issue
		if page, bad = zodCoerceInt("page", raw, 1, 0); bad != nil {
			issues = append(issues, bad...)
		}
	}
	if raw, ok := lastQuery(r, "pageSize"); ok {
		var bad []apperr.Issue
		if size, bad = zodCoerceInt("pageSize", raw, 1, 100); bad != nil {
			issues = append(issues, bad...)
		}
	}
	if raw, ok := lastQuery(r, "engagementId"); ok {
		engagementID = raw
		if !zodUUIDPattern.MatchString(raw) {
			issues = append(issues, apperr.Issue{Code: "invalid_format", Path: []any{"engagementId"}, Message: "Invalid UUID"})
		}
	}
	if raw, ok := lastQuery(r, "status"); ok {
		status = raw
		if !IsStatus(raw) {
			issues = append(issues, apperr.Issue{Code: "invalid_value", Path: []any{"status"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Statuses), "|")})
		}
	}
	if len(issues) > 0 {
		return 0, 0, "", "", apperr.Validation(issues...)
	}
	return page, size, engagementID, status, nil
}

func writeV1Error(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

// GET /api/v1/reports
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.APIRead(w, r, "reports:read")
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	page, size, engagementID, status, err := listQuery(r)
	if err == nil {
		err = h.listFor(w, r, actor, page, size, engagementID, status)
	}
	if err != nil {
		writeV1Error(w, r, err)
	}
}

func (h *handlers) listFor(w http.ResponseWriter, r *http.Request, actor authz.Actor, page, size int, engagementID, status string) error {
	var args db.Args
	where := db.And(
		"r.organisation_id = "+args.Add(actor.OrganisationID),
		"e.deleted_at is null",
		"c.deleted_at is null",
		cond(engagementID != "", func() string { return "r.engagement_id = " + args.Add(engagementID) }),
		cond(status != "", func() string { return "r.status::text = " + args.Add(status) }),
		authz.EngagementVisibility(actor, "r.engagement_id", &args),
	)
	out := listResponse{Data: []*ReportRow{}, RequestID: httpx.RequestIDOrNil(r)}
	out.Pagination.Page, out.Pagination.PageSize = page, size
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		values := args.Values()
		var offset int64
		if page > 1 && size > 0 {
			if int64(page-1) > math.MaxInt64/int64(size) {
				offset = math.MaxInt64
			} else {
				offset = int64(page-1) * int64(size)
			}
		}
		rows, err := q.Query(ctx, `select `+reportColsR+` from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` order by r.updated_at desc, r.id desc limit `+strconv.Itoa(size)+` offset `+strconv.FormatInt(offset, 10), values...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rr, err := scanReport(rows)
			if err != nil {
				return err
			}
			out.Data = append(out.Data, rr)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return q.QueryRow(ctx, `select count(*)::int from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where, values...).Scan(&out.Pagination.Total)
	})
	if err != nil {
		return err
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, out)
	return nil
}

func cond(ok bool, f func() string) string {
	if !ok {
		return ""
	}
	return f()
}

// POST /api/v1/reports
func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	if err := h.createFor(w, r); err != nil {
		writeV1Error(w, r, err)
	}
}

func (h *handlers) createFor(w http.ResponseWriter, r *http.Request) error {
	if _, err := h.d.Auth.APIRead(w, r, "findings:write"); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &raw); err != nil {
		return err
	}
	if raw == nil {
		// zod: z.object() on a non-object (null).
		return apperr.Validation(apperr.Issue{Code: "invalid_type", Path: []any{}, Message: "Invalid input: expected object, received null"})
	}
	// createSchema key order: engagementId, title, templateId, kind.
	var issues []apperr.Issue
	engagementID, bad := zodUUIDField(raw, "engagementId")
	issues = append(issues, bad...)
	title, _, bad := zodString(raw, "title", 2, 240, false)
	issues = append(issues, bad...)
	templateID, bad := zodUUIDField(raw, "templateId")
	issues = append(issues, bad...)
	kind, hasKind, bad := zodString(raw, "kind", 1, 80, true)
	issues = append(issues, bad...)
	if hasKind && len(bad) == 0 && !contains(Kinds, kind) {
		issues = append(issues, apperr.Issue{Code: "invalid_value", Path: []any{"kind"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Kinds), "|")})
	}
	if len(issues) > 0 {
		return apperr.Validation(issues...)
	}
	principal, err := h.d.Auth.APIWrite(w, r, "findings:write", authz.FindingCreate, engagementID)
	if err != nil {
		return err
	}
	if principal.UserID == "" {
		return apperr.Domain("API key does not have an attributable owner")
	}
	var created *Created
	err = h.d.Auth.RunInOrganisation(r.Context(), principal, func(ctx context.Context) error {
		if err := h.d.Checker.AssertActorEngagementAccess(ctx, principal, engagementID); err != nil {
			return err
		}
		created, err = h.svc.CreateReport(ctx, audit.MetaFrom(r), actorOf(principal), engagementID, templateID, title, kind)
		return err
	})
	if err != nil {
		return err
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusCreated, struct {
		Data      *Created `json:"data"`
		RequestID any      `json:"requestId"`
	}{created, httpx.RequestIDOrNil(r)})
	return nil
}

// visibleReportEngagement mirrors the `existing` lookup used by the transition
// and export routes ("" when invisible/absent).
func (h *handlers) visibleReportEngagement(r *http.Request, actor authz.Actor, id string) (string, error) {
	var engagementID string
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var args db.Args
		where := db.And("r.id = "+args.Add(id), "r.organisation_id = "+args.Add(actor.OrganisationID), "e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "r.engagement_id", &args))
		err := h.d.DB.Q(ctx).QueryRow(ctx, `select r.engagement_id::text from reports r
join engagements e on e.id = r.engagement_id and e.organisation_id = r.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+where+` limit 1`, args.Values()...).Scan(&engagementID)
		if db.IsNoRows(err) {
			return nil
		}
		return err
	})
	return engagementID, err
}

// POST /api/v1/reports/{id}/transition
func (h *handlers) transition(w http.ResponseWriter, r *http.Request) {
	if err := h.transitionFor(w, r); err != nil {
		writeV1Error(w, r, err)
	}
}

func (h *handlers) transitionFor(w http.ResponseWriter, r *http.Request) error {
	principal, err := h.d.Auth.APIRead(w, r, "findings:write")
	if err != nil {
		return err
	}
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		return err
	}
	engagementID, err := h.visibleReportEngagement(r, principal, id)
	if err != nil {
		return err
	}
	if engagementID == "" {
		return apperr.NotFound("Report was not found")
	}
	var body struct {
		Status  *string `json:"status"`
		Comment *string `json:"comment"`
	}
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return err
	}
	if zodLen(jsTrim(deref(body.Comment))) > maxTransitionComment {
		return errTransitionComment()
	}
	if body.Status == nil || !IsStatus(*body.Status) {
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"status"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Statuses), "|")})
	}
	writer, err := h.d.Auth.APIWrite(w, r, "findings:write", TransitionPermission(*body.Status), engagementID)
	if err != nil {
		return err
	}
	if writer.UserID == "" {
		return apperr.Domain("API key does not have an attributable owner")
	}
	var updated *ReportRow
	var emit func(context.Context)
	err = h.d.Auth.RunInOrganisation(r.Context(), writer, func(ctx context.Context) error {
		updated, emit, err = h.svc.Transition(ctx, audit.MetaFrom(r), actorOf(writer), id, *body.Status, body.Comment)
		return err
	})
	if err != nil {
		return err
	}
	emit(r.Context())
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      *ReportRow `json:"data"`
		RequestID any        `json:"requestId"`
	}{updated, httpx.RequestIDOrNil(r)})
	return nil
}

type exportData struct {
	ReportID     string  `json:"reportId"`
	VersionID    string  `json:"versionId"`
	Version      int     `json:"version"`
	Format       string  `json:"format"`
	RenderStatus string  `json:"renderStatus"`
	MediaType    *string `json:"mediaType"`
	DownloadPath string  `json:"downloadPath"`
}

// POST /api/v1/reports/{id}/export
func (h *handlers) export(w http.ResponseWriter, r *http.Request) {
	if err := h.exportFor(w, r); err != nil {
		writeV1Error(w, r, err)
	}
}

func (h *handlers) exportFor(w http.ResponseWriter, r *http.Request) error {
	principal, err := h.d.Auth.APIRead(w, r, "findings:write")
	if err != nil {
		return err
	}
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		return err
	}
	engagementID, err := h.visibleReportEngagement(r, principal, id)
	if err != nil {
		return err
	}
	if engagementID == "" {
		return apperr.NotFound("Report was not found")
	}
	writer, err := h.d.Auth.APIWrite(w, r, "findings:write", authz.DataExport, engagementID)
	if err != nil {
		return err
	}
	if writer.UserID == "" {
		return apperr.Domain("API key does not have an attributable owner")
	}
	var body struct {
		Format *string `json:"format"`
	}
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		return err
	}
	if body.Format == nil || !IsFormat(*body.Format) {
		return apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{"format"}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Formats), "|")})
	}
	format := *body.Format
	actor := actorOf(writer)
	out := exportData{ReportID: id, Format: format, DownloadPath: "/api/v1/reports/" + id + "/exports/" + format}
	queued := false
	var versionID string
	err = h.d.Auth.RunInOrganisation(r.Context(), writer, func(ctx context.Context) error {
		ws, err := h.svc.GetWorkspace(ctx, writer.OrganisationID, id)
		if err != nil {
			return err
		}
		if ws.Current.ExportKeys[format] == "" {
			v, err := h.svc.QueueGeneration(ctx, audit.MetaFrom(r), actor, id, []string{format})
			if err != nil {
				return err
			}
			queued, versionID = true, v.ID
			out.VersionID, out.Version, out.RenderStatus = v.ID, v.Version, "queued"
			return nil
		}
		res, err := h.svc.GetExport(ctx, audit.MetaFrom(r), actor, ws.Current.ID, format)
		if err != nil {
			return err
		}
		out.VersionID, out.Version, out.RenderStatus, out.MediaType = res.Version.ID, res.Version.Version, res.Version.RenderStatus, &res.MediaType
		return nil
	})
	if err != nil {
		if IsScopeError(err) {
			e, _ := apperr.As(err)
			return apperr.NotFound(e.Message)
		}
		return err
	}
	if queued {
		h.afterQueue(versionID)
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      exportData `json:"data"`
		RequestID any        `json:"requestId"`
	}{out, httpx.RequestIDOrNil(r)})
	return nil
}

// afterQueue runs the inline fallback worker when no Jobs port exists.
func (h *handlers) afterQueue(versionID string) {
	if h.d.Services.Jobs() == nil {
		h.svc.runQueuedJobInline(versionID)
	}
}

// sessionWorkspace mirrors the preview/download preamble:
// requireInternalOrganisationContext → workspace (tenant scope) →
// assertEngagementAccess → requirePermission("data:export").
func (h *handlers) sessionWorkspace(w http.ResponseWriter, r *http.Request, id string) (authz.Actor, *Workspace, error) {
	org, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		return authz.Actor{}, nil, err
	}
	var ws *Workspace
	err = h.d.Auth.RunInOrganisation(r.Context(), org, func(ctx context.Context) error {
		ws, err = h.svc.GetWorkspace(ctx, org.OrganisationID, id)
		if err != nil {
			return err
		}
		if _, err = h.d.Checker.AssertEngagementAccess(ctx, org.UserID, org.OrganisationID, ws.Report.EngagementID); err != nil {
			return err
		}
		_, err = h.d.Checker.RequireActorPermission(ctx, org.UserID, org.OrganisationID, authz.DataExport, ws.Report.EngagementID)
		return err
	})
	if err != nil {
		return authz.Actor{}, nil, err
	}
	return org, ws, nil
}

func writeBareError(w http.ResponseWriter, status int, message string) {
	httpx.NoStore(w)
	httpx.WriteJSON(w, status, struct {
		Error string `json:"error"`
	}{message})
}

func isSafeRedirectURL(raw string) bool {
	if raw == "" {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")
}

// GET /api/v1/reports/{id}/preview
func (h *handlers) preview(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		writeV1Error(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if err := zodUUID("id", id); err != nil {
		writeV1Error(w, r, err)
		return
	}
	actor, ws, err := h.sessionWorkspace(w, r, id)
	if err != nil {
		if IsScopeError(err) {
			writeBareError(w, http.StatusNotFound, "Report was not found")
			return
		}
		writeV1Error(w, r, err)
		return
	}
	model, err := parseModel(ws.Current.Content)
	if err != nil {
		writeV1Error(w, r, err)
		return
	}
	if err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		return h.d.Audit.Record(ctx, audit.MetaFrom(r), audit.Event{
			OrganisationID: actor.OrganisationID,
			ActorID:        actor.UserID,
			Action:         "report.previewed",
			TargetType:     "report",
			TargetID:       ws.Report.ID,
			Metadata: map[string]any{
				"reportVersionId": ws.Current.ID,
				"version":         ws.Current.Version,
				"engagementId":    ws.Report.EngagementID,
			},
		})
	}); err != nil {
		writeV1Error(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	// The route.ts CSP lost to next.config.ts headers(); the effective
	// policy (with frame-ancestors 'none') is set by httpx.SecurityHeaders.
	w.Header().Set("Content-Security-Policy", httpx.CSPReportPreview)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, RenderHTML(model))
}

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeName(v string) string {
	out := sliceUTF16(unsafeName.ReplaceAllString(norm.NFKC.String(v), "-"), 100)
	if out == "" {
		return "report"
	}
	return out
}

// POST /api/v1/reports/{id}/exports/{format}
func (h *handlers) download(w http.ResponseWriter, r *http.Request) {
	id, format := chi.URLParam(r, "id"), chi.URLParam(r, "format")
	fail := func(err error) {
		if IsScopeError(err) {
			writeBareError(w, http.StatusNotFound, "Report export was not found")
			return
		}
		writeV1Error(w, r, err)
	}
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		fail(err)
		return
	}
	if err := zodUUID("id", id); err != nil {
		fail(err)
		return
	}
	if !IsFormat(format) {
		fail(apperr.Validation(apperr.Issue{Code: "invalid_value", Path: []any{}, Message: "Invalid option: expected one of " + strings.Join(quoteAll(Formats), "|")}))
		return
	}
	permission, ws, err := h.sessionWorkspace(w, r, id)
	if err != nil {
		fail(err)
		return
	}
	var res *ExportResult
	err = h.d.Auth.RunInOrganisation(r.Context(), permission, func(ctx context.Context) error {
		res, err = h.svc.GetExport(ctx, audit.MetaFrom(r), actorOf(permission), ws.Current.ID, format)
		return err
	})
	if err != nil {
		fail(err)
		return
	}
	model, err := parseModel(ws.Current.Content)
	if err != nil {
		fail(err)
		return
	}
	examName := ""
	if model.Exam != nil && format == "pdf" && !strings.Contains(model.Exam.OSID, "[REDACTED]") {
		stem, err := OSAIFileStem(model.Exam.OSID)
		if err != nil {
			writeBareError(w, 422, "Enter a valid OSID in the report draft before downloading the exam PDF")
			return
		}
		examName = stem + ".pdf"
	}
	provider := h.svc.Storage()
	if provider == nil {
		fail(errors.New("storage provider is not configured"))
		return
	}
	ext := format
	if ext == "markdown" {
		ext = "md"
	}
	filename := examName
	if filename == "" {
		titleForFile := ws.Report.Title
		if len(ws.Current.RedactionTerms) > 0 && model.Title != "" {
			titleForFile = model.Title
		}
		filename = safeName(titleForFile) + "-v" + strconv.Itoa(ws.Current.Version) + "." + ext
	}
	if presigner, ok := provider.(storage.Presigner); ok && examName == "" {
		if downloadURL, err := presigner.CreateDownloadURL(r.Context(), res.Key, 120*time.Second, storage.DownloadURLOptions{Filename: filename, ContentType: res.MediaType}); err == nil && downloadURL != "" {
			if !isSafeRedirectURL(downloadURL) {
				fail(errors.New("storage provider returned an invalid download URL"))
				return
			}
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.Redirect(w, r, downloadURL, http.StatusSeeOther)
			return
		} else if err != nil {
			fail(err)
			return
		}
	}
	body, err := provider.Get(r.Context(), res.Key)
	if err != nil {
		fail(err)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Type", res.MediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if size, ok := readCloserSize(body); ok && size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if sum := res.Version.ExportChecksums[format]; sum != "" {
		w.Header().Set("X-Content-Sha256", sum)
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body)
}

func readCloserSize(r io.ReadCloser) (int64, bool) {
	if s, ok := r.(interface{ Size() int64 }); ok {
		return s.Size(), true
	}
	if st, ok := r.(interface{ Stat() (fs.FileInfo, error) }); ok {
		if info, err := st.Stat(); err == nil {
			return info.Size(), true
		}
	}
	return 0, false
}
