package importsexchange

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

type handlers struct {
	svc *service
	d   *app.Deps
}

// scannerImportEnvelopeBytes mirrors the constant in request-body.ts.
const scannerImportEnvelopeBytes = 2*scanner.MaxImportBytes + 65_536

// serverActionBodyLimit mirrors next.config.ts serverActions.bodySizeLimit (16mb).
const serverActionBodyLimit = 16 * 1024 * 1024

// ---- /api/v1/engagements/{id}/imports -------------------------------------

type scannerImportRequest struct {
	AttemptID string
	Adapter   string
	Filename  string
	Content   string
	Mode      string
	Combine   bool
}

// detached runs a mutating handler on a context that ignores client
// cancellation. Next route handlers and server actions keep running after
// the browser drops the request (for example when the user navigates right
// after "Import selected"), so their transactions commit; a cancelled
// r.Context() would make pgx roll them back.
func detached(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(context.WithoutCancel(r.Context())))
	}
}

// jsonField reads key from a parsed JSON object (undefined when absent).
func jsonField(obj *scanner.Obj, key string) any {
	if v := scanner.Get(obj, key); v != scanner.Undefined {
		return v
	}
	return jsUndefined{}
}

// parseScannerImportRequest mirrors jsonSchema.parse in the route
// (z.object: issues in schema key order).
func parseScannerImportRequest(get func(string) any) (scannerImportRequest, error) {
	var issues []zodIssue
	out := scannerImportRequest{Filename: "scanner-output.txt", Mode: "ingest"}
	// attemptId: z.string().uuid().optional()
	switch v := get("attemptId").(type) {
	case jsUndefined:
	case string:
		if isZodUUID(v) {
			out.AttemptID = v
		} else {
			issues = append(issues, zodInvalidUUID("attemptId"))
		}
	default:
		issues = append(issues, zodInvalidType("string", v, "attemptId"))
	}
	// adapter: z.enum(importAdapterNames)
	if adapter, ok := get("adapter").(string); ok && scanner.IsAdapter(adapter) {
		out.Adapter = adapter
	} else {
		issues = append(issues, zodInvalidValue(scanner.AdapterNames, "adapter"))
	}
	// filename: z.string().trim().min(1).max(240).default("scanner-output.txt")
	switch v := get("filename").(type) {
	case jsUndefined:
	case string:
		v = scanner.Trim(v)
		switch n := scanner.UTF16Len(v); {
		case n < 1:
			issues = append(issues, zodTooSmall(1, "filename"))
		case n > 240:
			issues = append(issues, zodTooBig(240, "filename"))
		default:
			out.Filename = v
		}
	default:
		issues = append(issues, zodInvalidType("string", v, "filename"))
	}
	// content: z.string().min(1).max(maxScannerImportBytes)
	if content, ok := get("content").(string); !ok {
		issues = append(issues, zodInvalidType("string", get("content"), "content"))
	} else {
		switch n := scanner.UTF16Len(content); {
		case n < 1:
			issues = append(issues, zodTooSmall(1, "content"))
		case n > scanner.MaxImportBytes:
			issues = append(issues, zodTooBig(scanner.MaxImportBytes, "content"))
		default:
			out.Content = content
		}
	}
	// mode: z.enum(["preview", "ingest"]).default("ingest")
	switch v := get("mode").(type) {
	case jsUndefined:
	case string:
		if v == "preview" || v == "ingest" {
			out.Mode = v
		} else {
			issues = append(issues, zodInvalidValue([]string{"preview", "ingest"}, "mode"))
		}
	default:
		issues = append(issues, zodInvalidValue([]string{"preview", "ingest"}, "mode"))
	}
	switch v := get("combine").(type) {
	case jsUndefined:
	case bool:
		out.Combine = v
	default:
		issues = append(issues, zodInvalidType("boolean", v, "combine"))
	}
	if len(issues) > 0 {
		return out, zodError(issues...)
	}
	return out, nil
}

func (h *handlers) readScannerImportRequest(r *http.Request) (scannerImportRequest, error) {
	if strings.Contains(r.Header.Get("Content-Type"), "multipart/form-data") {
		return h.scannerImportFromForm(r)
	}
	raw, err := decodeJSONBody(r, scannerImportEnvelopeBytes)
	if err != nil {
		return scannerImportRequest{}, err
	}
	obj, ok := raw.(*scanner.Obj)
	if !ok {
		return scannerImportRequest{}, zodError(zodInvalidType("object", raw))
	}
	return parseScannerImportRequest(func(key string) any { return jsonField(obj, key) })
}

// scannerImportFromForm mirrors fromFormData() in the route.
func (h *handlers) scannerImportFromForm(r *http.Request) (scannerImportRequest, error) {
	form, err := readFormData(r, scannerImportEnvelopeBytes, undiciForm)
	if err != nil {
		return scannerImportRequest{}, err
	}
	// z.instanceof(File).parse(form.get("file") ?? form.get("content"))
	candidate := form.get("file")
	if candidate == nil {
		candidate = form.get("content")
	}
	file, ok := candidate.(*jsFile)
	if !ok {
		return scannerImportRequest{}, zodError(zodNotFile(candidate))
	}
	fields := map[string]any{"content": file.text()}
	// attemptId: form.get("attemptId") ?? undefined
	if v := form.get("attemptId"); v != nil {
		fields["attemptId"] = v
	}
	fields["adapter"] = form.get("adapter")
	// filename: file.name || form.get("filename") || "scanner-output.txt"
	var filename any = file.name
	if file.name == "" {
		filename = form.get("filename")
		if !jsTruthy(filename) {
			filename = "scanner-output.txt"
		}
	}
	fields["filename"] = filename
	// mode: form.get("mode") || "ingest"
	mode := form.get("mode")
	if !jsTruthy(mode) {
		mode = "ingest"
	}
	fields["mode"] = mode
	// A form can only send text.
	switch v := form.get("combine"); v {
	case nil, "":
	case "true", "false":
		fields["combine"] = v == "true"
	default:
		fields["combine"] = v
	}
	return parseScannerImportRequest(func(key string) any {
		if v, ok := fields[key]; ok {
			return v
		}
		return jsUndefined{}
	})
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	httpx.NoStore(w)
	httpx.WriteError(w, r, err)
}

func (h *handlers) postEngagementImports(w http.ResponseWriter, r *http.Request) {
	requestID := httpx.RequestIDOrNil(r)
	if _, err := h.d.Auth.APIRead(w, r, "imports:write"); err != nil {
		writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := parseUUID(engagementID); err != nil {
		writeErr(w, r, err)
		return
	}
	principal, err := h.d.Auth.APIWrite(w, r, "imports:write", authz.FindingCreate, engagementID)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	if principal.UserID == "" {
		writeErr(w, r, apperr.Domain("API key does not have an attributable owner"))
		return
	}
	actor := authz.Actor{OrganisationID: principal.OrganisationID, UserID: principal.UserID, Role: principal.Role, ServiceAccountID: principal.ServiceAccountID}
	parsed, err := h.readScannerImportRequest(r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	content := []byte(parsed.Content)
	// Not wrapped in RunInOrganisation: the import services store the source
	// evidence and open their own tenant transactions around that write.
	if parsed.Mode == "preview" {
		preview, err := h.svc.PreviewScannerImport(r.Context(), actor, PreviewInput{
			EngagementID: engagementID, Adapter: parsed.Adapter, AttemptID: parsed.AttemptID,
			Filename: parsed.Filename, MediaType: mediaTypeForImport(parsed.Filename, content), Bytes: content,
		}, "preview")
		if err != nil {
			writeErr(w, r, err)
			return
		}
		httpx.NoStore(w)
		httpx.WriteJSON(w, http.StatusCreated, struct {
			Data struct {
				Run         Run    `json:"run"`
				Items       []Item `json:"items"`
				Publication string `json:"publication"`
			} `json:"data"`
			RequestID any `json:"requestId"`
		}{Data: struct {
			Run         Run    `json:"run"`
			Items       []Item `json:"items"`
			Publication string `json:"publication"`
		}{preview.Run, preview.Items, "draft"}, RequestID: requestID})
		return
	}
	ingested, err := h.svc.IngestScannerImport(r.Context(), actor, IngestInput{
		EngagementID: engagementID, Adapter: parsed.Adapter, AttemptID: parsed.AttemptID,
		Filename: parsed.Filename, Bytes: content, Combine: parsed.Combine,
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	type ingestData struct {
		Run         Run                   `json:"run"`
		Items       []Item                `json:"items"`
		Applied     []Applied             `json:"applied"`
		NoteID      string                `json:"noteId"`
		TimelineID  string                `json:"timelineId"`
		Publication string                `json:"publication"`
		Summary     scanner.IngestSummary `json:"summary"`
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusCreated, struct {
		Data      ingestData `json:"data"`
		RequestID any        `json:"requestId"`
	}{ingestData{ingested.Run, ingested.Items, ingested.Applied, ingested.NoteID, ingested.TimelineID, ingested.Publication, ingested.Summary}, requestID})
}

// ---- /api/v1/imports/{id} --------------------------------------------------

type previewBody struct {
	Run   Run    `json:"run"`
	Items []Item `json:"items"`
}

func (h *handlers) getImport(w http.ResponseWriter, r *http.Request) {
	principal, err := h.d.Auth.APIRead(w, r, "findings:read")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := parseUUID(id); err != nil {
		writeErr(w, r, err)
		return
	}
	var body previewBody
	err = h.d.Auth.RunInOrganisation(r.Context(), principal, func(ctx context.Context) error {
		run, items, err := h.svc.GetImportPreview(ctx, principal, id)
		body = previewBody{run, items}
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      previewBody `json:"data"`
		RequestID any         `json:"requestId"`
	}{body, httpx.RequestIDOrNil(r)})
}

// ---- /api/exports/organisation --------------------------------------------

func (h *handlers) exportOrganisation(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.OrganisationExport, "")
	if err != nil {
		writeErr(w, r, err)
		return
	}
	mode := "data"
	if r.URL.Query().Get("mode") == "migration" {
		mode = "migration"
	}
	var result Export
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var err error
		result, err = h.svc.ExportOrganisation(ctx, actor, mode)
		return err
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Disposition", `attachment; filename="dingodocs-`+mode+`-`+safeUploadFilename(actor.OrganisationID)+`.json"`)
	header.Set("Content-Length", strconv.Itoa(len(result.JSON)))
	header.Set("X-Content-Sha256", result.Checksum)
	header.Set("Cache-Control", "private, no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, result.JSON)
}

// ---- /api/app/importsexchange (pages and actions) --------------------------

// ImportsPageData is what (app)/imports/page.tsx rendered from.
type ImportsPageData struct {
	Engagements []PageEngagement  `json:"engagements"`
	Adapters    []string          `json:"adapters"`
	CanExport   bool              `json:"canExport"`
	RecentRuns  []RecentImportRun `json:"recentRuns"`
	TimeZone    string            `json:"timeZone"`
}

// PageEngagement is one engagement option.
type PageEngagement struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Reference string `json:"reference"`
}

// RecentImportRun summarises a staged or applied scanner import run.
type RecentImportRun struct {
	ID                  string          `json:"id"`
	EngagementID        string          `json:"engagementId"`
	EngagementName      string          `json:"engagementName"`
	EngagementReference string          `json:"engagementReference"`
	Adapter             string          `json:"adapter"`
	SourceFilename      string          `json:"sourceFilename"`
	Status              string          `json:"status"`
	Summary             json.RawMessage `json:"summary"`
	CreatedAt           db.Time         `json:"createdAt"`
	AppliedAt           *db.Time        `json:"appliedAt"`
	CanManage           bool            `json:"canManage"`
}

type importPreviewPageBody struct {
	Run        Run             `json:"run"`
	Items      []Item          `json:"items"`
	Engagement *PageEngagement `json:"engagement,omitempty"`
	CanManage  bool            `json:"canManage"`
	// Existing maps a new record to the finding it would join when combining.
	Existing map[string]OpenFinding `json:"existing,omitempty"`
	// Removable are the findings this applied import created that can still be
	// removed, for undoing an import of the wrong file.
	Removable []string `json:"removable,omitempty"`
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

func (h *handlers) importsPage(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	data := ImportsPageData{
		Engagements: []PageEngagement{},
		Adapters:    scanner.AdapterNames,
		CanExport:   authz.HasPermission(authz.Role(actor.Role), authz.OrganisationExport),
		RecentRuns:  []RecentImportRun{},
		TimeZone:    actor.TimeZone,
	}
	orgWideAuthor := authz.IsOrganisationWideRole(actor.Role) && authz.HasPermission(authz.Role(actor.Role), authz.FindingCreate)
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		engRoles := map[string]string{}
		if !orgWideAuthor {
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
		eparts := []string{
			"e.organisation_id = " + args.Add(actor.OrganisationID),
			"e.deleted_at is null",
			"e.archived_at is null",
			"e.status not in ('archived', 'cancelled')",
			authz.EngagementVisibility(actor, "e.id", &args),
		}
		if !orgWideAuthor {
			eparts = append(eparts, `exists (
  select 1 from engagement_members em
  where em.organisation_id = e.organisation_id
    and em.engagement_id = e.id
    and em.user_id = `+args.Add(actor.UserID)+`
    and em.deleted_at is null
    and em.role::text = any(`+args.Add(rolesWithPermission(authz.FindingCreate))+`::text[])
)`)
		}
		where := db.And(eparts...)
		rows, err := q.Query(ctx, `select e.id, e.name, e.reference from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id and c.deleted_at is null
where `+where+` order by e.name asc, e.id asc`, args.Values()...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e PageEngagement
			if err := rows.Scan(&e.ID, &e.Name, &e.Reference); err != nil {
				rows.Close()
				return err
			}
			data.Engagements = append(data.Engagements, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		var rargs db.Args
		rwhere := db.And("ir.organisation_id = "+rargs.Add(actor.OrganisationID),
			"e.deleted_at is null", "c.deleted_at is null",
			authz.EngagementVisibility(actor, "ir.engagement_id", &rargs))
		rrows, err := q.Query(ctx, `select ir.id, ir.engagement_id, e.name, e.reference, ir.adapter, ir.source_filename,
  ir.status, ir.summary, ir.created_at, ir.applied_at,
  (e.archived_at is null and e.status not in ('archived', 'cancelled'))
from import_runs ir
join engagements e on e.id = ir.engagement_id and e.organisation_id = ir.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+rwhere+` order by ir.created_at desc, ir.id desc limit 25`, rargs.Values()...)
		if err != nil {
			return err
		}
		defer rrows.Close()
		for rrows.Next() {
			var run RecentImportRun
			var summary []byte
			var writable bool
			if err := rrows.Scan(&run.ID, &run.EngagementID, &run.EngagementName, &run.EngagementReference,
				&run.Adapter, &run.SourceFilename, &run.Status, &summary, &run.CreatedAt, &run.AppliedAt, &writable); err != nil {
				return err
			}
			run.Summary = summary
			run.CanManage = writable && (orgWideAuthor || authz.HasPermission(authz.Role(engRoles[run.EngagementID]), authz.FindingCreate))
			data.RecentRuns = append(data.RecentRuns, run)
		}
		return rrows.Err()
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

func (h *handlers) importPreviewPage(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		writeErr(w, r, errExchangeScope())
		return
	}
	var body importPreviewPageBody
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		run, items, err := h.svc.GetImportPreview(ctx, actor, id)
		if err != nil {
			return err
		}
		body = importPreviewPageBody{Run: run, Items: items}
		if run.Status == "previewed" {
			open, err := h.svc.openFindings(ctx, actor.OrganisationID, run.EngagementID, false)
			if err != nil {
				return err
			}
			body.Existing = map[string]OpenFinding{}
			for _, item := range items {
				if f, ok := open[weaknessKey(item.Title, item.Severity)]; ok && item.Action == "create" {
					body.Existing[item.ID] = f
				}
			}
		}
		var eng PageEngagement
		var writable, canApprove bool
		if err := h.d.DB.Q(ctx).QueryRow(ctx, `select e.id, e.name, e.reference,
  (e.archived_at is null and e.status not in ('archived', 'cancelled'))
from engagements e
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null limit 1`, run.EngagementID, actor.OrganisationID).Scan(&eng.ID, &eng.Name, &eng.Reference, &writable); err == nil {
			body.Engagement = &eng
			if writable {
				roles, err := h.d.Checker.RolesForOperation(ctx, actor.UserID, actor.OrganisationID, run.EngagementID)
				if err != nil {
					return err
				}
				for _, role := range roles {
					body.CanManage = body.CanManage || authz.HasPermission(role, authz.FindingCreate)
					canApprove = canApprove || authz.HasPermission(role, authz.FindingApprove)
				}
			}
		}
		if run.Status == "applied" && body.CanManage {
			// What removal would accept, leaving out findings another import has
			// added to: removing those would lose that import's records too.
			rows, err := h.d.DB.Q(ctx).Query(ctx, `select f.id::text from findings f
where f.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and f.published_at is null
  and f.source_provenance->>'importRunId' = $3 and ($4 or f.status in ('draft', 'in_progress', 'changes_requested'))
  and not exists (select 1 from import_items i where i.organisation_id = f.organisation_id and i.finding_id = f.id and i.import_run_id <> $5)
  and not exists (select 1 from reports r join report_versions v on v.report_id = r.id and v.organisation_id = r.organisation_id
    where r.organisation_id = f.organisation_id and r.engagement_id = f.engagement_id
      and v.content->'findings' @> jsonb_build_array(jsonb_build_object('identifier', f.identifier)))
order by f.identifier`, actor.OrganisationID, run.EngagementID, run.ID, canApprove, run.ID)
			if err != nil {
				return err
			}
			if body.Removable, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, body)
}

type actionResult struct {
	OK       bool   `json:"ok"`
	Redirect string `json:"redirect,omitempty"`
	Data     any    `json:"data,omitempty"`
}

// previewScannerImportAction mirrors previewScannerImportAction (multipart:
// engagementId, adapter, attemptId, file) and redirects to the preview.
func (h *handlers) previewScannerImportAction(w http.ResponseWriter, r *http.Request) {
	const fallback = "Scanner import could not be previewed"
	httpx.NoStore(w)
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	form, err := readFormData(r, serverActionBodyLimit, busboyForm)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	engagementID, err := parseUUID(form.get("engagementId"))
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	file, ok := form.get("file").(*jsFile)
	if !ok {
		httpx.WriteActionError(w, r, zodError(zodNotFile(form.get("file"))), fallback)
		return
	}
	// Same cap as the API route: parsing cost grows with the source size.
	if len(file.data) > scanner.MaxImportBytes {
		httpx.WriteActionError(w, r, apperr.Domain("Scanner import must be 2 MB or smaller"), fallback)
		return
	}
	// id.optional().parse(formData.get("attemptId") ?? undefined)
	attemptID := ""
	if v := form.get("attemptId"); v != nil {
		if attemptID, err = parseUUID(v); err != nil {
			httpx.WriteActionError(w, r, err, fallback)
			return
		}
	}
	adapter, _ := form.get("adapter").(string)
	if !scanner.IsAdapter(adapter) {
		httpx.WriteActionError(w, r, zodError(zodInvalidValue(scanner.AdapterNames)), fallback)
		return
	}
	preview, err := h.svc.PreviewScannerImport(r.Context(), actor, PreviewInput{
		AttemptID: attemptID, EngagementID: engagementID, Adapter: adapter, Filename: file.name,
		// Browser MIME labels vary; derive the stored type from the source.
		MediaType: mediaTypeForImport(file.name, file.data), Bytes: file.data,
	}, "preview")
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Redirect: "/imports/" + preview.Run.ID})
}

// stringList accepts a JSON string or array of strings (formObject output).
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := jsonUnmarshal(b, &one); err == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := jsonUnmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

// applyScannerImportAction mirrors applyScannerImportAction(importRunId, formData).
func (h *handlers) applyScannerImportAction(w http.ResponseWriter, r *http.Request) {
	const fallback = "Scanner import could not be applied"
	httpx.NoStore(w)
	organisation, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	var body struct {
		ItemIDs stringList `json:"itemIds"`
		Combine bool       `json:"combine"`
	}
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	runID, err := parseUUID(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	var engagementID string
	err = h.d.Auth.RunInOrganisation(r.Context(), organisation, func(ctx context.Context) error {
		run, _, err := h.svc.GetImportPreview(ctx, organisation, runID)
		engagementID = run.EngagementID
		return err
	})
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	for _, id := range body.ItemIDs {
		if _, err := parseUUID(id); err != nil {
			httpx.WriteActionError(w, r, err, fallback)
			return
		}
	}
	if _, err := h.svc.applyScannerImport(r.Context(), actor, runID, body.ItemIDs, body.Combine); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true})
}

// discardScannerImportAction deletes an unapplied scanner import preview.
func (h *handlers) discardScannerImportAction(w http.ResponseWriter, r *http.Request) {
	const fallback = "Scanner import preview could not be discarded"
	httpx.NoStore(w)
	organisation, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	runID, err := parseUUID(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	var engagementID string
	err = h.d.Auth.RunInOrganisation(r.Context(), organisation, func(ctx context.Context) error {
		run, _, err := h.svc.GetImportPreview(ctx, organisation, runID)
		engagementID = run.EngagementID
		return err
	})
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	if err := h.svc.DiscardImportPreview(r.Context(), actor, runID); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Redirect: "/imports"})
}

// undoScannerImportAction removes the unpublished draft findings created
// exclusively by an applied import run and clears their import suppression so
// re-importing the same file brings those records back cleanly.
func (h *handlers) undoScannerImportAction(w http.ResponseWriter, r *http.Request) {
	const fallback = "Import could not be undone"
	httpx.NoStore(w)
	organisation, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	runID, err := parseUUID(chi.URLParam(r, "id"))
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	var engagementID string
	err = h.d.Auth.RunInOrganisation(r.Context(), organisation, func(ctx context.Context) error {
		run, _, err := h.svc.GetImportPreview(ctx, organisation, runID)
		engagementID = run.EngagementID
		return err
	})
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	actor, roles, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	canApprove := false
	for _, role := range roles {
		canApprove = canApprove || authz.HasPermission(role, authz.FindingApprove)
	}
	removed, err := h.svc.UndoAppliedImport(r.Context(), actor, runID, canApprove)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: map[string]int{"removed": removed}})
}

// OrganisationImportState mirrors OrganisationImportState.
type OrganisationImportState struct {
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// importOrganisationBundleAction mirrors importOrganisationBundleAction:
// auth/MFA redirects surface as HTTP errors while permission/validation
// failures return {error} state (200).
func (h *handlers) importOrganisationBundleAction(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.OrganisationExport, "")
	if err != nil {
		if e, ok := apperr.As(err); ok && (e.Status == http.StatusUnauthorized || e.Code == "mfa_required") {
			httpx.WriteError(w, r, err)
			return
		}
		authz.RecordInBandRefusal(h.d.Audit, r, actor, err)
		httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}})
		return
	}
	state := h.importOrganisationBundle(r, actor)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: state})
}

func (h *handlers) importOrganisationBundle(r *http.Request, actor authz.Actor) OrganisationImportState {
	form, err := readFormData(r, serverActionBodyLimit, busboyForm)
	if err != nil {
		// Next rejects an undecodable action body before the action runs.
		return OrganisationImportState{Error: "Organisation import failed"}
	}
	file, ok := form.get("file").(*jsFile)
	if !ok {
		return OrganisationImportState{Error: userFacingError(zodError(zodNotFile(form.get("file"))), "Organisation import failed")}
	}
	allowDifferent := false
	if v, ok := form.get("allowDifferentOrganisation").(string); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1", "on", "yes":
			allowDifferent = true
		}
	}
	counts, err := h.svc.ImportOrganisationBundleWithOptions(r.Context(), actor, file.text(), ImportOptions{
		AllowDifferentOrganisation: allowDifferent,
	})
	if err != nil {
		return OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}
	}
	return OrganisationImportState{Message: importMessage(counts)}
}

// userFacingError mirrors src/lib/errors.ts#userFacingError.
func userFacingError(err error, fallback string) string {
	if e, ok := apperr.As(err); ok {
		if e.Code == "validation_error" {
			switch details := e.Details.(type) {
			case []zodIssue:
				if len(details) > 0 {
					return details[0].msg
				}
			case []apperr.Issue:
				if len(details) > 0 {
					return details[0].Message
				}
			}
			return fallback
		}
		if httpx.IsDatabaseError(err) || e.Message == "" {
			return fallback
		}
		return e.Message
	}
	if err == nil || httpx.IsDatabaseError(err) {
		return fallback
	}
	var pe *scanner.Error
	if errors.As(err, &pe) && pe.Message != "" {
		return pe.Message
	}
	return fallback
}
