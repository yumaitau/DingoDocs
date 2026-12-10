package importsexchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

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
}

func issue(code, message string, path ...any) apperr.Issue {
	if path == nil {
		path = []any{}
	}
	return apperr.Issue{Code: code, Path: path, Message: message}
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "undefined"
}

// parseScannerImportRequest mirrors jsonSchema.parse in the route.
func parseScannerImportRequest(raw map[string]any, present map[string]bool) (scannerImportRequest, error) {
	var issues []apperr.Issue
	out := scannerImportRequest{Filename: "scanner-output.txt", Mode: "ingest"}
	if v, ok := raw["attemptId"]; ok && present["attemptId"] {
		s, isString := v.(string)
		switch {
		case !isString:
			issues = append(issues, issue("invalid_type", "Invalid input: expected string, received "+typeName(v), "attemptId"))
		case !isZodUUID(s):
			issues = append(issues, uuidIssue("attemptId"))
		default:
			out.AttemptID = s
		}
	}
	adapter, isString := raw["adapter"].(string)
	if !isString || !scanner.IsAdapter(adapter) {
		issues = append(issues, issue("invalid_value", `Invalid option: expected one of "`+strings.Join(scanner.AdapterNames, `"|"`)+`"`, "adapter"))
	} else {
		out.Adapter = adapter
	}
	if v, ok := raw["filename"]; ok && present["filename"] {
		s, isString := v.(string)
		if !isString {
			issues = append(issues, issue("invalid_type", "Invalid input: expected string, received "+typeName(v), "filename"))
		} else {
			s = scanner.Trim(s)
			switch n := scanner.UTF16Len(s); {
			case n < 1:
				issues = append(issues, issue("too_small", "Too small: expected string to have >=1 characters", "filename"))
			case n > 240:
				issues = append(issues, issue("too_big", "Too big: expected string to have <=240 characters", "filename"))
			default:
				out.Filename = s
			}
		}
	}
	content, isString := raw["content"].(string)
	switch n := scanner.UTF16Len(content); {
	case !isString:
		issues = append(issues, issue("invalid_type", "Invalid input: expected string, received "+typeName(raw["content"]), "content"))
	case n < 1:
		issues = append(issues, issue("too_small", "Too small: expected string to have >=1 characters", "content"))
	case n > scanner.MaxImportBytes:
		issues = append(issues, issue("too_big", "Too big: expected string to have <=2000000 characters", "content"))
	default:
		out.Content = content
	}
	if v, ok := raw["mode"]; ok && present["mode"] {
		s, _ := v.(string)
		if s != "preview" && s != "ingest" {
			issues = append(issues, issue("invalid_value", `Invalid option: expected one of "preview"|"ingest"`, "mode"))
		} else {
			out.Mode = s
		}
	}
	if len(issues) > 0 {
		return out, apperr.Validation(issues...)
	}
	return out, nil
}

func (h *handlers) readScannerImportRequest(r *http.Request) (scannerImportRequest, error) {
	if strings.Contains(r.Header.Get("Content-Type"), "multipart/form-data") {
		return h.scannerImportFromForm(r)
	}
	var raw any
	if err := httpx.DecodeJSON(r, scannerImportEnvelopeBytes, &raw); err != nil {
		return scannerImportRequest{}, err
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return scannerImportRequest{}, apperr.Validation(issue("invalid_type", "Invalid input: expected object, received "+typeName(raw)))
	}
	present := map[string]bool{}
	for k, v := range obj {
		// zod .optional()/.default() treat an explicit undefined as absent;
		// JSON has no undefined, so every present key counts.
		_ = v
		present[k] = true
	}
	return parseScannerImportRequest(obj, present)
}

// scannerImportFromForm mirrors fromFormData() in the route.
func (h *handlers) scannerImportFromForm(r *http.Request) (scannerImportRequest, error) {
	form, err := readMultipart(r, scannerImportEnvelopeBytes)
	if err != nil {
		return scannerImportRequest{}, err
	}
	file := formFile(form, "file")
	if file == nil {
		if _, text := form.Value["file"]; !text {
			file = formFile(form, "content")
		}
	}
	if file == nil {
		return scannerImportRequest{}, apperr.Validation(issue("custom", "Input not instance of File"))
	}
	content, err := readFileText(file)
	if err != nil {
		return scannerImportRequest{}, err
	}
	raw := map[string]any{"content": content}
	present := map[string]bool{"content": true}
	if v := formValue(form, "attemptId"); v != nil {
		raw["attemptId"], present["attemptId"] = *v, true
	}
	if v := formValue(form, "adapter"); v != nil {
		raw["adapter"] = *v
	} else {
		raw["adapter"] = nil
	}
	filename := file.Filename
	if filename == "" {
		if v := formValue(form, "filename"); v != nil && *v != "" {
			filename = *v
		}
	}
	if filename == "" {
		filename = "scanner-output.txt"
	}
	raw["filename"], present["filename"] = filename, true
	if v := formValue(form, "mode"); v != nil && *v != "" {
		raw["mode"], present["mode"] = *v, true
	}
	return parseScannerImportRequest(raw, present)
}

func readMultipart(r *http.Request, limit int64) (*multipart.Form, error) {
	body, err := httpx.ReadBody(r, limit)
	if err != nil {
		return nil, err
	}
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return nil, apperr.Validation(issue("custom", "Request body is not valid multipart form data"))
	}
	form, err := multipart.NewReader(bytes.NewReader(body), params["boundary"]).ReadForm(limit + 1)
	if err != nil {
		return nil, apperr.Validation(issue("custom", "Request body is not valid multipart form data"))
	}
	return form, nil
}

func formFile(form *multipart.Form, name string) *multipart.FileHeader {
	if files := form.File[name]; len(files) > 0 {
		return files[0]
	}
	return nil
}

func formValue(form *multipart.Form, name string) *string {
	if values := form.Value[name]; len(values) > 0 {
		return &values[0]
	}
	return nil
}

func readFileBytes(file *multipart.FileHeader) ([]byte, error) {
	f, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// readFileText is File.text(): UTF-8 with replacement characters.
func readFileText(file *multipart.FileHeader) (string, error) {
	b, err := readFileBytes(file)
	if err != nil {
		return "", err
	}
	return lossyUTF8(b), nil
}

func (h *handlers) postEngagementImports(w http.ResponseWriter, r *http.Request) {
	requestID := httpx.RequestIDOrNil(r)
	engagementID := chi.URLParam(r, "id")
	if !isZodUUID(engagementID) {
		httpx.WriteError(w, r, apperr.Validation(uuidIssue()))
		return
	}
	principal, err := h.d.Auth.APIWrite(w, r, "imports:write", authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if principal.UserID == "" {
		httpx.WriteError(w, r, apperr.Domain("API key does not have an attributable owner"))
		return
	}
	actor := authz.Actor{OrganisationID: principal.OrganisationID, UserID: principal.UserID, Role: principal.Role, ServiceAccountID: principal.ServiceAccountID}
	parsed, err := h.readScannerImportRequest(r)
	if err != nil {
		httpx.WriteError(w, r, err)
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
			httpx.WriteError(w, r, err)
			return
		}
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
		Filename: parsed.Filename, Bytes: content,
	})
	if err != nil {
		httpx.WriteError(w, r, err)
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
	id := chi.URLParam(r, "id")
	if !isZodUUID(id) {
		httpx.WriteError(w, r, apperr.Validation(uuidIssue()))
		return
	}
	principal, err := h.d.Auth.APIRead(w, r, "findings:read")
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	var body previewBody
	err = h.d.Auth.RunInOrganisation(r.Context(), principal, func(ctx context.Context) error {
		run, items, err := h.svc.GetImportPreview(ctx, principal, id)
		body = previewBody{run, items}
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Data      previewBody `json:"data"`
		RequestID any         `json:"requestId"`
	}{body, httpx.RequestIDOrNil(r)})
}

// ---- /api/exports/organisation --------------------------------------------

func (h *handlers) exportOrganisation(w http.ResponseWriter, r *http.Request) {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.OrganisationExport, "")
	if err != nil {
		httpx.WriteError(w, r, err)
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
		httpx.WriteError(w, r, err)
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Disposition", `attachment; filename="dingodocs-`+mode+`-`+actor.OrganisationID+`.json"`)
	header.Set("X-Content-Sha256", result.Checksum)
	header.Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, result.JSON)
}

// ---- /api/app/importsexchange (pages and actions) --------------------------

// ImportsPageData is what (app)/imports/page.tsx rendered from.
type ImportsPageData struct {
	Engagements []PageEngagement `json:"engagements"`
	Adapters    []string         `json:"adapters"`
	CanExport   bool             `json:"canExport"`
}

// PageEngagement is one engagement option.
type PageEngagement struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Reference string `json:"reference"`
}

func (h *handlers) importsPage(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	data := ImportsPageData{Engagements: []PageEngagement{}, Adapters: scanner.AdapterNames,
		CanExport: authz.HasPermission(authz.Role(actor.Role), authz.OrganisationExport)}
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		var args db.Args
		where := db.And("e.organisation_id = "+args.Add(actor.OrganisationID), "e.deleted_at is null",
			authz.EngagementVisibility(actor, "e.id", &args))
		rows, err := h.d.DB.Q(ctx).Query(ctx, `select e.id, e.name, e.reference from engagements e where `+where+` order by e.name asc`, args.Values()...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e PageEngagement
			if err := rows.Scan(&e.ID, &e.Name, &e.Reference); err != nil {
				return err
			}
			data.Engagements = append(data.Engagements, e)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, http.StatusOK, data)
}

func (h *handlers) importPreviewPage(w http.ResponseWriter, r *http.Request) {
	actor, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !db.IsUUID(id) {
		httpx.WriteError(w, r, errExchangeScope())
		return
	}
	var body previewBody
	err = h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		run, items, err := h.svc.GetImportPreview(ctx, actor, id)
		body = previewBody{run, items}
		return err
	})
	if err != nil {
		httpx.WriteError(w, r, err)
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
	form, err := readMultipart(r, serverActionBodyLimit)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	engagementID := ""
	if v := formValue(form, "engagementId"); v != nil {
		engagementID = *v
	}
	if !isZodUUID(engagementID) {
		httpx.WriteActionError(w, r, apperr.Validation(uuidIssue("engagementId")), fallback)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	file := formFile(form, "file")
	if file == nil {
		httpx.WriteActionError(w, r, apperr.Validation(issue("custom", "Input not instance of File", "file")), fallback)
		return
	}
	// Same cap as the API route: parsing cost grows with the source size.
	if file.Size > scanner.MaxImportBytes {
		httpx.WriteActionError(w, r, apperr.Domain("Scanner import must be 2 MB or smaller"), fallback)
		return
	}
	content, err := readFileBytes(file)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	attemptID := ""
	if v := formValue(form, "attemptId"); v != nil {
		if !isZodUUID(*v) {
			httpx.WriteActionError(w, r, apperr.Validation(uuidIssue("attemptId")), fallback)
			return
		}
		attemptID = *v
	}
	adapter := ""
	if v := formValue(form, "adapter"); v != nil {
		adapter = *v
	}
	if !scanner.IsAdapter(adapter) {
		httpx.WriteActionError(w, r, apperr.Validation(issue("invalid_value", `Invalid option: expected one of "`+strings.Join(scanner.AdapterNames, `"|"`)+`"`, "adapter")), fallback)
		return
	}
	preview, err := h.svc.PreviewScannerImport(r.Context(), actor, PreviewInput{
		AttemptID: attemptID, EngagementID: engagementID, Adapter: adapter, Filename: file.Filename,
		// Browser MIME labels vary; derive the stored type from the source.
		MediaType: mediaTypeForImport(file.Filename, content), Bytes: content,
	}, "preview")
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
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
	var body struct {
		ItemIDs stringList `json:"itemIds"`
	}
	if err := httpx.DecodeOptionalJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	organisation, err := h.d.Auth.InternalContext(w, r)
	if err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	runID := chi.URLParam(r, "id")
	if !isZodUUID(runID) {
		httpx.WriteActionError(w, r, apperr.Validation(uuidIssue()), fallback)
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
	for i, id := range body.ItemIDs {
		if !isZodUUID(id) {
			httpx.WriteActionError(w, r, apperr.Validation(uuidIssue("itemIds", i)), fallback)
			return
		}
	}
	if _, err := h.svc.ApplyScannerImport(r.Context(), actor, runID, body.ItemIDs); err != nil {
		httpx.WriteActionError(w, r, err, fallback)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true})
}

// OrganisationImportState mirrors OrganisationImportState.
type OrganisationImportState struct {
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

// importOrganisationBundleAction mirrors importOrganisationBundleAction: every
// failure is returned as {error} state (200), never thrown.
func (h *handlers) importOrganisationBundleAction(w http.ResponseWriter, r *http.Request) {
	state := h.importOrganisationBundle(w, r)
	httpx.WriteJSON(w, http.StatusOK, actionResult{OK: true, Data: state})
}

func (h *handlers) importOrganisationBundle(w http.ResponseWriter, r *http.Request) OrganisationImportState {
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.OrganisationExport, "")
	if err != nil {
		return OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}
	}
	form, err := readMultipart(r, serverActionBodyLimit)
	if err != nil {
		return OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}
	}
	file := formFile(form, "file")
	if file == nil {
		return OrganisationImportState{Error: "Input not instance of File"}
	}
	text, err := readFileText(file)
	if err != nil {
		return OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}
	}
	counts, err := h.svc.ImportOrganisationBundle(r.Context(), actor, text)
	if err != nil {
		return OrganisationImportState{Error: userFacingError(err, "Organisation import failed")}
	}
	return OrganisationImportState{Message: importMessage(counts)}
}

// userFacingError mirrors src/lib/errors.ts#userFacingError.
func userFacingError(err error, fallback string) string {
	if e, ok := apperr.As(err); ok {
		if details, ok := e.Details.([]apperr.Issue); ok && e.Code == "validation_error" {
			if len(details) > 0 {
				return details[0].Message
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
	if errors.As(err, &pe) {
		return pe.Message
	}
	if msg := err.Error(); msg != "" {
		return msg
	}
	return fallback
}
