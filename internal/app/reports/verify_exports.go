package reports

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"dingodocs/internal/db"
	"dingodocs/internal/storage"
)

const verifyExportsUsage = `Usage: dingodocs verify-report-exports [--org <uuid>] [--statuses approved,published,client_review] [--all] [--json]

Audits stored report export objects against report_versions metadata and stored
report content so operators can identify missing, corrupted, or stale exports
(for example after a pre-0022 stale retry race or storage fault).

Read-only: never modifies the database or object storage. Exits 0 when every
checked report version passes and 1 when any discrepancy is found.

Options:
  --org <uuid>         Limit the audit to one organisation
  --statuses <csv>     Comma-separated report_versions statuses to check
                       (default: approved,published,client_review; when
                       published is included, superseded versions with
                       published_at set are audited too)
  --all                Check report versions in all statuses (overrides --statuses)
  --json               Print a machine-readable JSON report to stdout

Verification scope by format:
  - All formats: render_status, presence of pdf/docx on completed approved and
    published versions, legacy storage_key_pdf/storage_key_docx consistency,
    rendered_at vs published_at, object existence, and SHA-256 checksums.
  - json: full structural equality against report_versions.content.
  - html, markdown, docx: report title plus (when a findings section is present)
    finding identifiers, titles, and severities, and (when a recommendations
    section is present) recommendation identifiers and titles.
  - pdf, xlsx, pptx: container/header integrity (%PDF-/%%EOF or valid ZIP)
    only; rendered prose is not parsed, so a clean result on a PDF-only version
    does not prove PDF body text matches later edits to report_versions.content.

Requires DATABASE_URL and the same storage environment variables used by serve
(STORAGE_PROVIDER, LOCAL_STORAGE_ROOT / S3_* / AZURE_*).
`

const verifyExportsBatchSize = 100

// VerifyExportsUsage returns the CLI usage text for verify-report-exports.
func VerifyExportsUsage() string { return verifyExportsUsage }

// VerifyExportsOptions configures VerifyExports.
type VerifyExportsOptions struct {
	OrganisationID string
	Statuses       []string
	AllStatuses    bool
	JSON           bool
}

// VerifyExportsIssue records one discrepancy found on a report version.
type VerifyExportsIssue struct {
	OrganisationID   string `json:"organisationId"`
	OrganisationName string `json:"organisationName"`
	ReportID         string `json:"reportId"`
	ReportVersionID  string `json:"reportVersionId"`
	ReportTitle      string `json:"reportTitle"`
	Version          int    `json:"version"`
	Status           string `json:"status"`
	Format           string `json:"format,omitempty"`
	Code             string `json:"code"`
	Detail           string `json:"detail"`
}

// VerifyExportsReport summarises a verify-report-exports run.
type VerifyExportsReport struct {
	CheckedVersions int                  `json:"checkedVersions"`
	CheckedObjects  int                  `json:"checkedObjects"`
	IssueCount      int                  `json:"issueCount"`
	Issues          []VerifyExportsIssue `json:"issues"`
}

// DefaultVerifyExportStatuses are the report version statuses audited by default.
var DefaultVerifyExportStatuses = []string{"approved", "published", "client_review"}

// ParseVerifyExportsArgs parses CLI flags for verify-report-exports.
// It returns help=true when -h/--help was requested.
func ParseVerifyExportsArgs(args []string) (VerifyExportsOptions, bool, error) {
	opts := VerifyExportsOptions{
		Statuses: append([]string(nil), DefaultVerifyExportStatuses...),
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return opts, true, nil
		case arg == "--all":
			opts.AllStatuses = true
		case arg == "--json":
			opts.JSON = true
		case arg == "--org":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return opts, false, errors.New("--org requires an organisation UUID")
			}
			i++
			opts.OrganisationID = strings.TrimSpace(args[i])
			if !db.IsUUID(opts.OrganisationID) {
				return opts, false, fmt.Errorf("invalid --org UUID: %s", opts.OrganisationID)
			}
		case strings.HasPrefix(arg, "--org="):
			opts.OrganisationID = strings.TrimSpace(strings.TrimPrefix(arg, "--org="))
			if !db.IsUUID(opts.OrganisationID) {
				return opts, false, fmt.Errorf("invalid --org UUID: %s", opts.OrganisationID)
			}
		case arg == "--statuses":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return opts, false, errors.New("--statuses requires a comma-separated status list")
			}
			i++
			parsed, err := parseVerifyStatuses(args[i])
			if err != nil {
				return opts, false, err
			}
			opts.Statuses = parsed
		case strings.HasPrefix(arg, "--statuses="):
			parsed, err := parseVerifyStatuses(strings.TrimPrefix(arg, "--statuses="))
			if err != nil {
				return opts, false, err
			}
			opts.Statuses = parsed
		default:
			return opts, false, fmt.Errorf("unknown argument %q\n%s", arg, verifyExportsUsage)
		}
	}
	return opts, false, nil
}

func parseVerifyStatuses(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if !IsStatus(s) {
			return nil, fmt.Errorf("unknown report status %q (valid: %s)", s, strings.Join(Statuses, ", "))
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--statuses requires at least one valid report status")
	}
	return out, nil
}

type verifyVersionRow struct {
	OrganisationID   string
	OrganisationName string
	ReportID         string
	ReportTitle      string
	VersionID        string
	Version          int
	Status           string
	RenderStatus     string
	RenderError      *string
	RenderedAt       *time.Time
	PublishedAt      *time.Time
	Content          []byte
	ExportKeys       map[string]string
	ExportChecksums  map[string]string
	StorageKeyPDF    *string
	StorageKeyDOCX   *string
	Checksum         *string
}

type verifyCursor struct {
	OrgName  string
	ReportID string
	Version  int
	Active   bool
}

// VerifyExports inspects stored report export files against report_versions
// metadata and stored report content without modifying any database row or
// stored object.
func VerifyExports(ctx context.Context, database *db.DB, store storage.Provider, opts VerifyExportsOptions, stdout io.Writer) (*VerifyExportsReport, error) {
	if database == nil {
		return nil, errors.New("database is required")
	}
	if store == nil {
		return nil, errors.New("storage provider is not configured")
	}
	if rh, ok := store.(storage.ReadHealthChecker); ok {
		if err := rh.ReadHealthCheck(ctx); err != nil {
			return nil, fmt.Errorf("storage provider health check failed: %w", err)
		}
	} else if err := store.HealthCheck(ctx); err != nil {
		return nil, fmt.Errorf("storage provider health check failed: %w", err)
	}
	statuses := opts.Statuses
	if len(statuses) == 0 {
		statuses = DefaultVerifyExportStatuses
	}
	includeHistoricalPublished := slices.Contains(statuses, "published")

	report := &VerifyExportsReport{
		Issues: []VerifyExportsIssue{},
	}
	addIssue := func(v verifyVersionRow, format, code, detail string) {
		report.Issues = append(report.Issues, VerifyExportsIssue{
			OrganisationID:   v.OrganisationID,
			OrganisationName: v.OrganisationName,
			ReportID:         v.ReportID,
			ReportVersionID:  v.VersionID,
			ReportTitle:      v.ReportTitle,
			Version:          v.Version,
			Status:           v.Status,
			Format:           format,
			Code:             code,
			Detail:           detail,
		})
	}

	var cur verifyCursor
	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		batch, err := queryVerifyVersionsBatch(ctx, database, opts, statuses, includeHistoricalPublished, cur, verifyExportsBatchSize)
		if err != nil {
			return report, err
		}
		if len(batch) == 0 {
			break
		}
		for _, v := range batch {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			report.CheckedVersions++
			if err := verifyOneVersion(ctx, store, v, report, addIssue); err != nil {
				return report, err
			}
		}
		last := batch[len(batch)-1]
		cur = verifyCursor{
			OrgName:  last.OrganisationName,
			ReportID: last.ReportID,
			Version:  last.Version,
			Active:   true,
		}
		if len(batch) < verifyExportsBatchSize {
			break
		}
	}

	report.IssueCount = len(report.Issues)
	if stdout != nil {
		if opts.JSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return report, err
			}
		} else {
			writeVerifyExportsSummary(stdout, report)
		}
	}
	return report, nil
}

func queryVerifyVersionsBatch(
	ctx context.Context,
	database *db.DB,
	opts VerifyExportsOptions,
	statuses []string,
	includeHistoricalPublished bool,
	cur verifyCursor,
	limit int,
) ([]verifyVersionRow, error) {
	var qArgs db.Args
	where := []string{"o.deleted_at is null"}
	if opts.OrganisationID != "" {
		where = append(where, "rv.organisation_id = "+qArgs.Add(opts.OrganisationID))
	}
	if !opts.AllStatuses {
		statusPred := "rv.status::text = any(" + qArgs.Add(statuses) + ")"
		if includeHistoricalPublished {
			statusPred = "(" + statusPred + " or rv.published_at is not null)"
		}
		where = append(where, statusPred)
	}
	if cur.Active {
		orgArg := qArgs.Add(cur.OrgName)
		repArg := qArgs.Add(cur.ReportID)
		verArg := qArgs.Add(cur.Version)
		where = append(where, fmt.Sprintf("(o.name, r.id, rv.version) > (%s, %s::uuid, %s)", orgArg, repArg, verArg))
	}
	limArg := qArgs.Add(limit)
	rows, err := database.System().Query(db.WithoutScope(ctx), `select
  rv.organisation_id::text,
  o.name,
  r.id::text,
  coalesce(nullif(rv.content->>'title', ''), r.title),
  rv.id::text,
  rv.version,
  rv.status::text,
  rv.render_status::text,
  rv.render_error,
  rv.rendered_at,
  rv.published_at,
  rv.content,
  rv.export_keys,
  rv.export_checksums,
  rv.storage_key_pdf,
  rv.storage_key_docx,
  rv.checksum
from report_versions rv
join reports r on r.id = rv.report_id and r.organisation_id = rv.organisation_id
join organisations o on o.id = rv.organisation_id
where `+db.And(where...)+`
order by o.name asc, r.id asc, rv.version asc
limit `+limArg, qArgs.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]verifyVersionRow, 0, limit)
	for rows.Next() {
		var row verifyVersionRow
		var keysRaw, sumsRaw []byte
		if err := rows.Scan(
			&row.OrganisationID, &row.OrganisationName, &row.ReportID, &row.ReportTitle,
			&row.VersionID, &row.Version, &row.Status, &row.RenderStatus, &row.RenderError,
			&row.RenderedAt, &row.PublishedAt, &row.Content, &keysRaw, &sumsRaw,
			&row.StorageKeyPDF, &row.StorageKeyDOCX, &row.Checksum,
		); err != nil {
			return nil, err
		}
		row.ExportKeys = decodeStringMap(keysRaw)
		row.ExportChecksums = decodeStringMap(sumsRaw)
		out = append(out, row)
	}
	return out, rows.Err()
}

func verifyOneVersion(
	ctx context.Context,
	store storage.Provider,
	v verifyVersionRow,
	report *VerifyExportsReport,
	addIssue func(v verifyVersionRow, format, code, detail string),
) error {
	isPublished := v.Status == "published" || v.PublishedAt != nil
	hasAnyKey := len(v.ExportKeys) > 0 || strings.TrimSpace(deref(v.StorageKeyPDF)) != "" || strings.TrimSpace(deref(v.StorageKeyDOCX)) != ""
	if isPublished && v.RenderStatus != "completed" {
		addIssue(v, "", "render_not_completed", fmt.Sprintf("published version has render_status=%q", v.RenderStatus))
	} else if v.RenderStatus == "failed" {
		detail := "render_status is failed"
		if msg := strings.TrimSpace(deref(v.RenderError)); msg != "" {
			detail += ": " + msg
		}
		addIssue(v, "", "render_failed", detail)
	}
	if isPublished && !hasAnyKey {
		addIssue(v, "", "missing_exports", "published version has no stored export keys")
		return nil
	}
	if v.RenderStatus == "not_requested" && !hasAnyKey {
		return nil
	}
	if (isPublished || (v.Status == "approved" && v.RenderStatus == "completed")) &&
		strings.TrimSpace(v.ExportKeys["pdf"]) == "" && strings.TrimSpace(v.ExportKeys["docx"]) == "" {
		addIssue(v, "", "missing_standard_format", fmt.Sprintf("%s version is missing both pdf and docx in export_keys (present: %s)", v.Status, sortedKeys(v.ExportKeys)))
	}
	if isPublished && v.RenderedAt != nil && v.PublishedAt != nil && v.RenderedAt.After(v.PublishedAt.Add(5*time.Second)) {
		addIssue(v, "", "rendered_after_publish", fmt.Sprintf("rendered_at (%s) is after published_at (%s)", v.RenderedAt.UTC().Format(time.RFC3339), v.PublishedAt.UTC().Format(time.RFC3339)))
	}
	if legacyPDF := strings.TrimSpace(deref(v.StorageKeyPDF)); legacyPDF != "" && legacyPDF != strings.TrimSpace(v.ExportKeys["pdf"]) {
		addIssue(v, "pdf", "legacy_key_mismatch", "storage_key_pdf differs from export_keys.pdf")
	}
	if legacyDOCX := strings.TrimSpace(deref(v.StorageKeyDOCX)); legacyDOCX != "" && legacyDOCX != strings.TrimSpace(v.ExportKeys["docx"]) {
		addIssue(v, "docx", "legacy_key_mismatch", "storage_key_docx differs from export_keys.docx")
	}

	model, modelErr := parseModel(v.Content)
	if modelErr != nil {
		addIssue(v, "", "invalid_content", "stored report_versions.content could not be decoded: "+modelErr.Error())
	}

	keysToCheck := make(map[string]string, len(v.ExportKeys)+2)
	for k, val := range v.ExportKeys {
		if strings.TrimSpace(val) != "" {
			keysToCheck[k] = val
		}
	}
	if legacyPDF := strings.TrimSpace(deref(v.StorageKeyPDF)); legacyPDF != "" {
		if _, ok := keysToCheck["pdf"]; !ok {
			keysToCheck["pdf"] = legacyPDF
		}
	}
	if legacyDOCX := strings.TrimSpace(deref(v.StorageKeyDOCX)); legacyDOCX != "" {
		if _, ok := keysToCheck["docx"]; !ok {
			keysToCheck["docx"] = legacyDOCX
		}
	}
	formats := make([]string, 0, len(keysToCheck))
	for format := range keysToCheck {
		formats = append(formats, format)
	}
	sort.Strings(formats)

	for _, format := range formats {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := keysToCheck[format]
		report.CheckedObjects++
		rc, err := store.Get(ctx, key)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isMissingObjectError(ctx, store, key, err) {
				addIssue(v, format, "missing_object", fmt.Sprintf("storage object %q is missing", key))
			} else {
				addIssue(v, format, "storage_error", fmt.Sprintf("could not access storage key %q: %v", key, err))
			}
			continue
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			addIssue(v, format, "read_error", fmt.Sprintf("could not read bytes for %q: %v", key, readErr))
			continue
		}
		sumBytes := sha256.Sum256(data)
		actualSHA := hex.EncodeToString(sumBytes[:])
		if expected := strings.TrimSpace(v.ExportChecksums[format]); expected == "" {
			addIssue(v, format, "missing_checksum", "export_checksums has no SHA-256 entry for "+format)
		} else if !strings.EqualFold(expected, actualSHA) {
			addIssue(v, format, "checksum_mismatch", fmt.Sprintf("stored SHA-256 %s does not match export_checksums %s", actualSHA, expected))
		}
		if legacySum := strings.TrimSpace(deref(v.Checksum)); legacySum != "" {
			if (format == "pdf") || (format == "docx" && strings.TrimSpace(keysToCheck["pdf"]) == "") {
				if !strings.EqualFold(legacySum, actualSHA) {
					addIssue(v, format, "legacy_checksum_mismatch", fmt.Sprintf("stored SHA-256 %s does not match report_versions.checksum %s", actualSHA, legacySum))
				}
			}
		}
		if modelErr == nil {
			if code, detail := verifyExportFormatContent(format, data, v.Content, model); code != "" {
				addIssue(v, format, code, detail)
			}
		}
	}
	return nil
}

func isMissingObjectError(ctx context.Context, store storage.Provider, key string, getErr error) bool {
	if errors.Is(getErr, os.ErrPermission) {
		return false
	}
	if errors.Is(getErr, os.ErrNotExist) {
		return true
	}
	exists, err := store.Exists(ctx, key)
	if err == nil {
		return !exists
	}
	lower := strings.ToLower(getErr.Error())
	return strings.Contains(lower, "nosuchkey") || strings.Contains(lower, "not found") || strings.Contains(lower, "blobnotfound")
}

func writeVerifyExportsSummary(w io.Writer, report *VerifyExportsReport) {
	if report.IssueCount == 0 {
		_, _ = fmt.Fprintf(w, "OK: checked %d report version(s) and %d export object(s); no discrepancies found.\n",
			report.CheckedVersions, report.CheckedObjects)
		return
	}
	for _, issue := range report.Issues {
		fmtPart := ""
		if issue.Format != "" {
			fmtPart = " [" + issue.Format + "]"
		}
		_, _ = fmt.Fprintf(w, "ISSUE [%s] %s (%s) report=%s version=%d (%s)%s %q: %s\n",
			issue.Code, issue.OrganisationName, issue.OrganisationID,
			issue.ReportID, issue.Version, issue.Status, fmtPart, issue.ReportTitle, issue.Detail)
	}
	_, _ = fmt.Fprintf(w, "Found %d discrepancy(ies) across %d checked report version(s) and %d export object(s).\n",
		report.IssueCount, report.CheckedVersions, report.CheckedObjects)
}

func sortedKeys(m map[string]string) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func verifyExportFormatContent(format string, data, rawContent []byte, model *DocumentModel) (string, string) {
	if len(data) == 0 {
		return "corrupt_format", "export object is empty"
	}
	switch format {
	case "pdf":
		if !bytes.HasPrefix(data, []byte("%PDF-")) {
			return "corrupt_format", "PDF export does not start with %PDF- header"
		}
		tail := data
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		if !bytes.Contains(tail, []byte("%%EOF")) {
			return "corrupt_format", "PDF export does not contain %%EOF trailer"
		}
	case "json":
		if _, err := parseModel(data); err != nil {
			return "corrupt_format", "JSON export could not be decoded: " + err.Error()
		}
		var wantDoc, gotDoc any
		if err := json.Unmarshal(rawContent, &wantDoc); err != nil {
			return "invalid_content", "stored report_versions.content could not be decoded as JSON: " + err.Error()
		}
		if err := json.Unmarshal(data, &gotDoc); err != nil {
			return "corrupt_format", "JSON export could not be decoded as JSON: " + err.Error()
		}
		if !reflect.DeepEqual(wantDoc, gotDoc) {
			return "stale_content", "JSON export does not match stored report_versions.content"
		}
	case "html":
		body := string(data)
		containsHTML := func(s string) bool {
			return strings.Contains(body, escapeHTML(s)) || strings.Contains(body, s)
		}
		if title := strings.TrimSpace(model.Title); title != "" && !containsHTML(title) {
			return "stale_content", fmt.Sprintf("HTML export is missing report title %q", title)
		}
		if modelHasSectionType(model, "findings") {
			for _, f := range model.Findings {
				if id := strings.TrimSpace(f.Identifier); id != "" && !containsHTML(id) {
					return "stale_content", fmt.Sprintf("HTML export is missing finding %s", id)
				}
				if title := strings.TrimSpace(f.Title); title != "" && !containsHTML(title) {
					return "stale_content", fmt.Sprintf("HTML export is missing finding title %q (%s)", title, f.Identifier)
				}
				if sev := strings.TrimSpace(f.Severity); sev != "" && !htmlFindingHasSeverity(body, f) {
					return "stale_content", fmt.Sprintf("HTML export is missing severity %q on finding %s", f.Severity, f.Identifier)
				}
			}
		}
		if modelHasSectionType(model, "recommendations") {
			for _, rec := range model.Recommendations {
				if id := strings.TrimSpace(rec.Identifier); id != "" && !containsHTML(id) {
					return "stale_content", fmt.Sprintf("HTML export is missing recommendation %s", id)
				}
				if title := strings.TrimSpace(rec.Title); title != "" && !containsHTML(title) {
					return "stale_content", fmt.Sprintf("HTML export is missing recommendation title %q (%s)", title, rec.Identifier)
				}
			}
		}
	case "markdown":
		body := string(data)
		if title := strings.TrimSpace(model.Title); title != "" && !strings.Contains(body, title) {
			return "stale_content", fmt.Sprintf("Markdown export is missing report title %q", title)
		}
		if modelHasSectionType(model, "findings") {
			for _, f := range model.Findings {
				if id := strings.TrimSpace(f.Identifier); id != "" && !strings.Contains(body, id) {
					return "stale_content", fmt.Sprintf("Markdown export is missing finding %s", id)
				}
				if title := strings.TrimSpace(f.Title); title != "" && !strings.Contains(body, title) {
					return "stale_content", fmt.Sprintf("Markdown export is missing finding title %q (%s)", title, f.Identifier)
				}
				if sev := strings.TrimSpace(f.Severity); sev != "" && !markdownFindingHasSeverity(body, f) {
					return "stale_content", fmt.Sprintf("Markdown export is missing severity %q on finding %s", f.Severity, f.Identifier)
				}
			}
		}
		if modelHasSectionType(model, "recommendations") {
			for _, rec := range model.Recommendations {
				if id := strings.TrimSpace(rec.Identifier); id != "" && !containsMarkdownCell(body, id) {
					return "stale_content", fmt.Sprintf("Markdown export is missing recommendation %s", id)
				}
				if title := strings.TrimSpace(rec.Title); title != "" && !containsMarkdownCell(body, title) {
					return "stale_content", fmt.Sprintf("Markdown export is missing recommendation title %q (%s)", title, rec.Identifier)
				}
			}
		}
	case "docx":
		text, err := extractDOCXText(data)
		if err != nil {
			return "corrupt_format", "DOCX export is not a valid archive: " + err.Error()
		}
		if title := normalizeDOCXExpected(strings.TrimSpace(model.Title)); title != "" && !strings.Contains(text, title) {
			return "stale_content", fmt.Sprintf("DOCX export is missing report title %q", model.Title)
		}
		if modelHasSectionType(model, "findings") {
			for _, f := range model.Findings {
				if id := normalizeDOCXExpected(strings.TrimSpace(f.Identifier)); id != "" && !strings.Contains(text, id) {
					return "stale_content", fmt.Sprintf("DOCX export is missing finding %s", f.Identifier)
				}
				if title := normalizeDOCXExpected(strings.TrimSpace(f.Title)); title != "" && !strings.Contains(text, title) {
					return "stale_content", fmt.Sprintf("DOCX export is missing finding title %q (%s)", f.Title, f.Identifier)
				}
				if sev := strings.TrimSpace(f.Severity); sev != "" && !docxFindingHasSeverity(text, f) {
					return "stale_content", fmt.Sprintf("DOCX export is missing severity %q on finding %s", f.Severity, f.Identifier)
				}
			}
		}
		if modelHasSectionType(model, "recommendations") {
			for _, rec := range model.Recommendations {
				if id := normalizeDOCXExpected(strings.TrimSpace(rec.Identifier)); id != "" && !strings.Contains(text, id) {
					return "stale_content", fmt.Sprintf("DOCX export is missing recommendation %s", rec.Identifier)
				}
				if title := normalizeDOCXExpected(strings.TrimSpace(rec.Title)); title != "" && !strings.Contains(text, title) {
					return "stale_content", fmt.Sprintf("DOCX export is missing recommendation title %q (%s)", rec.Title, rec.Identifier)
				}
			}
		}
	case "xlsx", "pptx":
		if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
			return "corrupt_format", fmt.Sprintf("%s export is not a valid ZIP archive: %v", strings.ToUpper(format), err)
		}
	}
	return "", ""
}

func normalizeDOCXExpected(v string) string {
	v = strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", "\n"), "\r", "\n")
	return stripInvalidXML(v)
}

func containsMarkdownCell(body, s string) bool {
	return strings.Contains(body, markdownCellReplacer.Replace(s)) || strings.Contains(body, s)
}

func htmlFindingHasSeverity(body string, f FindingModel) bool {
	wantSev := strings.ToLower(displayLabel(f.Severity))
	wantHeadingEsc := "<h3>" + escapeHTML(f.Identifier) + ": " + escapeHTML(f.Title) + "</h3>"
	wantHeadingRaw := "<h3>" + f.Identifier + ": " + f.Title + "</h3>"
	const marker = `<article class="finding">`
	rest := body
	for {
		idx := strings.Index(rest, marker)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(marker):]
		end := strings.Index(rest, "</article>")
		block := rest
		if end >= 0 {
			block = rest[:end]
		}
		if !strings.Contains(block, wantHeadingEsc) && !strings.Contains(block, wantHeadingRaw) {
			continue
		}
		sevStart := strings.Index(block, `<span class="severity">`)
		if sevStart < 0 {
			continue
		}
		after := block[sevStart+len(`<span class="severity">`):]
		sevEnd := strings.Index(after, "</span>")
		if sevEnd < 0 {
			continue
		}
		got := strings.ToLower(strings.TrimSpace(after[:sevEnd]))
		if got == wantSev || got == strings.ToLower(strings.TrimSpace(f.Severity)) {
			return true
		}
	}
}

func markdownFindingHasSeverity(body string, f FindingModel) bool {
	wantHeading := "### " + f.Identifier + ": " + f.Title
	wantSev := strings.ToLower("**Severity:** " + displayLabel(f.Severity))
	wantSevRaw := strings.ToLower("**Severity:** " + strings.TrimSpace(f.Severity))
	rest := body
	for {
		idx := strings.Index(rest, wantHeading)
		if idx < 0 {
			return false
		}
		after := rest[idx+len(wantHeading):]
		next := len(after)
		for _, sep := range []string{"\n### ", "\n## "} {
			if p := strings.Index(after, sep); p >= 0 && p < next {
				next = p
			}
		}
		block := strings.ToLower(after[:next])
		if strings.Contains(block, wantSev) || strings.Contains(block, wantSevRaw) {
			return true
		}
		rest = after
	}
}

func docxFindingHasSeverity(text string, f FindingModel) bool {
	wantHeading := normalizeDOCXExpected(f.Identifier + ": " + f.Title)
	wantSev := strings.ToUpper(displayLabel(f.Severity))
	wantSevRaw := strings.ToUpper(strings.TrimSpace(f.Severity))
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != strings.TrimSpace(wantHeading) {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+3; j++ {
			next := strings.ToUpper(strings.TrimSpace(lines[j]))
			if next == "" {
				continue
			}
			if strings.HasPrefix(next, wantSev) || strings.HasPrefix(next, wantSevRaw) {
				return true
			}
			break
		}
	}
	return false
}

func decodeStringMap(raw []byte) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func modelHasSectionType(model *DocumentModel, typ string) bool {
	for _, s := range model.Sections {
		if s.Definition.Type == typ {
			return true
		}
	}
	return false
}

func extractDOCXText(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", err
	}
	var out strings.Builder
	foundDocument := false
	for _, f := range zr.File {
		if f.Name != "word/document.xml" && f.Name != "docProps/core.xml" {
			continue
		}
		if f.Name == "word/document.xml" {
			foundDocument = true
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		dec := xml.NewDecoder(rc)
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = rc.Close()
				return "", err
			}
			switch t := tok.(type) {
			case xml.CharData:
				out.Write(t)
			case xml.EndElement:
				if t.Name.Local == "p" || t.Name.Local == "tr" || t.Name.Local == "title" {
					out.WriteByte('\n')
				}
			}
		}
		_ = rc.Close()
	}
	if !foundDocument {
		return "", errors.New("missing word/document.xml")
	}
	return out.String(), nil
}
