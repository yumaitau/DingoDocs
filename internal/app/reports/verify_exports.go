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
                       (default: approved,published,client_review)
  --all                Check report versions in all statuses (overrides --statuses)
  --json               Print a machine-readable JSON report to stdout

Requires DATABASE_URL and the same storage environment variables used by serve
(STORAGE_PROVIDER, LOCAL_STORAGE_ROOT / S3_* / AZURE_*).
`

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
	statuses := opts.Statuses
	if len(statuses) == 0 {
		statuses = DefaultVerifyExportStatuses
	}
	var qArgs db.Args
	where := []string{"o.deleted_at is null"}
	if opts.OrganisationID != "" {
		where = append(where, "rv.organisation_id = "+qArgs.Add(opts.OrganisationID))
	}
	if !opts.AllStatuses {
		where = append(where, "rv.status::text = any("+qArgs.Add(statuses)+")")
	}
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
order by o.name asc, r.id asc, rv.version asc`, qArgs.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	versions := []verifyVersionRow{}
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
		versions = append(versions, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	report := &VerifyExportsReport{
		CheckedVersions: len(versions),
		Issues:          []VerifyExportsIssue{},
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

	for _, v := range versions {
		hasAnyKey := len(v.ExportKeys) > 0 || strings.TrimSpace(deref(v.StorageKeyPDF)) != "" || strings.TrimSpace(deref(v.StorageKeyDOCX)) != ""
		if v.Status == "published" && v.RenderStatus != "completed" {
			addIssue(v, "", "render_not_completed", fmt.Sprintf("published version has render_status=%q", v.RenderStatus))
		} else if v.RenderStatus == "failed" {
			detail := "render_status is failed"
			if msg := strings.TrimSpace(deref(v.RenderError)); msg != "" {
				detail += ": " + msg
			}
			addIssue(v, "", "render_failed", detail)
		}
		if v.Status == "published" && !hasAnyKey {
			addIssue(v, "", "missing_exports", "published version has no stored export keys")
			continue
		}
		if v.RenderStatus == "not_requested" && !hasAnyKey {
			continue
		}
		if (v.Status == "published" || (v.Status == "approved" && v.RenderStatus == "completed")) &&
			strings.TrimSpace(v.ExportKeys["pdf"]) == "" && strings.TrimSpace(v.ExportKeys["docx"]) == "" {
			addIssue(v, "", "missing_standard_format", fmt.Sprintf("%s version is missing both pdf and docx in export_keys (present: %s)", v.Status, sortedKeys(v.ExportKeys)))
		}
		if v.Status == "published" && v.RenderedAt != nil && v.PublishedAt != nil && v.RenderedAt.After(v.PublishedAt.Add(5*time.Second)) {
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
			key := keysToCheck[format]
			report.CheckedObjects++
			rc, err := store.Get(ctx, key)
			if err != nil {
				addIssue(v, format, "missing_object", fmt.Sprintf("could not read storage key %q: %v", key, err))
				continue
			}
			data, readErr := io.ReadAll(rc)
			_ = rc.Close()
			if readErr != nil {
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
				if code, detail := verifyExportFormatContent(format, data, model); code != "" {
					addIssue(v, format, code, detail)
				}
			}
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

func verifyExportFormatContent(format string, data []byte, model *DocumentModel) (string, string) {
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
		exported, err := parseModel(data)
		if err != nil {
			return "corrupt_format", "JSON export could not be decoded: " + err.Error()
		}
		if reason := compareDocumentModels(model, exported); reason != "" {
			return "stale_content", "JSON export differs from report_versions.content: " + reason
		}
	case "html":
		body := string(data)
		if title := strings.TrimSpace(model.Title); title != "" &&
			!strings.Contains(body, escapeHTML(title)) && !strings.Contains(body, title) {
			return "stale_content", fmt.Sprintf("HTML export is missing report title %q", title)
		}
		if modelHasSectionType(model, "findings") {
			for _, f := range model.Findings {
				id := strings.TrimSpace(f.Identifier)
				if id != "" && !strings.Contains(body, escapeHTML(id)) && !strings.Contains(body, id) {
					return "stale_content", fmt.Sprintf("HTML export is missing finding %s", id)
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
				id := strings.TrimSpace(f.Identifier)
				if id != "" && !strings.Contains(body, id) {
					return "stale_content", fmt.Sprintf("Markdown export is missing finding %s", id)
				}
			}
		}
	case "docx":
		text, err := extractDOCXText(data)
		if err != nil {
			return "corrupt_format", "DOCX export is not a valid archive: " + err.Error()
		}
		if title := strings.TrimSpace(model.Title); title != "" && !strings.Contains(text, title) {
			return "stale_content", fmt.Sprintf("DOCX export is missing report title %q", title)
		}
		if modelHasSectionType(model, "findings") {
			for _, f := range model.Findings {
				id := strings.TrimSpace(f.Identifier)
				if id != "" && !strings.Contains(text, id) {
					return "stale_content", fmt.Sprintf("DOCX export is missing finding %s", id)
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

func compareDocumentModels(want, got *DocumentModel) string {
	if want.Title != got.Title {
		return fmt.Sprintf("title %q != %q", got.Title, want.Title)
	}
	if want.Version != got.Version {
		return fmt.Sprintf("version %d != %d", got.Version, want.Version)
	}
	if len(want.Findings) != len(got.Findings) {
		return fmt.Sprintf("finding count %d != %d", len(got.Findings), len(want.Findings))
	}
	for i := range want.Findings {
		if want.Findings[i].Identifier != got.Findings[i].Identifier || want.Findings[i].Title != got.Findings[i].Title {
			return fmt.Sprintf("finding[%d] %s/%q != %s/%q", i, got.Findings[i].Identifier, got.Findings[i].Title, want.Findings[i].Identifier, want.Findings[i].Title)
		}
	}
	if len(want.Sections) != len(got.Sections) {
		return fmt.Sprintf("section count %d != %d", len(got.Sections), len(want.Sections))
	}
	for i := range want.Sections {
		if deref(want.Sections[i].Definition.Title) != deref(got.Sections[i].Definition.Title) || deref(want.Sections[i].Content) != deref(got.Sections[i].Content) {
			return fmt.Sprintf("section[%d] (%s) content differs", i, want.Sections[i].Definition.ID)
		}
	}
	return ""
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
