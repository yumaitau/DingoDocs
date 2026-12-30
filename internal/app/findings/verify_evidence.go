package findings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"dingodocs/internal/db"
	"dingodocs/internal/storage"
)

const verifyEvidenceUsage = `Usage: dingodocs verify-evidence [--org <uuid>] [--include-deleted] [--json]

Audits stored evidence objects against the evidence table (existence, byte size,
and SHA-256 checksum) so operators can prove no evidence files were lost or
corrupted after a backup restore or server migration.

Read-only: never modifies the database or object storage. Exits 0 when every
checked evidence record passes and 1 when any discrepancy is found.

Options:
  --org <uuid>         Limit the audit to one organisation
  --include-deleted    Also check soft-deleted evidence rows (and rows on
                       soft-deleted engagements) that have not been destroyed
                       by retention
  --json               Print a machine-readable JSON report to stdout

Rows with retention_status = 'destroyed' or 'deletion_pending' are always
skipped because retention purge removes their stored objects.

Requires DATABASE_URL and the same storage environment variables used by serve
(STORAGE_PROVIDER, LOCAL_STORAGE_ROOT / S3_* / AZURE_*).
`

const verifyEvidenceBatchSize = 100

// VerifyEvidenceUsage returns the CLI usage text for verify-evidence.
func VerifyEvidenceUsage() string { return verifyEvidenceUsage }

// VerifyEvidenceOptions configures VerifyEvidence.
type VerifyEvidenceOptions struct {
	OrganisationID string
	IncludeDeleted bool
	JSON           bool
}

// VerifyEvidenceIssue records one discrepancy found on an evidence row.
type VerifyEvidenceIssue struct {
	OrganisationID   string `json:"organisationId"`
	OrganisationName string `json:"organisationName"`
	EngagementID     string `json:"engagementId"`
	EvidenceID       string `json:"evidenceId"`
	Filename         string `json:"filename"`
	StorageKey       string `json:"storageKey,omitempty"`
	Code             string `json:"code"`
	Detail           string `json:"detail"`
}

// VerifyEvidenceReport summarises a verify-evidence run.
type VerifyEvidenceReport struct {
	CheckedObjects int                   `json:"checkedObjects"`
	IssueCount     int                   `json:"issueCount"`
	Issues         []VerifyEvidenceIssue `json:"issues"`
}

// ParseVerifyEvidenceArgs parses CLI flags for verify-evidence.
// It returns help=true when -h/--help was requested.
func ParseVerifyEvidenceArgs(args []string) (VerifyEvidenceOptions, bool, error) {
	opts := VerifyEvidenceOptions{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return opts, true, nil
		case arg == "--include-deleted":
			opts.IncludeDeleted = true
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
		default:
			return opts, false, fmt.Errorf("unknown argument %q\n%s", arg, verifyEvidenceUsage)
		}
	}
	return opts, false, nil
}

type verifyEvidenceRow struct {
	OrganisationID   string
	OrganisationName string
	EngagementID     string
	EvidenceID       string
	Filename         string
	StorageKey       string
	SizeBytes        int64
	SHA256           string
}

type verifyEvidenceCursor struct {
	OrgName      string
	EngagementID string
	EvidenceID   string
	Active       bool
}

// VerifyEvidence inspects stored evidence objects against database metadata
// (existence, byte length, and SHA-256 checksum) without modifying any
// database row or stored object.
func VerifyEvidence(ctx context.Context, database *db.DB, store storage.Provider, opts VerifyEvidenceOptions, stdout io.Writer) (*VerifyEvidenceReport, error) {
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

	report := &VerifyEvidenceReport{
		Issues: []VerifyEvidenceIssue{},
	}
	addIssue := func(row verifyEvidenceRow, code, detail string) {
		report.Issues = append(report.Issues, VerifyEvidenceIssue{
			OrganisationID:   row.OrganisationID,
			OrganisationName: row.OrganisationName,
			EngagementID:     row.EngagementID,
			EvidenceID:       row.EvidenceID,
			Filename:         row.Filename,
			StorageKey:       row.StorageKey,
			Code:             code,
			Detail:           detail,
		})
	}

	var cur verifyEvidenceCursor
	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		batch, err := queryVerifyEvidenceBatch(ctx, database, opts, cur, verifyEvidenceBatchSize)
		if err != nil {
			return report, err
		}
		if len(batch) == 0 {
			break
		}
		for _, row := range batch {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			report.CheckedObjects++
			if err := verifyOneEvidence(ctx, database, store, opts, row, addIssue); err != nil {
				return report, err
			}
		}
		last := batch[len(batch)-1]
		cur = verifyEvidenceCursor{
			OrgName:      last.OrganisationName,
			EngagementID: last.EngagementID,
			EvidenceID:   last.EvidenceID,
			Active:       true,
		}
		if len(batch) < verifyEvidenceBatchSize {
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
			writeVerifyEvidenceSummary(stdout, report)
		}
	}
	return report, nil
}

func queryVerifyEvidenceBatch(
	ctx context.Context,
	database *db.DB,
	opts VerifyEvidenceOptions,
	cur verifyEvidenceCursor,
	limit int,
) ([]verifyEvidenceRow, error) {
	var qArgs db.Args
	where := []string{
		"o.deleted_at is null",
		"ev.retention_status not in ('destroyed', 'deletion_pending')",
	}
	if !opts.IncludeDeleted {
		where = append(where, "ev.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null")
	}
	if opts.OrganisationID != "" {
		where = append(where, "ev.organisation_id = "+qArgs.Add(opts.OrganisationID))
	}
	if cur.Active {
		orgArg := qArgs.Add(cur.OrgName)
		engArg := qArgs.Add(cur.EngagementID)
		evArg := qArgs.Add(cur.EvidenceID)
		where = append(where, fmt.Sprintf("(o.name, ev.engagement_id, ev.id) > (%s, %s::uuid, %s::uuid)", orgArg, engArg, evArg))
	}
	limArg := qArgs.Add(limit)
	rows, err := database.System().Query(db.WithoutScope(ctx), `select
  ev.organisation_id::text,
  o.name,
  ev.engagement_id::text,
  ev.id::text,
  ev.original_filename,
  ev.storage_key,
  ev.size_bytes,
  ev.sha256
from evidence ev
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
join organisations o on o.id = ev.organisation_id
where `+db.And(where...)+`
order by o.name asc, ev.engagement_id asc, ev.id asc
limit `+limArg, qArgs.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]verifyEvidenceRow, 0, limit)
	for rows.Next() {
		var row verifyEvidenceRow
		if err := rows.Scan(
			&row.OrganisationID, &row.OrganisationName, &row.EngagementID,
			&row.EvidenceID, &row.Filename, &row.StorageKey, &row.SizeBytes, &row.SHA256,
		); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func verifyOneEvidence(
	ctx context.Context,
	database *db.DB,
	store storage.Provider,
	opts VerifyEvidenceOptions,
	row verifyEvidenceRow,
	addIssue func(row verifyEvidenceRow, code, detail string),
) error {
	key := strings.TrimSpace(row.StorageKey)
	if key == "" {
		addIssue(row, "missing_storage_key", "evidence row has an empty storage_key")
		return nil
	}
	rc, err := store.Get(ctx, key)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if isMissingEvidenceObjectError(ctx, store, key, err) {
			stillEligible, recheckErr := evidenceRowStillEligible(ctx, database, opts, row.OrganisationID, row.EvidenceID)
			if recheckErr != nil {
				return recheckErr
			}
			if !stillEligible {
				return nil
			}
			addIssue(row, "missing_object", fmt.Sprintf("storage object %q is missing", key))
		} else {
			addIssue(row, "storage_error", fmt.Sprintf("could not access storage key %q: %v", key, err))
		}
		return nil
	}
	h := sha256.New()
	actualSize, copyErr := io.Copy(h, rc)
	_ = rc.Close()
	if copyErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		addIssue(row, "read_error", fmt.Sprintf("could not read bytes for %q: %v", key, copyErr))
		return nil
	}
	if actualSize != row.SizeBytes {
		addIssue(row, "size_mismatch", fmt.Sprintf("stored object is %d bytes, expected %d bytes", actualSize, row.SizeBytes))
	}
	expectedSHA := strings.TrimSpace(row.SHA256)
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA == "" {
		addIssue(row, "missing_checksum", "evidence row has no recorded sha256 checksum")
	} else if !strings.EqualFold(expectedSHA, actualSHA) {
		addIssue(row, "checksum_mismatch", fmt.Sprintf("stored SHA-256 %s does not match evidence.sha256 %s", actualSHA, expectedSHA))
	}
	return nil
}

// evidenceRowStillEligible re-checks the row's current retention_status (and
// deleted_at unless --include-deleted was requested) so an object removed by a
// concurrent retention purge after the batch query is not misreported as
// missing_object.
func evidenceRowStillEligible(ctx context.Context, database *db.DB, opts VerifyEvidenceOptions, orgID, evidenceID string) (bool, error) {
	var retentionStatus string
	var deleted bool
	err := database.System().QueryRow(db.WithoutScope(ctx), `select ev.retention_status,
  (ev.deleted_at is not null or e.deleted_at is not null or c.deleted_at is not null or o.deleted_at is not null)
from evidence ev
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = ev.organisation_id
join organisations o on o.id = ev.organisation_id
where ev.id = $1 and ev.organisation_id = $2`, evidenceID, orgID).Scan(&retentionStatus, &deleted)
	if db.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if retentionStatus == "destroyed" || retentionStatus == "deletion_pending" {
		return false, nil
	}
	if !opts.IncludeDeleted && deleted {
		return false, nil
	}
	return true, nil
}

func isMissingEvidenceObjectError(ctx context.Context, store storage.Provider, key string, getErr error) bool {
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
	return false
}

func writeVerifyEvidenceSummary(w io.Writer, report *VerifyEvidenceReport) {
	if report.IssueCount == 0 {
		_, _ = fmt.Fprintf(w, "OK: checked %d evidence object(s); no discrepancies found.\n", report.CheckedObjects)
		return
	}
	for _, issue := range report.Issues {
		_, _ = fmt.Fprintf(w, "ISSUE [%s] %s (%s) engagement=%s evidence=%s %q: %s\n",
			issue.Code, issue.OrganisationName, issue.OrganisationID,
			issue.EngagementID, issue.EvidenceID, issue.Filename, issue.Detail)
	}
	_, _ = fmt.Fprintf(w, "Found %d discrepancy(ies) across %d checked evidence object(s).\n",
		report.IssueCount, report.CheckedObjects)
}
