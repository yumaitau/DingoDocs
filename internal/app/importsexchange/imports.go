package importsexchange

// Scanner import services: a port of previewScannerImport,
// applyScannerImport, getImportPreview and ingestScannerImport from
// src/server/services/data-exchange.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/events"
)

type service struct{ d *app.Deps }

// Summary is import_runs.summary.
type Summary struct {
	Total     int `json:"total"`
	New       int `json:"new"`
	Duplicate int `json:"duplicate"`
	Selected  int `json:"selected"`
	// Findings is set when several records were combined into fewer findings.
	Findings *int `json:"findings,omitempty"`
	// Updated counts existing findings that gained assets.
	Updated int `json:"updated,omitempty"`
}

// Run is an import_runs row in Drizzle JSON shape.
type Run struct {
	ID               string          `json:"id"`
	OrganisationID   string          `json:"organisationId"`
	EngagementID     string          `json:"engagementId"`
	SourceEvidenceID string          `json:"sourceEvidenceId"`
	Adapter          string          `json:"adapter"`
	SourceFilename   string          `json:"sourceFilename"`
	SourceSha256     string          `json:"sourceSha256"`
	Status           string          `json:"status"`
	Summary          json.RawMessage `json:"summary"`
	CreatedBy        *string         `json:"createdBy"`
	CreatedAt        db.Time         `json:"createdAt"`
	AppliedAt        *db.Time        `json:"appliedAt"`
}

// ParsedSummary decodes Summary.
func (r Run) ParsedSummary() Summary {
	var s Summary
	_ = json.Unmarshal(r.Summary, &s)
	return s
}

const runColumns = `id, organisation_id, engagement_id, source_evidence_id, adapter, source_filename,
  source_sha256, status, summary, created_by, created_at, applied_at`

const runColumnsIR = `ir.id, ir.organisation_id, ir.engagement_id, ir.source_evidence_id, ir.adapter, ir.source_filename,
  ir.source_sha256, ir.status, ir.summary, ir.created_by, ir.created_at, ir.applied_at`

func scanRun(row interface{ Scan(...any) error }) (Run, error) {
	var r Run
	var summary []byte
	err := row.Scan(&r.ID, &r.OrganisationID, &r.EngagementID, &r.SourceEvidenceID, &r.Adapter, &r.SourceFilename,
		&r.SourceSha256, &r.Status, &summary, &r.CreatedBy, &r.CreatedAt, &r.AppliedAt)
	r.Summary = summary
	return r, err
}

// Item is an import_items row in Drizzle JSON shape.
type Item struct {
	ID              string          `json:"id"`
	OrganisationID  string          `json:"organisationId"`
	ImportRunID     string          `json:"importRunId"`
	Fingerprint     string          `json:"fingerprint"`
	ExternalID      *string         `json:"externalId"`
	Title           string          `json:"title"`
	Severity        string          `json:"severity"`
	AssetIdentifier *string         `json:"assetIdentifier"`
	Action          string          `json:"action"`
	Selected        bool            `json:"selected"`
	Normalized      json.RawMessage `json:"normalized"`
	FindingID       *string         `json:"findingId"`
	AssetID         *string         `json:"assetId"`
	AppliedAt       *db.Time        `json:"appliedAt"`
}

const itemColumns = `id, organisation_id, import_run_id, fingerprint, external_id, title, severity,
  asset_identifier, action, selected, normalized, finding_id, asset_id, applied_at`

func scanItems(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}) ([]Item, error) {
	defer rows.Close()
	items := []Item{}
	for rows.Next() {
		var it Item
		var normalized []byte
		if err := rows.Scan(&it.ID, &it.OrganisationID, &it.ImportRunID, &it.Fingerprint, &it.ExternalID, &it.Title,
			&it.Severity, &it.AssetIdentifier, &it.Action, &it.Selected, &normalized, &it.FindingID, &it.AssetID, &it.AppliedAt); err != nil {
			return nil, err
		}
		it.Normalized = normalized
		items = append(items, it)
	}
	return items, rows.Err()
}

// Applied mirrors one applied entry ({itemId, findingId, assetId?}).
type Applied struct {
	ItemID    string  `json:"itemId"`
	FindingID string  `json:"findingId"`
	AssetID   *string `json:"assetId,omitempty"`
}

// Preview is the previewScannerImport result.
type Preview struct {
	Run            Run
	Items          []Item
	SourceEvidence evidenceRecord
}

// PreviewInput mirrors the previewScannerImport input.
type PreviewInput struct {
	EngagementID string
	Adapter      string
	Filename     string
	MediaType    string
	Bytes        []byte
	AttemptID    string
}

func importIdentifier(fingerprint string) string {
	if len(fingerprint) > 10 {
		fingerprint = fingerprint[:10]
	}
	return "IMP-" + strings.ToUpper(fingerprint)
}

var errAlreadyStaged = errors.New("import already staged")

// requireWritableImportEngagement mirrors the TS helper (inside a tenant scope).
func (s *service) requireWritableImportEngagement(ctx context.Context, actor authz.Actor, engagementID string) error {
	var status string
	var archivedAt *time.Time
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null for share of e, c`, engagementID, actor.OrganisationID).Scan(&status, &archivedAt)
	if isNoRows(err) {
		return errExchangeScope()
	}
	if err != nil {
		return err
	}
	if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, engagementID); err != nil {
		return err
	}
	return assertWritable(status, archivedAt)
}

// attemptRunID mirrors uuidv5(JSON.stringify([org, user, serviceAccount, engagement, mode]), attemptId).
func attemptRunID(actor authz.Actor, engagementID, mode, attemptID string) (string, error) {
	namespace, err := uuid.Parse(attemptID)
	if err != nil {
		return "", zodError(zodInvalidUUID("attemptId"))
	}
	var serviceAccount any
	if actor.ServiceAccountID != "" {
		serviceAccount = actor.ServiceAccountID
	}
	name := scanner.Stringify([]any{actor.OrganisationID, actor.UserID, serviceAccount, engagementID, mode})
	return uuid.NewSHA1(namespace, []byte(name)).String(), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// previousAttempt mirrors the closure of the same name (inside a tenant scope).
func (s *service) previousAttempt(ctx context.Context, actor authz.Actor, runID string, in PreviewInput) (*Preview, error) {
	q := s.d.DB.Q(ctx)
	run, err := scanRun(q.QueryRow(ctx, `select `+runColumns+` from import_runs
where id = $1 and organisation_id = $2 and engagement_id = $3 and created_by = $4`, runID, actor.OrganisationID, in.EngagementID, actor.UserID))
	if isNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if run.Adapter != in.Adapter || run.SourceFilename != safeUploadFilename(in.Filename) || run.SourceSha256 != sha256Hex(in.Bytes) {
		return nil, apperr.Domain("Import attempt already used for a different source")
	}
	source := evidenceRecord{}
	err = q.QueryRow(ctx, `select id, client_id, original_filename, sha256, classification::text, immutable from evidence
where id = $1 and organisation_id = $2 and deleted_at is null`, run.SourceEvidenceID, actor.OrganisationID).Scan(&source.ID, &source.ClientID, &source.OriginalFilename, &source.SHA256, &source.Classification, &source.Immutable)
	if isNoRows(err) {
		return nil, errExchangeScope()
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `select `+itemColumns+` from import_items where import_run_id = $1 and organisation_id = $2 order by title asc, id asc`, run.ID, actor.OrganisationID)
	if err != nil {
		return nil, err
	}
	items, err := scanItems(rows)
	if err != nil {
		return nil, err
	}
	return &Preview{Run: run, Items: items, SourceEvidence: source}, nil
}

// PreviewScannerImport mirrors previewScannerImport. mode is preview |
// ingest | ingest_without_apply. Must be called outside a tenant scope
// (the source upload opens its own transactions around the storage write).
func (s *service) PreviewScannerImport(ctx context.Context, actor authz.Actor, in PreviewInput, mode string) (*Preview, error) {
	runID := newUUID()
	if in.AttemptID != "" {
		id, err := attemptRunID(actor, in.EngagementID, mode, in.AttemptID)
		if err != nil {
			return nil, err
		}
		runID = id
	}
	var previous *Preview
	err := s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		if err := s.requireWritableImportEngagement(ctx, actor, in.EngagementID); err != nil {
			return err
		}
		if in.AttemptID == "" {
			return nil
		}
		p, err := s.previousAttempt(ctx, actor, runID, in)
		previous = p
		return err
	})
	if err != nil {
		return nil, err
	}
	if previous != nil {
		return previous, nil
	}
	normalized, err := scanner.Parse(in.Adapter, in.Bytes)
	if err != nil {
		var pe *scanner.Error
		if errors.As(err, &pe) {
			return nil, apperr.Domain(pe.Message)
		}
		return nil, err
	}
	var result *Preview
	err = s.uploadSource(ctx, actor, uploadInput{EngagementID: in.EngagementID, Filename: in.Filename, MediaType: in.MediaType, Bytes: in.Bytes},
		func(ctx context.Context, source evidenceRecord) error {
			if err := s.requireWritableImportEngagement(ctx, actor, in.EngagementID); err != nil {
				return err
			}
			q := s.d.DB.Q(ctx)
			if _, err := q.Exec(ctx, `update evidence set immutable = true where id = $1 and organisation_id = $2`, source.ID, actor.OrganisationID); err != nil {
				return err
			}
			fingerprints := make([]string, len(normalized))
			identifiers := make([]string, len(normalized))
			for i, item := range normalized {
				fingerprints[i] = item.Fingerprint
				identifiers[i] = importIdentifier(item.Fingerprint)
			}
			// Live findings with the same fingerprint are duplicates. The
			// second half finds records that an earlier import combined into a
			// finding with another record's fingerprint. The
			// generated identifier is unique per engagement even for
			// soft-deleted rows, so any row holding it is a conflict too.
			rows, err := q.Query(ctx, `select source_fingerprint, identifier from findings
where organisation_id = $1 and engagement_id = $2
  and ((source_fingerprint = any($3) and deleted_at is null) or identifier = any($4))
union
select i.fingerprint, '' from import_items i join import_runs r on r.id = i.import_run_id and r.organisation_id = i.organisation_id
where i.organisation_id = $1 and r.engagement_id = $2 and i.finding_id is not null and i.fingerprint = any($3)`,
				actor.OrganisationID, in.EngagementID, fingerprints, identifiers)
			if err != nil {
				return err
			}
			duplicate := map[string]bool{}
			for rows.Next() {
				var fp *string
				var identifier string
				if err := rows.Scan(&fp, &identifier); err != nil {
					rows.Close()
					return err
				}
				duplicate[identifier] = true
				if fp != nil && len(*fp) >= 10 {
					duplicate[importIdentifier(*fp)] = true
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			actions := make([]string, len(normalized))
			duplicateCount := 0
			for i := range normalized {
				if duplicate[identifiers[i]] {
					actions[i] = "duplicate"
					duplicateCount++
				} else {
					actions[i] = "create"
				}
				duplicate[identifiers[i]] = true
			}
			summary, _ := json.Marshal(Summary{Total: len(normalized), New: len(normalized) - duplicateCount, Duplicate: duplicateCount, Selected: len(normalized) - duplicateCount})
			run, err := scanRun(q.QueryRow(ctx, `insert into import_runs (id, organisation_id, engagement_id, source_evidence_id, adapter,
  source_filename, source_sha256, created_by, summary)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
on conflict (id) do nothing
returning `+runColumns, runID, actor.OrganisationID, in.EngagementID, source.ID, in.Adapter,
				source.OriginalFilename, source.SHA256, nullable(actor.UserID), string(summary)))
			if isNoRows(err) {
				return errAlreadyStaged
			}
			if err != nil {
				return err
			}
			externalIDs := make([]*string, len(normalized))
			titles := make([]string, len(normalized))
			severities := make([]string, len(normalized))
			assets := make([]*string, len(normalized))
			selected := make([]bool, len(normalized))
			payloads := make([]string, len(normalized))
			for i, item := range normalized {
				externalIDs[i], titles[i], severities[i], assets[i] = item.ExternalID, item.Title, item.Severity, item.AssetIdentifier
				selected[i] = actions[i] == "create"
				b, err := json.Marshal(item)
				if err != nil {
					return err
				}
				payloads[i] = string(b)
			}
			itemRows, err := q.Query(ctx, `insert into import_items (organisation_id, import_run_id, fingerprint, external_id, title,
  severity, asset_identifier, action, selected, normalized)
select $1, $2, u.fingerprint, u.external_id, u.title, u.severity, u.asset_identifier, u.action, u.selected, u.normalized::jsonb
from unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::bool[], $10::text[])
  with ordinality as u(fingerprint, external_id, title, severity, asset_identifier, action, selected, normalized, ord)
order by u.ord
returning `+itemColumns, actor.OrganisationID, run.ID, fingerprints, externalIDs, titles, severities, assets, actions, selected, payloads)
			if err != nil {
				return err
			}
			items, err := scanItems(itemRows)
			if err != nil {
				return err
			}
			if err := insertAudit(ctx, s.d, auditRow{
				OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "import.previewed",
				TargetType: "import_run", TargetID: run.ID,
				Metadata: orderedJSON("adapter", in.Adapter, "engagementId", in.EngagementID, "sourceEvidenceId", source.ID,
					"total", len(normalized), "duplicates", duplicateCount),
			}); err != nil {
				return err
			}
			source.Immutable = true
			result = &Preview{Run: run, Items: items, SourceEvidence: source}
			return nil
		})
	if errors.Is(err, errAlreadyStaged) {
		var winner *Preview
		err = s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
			p, err := s.previousAttempt(ctx, actor, runID, in)
			winner = p
			return err
		})
		if err != nil {
			return nil, err
		}
		if winner == nil {
			return nil, errExchangeScope()
		}
		return winner, nil
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

// ApplyScannerImport mirrors applyScannerImport (emits import.applied after commit).
func (s *service) ApplyScannerImport(ctx context.Context, actor authz.Actor, importRunID string, selectedItemIDs []string) ([]Applied, error) {
	return s.applyScannerImport(ctx, actor, importRunID, selectedItemIDs, false)
}

// applyScannerImport can combine records with the same title and severity into
// one finding that lists every affected asset.
func (s *service) applyScannerImport(ctx context.Context, actor authz.Actor, importRunID string, selectedItemIDs []string, combine bool) ([]Applied, error) {
	var applied []Applied
	var event *events.Event
	err := s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		a, e, err := s.applyInScope(ctx, actor, importRunID, selectedItemIDs, combine)
		applied, event = a, e
		return err
	})
	if err != nil {
		return nil, err
	}
	s.d.Events.Emit(ctx, *event)
	return applied, nil
}

// DiscardImportPreview deletes an unapplied ("previewed") scanner import run
// and cascades its staged items while keeping the uploaded source evidence.
func (s *service) DiscardImportPreview(ctx context.Context, actor authz.Actor, importRunID string) error {
	return s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		return s.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := s.d.DB.Q(ctx)
			var runEngagementID string
			err := q.QueryRow(ctx, `select engagement_id from import_runs
where id = $1 and organisation_id = $2 limit 1`, importRunID, actor.OrganisationID).Scan(&runEngagementID)
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			var status string
			var archivedAt *time.Time
			err = q.QueryRow(ctx, `select e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, runEngagementID, actor.OrganisationID).Scan(&status, &archivedAt)
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, runEngagementID); err != nil {
				return err
			}
			run, err := scanRun(q.QueryRow(ctx, `select `+runColumns+` from import_runs
where id = $1 and organisation_id = $2 limit 1 for update`, importRunID, actor.OrganisationID))
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			if run.EngagementID != runEngagementID {
				return errExchangeScope()
			}
			if run.Status != "previewed" {
				return apperr.Conflict("Applied scanner imports cannot be discarded")
			}
			if err := assertWritable(status, archivedAt); err != nil {
				return err
			}
			tag, err := q.Exec(ctx, `delete from import_runs
where id = $1 and organisation_id = $2 and status = 'previewed'`, run.ID, actor.OrganisationID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errExchangeScope()
			}
			return insertAudit(ctx, s.d, auditRow{
				OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "import.discarded",
				TargetType: "import_run", TargetID: run.ID,
				Metadata: orderedJSON("engagementId", run.EngagementID, "adapter", run.Adapter, "sourceFilename", run.SourceFilename),
			})
		})
	})
}

// UndoAppliedImport soft-deletes the unpublished draft findings created
// exclusively by an applied import run, frees their IMP-* identifiers and
// clears import_items.finding_id for those undone findings so re-importing the
// same file brings the records back as new. Published findings, findings in
// issued reports, and findings joined by another import are kept intact.
func (s *service) UndoAppliedImport(ctx context.Context, actor authz.Actor, importRunID string, canApprove bool) (int, error) {
	var removedCount int
	err := s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		return s.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := s.d.DB.Q(ctx)
			var runEngagementID string
			err := q.QueryRow(ctx, `select engagement_id from import_runs
where id = $1 and organisation_id = $2 limit 1`, importRunID, actor.OrganisationID).Scan(&runEngagementID)
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			var status string
			var archivedAt *time.Time
			err = q.QueryRow(ctx, `select e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, runEngagementID, actor.OrganisationID).Scan(&status, &archivedAt)
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, runEngagementID); err != nil {
				return err
			}
			run, err := scanRun(q.QueryRow(ctx, `select `+runColumns+` from import_runs
where id = $1 and organisation_id = $2 limit 1 for update`, importRunID, actor.OrganisationID))
			if isNoRows(err) {
				return errExchangeScope()
			}
			if err != nil {
				return err
			}
			if run.EngagementID != runEngagementID {
				return errExchangeScope()
			}
			if run.Status != "applied" {
				return apperr.Conflict("Only applied scanner imports can be undone")
			}
			if err := assertWritable(status, archivedAt); err != nil {
				return err
			}
			// Lock candidate finding rows in canonical id order first (matching
			// RemoveFindings so the two cannot deadlock), then re-check the
			// multi-import and issued-report predicates after locking so a
			// concurrent combining apply cannot slip in while waiting on the lock.
			candRows, err := q.Query(ctx, `select f.id::text from findings f
where f.organisation_id = $1 and f.engagement_id = $2 and f.deleted_at is null and f.published_at is null
  and f.source_provenance->>'importRunId' = $3
order by f.id for update of f`, actor.OrganisationID, run.EngagementID, run.ID)
			if err != nil {
				return err
			}
			candidateIDs, err := pgx.CollectRows(candRows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if len(candidateIDs) == 0 {
				return apperr.Conflict("No removable draft findings remain from this import")
			}
			rows, err := q.Query(ctx, `select f.id::text from findings f
where f.organisation_id = $1 and f.engagement_id = $2 and f.id = any($3::uuid[])
  and f.deleted_at is null and f.published_at is null
  and ($4 or f.status in ('draft', 'in_progress', 'changes_requested'))
  and not exists (select 1 from import_items i where i.organisation_id = f.organisation_id and i.finding_id = f.id and i.import_run_id <> $5)
  and not exists (select 1 from reports r join report_versions v on v.report_id = r.id and v.organisation_id = r.organisation_id
    where r.organisation_id = f.organisation_id and r.engagement_id = f.engagement_id and (v.immutable or v.client_visible)
      and v.content->'findings' @> jsonb_build_array(jsonb_build_object('identifier', f.identifier)))
order by f.id`, actor.OrganisationID, run.EngagementID, candidateIDs, canApprove, run.ID)
			if err != nil {
				return err
			}
			removableIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if len(removableIDs) == 0 {
				return apperr.Conflict("No removable draft findings remain from this import")
			}
			if _, err := q.Exec(ctx, `update findings
set deleted_at = now(),
    updated_at = now(),
    source_fingerprint = null,
    identifier = left(identifier, 56) || '-undone-' || substr(id::text, 1, 8)
where organisation_id = $1 and engagement_id = $2 and id = any($3::uuid[]) and deleted_at is null`,
				actor.OrganisationID, run.EngagementID, removableIDs); err != nil {
				return err
			}
			if _, err := q.Exec(ctx, `update import_items
set finding_id = null
where organisation_id = $1 and import_run_id = $2 and finding_id = any($3::uuid[])`,
				actor.OrganisationID, run.ID, removableIDs); err != nil {
				return err
			}
			removedCount = len(removableIDs)
			return insertAudit(ctx, s.d, auditRow{
				OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "import.undone",
				TargetType: "import_run", TargetID: run.ID,
				Metadata: orderedJSON("engagementId", run.EngagementID, "adapter", run.Adapter,
					"sourceFilename", run.SourceFilename, "removedCount", removedCount, "removedFindingIds", removableIDs),
			})
		})
	})
	return removedCount, err
}

type pendingItem struct {
	row        Item
	item       scanner.Item
	identifier string
}

func (s *service) applyInScope(ctx context.Context, actor authz.Actor, importRunID string, selectedItemIDs []string, combine bool) ([]Applied, *events.Event, error) {
	var applied []Applied
	created, updated := 0, 0
	var engagementID string
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// Acquire parent-before-child lock order (engagements FOR SHARE -> import_runs FOR UPDATE)
		// so concurrent applies cannot deadlock against engagement archival.
		var runEngagementID string
		err := q.QueryRow(ctx, `select engagement_id from import_runs
where id = $1 and organisation_id = $2 limit 1`, importRunID, actor.OrganisationID).Scan(&runEngagementID)
		if isNoRows(err) {
			return errExchangeScope()
		}
		if err != nil {
			return err
		}
		var clientID, status string
		var archivedAt *time.Time
		err = q.QueryRow(ctx, `select e.client_id, e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, runEngagementID, actor.OrganisationID).Scan(&clientID, &status, &archivedAt)
		if isNoRows(err) {
			return errExchangeScope()
		}
		if err != nil {
			return err
		}
		if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, runEngagementID); err != nil {
			return err
		}
		// Lock the run so concurrent applies serialise; verify status under lock before
		// checking archival so already-applied runs consistently report scope errors.
		run, err := scanRun(q.QueryRow(ctx, `select `+runColumns+` from import_runs
where id = $1 and organisation_id = $2 limit 1 for update`, importRunID, actor.OrganisationID))
		if isNoRows(err) {
			return errExchangeScope()
		}
		if err != nil {
			return err
		}
		if run.Status != "previewed" || run.EngagementID != runEngagementID {
			return errExchangeScope()
		}
		// The engagement may have been archived between preview and apply.
		if err := assertWritable(status, archivedAt); err != nil {
			return err
		}
		selectedIDs := dedupe(selectedItemIDs)
		rowsByID := []Item{}
		if len(selectedIDs) > 0 {
			rows, err := q.Query(ctx, `select `+itemColumns+` from import_items
where organisation_id = $1 and import_run_id = $2 and id = any($3::uuid[]) and action = 'create'
order by id asc`, actor.OrganisationID, run.ID, selectedIDs)
			if err != nil {
				return err
			}
			if rowsByID, err = scanItems(rows); err != nil {
				return err
			}
		}
		if len(rowsByID) != len(selectedIDs) {
			return errExchangeScope()
		}
		pending := make([]pendingItem, 0, len(rowsByID))
		allIdentifiers := make([]string, 0, len(rowsByID))
		allFingerprints := make([]string, 0, len(rowsByID))
		for _, row := range rowsByID {
			var item scanner.Item
			if err := json.Unmarshal(row.Normalized, &item); err != nil {
				return err
			}
			p := pendingItem{row: row, item: item, identifier: importIdentifier(row.Fingerprint)}
			pending = append(pending, p)
			allIdentifiers = append(allIdentifiers, p.identifier)
			allFingerprints = append(allFingerprints, row.Fingerprint)
		}
		// A finding (possibly soft-deleted, or from another preview) already
		// holding an identifier is skipped rather than aborting.
		taken := map[string]bool{}
		if len(allIdentifiers) > 0 {
			rows, err := q.Query(ctx, `select identifier from findings where organisation_id = $1 and engagement_id = $2 and identifier = any($3)
union
select 'IMP-' || upper(left(i.fingerprint, 10)) from import_items i join import_runs r on r.id = i.import_run_id and r.organisation_id = i.organisation_id
where i.organisation_id = $1 and r.engagement_id = $2 and i.finding_id is not null and i.fingerprint = any($4)`, actor.OrganisationID, run.EngagementID, allIdentifiers, allFingerprints)
			if err != nil {
				return err
			}
			for rows.Next() {
				var identifier string
				if err := rows.Scan(&identifier); err != nil {
					rows.Close()
					return err
				}
				taken[identifier] = true
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		var skippedIDs []string
		var creatable []pendingItem
		for _, p := range pending {
			if taken[p.identifier] {
				skippedIDs = append(skippedIDs, p.row.ID)
				continue
			}
			taken[p.identifier] = true
			creatable = append(creatable, p)
		}

		// Reuse live scanner assets by identifier; create the rest in bulk.
		assetIDs := map[string]string{}
		var assetIdentifiers []string
		seenAsset := map[string]bool{}
		for _, p := range creatable {
			if p.item.AssetIdentifier != nil && *p.item.AssetIdentifier != "" && !seenAsset[*p.item.AssetIdentifier] {
				seenAsset[*p.item.AssetIdentifier] = true
				assetIdentifiers = append(assetIdentifiers, *p.item.AssetIdentifier)
			}
		}
		if len(assetIdentifiers) > 0 {
			if err := collectPairs(ctx, q, assetIDs, `select identifier, id from assets
where organisation_id = $1 and engagement_id = $2 and identifier = any($3) and deleted_at is null`, actor.OrganisationID, run.EngagementID, assetIdentifiers); err != nil {
				return err
			}
			var newAssets []string
			for _, identifier := range assetIdentifiers {
				if _, ok := assetIDs[identifier]; !ok {
					newAssets = append(newAssets, identifier)
				}
			}
			if len(newAssets) > 0 {
				provenance, _ := json.Marshal(map[string]string{"importRunId": run.ID, "adapter": run.Adapter, "sourceEvidenceId": run.SourceEvidenceID})
				if err := collectPairs(ctx, q, assetIDs, `insert into assets (organisation_id, engagement_id, name, type, identifier, source_provenance)
select $1, $2, u.identifier, 'scanner_target', u.identifier, $4::jsonb
from unnest($3::text[]) with ordinality as u(identifier, ord) order by u.ord
returning identifier, id`, actor.OrganisationID, run.EngagementID, newAssets, string(provenance)); err != nil {
					return err
				}
			}
		}

		schedule, err := s.scheduleDefaults(ctx, actor.OrganisationID, clientID, creatable)
		if err != nil {
			return err
		}
		if len(creatable) > 0 {
			groups := groupPending(creatable, combine)
			var joining []findingGroup
			joined := map[string]string{} // group identifier -> finding id
			if combine {
				open, err := s.openFindings(ctx, actor.OrganisationID, run.EngagementID, true)
				if err != nil {
					return err
				}
				groups = slices.DeleteFunc(groups, func(g findingGroup) bool {
					f, ok := open[weaknessKey(g.row.Title, g.row.Severity)]
					if ok {
						joining = append(joining, g)
						joined[g.identifier] = f.ID
					}
					return ok
				})
			}
			for _, g := range joining {
				if err := s.addToOpenFinding(ctx, actor, run, joined[g.identifier], g); err != nil {
					return err
				}
			}
			updated = len(joining)
			n := len(groups)
			identifiers, titles, severities, details, remediations := make([]string, n), make([]string, n), make([]string, n), make([]*string, n), make([]*string, n)
			references, fingerprints, provenances := make([]string, n), make([]string, n), make([]string, n)
			cvss := make([]*string, n)
			dueAts, retainUntils := make([]*time.Time, n), make([]*time.Time, n)
			for i, p := range groups {
				identifiers[i], titles[i], severities[i] = p.identifier, p.item.Title, p.item.Severity
				details[i], remediations[i], fingerprints[i] = p.item.Description, p.item.Remediation, p.row.Fingerprint
				if score, ok := scanner.NumberValue(p.item.CvssScore); ok && score >= 0 && score <= 10 {
					v := toFixed1(score)
					cvss[i] = &v
				}
				refs := []string{}
				if p.item.References != nil {
					refs = *p.item.References
				}
				b, _ := json.Marshal(refs)
				references[i] = string(b)
				prov := []any{"importRunId", run.ID, "adapter", run.Adapter}
				if p.item.ExternalID != nil {
					prov = append(prov, "externalId", *p.item.ExternalID)
				}
				prov = append(prov, "sourceEvidenceId", run.SourceEvidenceID, "sourceSha256", run.SourceSha256)
				b, _ = json.Marshal(orderedJSON(prov...))
				provenances[i] = string(b)
				dueAts[i], retainUntils[i] = schedule[p.item.Severity].dueAt, schedule[p.item.Severity].retainUntil
			}
			// A concurrent writer may have taken an identifier since the check.
			findingIDs := map[string]string{}
			if err := collectPairs(ctx, q, findingIDs, `insert into findings (organisation_id, engagement_id, identifier, title, status, severity,
  due_at, retain_until, cvss_score, technical_detail, remediation, "references", author_id, source_fingerprint, source_provenance)
select $1, $2, u.identifier, u.title, 'draft', u.severity::severity, u.due_at, u.retain_until, u.cvss::numeric,
  u.detail, u.remediation, array(select jsonb_array_elements_text(u.refs::jsonb)), $3, u.fingerprint, u.provenance::jsonb
from unnest($4::text[], $5::text[], $6::text[], $7::timestamptz[], $8::timestamptz[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[])
  with ordinality as u(identifier, title, severity, due_at, retain_until, cvss, detail, remediation, refs, fingerprint, provenance, ord)
order by u.ord
on conflict (engagement_id, identifier) do nothing
returning identifier, id`, actor.OrganisationID, run.EngagementID, nullable(actor.UserID),
				identifiers, titles, severities, dueAts, retainUntils, cvss, details, remediations, references, fingerprints, provenances); err != nil {
				return err
			}
			var itemIDs, doneFindings []string
			var doneAssets []*string
			var linkFindings, linkAssets []string
			linked := map[[2]string]bool{}
			for _, group := range append(groups, joining...) {
				findingID, ok := joined[group.identifier]
				if !ok {
					if findingID, ok = findingIDs[group.identifier]; ok {
						created++
					}
				}
				for _, p := range group.members {
					if !ok {
						skippedIDs = append(skippedIDs, p.row.ID)
						continue
					}
					entry := Applied{ItemID: p.row.ID, FindingID: findingID}
					if p.item.AssetIdentifier != nil && *p.item.AssetIdentifier != "" {
						if id, ok := assetIDs[*p.item.AssetIdentifier]; ok {
							entry.AssetID = &id
							// One asset can appear on several ports.
							if !linked[[2]string{findingID, id}] {
								linked[[2]string{findingID, id}] = true
								linkFindings = append(linkFindings, findingID)
								linkAssets = append(linkAssets, id)
							}
						}
					}
					applied = append(applied, entry)
					itemIDs = append(itemIDs, entry.ItemID)
					doneFindings = append(doneFindings, findingID)
					doneAssets = append(doneAssets, entry.AssetID)
				}
			}
			if len(linkFindings) > 0 {
				if _, err := q.Exec(ctx, `insert into finding_assets (organisation_id, finding_id, asset_id)
select $1, u.finding_id, u.asset_id from unnest($2::uuid[], $3::uuid[]) as u(finding_id, asset_id) on conflict do nothing`,
					actor.OrganisationID, linkFindings, linkAssets); err != nil {
					return err
				}
			}
			if len(itemIDs) > 0 {
				if _, err := q.Exec(ctx, `update import_items as item set
  selected = true, finding_id = applied.finding_id, asset_id = applied.asset_id, applied_at = now()
from unnest($1::uuid[], $2::uuid[], $3::uuid[]) as applied(id, finding_id, asset_id)
where item.id = applied.id and item.organisation_id = $4`, itemIDs, doneFindings, doneAssets, actor.OrganisationID); err != nil {
					return err
				}
			}
		}
		if len(skippedIDs) > 0 {
			if _, err := q.Exec(ctx, `update import_items set action = 'duplicate', selected = false where organisation_id = $1 and id = any($2::uuid[])`, actor.OrganisationID, skippedIDs); err != nil {
				return err
			}
		}
		if len(selectedIDs) > 0 {
			_, err = q.Exec(ctx, `update import_items set selected = false
where organisation_id = $1 and import_run_id = $2 and action = 'create' and not (id = any($3::uuid[]))`, actor.OrganisationID, run.ID, selectedIDs)
		} else {
			_, err = q.Exec(ctx, `update import_items set selected = false where organisation_id = $1 and import_run_id = $2 and action = 'create'`, actor.OrganisationID, run.ID)
		}
		if err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update import_runs set status = 'applied', applied_at = now(),
  summary = summary || jsonb_build_object('selected', $3::int) || case when $4::int < $3::int then jsonb_build_object('findings', $4::int) else '{}'::jsonb end
  || case when $5::int > 0 then jsonb_build_object('updated', $5::int) else '{}'::jsonb end
where id = $1 and organisation_id = $2`, run.ID, actor.OrganisationID, len(applied), created, updated); err != nil {
			return err
		}
		if err := insertAudit(ctx, s.d, auditRow{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "import.applied",
			TargetType: "import_run", TargetID: run.ID,
			Metadata: orderedJSON("engagementId", run.EngagementID, "selected", len(applied), "skipped", len(skippedIDs), "findings", created, "updated", updated),
		}); err != nil {
			return err
		}
		engagementID = run.EngagementID
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if applied == nil {
		applied = []Applied{}
	}
	return applied, &events.Event{
		OrganisationID: actor.OrganisationID,
		ActorUserID:    actor.UserID,
		EventType:      "import.applied",
		Title:          fmt.Sprintf("Scanner import applied (%d findings)", created),
		ActionURL:      "/engagements/" + engagementID + "?view=findings",
		EngagementID:   engagementID,
		Payload:        map[string]any{"importRunId": importRunID, "engagementId": engagementID, "created": created},
	}, nil
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// collectPairs runs a query returning (key, value) text pairs into dst.
func collectPairs(ctx context.Context, q db.Querier, dst map[string]string, sql string, args ...any) error {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		dst[k] = v
	}
	return rows.Err()
}

// scheduleEntry is one findingScheduleDefaults result.
type scheduleEntry struct{ dueAt, retainUntil *time.Time }

// scheduleDefaults mirrors the scheduleBySeverity loop of applyScannerImport:
// findingScheduleDefaults(tx, {organisationId, clientId, severity}) once per
// distinct severity. The Findings port (owned by findings) runs on Q(ctx),
// so it joins the apply transaction; without it a cited copy of
// finding-schedule.ts is used. TODO(findings): drop the copy at integration.
func (s *service) scheduleDefaults(ctx context.Context, organisationID, clientID string, creatable []pendingItem) (map[string]scheduleEntry, error) {
	out := map[string]scheduleEntry{}
	port := s.d.Services.Findings()
	for _, p := range creatable {
		severity := p.item.Severity
		if _, done := out[severity]; done {
			continue
		}
		var entry scheduleEntry
		var err error
		if port != nil {
			entry.dueAt, entry.retainUntil, err = port.ScheduleDefaults(ctx, organisationID, clientID, severity, nil)
		} else {
			entry, err = s.localScheduleDefaults(ctx, organisationID, clientID, severity)
		}
		if err != nil {
			return nil, err
		}
		out[severity] = entry
	}
	return out, nil
}

type slaPolicy struct {
	severity string
	days     int
	clientID *string
}

// dueAtFromSla mirrors src/lib/findings/sla.ts dueAtFromSla.
func dueAtFromSla(severity, clientID string, policies []slaPolicy, from time.Time) *time.Time {
	var match *slaPolicy
	for i := range policies {
		if p := &policies[i]; p.clientID != nil && *p.clientID == clientID && p.severity == severity {
			match = p
			break
		}
	}
	if match == nil {
		for i := range policies {
			if p := &policies[i]; p.clientID == nil && p.severity == severity {
				match = p
				break
			}
		}
	}
	if match == nil || match.days <= 0 || match.days > 36500 {
		return nil
	}
	t := from.Add(time.Duration(match.days) * 24 * time.Hour)
	return &t
}

// localScheduleDefaults mirrors findingScheduleDefaults
// (src/server/services/finding-schedule.ts) on Q(ctx).
func (s *service) localScheduleDefaults(ctx context.Context, organisationID, clientID, severity string) (scheduleEntry, error) {
	var entry scheduleEntry
	now := time.Now()
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select severity, days, client_id from sla_policies where organisation_id = $1 order by id asc`, organisationID)
	if err != nil {
		return entry, err
	}
	var policies []slaPolicy
	for rows.Next() {
		var p slaPolicy
		if err := rows.Scan(&p.severity, &p.days, &p.clientID); err != nil {
			rows.Close()
			return entry, err
		}
		policies = append(policies, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return entry, err
	}
	var retention []byte
	err = q.QueryRow(ctx, `select retention_policy from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, clientID, organisationID).Scan(&retention)
	if err != nil && !isNoRows(err) {
		return entry, err
	}
	entry.dueAt = dueAtFromSla(severity, clientID, policies, now)
	if len(retention) > 0 {
		if policy, err := scanner.ParseJSON(string(retention)); err == nil {
			if days, ok := positiveDays(scanner.Get(policy, "findingDays")); ok {
				t := now.Add(time.Duration(days) * 24 * time.Hour)
				entry.retainUntil = &t
			}
		}
	}
	return entry, nil
}

// GetImportPreview mirrors getImportPreview (items ordered by title, id).
func (s *service) GetImportPreview(ctx context.Context, actor authz.Actor, importRunID string) (Run, []Item, error) {
	q := s.d.DB.Q(ctx)
	run, err := scanRun(q.QueryRow(ctx, `select `+runColumnsIR+` from import_runs ir
join engagements e on e.id = ir.engagement_id and e.organisation_id = ir.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ir.id = $1 and ir.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, importRunID, actor.OrganisationID))
	if isNoRows(err) {
		return Run{}, nil, errExchangeScope()
	}
	if err != nil {
		return Run{}, nil, err
	}
	if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, run.EngagementID); err != nil {
		return Run{}, nil, err
	}
	rows, err := q.Query(ctx, `select `+itemColumns+` from import_items
where organisation_id = $1 and import_run_id = $2 order by title asc, id asc`, actor.OrganisationID, run.ID)
	if err != nil {
		return Run{}, nil, err
	}
	items, err := scanItems(rows)
	return run, items, err
}

// Ingested mirrors the ingestScannerImport result.
type Ingested struct {
	Run         Run
	Items       []Item
	Applied     []Applied
	NoteID      string
	TimelineID  string
	Publication string
	Summary     scanner.IngestSummary
}

// IngestInput mirrors the ingestScannerImport input.
type IngestInput struct {
	EngagementID string
	Adapter      string
	Filename     string
	MediaType    string
	Bytes        []byte
	ApplyCreates *bool
	AttemptID    string
	// Combine makes one finding for records with the same title and severity.
	Combine bool
}

// IngestScannerImport mirrors ingestScannerImport.
func (s *service) IngestScannerImport(ctx context.Context, actor authz.Actor, in IngestInput) (*Ingested, error) {
	applyCreates := in.ApplyCreates == nil || *in.ApplyCreates
	mode := "ingest"
	if !applyCreates {
		mode = "ingest_without_apply"
	}
	mediaType := in.MediaType
	if mediaType == "" {
		mediaType = mediaTypeForImport(in.Filename, in.Bytes)
	}
	preview, err := s.PreviewScannerImport(ctx, actor, PreviewInput{
		EngagementID: in.EngagementID, Adapter: in.Adapter, Filename: in.Filename,
		MediaType: mediaType, Bytes: in.Bytes, AttemptID: in.AttemptID,
	}, mode)
	if err != nil {
		return nil, err
	}
	// The receipt and the ingest side effects commit together. An
	// overlapping retry waits on the run lock before reading the receipt.
	var result *Ingested
	var event *events.Event
	err = s.d.DB.WithTenant(ctx, actor.OrganisationID, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// Lock engagement FOR SHARE before locking import_runs FOR UPDATE so
		// ingest follows canonical parent-before-child lock order.
		var engStatus string
		var archivedAt *time.Time
		if err := q.QueryRow(ctx, `select e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, preview.Run.EngagementID, actor.OrganisationID).Scan(&engStatus, &archivedAt); err != nil {
			if isNoRows(err) {
				return errExchangeScope()
			}
			return err
		}
		if err := s.d.Checker.AssertActorEngagementAccess(ctx, actor, preview.Run.EngagementID); err != nil {
			return err
		}
		if err := assertWritable(engStatus, archivedAt); err != nil {
			return err
		}
		var runID string
		err := q.QueryRow(ctx, `select id from import_runs where organisation_id = $1 and id = $2 for update`, actor.OrganisationID, preview.Run.ID).Scan(&runID)
		if isNoRows(err) {
			return errExchangeScope()
		}
		if err != nil {
			return err
		}
		var receipt []byte
		if in.AttemptID != "" {
			err := q.QueryRow(ctx, `select metadata from audit_events
where organisation_id = $1 and target_type = 'import_run' and target_id = $2 and action = 'import.ingested' limit 1`,
				actor.OrganisationID, runID).Scan(&receipt)
			if err != nil && !isNoRows(err) {
				return err
			}
		}
		if receipt == nil && applyCreates {
			var ids []string
			for _, item := range preview.Items {
				if item.Action == "create" {
					ids = append(ids, item.ID)
				}
			}
			_, e, err := s.applyInScope(ctx, actor, runID, ids, in.Combine)
			if err != nil {
				return err
			}
			event = e
		}
		run, items, err := s.GetImportPreview(ctx, actor, runID)
		if err != nil {
			return err
		}
		applied := []Applied{}
		if applyCreates {
			for _, item := range items {
				if item.FindingID != nil {
					applied = append(applied, Applied{ItemID: item.ID, FindingID: *item.FindingID, AssetID: item.AssetID})
				}
			}
		}
		summaryItems := make([]scanner.SummaryItem, len(items))
		for i, item := range items {
			summaryItems[i] = scanner.SummaryItem{Title: item.Title, Severity: item.Severity, Action: item.Action, AssetIdentifier: item.AssetIdentifier}
		}
		drafts := len(applied)
		var counts Summary
		if err := json.Unmarshal(run.Summary, &counts); err != nil {
			return err
		}
		if counts.Findings != nil {
			drafts = *counts.Findings
		}
		summary := scanner.SummariseIngest(in.Adapter, run.SourceFilename, summaryItems, drafts)
		if counts.Updated > 0 {
			summary.Note += fmt.Sprintf("\n\nExisting findings that gained assets: %d", counts.Updated)
		}
		result = &Ingested{Run: run, Items: items, Applied: applied, Publication: "draft", Summary: summary}
		if receipt != nil {
			var meta map[string]any
			_ = json.Unmarshal(receipt, &meta)
			noteID, ok1 := meta["noteId"].(string)
			timelineID, ok2 := meta["timelineId"].(string)
			if !ok1 || !ok2 {
				return errExchangeScope()
			}
			var found int
			err := q.QueryRow(ctx, `select
  (select count(*) from notes where id = $1 and organisation_id = $3 and engagement_id = $4 and deleted_at is null) +
  (select count(*) from timeline_events where id = $2 and organisation_id = $3 and engagement_id = $4)`,
				noteID, timelineID, actor.OrganisationID, run.EngagementID).Scan(&found)
			if err != nil {
				return err
			}
			if found != 2 {
				return errExchangeScope()
			}
			result.NoteID, result.TimelineID = noteID, timelineID
			return nil
		}
		noteID, err := s.createNote(ctx, actor, app.NoteInput{
			EngagementID: in.EngagementID, Title: "Scanner ingest (" + in.Adapter + ")",
			Body: summary.Note, Kind: "testing_journal", Visibility: "team",
		})
		if err != nil {
			return err
		}
		timelineID, err := s.createTimelineEntry(ctx, actor, app.TimelineInput{
			EngagementID: in.EngagementID, OccurredAt: time.Now(), Phase: "testing", Description: summary.Timeline,
		})
		if err != nil {
			return err
		}
		result.NoteID, result.TimelineID = noteID, timelineID
		return insertAudit(ctx, s.d, auditRow{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "import.ingested",
			TargetType: "import_run", TargetID: preview.Run.ID,
			Metadata: orderedJSON("engagementId", in.EngagementID, "adapter", in.Adapter, "applied", len(applied),
				"publication", "draft", "noteId", noteID, "timelineId", timelineID),
		})
	})
	if err != nil {
		return nil, err
	}
	if event != nil {
		s.d.Events.Emit(ctx, *event)
	}
	return result, nil
}

// workspaceScopeError mirrors WorkspaceScopeError (404 not_found).
func workspaceScopeError() *apperr.Error {
	e := apperr.NotFound("Record is not available in the active organisation")
	e.Name = "WorkspaceScopeError"
	return e
}

// requireWorkspaceEngagement mirrors requireEngagement in
// engagement-workspace.ts: assertEngagementAccess on actor.userId (for a
// service-account key that is the key creator, so a creator who lost org or
// engagement membership is refused even though preview skipped the check),
// then the engagement must exist in the organisation and be writable.
func (s *service) requireWorkspaceEngagement(ctx context.Context, actor authz.Actor, engagementID string) error {
	if _, err := s.d.Checker.AssertEngagementAccess(ctx, actor.UserID, actor.OrganisationID, engagementID); err != nil {
		return err
	}
	var status string
	var archivedAt *time.Time
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select e.status, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, engagementID, actor.OrganisationID).Scan(&status, &archivedAt)
	if isNoRows(err) {
		return workspaceScopeError()
	}
	if err != nil {
		return err
	}
	return assertWritable(status, archivedAt)
}

// createNote uses the engagements port when installed, else a faithful
// copy of createWorkspaceNote (requireEngagement, insert, audit).
// The fallback only runs if the EngagementWorkspace port is missing
// (engagements installs it at startup).
func (s *service) createNote(ctx context.Context, actor authz.Actor, in app.NoteInput) (string, error) {
	if ws := s.d.Services.EngagementWorkspace(); ws != nil {
		return ws.CreateNote(ctx, actor, in)
	}
	if err := s.requireWorkspaceEngagement(ctx, actor, in.EngagementID); err != nil {
		return "", err
	}
	content, _ := json.Marshal(map[string]string{"type": "doc", "text": in.Body})
	var id string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `insert into notes (organisation_id, engagement_id, title, kind, content, visibility, author_id)
values ($1, $2, $3, $4, $5::jsonb, $6, $7) returning id`, actor.OrganisationID, in.EngagementID, in.Title, in.Kind, string(content), in.Visibility, nullable(actor.UserID)).Scan(&id)
	if err != nil {
		return "", err
	}
	return id, insertAudit(ctx, s.d, auditRow{
		OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: in.Kind + ".created",
		TargetType: "note", TargetID: id, Metadata: orderedJSON("engagementId", in.EngagementID, "visibility", in.Visibility),
	})
}

// createTimelineEntry: see createNote.
func (s *service) createTimelineEntry(ctx context.Context, actor authz.Actor, in app.TimelineInput) (string, error) {
	if ws := s.d.Services.EngagementWorkspace(); ws != nil {
		return ws.CreateTimelineEntry(ctx, actor, in)
	}
	// Ingest entries are never client visible, so the service-account and
	// finding:approve checks of createTimelineEntry do not apply.
	if err := s.requireWorkspaceEngagement(ctx, actor, in.EngagementID); err != nil {
		return "", err
	}
	var id string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `insert into timeline_events (organisation_id, engagement_id, occurred_at, phase, description,
  commands, consultant_id, client_visible, attack_mappings)
values ($1, $2, $3, $4, $5, null, $6, false, '[]'::jsonb) returning id`, actor.OrganisationID, in.EngagementID, in.OccurredAt, in.Phase, in.Description, nullable(actor.UserID)).Scan(&id)
	if err != nil {
		return "", err
	}
	return id, insertAudit(ctx, s.d, auditRow{
		OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "timeline.entry.created",
		TargetType: "timeline_event", TargetID: id, Metadata: orderedJSON("engagementId", in.EngagementID),
	})
}
