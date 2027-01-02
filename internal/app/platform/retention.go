package platform

import (
	"context"
	"errors"
	"fmt"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

// Ports src/server/services/retention.ts. evidence, evidence_legal_holds,
// findings, engagements and reports are RLS tables: request paths call these
// inside RunInOrganisation; the scheduled job runs them inside WithTenant.

type retentionCandidate struct {
	ID             string  `json:"id"`
	Filename       string  `json:"filename"`
	RetentionUntil db.Time `json:"retentionUntil"`
	SizeBytes      int64   `json:"sizeBytes"`
	// RetentionUntilLabel is formatDateTime(retentionUntil, timeZone).
	RetentionUntilLabel string `json:"retentionUntilLabel"`
}

// PreviewRetention mirrors previewRetention(organisationId, asOf).
func (h *handler) PreviewRetention(ctx context.Context, organisationID string, asOf time.Time, timeZone string) ([]retentionCandidate, error) {
	rows, err := h.d.DB.Q(ctx).Query(ctx, `select e.id, e.original_filename, e.retention_until, e.size_bytes from evidence e
where e.organisation_id = $1 and e.deleted_at is null and e.retention_status = 'active' and e.retention_until <= $2
  and not exists (select 1 from evidence_legal_holds h where h.organisation_id = e.organisation_id and h.evidence_id = e.id and h.released_at is null)
order by e.retention_until asc, e.id asc`, organisationID, asOf)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []retentionCandidate{}
	for rows.Next() {
		var c retentionCandidate
		if err := rows.Scan(&c.ID, &c.Filename, &c.RetentionUntil.Time, &c.SizeBytes); err != nil {
			return nil, err
		}
		c.RetentionUntilLabel = FormatDateTime(&c.RetentionUntil.Time, timeZone)
		out = append(out, c)
	}
	return out, rows.Err()
}

// RetentionActor mirrors RetentionActor.
type RetentionActor = SecurityActor

// LegalHold is the evidence_legal_holds row.
type LegalHold struct {
	ID         string
	EvidenceID string
}

// PlaceLegalHold mirrors placeLegalHold.
func (h *handler) PlaceLegalHold(ctx context.Context, actor RetentionActor, evidenceID, reason string) (LegalHold, error) {
	var hold LegalHold
	err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var target string
		err := q.QueryRow(ctx, `select id from evidence where id = $1 and organisation_id = $2 and deleted_at is null
and retention_status = 'active' limit 1 for update`, evidenceID, actor.OrganisationID).Scan(&target)
		if db.IsNoRows(err) {
			return apperr.Domain("Evidence was not found in this organisation")
		}
		if err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `insert into evidence_legal_holds (organisation_id, evidence_id, reason, placed_by)
values ($1, $2, $3, $4) returning id, evidence_id`, actor.OrganisationID, evidenceID, trimJS(reason), actor.UserID).Scan(&hold.ID, &hold.EvidenceID); err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "retention.legal_hold.placed", TargetType: "evidence", TargetID: evidenceID,
			Metadata: map[string]any{"holdId": hold.ID, "reason": trimJS(reason)},
		})
	})
	return hold, err
}

// ReleaseLegalHold mirrors releaseLegalHold.
func (h *handler) ReleaseLegalHold(ctx context.Context, actor RetentionActor, holdID string) (LegalHold, error) {
	var hold LegalHold
	err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
		err := h.d.DB.Q(ctx).QueryRow(ctx, `update evidence_legal_holds set released_at = now(), released_by = $3
where id = $1 and organisation_id = $2 and released_at is null returning id, evidence_id`,
			holdID, actor.OrganisationID, actor.UserID).Scan(&hold.ID, &hold.EvidenceID)
		if db.IsNoRows(err) {
			return apperr.Domain("Active legal hold was not found")
		}
		if err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "retention.legal_hold.released", TargetType: "evidence", TargetID: hold.EvidenceID,
			Metadata: map[string]any{"holdId": hold.ID},
		})
	})
	return hold, err
}

// PurgeOptions mirrors purgeExpiredEvidence options.
type PurgeOptions struct {
	ActorID      string
	Confirmation *string
	Provider     storage.Provider
	AsOf         time.Time
	Scheduled    bool
}

// PurgeResult mirrors { eligible, destroyed }.
type PurgeResult struct {
	Eligible  int `json:"eligible"`
	Destroyed int `json:"destroyed"`
}

// PurgeExpiredEvidence mirrors purgeExpiredEvidence. Storage deletion is
// network I/O; callers holding a tenant transaction must commit the claim
// first. Here every claim and finish runs in its own savepoint/tx.
func (h *handler) PurgeExpiredEvidence(ctx context.Context, organisationID string, o PurgeOptions) (PurgeResult, error) {
	if o.AsOf.IsZero() {
		o.AsOf = time.Now()
	}
	candidates, err := h.PreviewRetention(ctx, organisationID, o.AsOf, "UTC")
	if err != nil {
		return PurgeResult{}, err
	}
	expected := fmt.Sprintf("PURGE %d", len(candidates))
	if !o.Scheduled && (o.Confirmation == nil || *o.Confirmation != expected) {
		return PurgeResult{}, apperr.Domain("Type " + expected + " to confirm irreversible destruction")
	}
	provider := o.Provider
	if provider == nil {
		provider = h.d.Storage
	}
	if provider == nil && len(candidates) > 0 {
		// TS always had storage(); here it is nil until integrations-ops
		// provides it. Refuse before claiming, or the evidence would be left
		// deletion_pending with nothing able to finish it.
		return PurgeResult{}, apperr.ServerFault("Storage is not available")
	}
	destroyed := 0
	for _, c := range candidates {
		claimed := false
		err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			var id string
			err := q.QueryRow(ctx, `select id from evidence where id = $1 and organisation_id = $2 and deleted_at is null
and retention_status = 'active' and retention_until <= $3 for update`, c.ID, organisationID, o.AsOf).Scan(&id)
			if db.IsNoRows(err) {
				return nil
			}
			if err != nil {
				return err
			}
			var held bool
			if err := q.QueryRow(ctx, `select exists(select 1 from evidence_legal_holds where organisation_id = $1 and evidence_id = $2 and released_at is null)`, organisationID, id).Scan(&held); err != nil {
				return err
			}
			if held {
				return nil
			}
			if _, err := q.Exec(ctx, `update evidence set retention_status = 'deletion_pending', deleted_at = now() where id = $1 and organisation_id = $2`, id, organisationID); err != nil {
				return err
			}
			payload := map[string]any{"organisationId": organisationID, "evidenceId": id, "scheduled": o.Scheduled}
			if o.ActorID != "" {
				payload["actorId"] = o.ActorID
			}
			if imp, ok := audit.ImpersonationFrom(ctx); ok {
				payload["impersonatedBy"] = imp.ImpersonatedBy
				payload["impersonatedUserId"] = imp.ImpersonatedUserID
			}
			if _, err := q.Exec(ctx, `insert into background_jobs (organisation_id, type, idempotency_key, payload)
values ($1, 'retention.delete', $2, $3)`, organisationID, "retention.delete:"+id, rawJSON(payload)); err != nil {
				return err
			}
			claimed = true
			return nil
		})
		if err != nil {
			return PurgeResult{}, err
		}
		if !claimed {
			continue
		}
		ok, err := h.FinishEvidenceDeletion(ctx, organisationID, c.ID, o.ActorID, o.Scheduled, provider)
		if err != nil {
			logx.Error("retention.storage_delete_failed", map[string]any{
				"organisationId": organisationID, "evidenceId": c.ID, "errorType": fmt.Sprintf("%T", err),
			})
			continue
		}
		if ok {
			destroyed++
		}
	}
	return PurgeResult{Eligible: len(candidates), Destroyed: destroyed}, nil
}

// FinishEvidenceDeletion mirrors finishEvidenceDeletion.
func (h *handler) FinishEvidenceDeletion(ctx context.Context, organisationID, evidenceID, actorID string, scheduled bool, provider storage.Provider) (bool, error) {
	if provider == nil {
		return false, errors.New("storage provider is not available")
	}
	q := h.d.DB.Q(ctx)
	var storageProvider, storageKey, filename string
	var size int64
	err := q.QueryRow(ctx, `select storage_provider, storage_key, original_filename, size_bytes from evidence
where id = $1 and organisation_id = $2 and retention_status = 'deletion_pending'`, evidenceID, organisationID).Scan(&storageProvider, &storageKey, &filename, &size)
	if db.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if storageProvider != provider.Name() {
		return false, errors.New("Pending evidence belongs to a different storage provider")
	}
	if d, ok := provider.(storage.Destroyer); ok {
		err = d.Destroy(ctx, storageKey)
	} else {
		err = provider.Delete(ctx, storageKey)
	}
	if err != nil {
		return false, err
	}
	updated := false
	err = h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var id string
		err := q.QueryRow(ctx, `update evidence set retention_status = 'destroyed'
where id = $1 and organisation_id = $2 and retention_status = 'deletion_pending' returning id`, evidenceID, organisationID).Scan(&id)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		updated = true
		auditActorID := actorID
		metadata := map[string]any{"scheduled": scheduled, "filename": filename, "sizeBytes": size, "retainedMetadata": true}
		metadata = audit.ApplyImpersonation(ctx, &auditActorID, metadata)
		resolvedActor := ""
		if auditActorID != "" {
			metadata["requestedBy"] = auditActorID
			if db.IsUUID(auditActorID) {
				var existing string
				if err := q.QueryRow(ctx, `select id from users where id = $1::uuid`, auditActorID).Scan(&existing); err == nil {
					resolvedActor = existing
				} else if !db.IsNoRows(err) {
					return err
				}
			}
		}
		recordCtx := ctx
		if resolvedActor == "" && auditActorID != "" {
			recordCtx = audit.WithoutImpersonation(ctx)
		}
		return h.auditLogger().Record(recordCtx, audit.RequestMeta{}, audit.Event{
			OrganisationID: organisationID,
			ActorID:        resolvedActor,
			Action:         "retention.evidence.destroyed",
			TargetType:     "evidence",
			TargetID:       evidenceID,
			Metadata:       metadata,
		})
	})
	return updated, err
}

// SoftDeleted mirrors applyRetention's return value.
type SoftDeleted struct {
	Findings    int `json:"findings"`
	Reports     int `json:"reports"`
	Engagements int `json:"engagements"`
}

// ApplyRetention mirrors applyRetention(organisationId, asOf).
func (h *handler) ApplyRetention(ctx context.Context, organisationID string, asOf time.Time) (SoftDeleted, error) {
	var out SoftDeleted
	err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		heldEvidence := func(column string) string {
			return `select 1 from evidence_legal_holds lh where lh.organisation_id = $1 and lh.evidence_id = ` + column + ` and lh.released_at is null`
		}
		engagementHasHold := func(column string) string {
			return `exists (select 1 from evidence ev where ev.organisation_id = $1 and ev.engagement_id = ` + column + ` and exists (` + heldEvidence("ev.id") + `))`
		}
		// Lock parent rows before child rows (engagements -> reports -> findings)
		// to match canonical lock ordering across mutation services and prevent
		// deadlocks when retention runs concurrently with engagement edits.
		tag, err := q.Exec(ctx, `update engagements set deleted_at = $2, updated_at = $2
where organisation_id = $1 and deleted_at is null and retain_until <= $2 and not `+engagementHasHold("engagements.id"), organisationID, asOf)
		if err != nil {
			return err
		}
		out.Engagements = int(tag.RowsAffected())
		tag, err = q.Exec(ctx, `update reports set status = 'archived', updated_at = $2
where organisation_id = $1 and retain_until <= $2 and status <> 'archived'
  and not `+engagementHasHold("reports.engagement_id"), organisationID, asOf)
		if err != nil {
			return err
		}
		out.Reports = int(tag.RowsAffected())
		tag, err = q.Exec(ctx, `update findings set deleted_at = $2, updated_at = $2
where organisation_id = $1 and deleted_at is null and retain_until <= $2
  and not exists (select 1 from evidence_findings ef where ef.organisation_id = $1 and ef.finding_id = findings.id and exists (`+heldEvidence("ef.evidence_id")+`))
  and not `+engagementHasHold("findings.engagement_id"), organisationID, asOf)
		if err != nil {
			return err
		}
		out.Findings = int(tag.RowsAffected())
		if out.Findings > 0 || out.Reports > 0 || out.Engagements > 0 {
			return h.auditDirect(ctx, audit.Event{
				OrganisationID: organisationID, Action: "retention.apply", TargetType: "organisation", TargetID: organisationID,
				Metadata: map[string]any{"asOf": db.JSTime(asOf), "softDeleted": out},
			})
		}
		return nil
	})
	return out, err
}

// registerRetentionJobs installs the retention.* job handlers (formerly a
// callback into Node from internal/jobs) once the Jobs port exists.
func registerRetentionJobs(d *app.Deps) {
	jobs := d.Services.Jobs()
	if jobs == nil {
		// integrationsops.Provide installs Jobs before any Register
		// (internal/server/domains.go); nil only in package tests.
		return
	}
	h := &handler{d: d}
	jobs.RegisterHandler("retention.delete", func(ctx context.Context, organisationID string, payload map[string]any) error {
		org, _ := payload["organisationId"].(string)
		evidenceID, _ := payload["evidenceId"].(string)
		actorID, _ := payload["actorId"].(string)
		if !db.IsUUID(org) || !db.IsUUID(evidenceID) || (actorID != "" && !db.IsUUID(actorID)) || (organisationID != "" && org != organisationID) {
			return errors.New("Invalid evidence deletion job")
		}
		scheduled, _ := payload["scheduled"].(bool)
		// The TS job runner used the owner connection (no tenant scope).
		jobCtx := db.WithoutScope(ctx)
		impBy, _ := payload["impersonatedBy"].(string)
		impUser, _ := payload["impersonatedUserId"].(string)
		if db.IsUUID(impBy) && db.IsUUID(impUser) {
			jobCtx = audit.WithImpersonation(jobCtx, audit.Impersonation{
				ImpersonatedBy:     impBy,
				ImpersonatedUserID: impUser,
			})
		}
		_, err := h.FinishEvidenceDeletion(jobCtx, org, evidenceID, actorID, scheduled, d.Storage)
		return err
	})
	jobs.RegisterHandler("retention.process", func(ctx context.Context, organisationID string, payload map[string]any) error {
		org, _ := payload["organisationId"].(string)
		asOf, _ := payload["asOf"].(string)
		if !db.IsUUID(org) || asOf == "" || (organisationID != "" && org != organisationID) {
			return errors.New("Retention job payload is invalid")
		}
		when, err := time.Parse(time.RFC3339Nano, asOf)
		if err != nil {
			return errors.New("Retention job payload is invalid")
		}
		// Owner connection like the TS job runner; storage I/O stays outside
		// any long-lived transaction.
		ctx = db.WithoutScope(ctx)
		if _, err := h.ApplyRetention(ctx, org, when); err != nil {
			return err
		}
		_, err = h.PurgeExpiredEvidence(ctx, org, PurgeOptions{AsOf: when, Scheduled: true})
		return err
	})
}
