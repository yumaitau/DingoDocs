package findings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/logx"
	"dingodocs/internal/storage"
)

// Ports src/server/services/evidence.ts.

// EvidenceScopeError mirrors EvidenceScopeError (not mapped by apiError:
// the evidence download/preview routes turn it into
// 404 {"error":"Evidence was not found"}; elsewhere it is a 500/action msg).
func EvidenceScopeError(message string) *apperr.Error {
	if message == "" {
		message = "Evidence is not available in the active organisation"
	}
	e := apperr.Domain(message)
	e.Name = "EvidenceScopeError"
	return e
}

// IsEvidenceScopeError reports an EvidenceScopeError.
func IsEvidenceScopeError(err error) bool {
	e, ok := apperr.As(err)
	return ok && e.Name == "EvidenceScopeError"
}

// DuplicateError mirrors EvidenceDuplicateError.
type DuplicateError struct{ EvidenceID string }

func (e *DuplicateError) Error() string { return "Duplicate evidence already exists: " + e.EvidenceID }

// EvidenceActor is app.EvidenceActor.
type EvidenceActor = app.EvidenceActor

// UploadInput mirrors UploadEvidenceInput (Bytes instead of a stream).
type UploadInput struct {
	EngagementID      string
	Filename          string
	MediaType         string
	Bytes             []byte
	Classification    string
	RestrictionReason string
	RestrictedUserIDs []string
	RetentionUntil    *time.Time
	ReplaceEvidenceID string
	AssetIDs          []string
	AllowDuplicate    bool
}

// EvidenceService implements evidence behaviour and the app.Evidence port.
type EvidenceService struct {
	d *app.Deps
	// Storage overrides d.Storage (tests).
	Storage storage.Provider
	// HTTPClient is used for the malware scanner (tests).
	HTTPClient *http.Client
	// scanHandler registers the evidence.scan job handler (register.go).
	scanHandler *scanRegistration
	// uploadLimiter bounds per-actor upload bursts (upload_limits.go).
	rateMu        sync.Mutex
	uploadLimiter *uploadRateLimiter
}

// NewEvidenceService builds the service.
func NewEvidenceService(d *app.Deps) *EvidenceService { return &EvidenceService{d: d} }

func (s *EvidenceService) provider() (storage.Provider, error) {
	if s.Storage != nil {
		return s.Storage, nil
	}
	if s.d.Storage != nil {
		return s.d.Storage, nil
	}
	// d.Storage is installed by integrationsops.Provide in the server; this
	// local fallback serves package tests (same key layout and root).
	if s.d.Config.GetDefault("STORAGE_PROVIDER", "local") == "local" {
		return LocalStorage{Root: s.d.Config.GetDefault("LOCAL_STORAGE_ROOT", "./storage/data")}, nil
	}
	return nil, apperr.ServerFault("Evidence storage is not available")
}

func (s *EvidenceService) getenv(name string) string { return s.d.Config.Get(name) }

func (s *EvidenceService) assertActorScope(a EvidenceActor, clientID, engagementID string) error {
	if a.ClientIDs != nil && !slices.Contains(a.ClientIDs, clientID) {
		return EvidenceScopeError("Evidence belongs to another client")
	}
	if a.EngagementIDs != nil && !slices.Contains(a.EngagementIDs, engagementID) {
		return EvidenceScopeError("Evidence belongs to another engagement")
	}
	return nil
}

type uploadPrep struct {
	clientID       string
	retentionUntil *time.Time
}

// UploadBytes mirrors uploadEvidenceWith with an in-memory body: two short
// tenant transactions around the storage write; onStored runs inside the
// second one. Callers must not hold a tenant scope. Other domains use the
// port form UploadWith (port.go).
func (s *EvidenceService) UploadBytes(ctx context.Context, a EvidenceActor, in UploadInput, onStored func(ctx context.Context, row Evidence) error) (Evidence, error) {
	if in.Classification == "client_visible" && a.ServiceAccountID != "" {
		return Evidence{}, apperr.PermissionDenied(string(authz.EvidenceViewRestricted), "service accounts cannot upload client-visible evidence")
	}
	if a.ClientIDs != nil && in.Classification != "client_visible" {
		return Evidence{}, EvidenceScopeError("Client portal uploads must use client-visible classification")
	}
	upload, err := ValidateUpload(s.getenv, int64(len(in.Bytes)), in.MediaType, in.Filename)
	if err != nil {
		return Evidence{}, apperr.Domain(err.Error())
	}
	orgQuota, err := MaxEvidenceBytesPerOrg(s.getenv)
	if err != nil {
		return Evidence{}, apperr.ServerFault(err.Error())
	}
	if _, err := ValidateContentSignature(in.Bytes, in.MediaType); err != nil {
		return Evidence{}, apperr.Domain(err.Error())
	}
	sum := sha256.Sum256(in.Bytes)
	digest := hex.EncodeToString(sum[:])
	if !db.IsUUID(in.EngagementID) {
		return Evidence{}, EvidenceScopeError("")
	}

	var prep uploadPrep
	err = s.d.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		if a.ClientIDs != nil {
			if _, err := authz.RequirePortalEngagement(ctx, s.d.DB, a.OrganisationID, a.UserID, in.EngagementID, true); err != nil {
				return err
			}
		}
		var status string
		var archived *time.Time
		err := q.QueryRow(ctx, `select e.client_id, e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, in.EngagementID, a.OrganisationID).Scan(&prep.clientID, &status, &archived)
		if db.IsNoRows(err) {
			return EvidenceScopeError("")
		}
		if err != nil {
			return err
		}
		if err := s.assertActorScope(a, prep.clientID, in.EngagementID); err != nil {
			return err
		}
		if archived != nil || status == "archived" || status == "cancelled" {
			return apperr.EngagementReadOnly()
		}
		prep.retentionUntil = in.RetentionUntil
		if prep.retentionUntil == nil {
			var policy json.RawMessage
			// readClientReportDefaults: a missing client was swallowed.
			if err := q.QueryRow(ctx, `select retention_policy from clients where id = $1 and organisation_id = $2 and deleted_at is null limit 1`, prep.clientID, a.OrganisationID).Scan(&policy); err == nil {
				var p map[string]any
				_ = json.Unmarshal(policy, &p)
				if days, ok := p["evidenceDays"].(float64); ok && !math.IsNaN(days) && !math.IsInf(days, 0) && days > 0 && days <= 36500 {
					t := time.Now().Add(time.Duration(days * float64(24*time.Hour)))
					prep.retentionUntil = &t
				}
			}
		}
		if in.Classification == "client_visible" && a.ClientIDs == nil && !a.CanViewRestricted {
			return EvidenceScopeError("Client-visible evidence requires restricted-evidence permission")
		}
		if in.Classification == "restricted" && a.ClientIDs == nil && !a.CanViewRestricted {
			return EvidenceScopeError("Restricted evidence requires restricted-evidence permission")
		}
		var duplicate string
		var dupArgs db.Args
		dupWhere := []string{
			"ev.organisation_id = " + dupArgs.Add(a.OrganisationID),
			"ev.engagement_id = " + dupArgs.Add(in.EngagementID),
			"ev.sha256 = " + dupArgs.Add(digest),
			"ev.deleted_at is null",
		}
		dupWhere = append(dupWhere, evidenceVisibilitySQL(a, "ev", &dupArgs)...)
		err = q.QueryRow(ctx, `select ev.id from evidence ev where `+db.And(dupWhere...)+` limit 1`, dupArgs.Values()...).Scan(&duplicate)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if duplicate != "" && !in.AllowDuplicate && in.ReplaceEvidenceID == "" {
			return &DuplicateError{EvidenceID: duplicate}
		}
		if in.ReplaceEvidenceID != "" {
			target, err := s.GetForAccess(ctx, a, in.ReplaceEvidenceID)
			if err != nil {
				return err
			}
			if target.EngagementID != in.EngagementID {
				return EvidenceScopeError("Evidence belongs to another engagement")
			}
		}
		if orgQuota > 0 {
			used, err := evidenceStorageUsed(ctx, q, a.OrganisationID)
			if err != nil {
				return err
			}
			incoming := int64(len(in.Bytes))
			if incoming > orgQuota || used > orgQuota-incoming {
				return StorageQuotaExceededError(orgQuota, a.ClientIDs != nil)
			}
		}
		return nil
	})
	if err != nil {
		return Evidence{}, err
	}

	provider, err := s.provider()
	if err != nil {
		return Evidence{}, err
	}
	scannerConfigured := s.getenv("MALWARE_SCAN_URL") != ""
	if scannerConfigured && s.scanHandler != nil && !s.scanHandler.ensure() {
		logx.Warn("evidence.scan_handler_unavailable", map[string]any{"organisationId": a.OrganisationID})
	}
	key := a.OrganisationID + "/" + prep.clientID + "/" + in.EngagementID + "/" + upload.StorageKey
	stored, err := provider.Put(ctx, storage.PutInput{Key: key, Body: bytes.NewReader(in.Bytes), MediaType: in.MediaType, ExpectedSize: int64(len(in.Bytes))})
	if err != nil {
		return Evidence{}, err
	}
	var row Evidence
	err = s.d.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var engStatus string
		var engArchived *time.Time
		if err := q.QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1 for share of e, c`, in.EngagementID, a.OrganisationID).Scan(&engStatus, &engArchived); db.IsNoRows(err) {
			return EvidenceScopeError("")
		} else if err != nil {
			return err
		}
		if a.ClientIDs != nil {
			g, err := authz.ScanPortalGrant(q.QueryRow(ctx, authz.PortalEngagementSQL+" and e.id = $3 order by "+authz.PortalGrantPriorityOrder+" limit 1 for share of cc, ec", a.OrganisationID, a.UserID, in.EngagementID))
			if db.IsNoRows(err) || (err == nil && !authz.CanWritePortal(g.AccessLevel)) {
				return authz.PortalNotFound()
			}
			if err != nil {
				return err
			}
		}
		if err := s.assertActorScope(a, prep.clientID, in.EngagementID); err != nil {
			return err
		}
		if engArchived != nil || engStatus == "archived" || engStatus == "cancelled" {
			return apperr.EngagementReadOnly()
		}
		if orgQuota > 0 {
			if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`, "evidence-quota:"+a.OrganisationID); err != nil {
				return err
			}
			used, err := evidenceStorageUsed(ctx, q, a.OrganisationID)
			if err != nil {
				return err
			}
			if stored.Size > orgQuota || used > orgQuota-stored.Size {
				return StorageQuotaExceededError(orgQuota, a.ClientIDs != nil)
			}
		}
		version := 1
		var parentID *string
		if in.ReplaceEvidenceID != "" {
			target, err := s.GetForAccess(ctx, a, in.ReplaceEvidenceID)
			if err != nil {
				return err
			}
			if target.EngagementID != in.EngagementID {
				return EvidenceScopeError("Evidence belongs to another engagement")
			}
			rootID := target.ID
			if target.ParentID != nil {
				rootID = *target.ParentID
			}
			// Lock the root evidence row to serialise concurrent replacements of the same chain.
			var lockedRoot string
			if err := q.QueryRow(ctx, `select id from evidence where id = $1 and organisation_id = $2 and engagement_id = $3 limit 1 for update`,
				rootID, a.OrganisationID, in.EngagementID).Scan(&lockedRoot); db.IsNoRows(err) {
				return EvidenceScopeError("")
			} else if err != nil {
				return err
			}
			parentID = &rootID
			var latest int
			if err := q.QueryRow(ctx, `select coalesce(max(version), 0) from evidence where organisation_id = $1 and (id = $2 or parent_id = $2)
and deleted_at is null`, a.OrganisationID, rootID).Scan(&latest); err != nil {
				return err
			}
			version = max(target.Version, latest) + 1
		}
		restrictions, _ := json.Marshal(restrictionsJSON(in.RestrictionReason, in.RestrictedUserIDs))
		encryption, _ := json.Marshal(stored.EncryptionMetadata)
		if stored.EncryptionMetadata == nil {
			encryption = []byte("{}")
		}
		scanStatus, scanResult := "pending", []byte("{}")
		if !scannerConfigured {
			scanStatus = "unavailable"
			scanResult, _ = json.Marshal(map[string]string{"engine": "not-configured", "scannedAt": db.JSTime(time.Now())})
		}
		var uploadedBy any
		if a.UserID != "" {
			uploadedBy = a.UserID
		}
		var err error
		row, err = scanEvidence(q.QueryRow(ctx, `insert into evidence
(organisation_id, client_id, engagement_id, parent_id, original_filename, storage_provider, storage_key, media_type,
 size_bytes, sha256, uploaded_by, classification, restrictions, retention_until, encryption_metadata, version,
 malware_scan_status, malware_scan_result)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::text::evidence_classification,$13,$14,$15,$16,$17,$18)
returning `+evidenceColumns(""),
			a.OrganisationID, prep.clientID, in.EngagementID, parentID, upload.SafeName, provider.Name(), stored.Key,
			strings.ToLower(in.MediaType), stored.Size, stored.SHA256, uploadedBy, in.Classification, restrictions,
			prep.retentionUntil, encryption, version, scanStatus, scanResult))
		if err != nil {
			return err
		}
		if len(in.AssetIDs) > 0 {
			ids := uniqueStrings(in.AssetIDs)
			if !allUUIDs(ids) {
				return EvidenceScopeError("One or more linked assets are unavailable")
			}
			rows, err := q.Query(ctx, `select id from assets where organisation_id = $1 and engagement_id = $2
and id = any($3::uuid[]) and deleted_at is null`, a.OrganisationID, in.EngagementID, ids)
			if err != nil {
				return err
			}
			var valid []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				valid = append(valid, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if len(valid) != len(ids) {
				return EvidenceScopeError("One or more linked assets are unavailable")
			}
			for _, id := range valid {
				if _, err := q.Exec(ctx, `insert into asset_evidence (organisation_id, asset_id, evidence_id) values ($1,$2,$3)`,
					a.OrganisationID, id, row.ID); err != nil {
					return err
				}
			}
		}
		payload, _ := json.Marshal(map[string]string{"evidenceId": row.ID})
		if _, err := q.Exec(ctx, `insert into background_jobs (organisation_id, type, payload, idempotency_key)
values ($1, 'evidence.scan', $2, $3)`, a.OrganisationID, payload, "evidence.scan:"+row.ID); err != nil {
			return err
		}
		auditActorID := a.UserID
		auditMeta := audit.ApplyImpersonation(ctx, &auditActorID, map[string]any{"engagementId": in.EngagementID, "classification": in.Classification,
			"sha256": stored.SHA256, "version": version})
		var auditActor any = uploadedBy
		if auditActorID != "" {
			auditActor = auditActorID
		}
		metadata, _ := json.Marshal(auditMeta)
		if _, err := q.Exec(ctx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1,$2,'evidence.uploaded','evidence',$3,$4)`, a.OrganisationID, auditActor, row.ID, metadata); err != nil {
			return err
		}
		if onStored != nil {
			return onStored(ctx, row)
		}
		return nil
	})
	if err != nil {
		cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancelCleanup()
		if d, ok := provider.(storage.Destroyer); ok {
			_ = d.Destroy(cleanup, stored.Key)
		} else {
			_ = provider.Delete(cleanup, stored.Key)
		}
		return Evidence{}, err
	}
	return row, nil
}

// restrictionsJSON mirrors {reason, userIds} where undefined keys vanish.
func restrictionsJSON(reason string, userIDs []string) map[string]any {
	out := map[string]any{}
	if reason != "" {
		out["reason"] = reason
	}
	if userIDs != nil {
		out["userIds"] = userIDs
	}
	return out
}

// GetForAccess mirrors getEvidenceForAccess (uses Q(ctx)).
func (s *EvidenceService) GetForAccess(ctx context.Context, a EvidenceActor, evidenceID string) (Evidence, error) {
	if !db.IsUUID(evidenceID) {
		return Evidence{}, EvidenceScopeError("")
	}
	row, err := scanEvidence(s.d.DB.Q(ctx).QueryRow(ctx, `select `+evidenceColumns("ev")+` from evidence ev
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ev.id = $1 and ev.organisation_id = $2 and ev.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, evidenceID, a.OrganisationID))
	if db.IsNoRows(err) {
		return row, EvidenceScopeError("")
	}
	if err != nil {
		return row, err
	}
	if err := s.assertActorScope(a, row.ClientID, row.EngagementID); err != nil {
		return row, err
	}
	if a.ClientIDs != nil && row.Classification != "client_visible" {
		return row, EvidenceScopeError("Evidence is not client visible")
	}
	if row.Classification == "restricted" && !a.CanViewRestricted {
		return row, EvidenceScopeError("Restricted evidence permission is required")
	}
	named := row.restrictionSet().UserIDs
	if len(named) > 0 && (a.ServiceAccountID != "" || (!slices.Contains(named, a.UserID) && (row.UploadedBy == nil || *row.UploadedBy != a.UserID))) {
		return row, EvidenceScopeError("Evidence is restricted to named users")
	}
	if row.QuarantinedAt != nil || row.MalwareScanStatus == "infected" {
		return row, EvidenceScopeError("Evidence is quarantined")
	}
	if row.MalwareScanStatus == "pending" {
		return row, EvidenceScopeError("Evidence is awaiting a malware scan")
	}
	return row, nil
}

// AccessCondition mirrors evidenceAccessCondition for alias (app.Evidence).
func (s *EvidenceService) AccessCondition(v app.EvidenceViewer, alias string, args app.ArgAdder) string {
	return AccessConditionSQL(v, alias, args)
}

// AccessConditionSQL is the pure form of evidenceAccessCondition.
func AccessConditionSQL(v app.EvidenceViewer, alias string, args app.ArgAdder) string {
	p := alias + "."
	named := p + "restrictions->'userIds'"
	count := "(case when jsonb_typeof(" + named + ") = 'array' then jsonb_array_length(" + named + ") else 0 end)"
	parts := []string{
		p + "deleted_at is null",
		p + "quarantined_at is null",
		p + "malware_scan_status not in ('infected', 'pending')",
	}
	if v.ClientVisibleOnly {
		parts = append(parts, p+"classification = 'client_visible'")
	}
	if !v.CanViewRestricted {
		parts = append(parts, p+"classification <> 'restricted'")
	}
	if v.UserID != "" {
		user := args.Add(v.UserID)
		parts = append(parts, "("+count+" = 0 or "+named+" ? "+user+"::text or "+p+"uploaded_by::text = "+user+"::text)")
	} else {
		parts = append(parts, count+" = 0")
	}
	return "(" + strings.Join(parts, " and ") + ")"
}

// ScopedActor mirrors scopedEvidenceActor (app.Evidence; uses Q(ctx)).
func (s *EvidenceService) ScopedActor(ctx context.Context, organisationID, userID string, roles []authz.Role) (EvidenceActor, error) {
	a := EvidenceActor{OrganisationID: organisationID, UserID: userID}
	internal, orgWide := false, false
	for _, r := range roles {
		if authz.HasPermission(r, authz.EvidenceViewRestricted) {
			a.CanViewRestricted = true
		}
		if r != authz.ClientAdministrator && r != authz.ClientUser {
			internal = true
		}
		if authz.IsOrganisationWideRole(string(r)) {
			orgWide = true
		}
	}
	q := s.d.DB.Q(ctx)
	if internal {
		if !orgWide {
			rows, err := q.Query(ctx, `select em.engagement_id from engagement_members em
join engagements e on e.id = em.engagement_id and e.organisation_id = em.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where em.organisation_id = $1 and em.user_id = $2 and em.deleted_at is null and e.deleted_at is null and c.deleted_at is null`, organisationID, userID)
			if err != nil {
				return a, err
			}
			a.EngagementIDs = []string{}
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return a, err
				}
				a.EngagementIDs = append(a.EngagementIDs, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return a, err
			}
		}
		return a, nil
	}
	rows, err := q.Query(ctx, authz.PortalEngagementSQL, organisationID, userID)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	a.ClientIDs, a.EngagementIDs = []string{}, []string{}
	for rows.Next() {
		g, err := authz.ScanPortalGrant(rows)
		if err != nil {
			return a, err
		}
		if !slices.Contains(a.ClientIDs, g.ClientID) {
			a.ClientIDs = append(a.ClientIDs, g.ClientID)
		}
		a.EngagementIDs = append(a.EngagementIDs, g.ID)
	}
	return a, rows.Err()
}

// Locator mirrors getEvidenceLocator.
func (s *EvidenceService) Locator(ctx context.Context, org, evidenceID string) (string, error) {
	var engagementID string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select ev.engagement_id from evidence ev
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where ev.id = $1 and ev.organisation_id = $2 and ev.deleted_at is null and e.deleted_at is null and c.deleted_at is null limit 1`, evidenceID, org).Scan(&engagementID)
	if db.IsNoRows(err) {
		return "", EvidenceScopeError("")
	}
	return engagementID, err
}

// AuditDownload mirrors auditEvidenceDownload.
func (s *EvidenceService) AuditDownload(ctx context.Context, a EvidenceActor, row Evidence, action string) error {
	actorID := a.UserID
	meta := audit.ApplyImpersonation(ctx, &actorID, map[string]any{"engagementId": row.EngagementID, "classification": row.Classification, "version": row.Version})
	metadata, _ := json.Marshal(meta)
	var actor any
	if actorID != "" {
		actor = actorID
	}
	_, err := s.d.DB.Q(ctx).Exec(ctx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1,$2,$3,'evidence',$4,$5)`, a.OrganisationID, actor, action, row.ID, metadata)
	return err
}

// evidenceVisibilitySQL returns the SQL predicates restricting evidence rows to
// those visible to actor a in listings and duplicate checks. Portal callers
// never see quarantined, infected, or pending-scan rows; internal callers keep
// seeing status badges in the engagement register.
func evidenceVisibilitySQL(a EvidenceActor, alias string, args *db.Args) []string {
	p := alias + "."
	var where []string
	if a.ClientIDs != nil {
		where = append(where,
			p+"classification = 'client_visible'",
			p+"quarantined_at is null",
			p+"malware_scan_status not in ('infected', 'pending')",
		)
	}
	if !a.CanViewRestricted {
		where = append(where, p+"classification <> 'restricted'")
	}
	named := p + "restrictions->'userIds'"
	count := "(case when jsonb_typeof(" + named + ") = 'array' then jsonb_array_length(" + named + ") else 0 end)"
	viewerID := a.UserID
	if a.ServiceAccountID != "" {
		viewerID = ""
	}
	if viewerID != "" {
		u := args.Add(viewerID)
		where = append(where, "("+count+" = 0 or "+named+" ? "+u+"::text or "+p+"uploaded_by::text = "+u+"::text)")
	} else {
		where = append(where, count+" = 0")
	}
	return where
}

// ListEngagement mirrors listEngagementEvidence.
func (s *EvidenceService) ListEngagement(ctx context.Context, a EvidenceActor, engagementID string) ([]Evidence, error) {
	var args db.Args
	where := []string{"ev.organisation_id = " + args.Add(a.OrganisationID), "ev.engagement_id = " + args.Add(engagementID), "ev.deleted_at is null", "e.deleted_at is null", "c.deleted_at is null"}
	where = append(where, evidenceVisibilitySQL(a, "ev", &args)...)
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select `+evidenceColumns("ev")+` from evidence ev
join engagements e on e.id = ev.engagement_id and e.organisation_id = ev.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where `+db.And(where...)+` order by ev.created_at desc, ev.id desc`, args.Values()...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Evidence{}
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

var defaultMalwareScanClient = &http.Client{
	Transport: http.DefaultTransport.(*http.Transport).Clone(),
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return fmt.Errorf("redirect refused")
	},
}

// Read returns the stored bytes for a row, bounded to absoluteMaxUploadBytes.
func (s *EvidenceService) Read(ctx context.Context, key string) ([]byte, error) {
	return s.ReadLimited(ctx, key, absoluteMaxUploadBytes)
}

// ReadLimited returns at most maxBytes from the stored object.
func (s *EvidenceService) ReadLimited(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	provider, err := s.provider()
	if err != nil {
		return nil, err
	}
	rc, err := provider.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, apperr.Domain("Evidence object exceeds maximum allowed size")
	}
	return data, nil
}

// CreateAnnotation mirrors createEvidenceAnnotation. Callers must not hold
// a tenant scope (the upload opens its own).
func (s *EvidenceService) CreateAnnotation(ctx context.Context, a EvidenceActor, evidenceID, engagementID string, ops []AnnotationOperation) (Evidence, error) {
	if len(ops) == 0 {
		return Evidence{}, apperr.Domain("At least one annotation is required")
	}
	var source Evidence
	err := s.d.DB.WithTenant(ctx, a.OrganisationID, func(ctx context.Context) error {
		var err error
		source, err = s.GetForAccess(ctx, a, evidenceID)
		if err != nil {
			return err
		}
		var status string
		var archived *time.Time
		err = s.d.DB.Q(ctx).QueryRow(ctx, `select e.status::text, e.archived_at from engagements e
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where e.id = $1 and e.organisation_id = $2 and e.deleted_at is null and c.deleted_at is null limit 1`, source.EngagementID, a.OrganisationID).Scan(&status, &archived)
		if db.IsNoRows(err) {
			return EvidenceScopeError("")
		}
		if err != nil {
			return err
		}
		if archived != nil || status == "archived" || status == "cancelled" {
			return apperr.EngagementReadOnly()
		}
		if a.ClientIDs != nil {
			_, err = authz.RequirePortalEngagement(ctx, s.d.DB, a.OrganisationID, a.UserID, source.EngagementID, true)
		}
		return err
	})
	if err != nil {
		return Evidence{}, err
	}
	if engagementID != "" && source.EngagementID != engagementID {
		return Evidence{}, EvidenceScopeError("Evidence belongs to another engagement")
	}
	if !strings.HasPrefix(source.MediaType, "image/") {
		return Evidence{}, apperr.Domain("Only image evidence can be annotated")
	}
	raw, err := s.Read(ctx, source.StorageKey)
	if err != nil {
		return Evidence{}, err
	}
	output, err := ApplyAnnotationOperations(raw, ops)
	if err != nil {
		return Evidence{}, apperr.Domain(err.Error())
	}
	r := source.restrictionSet()
	var retention *time.Time
	if source.RetentionUntil != nil {
		t := source.RetentionUntil.Time
		retention = &t
	}
	base := source.OriginalFilename
	if i := strings.LastIndex(base, "."); i >= 0 && !strings.Contains(base[i:], "/") && i < len(base)-1 {
		base = base[:i]
	}
	derived, err := s.UploadBytes(ctx, a, UploadInput{
		EngagementID: source.EngagementID, Filename: base + "-annotated.png", MediaType: "image/png", Bytes: output,
		Classification: source.Classification, RestrictionReason: r.Reason, RestrictedUserIDs: r.UserIDs,
		RetentionUntil: retention, ReplaceEvidenceID: source.ID, AllowDuplicate: true,
	}, func(ctx context.Context, row Evidence) error {
		q := s.d.DB.Q(ctx)
		data, _ := json.Marshal(map[string]any{"operations": ops})
		if _, err := q.Exec(ctx, `insert into evidence_annotations (organisation_id, source_evidence_id, output_evidence_id, author_id, annotation_data)
values ($1,$2,$3,$4,$5)`, a.OrganisationID, source.ID, row.ID, a.UserID, data); err != nil {
			return err
		}
		types := make([]string, len(ops))
		for i, op := range ops {
			types[i] = op.Type
		}
		auditActorID := a.UserID
		meta := audit.ApplyImpersonation(ctx, &auditActorID, map[string]any{"sourceEvidenceId": source.ID, "operationTypes": types})
		metadata, _ := json.Marshal(meta)
		_, err := q.Exec(ctx, `insert into audit_events (organisation_id, actor_id, action, target_type, target_id, metadata)
values ($1,$2,'evidence.annotation.created','evidence',$3,$4)`, a.OrganisationID, auditActorID, row.ID, metadata)
		return err
	})
	return derived, err
}

// ScanJob mirrors scanEvidenceJob. System path: the job runs without a
// request principal (TS used the owner pool too).
func (s *EvidenceService) ScanJob(ctx context.Context, evidenceID string) error {
	return s.ScanJobForOrg(ctx, "", evidenceID)
}

// ScanJobForOrg runs scanEvidenceJob scoped to organisationID when supplied
// by the background job dispatcher.
func (s *EvidenceService) ScanJobForOrg(ctx context.Context, organisationID, evidenceID string) error {
	if !db.IsUUID(evidenceID) || (organisationID != "" && !db.IsUUID(organisationID)) {
		return errors.New("Invalid evidence scan job")
	}
	q := s.d.DB.System()
	var row Evidence
	var err error
	if organisationID != "" {
		row, err = scanEvidence(q.QueryRow(ctx, `select `+evidenceColumns("")+` from evidence where id = $1 and organisation_id = $2 limit 1`, evidenceID, organisationID))
	} else {
		row, err = scanEvidence(q.QueryRow(ctx, `select `+evidenceColumns("")+` from evidence where id = $1 limit 1`, evidenceID))
	}
	if db.IsNoRows(err) || (err == nil && row.DeletedAt != nil) {
		return nil
	}
	if err != nil {
		return err
	}
	endpoint := s.getenv("MALWARE_SCAN_URL")
	now := db.JSTime(time.Now())
	if endpoint == "" {
		result, _ := json.Marshal(map[string]string{"engine": "not-configured", "scannedAt": now})
		_, err := q.Exec(ctx, `update evidence set malware_scan_status = 'unavailable', malware_scan_result = $1
where id = $2 and organisation_id = $3 and deleted_at is null`, result, evidenceID, row.OrganisationID)
		return err
	}
	content, err := s.Read(ctx, row.StorageKey)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(content))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Content-Sha256", row.SHA256)
	client := s.HTTPClient
	if client == nil {
		client = defaultMalwareScanClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("Malware scanner returned %d", resp.StatusCode)
	}
	var result struct {
		Clean     *bool   `json:"clean"`
		Engine    *string `json:"engine"`
		Signature *string `json:"signature"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return err
	}
	if result.Clean == nil {
		return errors.New("Malware scanner response did not include a boolean clean field")
	}
	clean := *result.Clean
	return s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		tx := s.d.DB.Q(ctx)
		status := "clean"
		var quarantined any
		if !clean {
			status, quarantined = "infected", time.Now()
		}
		scan := map[string]any{"scannedAt": db.JSTime(time.Now())}
		if result.Engine != nil {
			scan["engine"] = *result.Engine
		}
		if result.Signature != nil {
			scan["signature"] = *result.Signature
		}
		scanJSON, _ := json.Marshal(scan)
		tag, err := tx.Exec(ctx, `update evidence set malware_scan_status = $1, malware_scan_result = $2, quarantined_at = coalesce(quarantined_at, $3)
where id = $4 and organisation_id = $5 and deleted_at is null`,
			status, scanJSON, quarantined, evidenceID, row.OrganisationID)
		if err != nil {
			return err
		}
		if clean || tag.RowsAffected() == 0 {
			return nil
		}
		meta := map[string]any{}
		if result.Engine != nil {
			meta["engine"] = *result.Engine
		}
		if result.Signature != nil {
			meta["signature"] = *result.Signature
		}
		metaJSON, _ := json.Marshal(meta)
		_, err = tx.Exec(ctx, `insert into audit_events (organisation_id, action, target_type, target_id, metadata)
values ($1,'evidence.quarantined','evidence',$2,$3)`, row.OrganisationID, row.ID, metaJSON)
		return err
	})
}
