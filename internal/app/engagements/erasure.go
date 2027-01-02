package engagements

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// ErasureScope covers archived and soft-deleted rows too. The latest date
// across the client controls the all-or-nothing maintenance operation.
type ErasureScope struct {
	Templates     int        `json:"templates"`
	Programmes    int        `json:"programmes"`
	Opportunities int        `json:"opportunities"`
	RiskMatrices  int        `json:"riskMatrices"`
	SLAPolicies   int        `json:"slaPolicies"`
	Contacts      int        `json:"contacts"`
	Engagements   int        `json:"engagements"`
	Findings      int        `json:"findings"`
	Reports       int        `json:"reports"`
	Versions      int        `json:"versions"`
	Evidence      int        `json:"evidence"`
	CleanupItems  int        `json:"cleanupItems"`
	Holds         int        `json:"holds"`
	RetainUntil   *time.Time `json:"retainUntil"`
	Blocked       bool       `json:"blocked"`
}

func clientScope(ctx context.Context, q db.Querier, org, id string) (ErasureScope, error) {
	var s ErasureScope
	err := q.QueryRow(ctx, `with eng as (select id,retain_until from engagements where organisation_id=$1 and client_id=$2),
 f as (select retain_until from findings where organisation_id=$1 and engagement_id in (select id from eng)),
 r as (select id,retain_until from reports where organisation_id=$1 and client_id=$2),
 ev as (select id,retention_until from evidence where organisation_id=$1 and client_id=$2 and retention_status <> 'destroyed'),
 dates as (select retain_until from eng union all select retain_until from f union all select retain_until from r union all select retention_until from ev)
 select (select count(*) from report_templates where organisation_id=$1 and client_id=$2),
 (select count(*) from programs where organisation_id=$1 and client_id=$2),
 (select count(*) from opportunities where organisation_id=$1 and client_id=$2),
 (select count(*) from risk_matrices where organisation_id=$1 and client_id=$2),
 (select count(*) from sla_policies where organisation_id=$1 and client_id=$2),
 (select count(*) from client_contacts where organisation_id=$1 and client_id=$2),
 (select count(*) from eng),(select count(*) from f),(select count(*) from r),
 (select count(*) from report_versions where organisation_id=$1 and report_id in (select id from r)),
 (select count(*) from ev),(select count(*) from evidence_legal_holds h join evidence e on e.id=h.evidence_id
 where e.organisation_id=$1 and e.client_id=$2 and h.released_at is null),
 (select count(*) from cleanup_items where organisation_id=$1 and engagement_id in (select id from eng)),
 max(retain_until),coalesce(max(retain_until)>now(),false) from dates`, org, id).Scan(&s.Templates, &s.Programmes, &s.Opportunities, &s.RiskMatrices, &s.SLAPolicies, &s.Contacts, &s.Engagements, &s.Findings, &s.Reports, &s.Versions, &s.Evidence, &s.Holds, &s.CleanupItems, &s.RetainUntil, &s.Blocked)
	s.Blocked = s.Blocked || s.Holds > 0
	return s, err
}

// ErasureReceipt deliberately omits client names, filenames and storage paths.
type ErasureReceipt struct {
	ErasureScope
	OrganisationID string    `json:"organisationId"`
	ClientID       string    `json:"clientId"`
	Status         string    `json:"status"`
	LocalFiles     int       `json:"localFiles"`
	Jobs           int       `json:"jobs"`
	RecordedAt     time.Time `json:"recordedAt"`
	Exclusions     string    `json:"exclusions"`
}

// EraseClient runs only from the offline maintenance CLI. Stop all app and
// worker processes first. Commit the deletion and its recovery marker together
// before touching files. A failed file cleanup can then be safely resumed.
func EraseClient(ctx context.Context, d *db.DB, root, org, id, confirm string) (ErasureReceipt, error) {
	return EraseClientWithAudit(ctx, d, &audit.Logger{DB: d}, root, org, id, confirm)
}

// EraseClientWithAudit runs client erasure and records its audit events via
// logger so SIEM queueing and redaction stay uniform with the rest of the app.
func EraseClientWithAudit(ctx context.Context, d *db.DB, logger *audit.Logger, root, org, id, confirm string) (ErasureReceipt, error) {
	if logger == nil {
		logger = &audit.Logger{DB: d}
	}
	org, id = strings.ToLower(org), strings.ToLower(id)
	if !db.IsUUID(org) || !db.IsUUID(id) || !filepath.IsAbs(root) {
		return ErasureReceipt{}, errors.New("supply organisation and client UUIDs and an absolute LOCAL_STORAGE_ROOT")
	}
	apply := confirm != ""
	if apply && confirm != "ERASE:"+id {
		return ErasureReceipt{}, errors.New("confirmation must be ERASE: followed by the client UUID")
	}
	r := ErasureReceipt{OrganisationID: org, ClientID: id, Status: "preview", RecordedAt: time.Now().UTC(), Exclusions: "Retained: append-only audit history and shared accounts. Check unlinked text and AI drafts, external deliveries, downloaded copies, replicas and backups separately. Backup expiry is operator-defined."}
	dir := filepath.Join(root, org, id)
	// Bind interrupted cleanups to the original storage location.
	rootID := uuid.NewString()
	var pending bool
	err := d.WithTenant(ctx, org, func(ctx context.Context) error {
		q := d.Q(ctx)
		var found string
		err := q.QueryRow(ctx, `select id from clients where organisation_id=$1 and id=$2 for update`, org, id).Scan(&found)
		if db.IsNoRows(err) {
			var raw []byte
			err = q.QueryRow(ctx, `select metadata from audit_events where organisation_id=$1 and target_type='client' and target_id=$2
   and action in ('client.erasure.pending','client.erasure.completed') order by created_at desc,id desc limit 1`, org, id).Scan(&raw)
			if db.IsNoRows(err) {
				return errors.New("client not found in this organisation")
			}
			if err != nil {
				return err
			}
			var saved struct {
				ErasureReceipt
				RootID string `json:"rootId"`
			}
			if err = json.Unmarshal(raw, &saved); err != nil {
				return err
			}
			r = saved.ErasureReceipt
			pending = r.Status == "storage pending"
			rootID = saved.RootID
			if pending && (!db.IsUUID(rootID) || r.ClientID != id || r.OrganisationID != org) {
				return errors.New("use the original storage location and client for pending cleanup")
			}
			return nil
		}
		if err != nil {
			return err
		}
		// Lock evidence before checking holds, matching PlaceLegalHold.
		if apply {
			for _, stmt := range []string{
				`select id from engagements where organisation_id=$1 and client_id=$2 for update`,
				`select id from reports where organisation_id=$1 and client_id=$2 for update`,
				`select id from findings where organisation_id=$1 and engagement_id in (select id from engagements where client_id=$2 and organisation_id=$1) for update`,
				`select id from evidence where organisation_id=$1 and client_id=$2 for update`,
			} {
				if _, err = q.Exec(ctx, stmt, org, id); err != nil {
					return err
				}
			}
		}
		if r.ErasureScope, err = clientScope(ctx, q, org, id); err != nil {
			return err
		}
		if r.Blocked {
			r.Status = "blocked"
		}
		// A local prefix includes obsolete exports no longer in export_keys.
		// Refuse mixed providers, inconsistent ownership or missing live objects.
		var mismatch bool
		if err = q.QueryRow(ctx, `select exists(
 select 1 from (select client_id,engagement_id from reports where organisation_id=$1 union all select client_id,engagement_id from evidence where organisation_id=$1) x
 join engagements e on e.id=x.engagement_id where (x.client_id=$2 or e.client_id=$2) and (x.client_id<>e.client_id or e.organisation_id<>$1))`, org, id).Scan(&mismatch); err != nil {
			return err
		}
		if mismatch {
			return errors.New("resolve inconsistent client references before erasure")
		}
		if err = checkLocalFiles(ctx, q, root, org, id, &r); err != nil {
			return err
		}
		if err = collectTargets(ctx, q, org, id); err != nil {
			return err
		}
		var running int
		if err = q.QueryRow(ctx, `select count(*),count(*) filter(where status='running') from background_jobs where organisation_id=$1 and id in (select id from erasure_jobs)`, org).Scan(&r.Jobs, &running); err != nil {
			return err
		}
		if running > 0 {
			r.Blocked = true
			r.Status = "blocked by running jobs"
		}
		if !apply || r.Blocked {
			return nil
		}
		for _, stmt := range []string{
			`delete from background_jobs where organisation_id=$1 and id in (select id from erasure_jobs)`,
			`delete from webhook_deliveries where organisation_id=$1 and id in (select id from erasure_deliveries)`,
			`delete from notification_deliveries where organisation_id=$1 and id in (select id from erasure_deliveries)`,
			`delete from notifications where organisation_id=$1 and id in (select id from erasure_notifications)`,
			`delete from comments where organisation_id=$1 and target_id::text in (select id::text from erasure_targets)`,
			`delete from evidence_annotations where organisation_id=$1 and source_evidence_id in (select id from erasure_targets) and output_evidence_id in (select id from erasure_targets)`,
			`delete from import_runs where organisation_id=$1 and engagement_id in (select id from erasure_targets)`,
			`delete from ai_assist_runs a where a.organisation_id=$1 and exists(
 select 1 from audit_events ev where ev.organisation_id=$1 and ev.action='ai.draft.generated'
 and ev.target_type='ai_assist_run' and ev.target_id=a.id::text and
 (ev.metadata->>'findingId' in (select id::text from erasure_targets)
 or ev.metadata->>'evidenceId' in (select id::text from erasure_targets)))`,
			`delete from saved_views where organisation_id=$1 and (filters->>'clientId'=$2::text or
 filters->>'engagementId' in (select id::text from engagements where organisation_id=$1 and client_id=$2::text::uuid))`,
			`delete from opportunities where organisation_id=$1 and client_id=$2`,
			`delete from engagements where organisation_id=$1 and client_id=$2`,
			`delete from clients where organisation_id=$1 and id=$2`,
		} {
			args := []any{org}
			if strings.Contains(stmt, "$2") {
				args = append(args, id)
			}
			if _, err = q.Exec(ctx, stmt, args...); err != nil {
				return err
			}
		}
		// The random filename ties the pending record to the original volume.
		// A missing mount may leave an empty directory at exactly the same path.
		marker, err := os.OpenFile(markerPath(root, rootID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errors.New("cannot create local storage recovery marker")
		}
		if err = marker.Close(); err != nil {
			return err
		}
		r.Status = "storage pending"
		pending = true
		return recordErasure(ctx, logger, r, "client.erasure.pending", rootID)
	})
	if err != nil {
		return ErasureReceipt{}, err
	}
	if !apply || !pending {
		return r, nil
	}
	if err = checkDirectory(root, org, id); err != nil {
		return r, err
	}
	marker := markerPath(root, rootID)
	if st, statErr := os.Lstat(marker); statErr != nil || !st.Mode().IsRegular() {
		return r, errors.New("missing recovery marker, mount the original storage volume before resuming")
	}
	if err = os.RemoveAll(dir); err != nil {
		return r, errors.New("local file cleanup incomplete, check permissions and repeat the same command")
	}
	if _, err = os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return r, errors.New("local file removal could not be verified")
	}
	if _, err = os.Lstat(marker); err != nil {
		return r, errors.New("storage volume changed during cleanup")
	}
	done := r
	done.Status = "completed"
	done.RecordedAt = time.Now().UTC()
	err = d.WithTenant(ctx, org, func(ctx context.Context) error {
		return recordErasure(ctx, logger, done, "client.erasure.completed", rootID)
	})
	if err != nil {
		return r, err
	}
	if err = os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return done, errors.New("receipt recorded but the empty recovery marker needs manual removal")
	}
	return done, nil
}

func markerPath(root, marker string) string {
	return filepath.Join(root, ".erasure-"+marker+".pending")
}

func recordErasure(ctx context.Context, logger *audit.Logger, r ErasureReceipt, action, rootID string) error {
	metadata := audit.MetadataMap(struct {
		ErasureReceipt
		RootID string `json:"rootId"`
	}{r, rootID})
	return logger.Record(ctx, audit.RequestMeta{}, audit.Event{
		OrganisationID: r.OrganisationID,
		Action:         action,
		TargetType:     "client",
		TargetID:       r.ClientID,
		Metadata:       metadata,
	})
}

func checkDirectory(root, org, id string) error {
	for i, p := range []string{root, filepath.Join(root, org), filepath.Join(root, org, id)} {
		info, err := os.Lstat(p)
		if i > 0 && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || !info.IsDir() {
			return errors.New("check local storage root and client directories, symbolic links are not allowed")
		}
	}
	return nil
}

func checkLocalFiles(ctx context.Context, q db.Querier, root, org, id string, r *ErasureReceipt) error {
	if err := checkDirectory(root, org, id); err != nil {
		return err
	}
	prefix := org + "/" + id + "/"
	files := map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, org, id), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("unexpected storage entry")
		}
		key, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(key)] = true
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot inventory local client storage")
	}
	r.LocalFiles = len(files)
	rows, err := q.Query(ctx, `select storage_provider,storage_key from evidence where organisation_id=$1 and client_id=$2 and retention_status <> 'destroyed'
 union all select 'local',k from report_versions v join reports r on r.id=v.report_id
 cross join lateral (select value k from jsonb_each_text(v.export_keys) union select v.storage_key_pdf union select v.storage_key_docx) keys
 where v.organisation_id=$1 and r.organisation_id=$1 and r.client_id=$2 and k is not null`, org, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var provider, key string
		if err = rows.Scan(&provider, &key); err != nil {
			return err
		}
		if provider != "local" || !strings.HasPrefix(key, prefix) || !files[key] {
			return fmt.Errorf("cannot verify a local object for client %s, check storage and restore missing files before erasure", id)
		}
	}
	return rows.Err()
}

// Jobs and comments use polymorphic IDs instead of foreign keys. Capture
// their scope before the engagement cascades remove the owning rows.
func collectTargets(ctx context.Context, q db.Querier, org, id string) error {
	statements := []string{
		`create temp table erasure_targets on commit drop as
 with eng as (select id from engagements where organisation_id=$1 and client_id=$2),
 rep as (select id from reports where organisation_id=$1 and client_id=$2)
 select $2::uuid id union select id from eng union select id from rep
 union select id from report_versions where organisation_id=$1 and report_id in (select id from rep)
 union select id from findings where organisation_id=$1 and engagement_id in (select id from eng)
 union select id from evidence where organisation_id=$1 and client_id=$2
 union select id from client_contacts where organisation_id=$1 and client_id=$2
 union select id from tasks where organisation_id=$1 and engagement_id in (select id from eng)
 union select id from assets where organisation_id=$1 and engagement_id in (select id from eng)
 union select id from import_runs where organisation_id=$1 and engagement_id in (select id from eng)
 union select id from programs where organisation_id=$1 and client_id=$2
 union select id from opportunities where organisation_id=$1 and client_id=$2
 union select id from report_templates where organisation_id=$1 and client_id=$2
 union select id from retest_attempts where organisation_id=$1 and finding_id in (select id from findings where organisation_id=$1 and engagement_id in (select id from eng))`,
		`create temp table erasure_notifications on commit drop as select id from notifications n where organisation_id=$1 and exists
 (select 1 from erasure_targets t where strpos(n.action_url,t.id::text)>0)`,
		`create temp table erasure_deliveries on commit drop as select id from notification_deliveries n where organisation_id=$1 and exists
 (select 1 from erasure_targets t where strpos(n.action_url,t.id::text)>0)
 union select id from webhook_deliveries w where w.organisation_id=$1 and exists
 (select 1 from erasure_targets t where strpos(w.payload::text,t.id::text)>0)`,
		`create temp table erasure_jobs on commit drop as select id from background_jobs j where organisation_id=$1 and
 (j.payload->>'deliveryId' in (select id::text from erasure_deliveries)
 or exists(select 1 from erasure_targets t where t.id::text in
 (j.payload->>'engagementId',j.payload->>'findingId',j.payload->>'reportId',j.payload->>'reportVersionId',
 j.payload->>'evidenceId',j.payload->>'clientId',j.payload->>'taskId',j.payload->>'importRunId')))`,
	}
	for i, stmt := range statements {
		args := []any{org}
		if i == 0 {
			args = append(args, id)
		}
		if _, err := q.Exec(ctx, stmt, args...); err != nil {
			return err
		}
	}
	return nil
}
