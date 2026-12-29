package findings

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Remove takes findings that were never published off an engagement, for
// example false positives from a scan. All of them go or none do. It is a soft
// delete: the identifier stays taken, because clients' access to a report's
// findings is matched by identifier, and a later import of the same scanner
// record is still recognised and skipped.
func (s *Service) Remove(ctx context.Context, a Actor, engagementID string, ids []string, reason string, canApprove bool) error {
	ids = uniqueStrings(ids)
	switch {
	case len(ids) == 0:
		return fail("Select at least one finding")
	case len(ids) > 100:
		return fail("Up to 100 findings can be removed at a time")
	case !allUUIDs(ids):
		return errInvalidUUID
	}
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a.OrganisationID, engagementID); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select f.id, f.identifier, f.status::text, f.published_at is not null, exists (
  select 1 from reports r join report_versions v on v.report_id = r.id and v.organisation_id = r.organisation_id
  where r.organisation_id = f.organisation_id and r.engagement_id = f.engagement_id and (v.immutable or v.client_visible)
    and v.content->'findings' @> jsonb_build_array(jsonb_build_object('identifier', f.identifier)))
from findings f where f.organisation_id = $1 and f.engagement_id = $2 and f.id = any($3::uuid[]) and f.deleted_at is null order by f.id for update`,
			a.OrganisationID, engagementID, ids)
		if err != nil {
			return err
		}
		type candidate struct {
			id, identifier, status string
			published, issued      bool
		}
		var list []candidate
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.id, &c.identifier, &c.status, &c.published, &c.issued); err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(list) != len(ids) {
			return ScopeError("")
		}
		for _, c := range list {
			switch {
			case c.published:
				return fail(c.identifier + " has been published, so it cannot be removed. Close it or hide it from the client instead.")
			case c.issued:
				return fail(c.identifier + " is in a report that has been issued or shared, so it cannot be removed.")
			case !canApprove && !slices.Contains(editableStatuses, c.status):
				return fail(c.identifier + " is in review. Ask someone who can approve findings to remove it.")
			}
		}
		if _, err := q.Exec(ctx, `update findings set deleted_at = now(), updated_at = now() where organisation_id = $1 and id = any($2::uuid[])`, a.OrganisationID, ids); err != nil {
			return err
		}
		for _, c := range list {
			metadata := map[string]any{"engagementId": engagementID, "identifier": c.identifier, "status": c.status}
			if reason != "" {
				metadata["reason"] = reason
			}
			if err := s.audit(ctx, a, auditRow{Action: "finding.removed", TargetType: "finding", TargetID: c.id, Metadata: metadata}); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemovedFinding is the compact summary shown in the Removed findings panel
// so a tester can recover an accidentally removed draft finding.
type RemovedFinding struct {
	ID         string  `json:"id"`
	Identifier string  `json:"identifier"`
	Title      string  `json:"title"`
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	DeletedAt  db.Time `json:"deletedAt"`
	CanRestore bool    `json:"canRestore"`
}

// restorableFindingSQL restricts Removed findings listing and restoration to
// unpublished findings whose latest deletion was a manual Remove (excluding
// retention-expired deletions, import-undo soft deletes including findings
// manually removed then restored then later undone, published findings, and
// findings frozen in an immutable or client-visible report version).
const restorableFindingSQL = `f.deleted_at is not null
  and f.published_at is null
  and (f.retain_until is null or f.retain_until > now())
  and exists (
    select 1 from audit_events rm
    where rm.organisation_id = f.organisation_id
      and rm.action = 'finding.removed'
      and rm.target_type = 'finding'
      and rm.target_id = f.id::text
      and not exists (
        select 1 from audit_events rs
        where rs.organisation_id = f.organisation_id
          and rs.action = 'finding.restored'
          and rs.target_type = 'finding'
          and rs.target_id = f.id::text
          and rs.created_at > rm.created_at
      )
      and not exists (
        select 1 from audit_events iu
        where iu.organisation_id = f.organisation_id
          and iu.action = 'import.undone'
          and iu.target_type = 'import_run'
          and iu.metadata->'removedFindingIds' @> jsonb_build_array(f.id::text)
          and iu.created_at >= rm.created_at
      )
  )
  and not exists (
    select 1 from reports r
    join report_versions v on v.report_id = r.id and v.organisation_id = r.organisation_id
    where r.organisation_id = f.organisation_id
      and r.engagement_id = f.engagement_id
      and (v.immutable or v.client_visible)
      and v.content->'findings' @> jsonb_build_array(jsonb_build_object('identifier', f.identifier))
  )`

// ListRemoved returns manually removed, restorable findings on an engagement, newest first.
func (s *Service) ListRemoved(ctx context.Context, organisationID, engagementID string, canAuthor, canApprove bool) ([]RemovedFinding, error) {
	if !canAuthor && !canApprove {
		return []RemovedFinding{}, nil
	}
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select f.id, f.identifier, f.title, f.severity::text, f.status::text, f.deleted_at
from findings f
where f.organisation_id = $1 and f.engagement_id = $2 and `+restorableFindingSQL+`
order by f.deleted_at desc, f.id desc`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RemovedFinding{}
	for rows.Next() {
		var r RemovedFinding
		if err := rows.Scan(&r.ID, &r.Identifier, &r.Title, &r.Severity, &r.Status, &r.DeletedAt); err != nil {
			return nil, err
		}
		r.CanRestore = canApprove || (canAuthor && slices.Contains(editableStatuses, r.Status))
		out = append(out, r)
	}
	return out, rows.Err()
}

// Restore clears deleted_at on manually removed soft-deleted findings of a
// writable engagement. Retention-expired, import-undone, published, and
// report-frozen findings cannot be restored. Findings that were in review when
// removed require finding:approve to restore.
func (s *Service) Restore(ctx context.Context, a Actor, engagementID string, ids []string, canApprove bool) error {
	ids = uniqueStrings(ids)
	switch {
	case len(ids) == 0:
		return fail("Select at least one finding")
	case len(ids) > 100:
		return fail("Up to 100 findings can be restored at a time")
	case !allUUIDs(ids):
		return errInvalidUUID
	}
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a.OrganisationID, engagementID); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		rows, err := q.Query(ctx, `select f.id, f.identifier, f.status::text
from findings f
where f.organisation_id = $1 and f.engagement_id = $2 and f.id = any($3::uuid[]) and `+restorableFindingSQL+`
order by f.id for update`, a.OrganisationID, engagementID, ids)
		if err != nil {
			return err
		}
		type candidate struct {
			id, identifier, status string
		}
		var list []candidate
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.id, &c.identifier, &c.status); err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(list) != len(ids) {
			return ScopeError("")
		}
		for _, c := range list {
			if !canApprove && !slices.Contains(editableStatuses, c.status) {
				return fail(c.identifier + " was in review when removed. Ask someone who can approve findings to restore it.")
			}
		}
		if _, err := q.Exec(ctx, `update findings set deleted_at = null, updated_at = now() where organisation_id = $1 and id = any($2::uuid[])`, a.OrganisationID, ids); err != nil {
			return err
		}
		for _, c := range list {
			if err := s.audit(ctx, a, auditRow{
				Action: "finding.restored", TargetType: "finding", TargetID: c.id,
				Metadata: map[string]any{"engagementId": engagementID, "identifier": c.identifier, "status": c.status},
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// POST /api/app/findings/engagements/{id}/restore-findings
func (x *actions) restoreFindings(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, roles, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		if appErr, ok := apperr.As(err); ok && appErr.Code == "permission_denied" {
			a, roles, err = x.auth.RequirePermission(w, r, authz.FindingApprove, engagementID)
		}
		if err != nil {
			x.writeErr(w, r, err)
			return
		}
	}
	if err := x.run(r, a, func(ctx context.Context) error {
		return x.svc.Restore(ctx, actorOf(a), engagementID, f.all("ids"), rolesHavePermission(roles, authz.FindingApprove))
	}); err != nil {
		x.fail(w, r, err, "Findings could not be restored")
		return
	}
	ok(w, nil)
}

// POST /api/app/findings/engagements/{id}/remove-findings
func (x *actions) removeFindings(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID := chi.URLParam(r, "id")
	if !db.IsUUID(engagementID) {
		x.writeErr(w, r, idValidation("engagementId"))
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, roles, err := x.auth.RequirePermission(w, r, authz.FindingCreate, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	reason := v.optStr(f.entries(), "reason", strRule{trim: true, max: 500})
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	if err := x.run(r, a, func(ctx context.Context) error {
		return x.svc.Remove(ctx, actorOf(a), engagementID, f.all("ids"), strings.TrimSpace(deref(reason)), rolesHavePermission(roles, authz.FindingApprove))
	}); err != nil {
		x.fail(w, r, err, "Findings could not be removed")
		return
	}
	ok(w, nil)
}
