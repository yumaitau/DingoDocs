package findings

import (
	"context"
	"net/http"
	"slices"

	"dingodocs/internal/app"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// maxAssetLinks covers a weakness found across a large internal network.
const maxAssetLinks = 2_000

// withoutIDs returns the ids that are not in keep.
func withoutIDs(ids, keep []string) []string {
	out := []string{}
	for _, id := range uniqueStrings(ids) {
		if !slices.Contains(keep, id) {
			out = append(out, id)
		}
	}
	return out
}

// UpdateEvidenceLinks links evidenceIDs and removes any of shownIDs that are
// no longer among them. Links the form did not show, such as quarantined files
// or ones a colleague just added, are left alone.
func (s *Service) UpdateEvidenceLinks(ctx context.Context, a Actor, findingID string, evidenceIDs, shownIDs []string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.LinkEvidence(ctx, a, findingID, evidenceIDs); err != nil {
			return err
		}
		remove := withoutIDs(shownIDs, evidenceIDs)
		if len(remove) == 0 {
			return nil
		}
		if !allUUIDs(remove) {
			return errInvalidUUID
		}
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		roles, err := s.d.Checker.RolesForOperation(ctx, a.UserID, a.OrganisationID, f.EngagementID)
		if err != nil {
			return err
		}
		var args db.Args
		where := db.And(
			"ef.organisation_id = "+args.Add(a.OrganisationID),
			"ef.finding_id = "+args.Add(f.ID),
			"ef.evidence_id = any("+args.Add(remove)+"::uuid[])",
			"ev.id = ef.evidence_id",
			"ev.organisation_id = ef.organisation_id",
			AccessConditionSQL(app.EvidenceViewer{UserID: a.UserID, CanViewRestricted: rolesHavePermission(roles, authz.EvidenceViewRestricted)}, "ev", &args),
		)
		tag, err := s.d.DB.Q(ctx).Exec(ctx, `delete from evidence_findings ef using evidence ev where `+where, args.Values()...)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.audit(ctx, a, auditRow{Action: "finding.evidence_unlinked", TargetType: "finding", TargetID: f.ID,
			Metadata: map[string]any{"engagementId": f.EngagementID, "evidenceIds": remove}})
	})
}

// UpdateAssetLinks sets which of the shown assets the finding affects.
func (s *Service) UpdateAssetLinks(ctx context.Context, a Actor, findingID string, assetIDs, shownIDs []string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		f, err := s.requireFinding(ctx, a.OrganisationID, findingID)
		if err != nil {
			return err
		}
		if _, err := s.requireEngagement(ctx, a.OrganisationID, f.EngagementID); err != nil {
			return err
		}
		add, remove := uniqueStrings(assetIDs), withoutIDs(shownIDs, assetIDs)
		if len(add) > maxAssetLinks {
			return fail("A maximum of 2,000 assets can be linked to a finding")
		}
		if !allUUIDs(add) || !allUUIDs(remove) {
			return errInvalidUUID
		}
		q := s.d.DB.Q(ctx)
		var found int
		if err := q.QueryRow(ctx, `select count(*) from assets where organisation_id = $1 and engagement_id = $2 and id = any($3::uuid[]) and deleted_at is null`,
			a.OrganisationID, f.EngagementID, add).Scan(&found); err != nil {
			return err
		}
		if found != len(add) {
			return ScopeError("")
		}
		added, err := q.Exec(ctx, `insert into finding_assets (organisation_id, finding_id, asset_id)
select $1, $2, id from unnest($3::uuid[]) as id on conflict do nothing`, a.OrganisationID, f.ID, add)
		if err != nil {
			return err
		}
		removed, err := q.Exec(ctx, `delete from finding_assets where organisation_id = $1 and finding_id = $2 and asset_id = any($3::uuid[])`,
			a.OrganisationID, f.ID, remove)
		if err != nil {
			return err
		}
		if added.RowsAffected()+removed.RowsAffected() == 0 {
			return nil
		}
		return s.audit(ctx, a, auditRow{Action: "finding.assets_updated", TargetType: "finding", TargetID: f.ID,
			Metadata: map[string]any{"engagementId": f.EngagementID, "added": added.RowsAffected(), "removed": removed.RowsAffected()}})
	})
}

// POST /api/app/findings/findings/{id}/assets
func (x *actions) updateAssets(w http.ResponseWriter, r *http.Request) {
	if _, err := x.auth.InternalContext(w, r); err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	a, _, findingID, err := x.findingAction(w, r, f, authz.FindingCreate)
	if err == nil {
		err = x.run(r, a, func(ctx context.Context) error {
			return x.svc.UpdateAssetLinks(ctx, actorOf(a), findingID, f.all("assetIds"), f.all("shownAssetIds"))
		})
	}
	if err != nil {
		x.fail(w, r, err, "Affected assets could not be saved")
		return
	}
	ok(w, nil)
}
