package findings

import (
	"context"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// classificationChoices lists what an actor may change a file's classification
// to. Without restricted-evidence permission the only change is to take a file
// back from the client.
func classificationChoices(a EvidenceActor, current string) []string {
	switch {
	case a.CanViewRestricted:
		return []string{"internal", "client_visible", "restricted"}
	case current == "client_visible":
		return []string{"internal"}
	}
	return nil
}

// SetClassification changes who can see an evidence file. Client copies of a
// report list only files that are client visible now, so a file taken back
// leaves those too; screenshots placed in a report are copies and stay.
func (s *EvidenceService) SetClassification(ctx context.Context, a EvidenceActor, evidenceID, engagementID, classification string) error {
	return s.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		row, err := s.GetForAccess(ctx, a, evidenceID)
		if err != nil {
			return err
		}
		if row.EngagementID != engagementID {
			return EvidenceScopeError("Evidence belongs to another engagement")
		}
		var writable bool
		if err := q.QueryRow(ctx, `select archived_at is null and status not in ('archived', 'cancelled') from engagements where id = $1 and organisation_id = $2`,
			engagementID, a.OrganisationID).Scan(&writable); err != nil {
			return err
		}
		if !writable {
			return apperr.EngagementReadOnly()
		}
		if row.Classification == classification {
			return nil
		}
		if !slices.Contains(classificationChoices(a, row.Classification), classification) {
			return apperr.PermissionDenied(string(authz.EvidenceViewRestricted), "changing this classification requires restricted-evidence permission")
		}
		if classification == "client_visible" && len(row.restrictionSet().UserIDs) > 0 {
			return apperr.Domain("This file is limited to named people, so it cannot be shared with the client")
		}
		tag, err := q.Exec(ctx, `update evidence set classification = $1::text::evidence_classification
where id = $2 and organisation_id = $3 and classification = $4::text::evidence_classification and deleted_at is null`,
			classification, row.ID, a.OrganisationID, row.Classification)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return apperr.Domain("This file changed in another window. Reload and try again.")
		}
		return s.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID,
			Action: "evidence.reclassified", TargetType: "evidence", TargetID: row.ID,
			Metadata: map[string]any{"engagementId": engagementID, "from": row.Classification, "to": classification}})
	})
}

// POST /api/app/findings/evidence/{id}/classification
func (x *actions) classifyEvidence(w http.ResponseWriter, r *http.Request) {
	org, err := x.auth.InternalContext(w, r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	f, err := readForm(r)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	engagementID, err := engagementFromForm(f)
	evidenceID := chi.URLParam(r, "id")
	if err == nil && !db.IsUUID(evidenceID) {
		err = idValidation("evidenceId")
	}
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	roles, err := x.checker.RequireActorPermission(r.Context(), org.UserID, org.OrganisationID, authz.EvidenceUpload, engagementID)
	if err != nil {
		x.writeErr(w, r, err)
		return
	}
	v := &validator{}
	classification, _ := v.enum(f.entries(), "classification", []string{"internal", "client_visible", "restricted"}, false)
	if err := v.err(); err != nil {
		x.writeErr(w, r, err)
		return
	}
	if err := x.run(r, org, func(ctx context.Context) error {
		actor, err := x.evidence.ScopedActor(ctx, org.OrganisationID, org.UserID, roles)
		if err != nil {
			return err
		}
		return x.evidence.SetClassification(ctx, actor, evidenceID, engagementID, classification)
	}); err != nil {
		x.fail(w, r, err, "Classification could not be changed")
		return
	}
	ok(w, nil)
}
