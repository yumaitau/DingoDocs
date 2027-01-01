package importsexchange

import (
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"dingodocs/internal/app/importsexchange/scanner"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
)

// Cleanup items in organisation exports and bundle imports.

func init() {
	tableColumns["cleanup_items"] = []column{
		{"id", "id", "uuid"},
		{"organisationId", "organisation_id", "uuid"},
		{"engagementId", "engagement_id", "uuid"},
		{"kind", "kind", "text"},
		{"host", "host", "text"},
		{"description", "description", "text"},
		{"placedAt", "placed_at", "timestamp with time zone"},
		{"status", "status", "text"},
		{"removedBy", "removed_by", "text"},
		{"removedAt", "removed_at", "timestamp with time zone"},
		{"verifiedBy", "verified_by", "text"},
		{"verifiedAt", "verified_at", "timestamp with time zone"},
		{"timelineEventId", "timeline_event_id", "uuid"},
		{"clientVisible", "client_visible", "boolean"},
		{"createdBy", "created_by", "uuid"},
		{"version", "version", "integer"},
		{"createdAt", "created_at", "timestamp with time zone"},
		{"updatedAt", "updated_at", "timestamp with time zone"},
	}
	tableColumns["cleanup_item_evidence"] = []column{
		{"organisationId", "organisation_id", "uuid"},
		{"cleanupItemId", "cleanup_item_id", "uuid"},
		{"evidenceId", "evidence_id", "uuid"},
	}
}

// importBundleCleanup adds the bundle's cleanup items to imported engagements.
// Nothing is released to the client by an import. An item that is already in
// the organisation stays as it is, so an old bundle cannot undo a recorded
// removal. Evidence files are not part of a bundle, so evidence links are not
// restored. timelineIDs maps the operation log entries this import created.
func (s *service) importBundleCleanup(ctx context.Context, actor authz.Actor, bundle any, engagementIDs map[string]string, writable map[string]bool, timelineIDs map[string]string, crossOrg bool, counts *ImportCounts) error {
	rows, err := jsIterate(scanner.Get(bundle, "cleanupItems"), "bundle.cleanupItems")
	if err != nil {
		return err
	}
	q := s.d.DB.Q(ctx)
	for i, row := range rows {
		g := func(k string) any { return scanner.Get(row, k) }
		engagementID := engagementIDs[asUUID(g("engagementId"))]
		if engagementID == "" || !writable[engagementID] {
			continue
		}
		sourceID := asUUID(g("id"))
		if sourceID == "" {
			sourceID = newUUID()
		}
		if !crossOrg {
			var exists bool
			if err := q.QueryRow(ctx, `select exists (select 1 from cleanup_items where id = $1 and organisation_id = $2)`, sourceID, actor.OrganisationID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				continue
			}
		}
		// Importing the same bundle twice gives the same id, not a second copy.
		targetID := uuid.NewSHA1(uuid.MustParse(engagementID), []byte(sourceID)).String()

		placed, err := dateOrNil(g("placedAt"))
		if err != nil {
			return err
		}
		if placed == nil {
			return apperr.Domain(fmt.Sprintf("Cleanup item %d in the bundle has no date. Nothing was imported", i+1))
		}
		removedAt, err := dateOrNil(g("removedAt"))
		if err != nil {
			return err
		}
		verifiedAt, err := dateOrNil(g("verifiedAt"))
		if err != nil {
			return err
		}
		kind := textOr(g("kind"), "other")
		if !slices.Contains([]string{"file", "account", "persistence", "configuration_change", "other"}, kind) {
			kind = "other"
		}
		// Anything unclear counts as still in place, never as clean.
		person := func(key string) any {
			if name := textOr(g(key), ""); name != "" {
				return name
			}
			return nil
		}
		status, removedBy, verifiedBy := textOr(g("status"), ""), person("removedBy"), person("verifiedBy")
		if status == "verified_removed" && (verifiedBy == nil || verifiedAt == nil) {
			status = "removed"
		}
		switch status {
		case "verified_removed":
		case "removed":
			verifiedBy, verifiedAt = nil, nil
		default:
			status, removedBy, removedAt, verifiedBy, verifiedAt = "left_in_place", nil, nil, nil, nil
		}
		var eventID any
		if id := timelineIDs[asUUID(g("timelineEventId"))]; id != "" {
			eventID = id
		}
		tag, err := q.Exec(ctx, `insert into cleanup_items (id, organisation_id, engagement_id, kind, host, description, placed_at, status,
  removed_by, removed_at, verified_by, verified_at, timeline_event_id, client_visible, created_by)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, false, $14) on conflict (id) do nothing`,
			targetID, actor.OrganisationID, engagementID, kind, textOr(g("host"), "Not recorded"), textOr(g("description"), "Not recorded"), *placed, status,
			removedBy, removedAt, verifiedBy, verifiedAt, eventID, actor.UserID)
		if err != nil {
			return err
		}
		counts.CleanupItems += int(tag.RowsAffected())
	}
	return nil
}
