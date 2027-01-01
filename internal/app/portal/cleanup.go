package portal

import (
	"context"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/db"
)

// PortalCleanupItem is a cleanup item staff released to the client. Evidence
// and operation log links stay with the assessment team.
type PortalCleanupItem struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Host        string   `json:"host"`
	Description string   `json:"description"`
	PlacedAt    db.Time  `json:"placedAt"`
	Status      string   `json:"status"`
	RemovedBy   *string  `json:"removedBy"`
	RemovedAt   *db.Time `json:"removedAt"`
	VerifiedBy  *string  `json:"verifiedBy"`
	VerifiedAt  *db.Time `json:"verifiedAt"`
}

// releasedCleanup lists the items shared on an engagement the caller has
// already checked access to, what is still in place first.
func (s *Service) releasedCleanup(ctx context.Context, organisationID, engagementID string) ([]PortalCleanupItem, error) {
	rows, err := s.q(ctx).Query(ctx, `select id, kind, host, description, placed_at, status, removed_by, removed_at, verified_by, verified_at
from cleanup_items where organisation_id = $1 and engagement_id = $2 and client_visible
order by array_position(array['left_in_place','removed','verified_removed'], status), host, placed_at, id`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (PortalCleanupItem, error) {
		var c PortalCleanupItem
		return c, row.Scan(&c.ID, &c.Kind, &c.Host, &c.Description, &c.PlacedAt, &c.Status, &c.RemovedBy, &c.RemovedAt, &c.VerifiedBy, &c.VerifiedAt)
	})
	if items == nil {
		items = []PortalCleanupItem{}
	}
	return items, err
}
