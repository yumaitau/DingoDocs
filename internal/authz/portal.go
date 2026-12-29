package authz

import (
	"context"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/db"
)

// Ports src/lib/permissions/portal.ts.

// PortalGrant is one row of portalEngagementQuery.
type PortalGrant struct {
	ID                     string     `json:"id"`
	OrganisationID         string     `json:"organisationId"`
	ClientID               string     `json:"clientId"`
	Name                   string     `json:"name"`
	Reference              *string    `json:"reference"`
	Type                   string     `json:"type"`
	Status                 string     `json:"status"`
	StartDate              *time.Time `json:"startDate"`
	EndDate                *time.Time `json:"endDate"`
	Objectives             *string    `json:"objectives"`
	SecurityClassification *string    `json:"securityClassification"`
	ClientName             string     `json:"clientName"`
	ContactID              string     `json:"contactId"`
	AccessLevel            string     `json:"accessLevel"`
}

// PortalNotFound mirrors PortalNotFoundError (404 in API routes).
func PortalNotFound() *apperr.Error {
	e := apperr.NotFound("The requested portal resource was not found")
	e.Name = "PortalNotFoundError"
	return e
}

// PortalEngagementSQL is the select/join of portalEngagementQuery; callers
// append " and <extra>" conditions and ordering. $1 = organisation, $2 = user.
const PortalEngagementSQL = `select e.id, e.organisation_id, e.client_id, e.name, e.reference, e.type, e.status,
       e.start_date, e.end_date, e.objectives, e.security_classification,
       c.name, cc.id, ec.access_level
from client_contacts cc
join engagement_contacts ec on ec.contact_id = cc.id and ec.organisation_id = cc.organisation_id
join engagements e on e.id = ec.engagement_id and e.organisation_id = ec.organisation_id and e.client_id = cc.client_id
join clients c on c.id = cc.client_id and c.organisation_id = cc.organisation_id
where cc.user_id = $2 and cc.organisation_id = $1
  and cc.deleted_at is null and c.deleted_at is null
  and e.deleted_at is null and e.archived_at is null`

// ScanPortalGrant scans one PortalEngagementSQL row.
func ScanPortalGrant(row interface{ Scan(...any) error }) (PortalGrant, error) {
	var g PortalGrant
	err := row.Scan(&g.ID, &g.OrganisationID, &g.ClientID, &g.Name, &g.Reference, &g.Type, &g.Status,
		&g.StartDate, &g.EndDate, &g.Objectives, &g.SecurityClassification, &g.ClientName, &g.ContactID, &g.AccessLevel)
	return g, err
}

// ClientFindingStatuses are the statuses in which clients may see a published
// finding that is shared with them.
var ClientFindingStatuses = []string{
	"published", "remediation_in_progress", "ready_for_retest", "retested",
	"resolved", "risk_accepted", "closed",
}

// CanWritePortal mirrors canWritePortal.
func CanWritePortal(accessLevel string) bool {
	return accessLevel == "standard" || accessLevel == "administrator"
}

// PortalGrantPriorityOrder resolves multiple client_contacts grants on the same
// engagement deterministically by highest access level, then lowest contact id.
const PortalGrantPriorityOrder = "case ec.access_level when 'administrator' then 0 when 'standard' then 1 else 2 end asc, cc.id asc"

// RequirePortalEngagement mirrors requirePortalEngagement.
func RequirePortalEngagement(ctx context.Context, d *db.DB, organisationID, userID, engagementID string, write bool) (PortalGrant, error) {
	if !db.IsUUID(organisationID) || !db.IsUUID(userID) || !db.IsUUID(engagementID) {
		return PortalGrant{}, PortalNotFound()
	}
	if scopeOrg := db.CurrentOrganisationID(ctx); scopeOrg != "" && scopeOrg != organisationID {
		return PortalGrant{}, PortalNotFound()
	}
	// A user can hold several client_contacts rows linked to one engagement.
	// Resolve them deterministically by choosing the highest access level
	// (administrator, then standard, then read_only) and then the lowest contact
	// id. This is intended: the old unordered `limit 1` returned whichever row
	// the heap produced, so the same user could flip between read and write.
	g, err := ScanPortalGrant(d.Q(ctx).QueryRow(ctx, PortalEngagementSQL+
		" and e.id = $3 order by "+PortalGrantPriorityOrder+" limit 1",
		organisationID, userID, engagementID))
	if db.IsNoRows(err) {
		return PortalGrant{}, PortalNotFound()
	}
	if err != nil {
		return PortalGrant{}, err
	}
	if write && !CanWritePortal(g.AccessLevel) {
		return PortalGrant{}, PortalNotFound()
	}
	return g, nil
}
