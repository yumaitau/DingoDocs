package authz

import (
	"context"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/db"
)

// Actor is the principal for an operation. It unifies the TS shapes
// AccessActor / organisation context / ApiPrincipal:
//
//   - browser session: UserID + OrganisationID + Role (organisation role),
//     plus Slug/Name/TimeZone of the active organisation;
//   - personal API key (dd_pat_): UserID + Role + APIKeyID + Scopes;
//   - service key (dd_svc_): ServiceAccountID + APIKeyID + Scopes, UserID is
//     the key creator (createdBy) as in authenticateApiRequest, Role empty.
type Actor struct {
	OrganisationID     string
	UserID             string
	Role               string
	ServiceAccountID   string
	ServiceAccountName string
	APIKeyID           string
	APIKeyKind         string
	APIKeyPrefix       string
	APIKeyName         string
	Scopes             []string

	// Session-only details (requireOrganisationContext).
	OrganisationSlug string
	OrganisationName string
	TimeZone         string
	SessionID        string
	SessionCreatedAt int64 // unix ms
	ImpersonatedBy   string
}

// IsAPIKey reports bearer-key principals.
func (a Actor) IsAPIKey() bool { return a.APIKeyID != "" }

// IsClient reports client portal roles.
func (a Actor) IsClient() bool { return IsClientRole(a.Role) }

// RefuseImpersonation enforces the single impersonation boundary across domain
// handlers and services: authentication changes and lasting credentials for a
// person or an organisation are refused while impersonating.
func RefuseImpersonation(ctx context.Context, actor Actor, permission, action string) error {
	if actor.ImpersonatedBy != "" || audit.IsImpersonating(ctx) {
		return apperr.PermissionDenied(permission, audit.ImpersonationRefusalMessage(action))
	}
	return nil
}

// Checker runs role lookups against the database.
type Checker struct{ DB *db.DB }

// RolesForOperation mirrors rolesForOperation(). organisation_members and
// engagement_members: engagement_members is RLS-protected, so this uses
// Q(ctx) — inside a tenant scope it is filtered, outside it is the owner
// pool (the TS code ran before runInOrganisation, i.e. on the owner pool).
func (c *Checker) RolesForOperation(ctx context.Context, userID, organisationID, engagementID string) ([]Role, error) {
	if !db.IsUUID(userID) || !db.IsUUID(organisationID) {
		return nil, nil
	}
	if scopeOrg := db.CurrentOrganisationID(ctx); scopeOrg != "" && scopeOrg != organisationID {
		return nil, nil
	}
	q := c.DB.Q(ctx)
	var orgRole string
	err := q.QueryRow(ctx, `select m.role from organisation_members m
join organisations o on o.id = m.organisation_id
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null and o.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1`, organisationID, userID).Scan(&orgRole)
	if err != nil && !db.IsNoRows(err) {
		return nil, err
	}
	var engagementRole string
	if engagementID != "" && db.IsUUID(engagementID) && orgRole != "" && !IsClientRole(orgRole) {
		err := q.QueryRow(ctx, `select em.role from engagement_members em
join engagements e on e.id = em.engagement_id and e.organisation_id = em.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
where em.organisation_id = $1 and em.engagement_id = $2 and em.user_id = $3
  and em.deleted_at is null and e.deleted_at is null and c.deleted_at is null
limit 1`,
			organisationID, engagementID, userID).Scan(&engagementRole)
		if err != nil && !db.IsNoRows(err) {
			return nil, err
		}
	}
	return EffectiveRoles(Role(orgRole), Role(engagementRole), engagementID), nil
}

// RequireActorPermission mirrors requireActorPermission() for a user actor.
func (c *Checker) RequireActorPermission(ctx context.Context, userID, organisationID string, p Permission, engagementID string) ([]Role, error) {
	roles, err := c.RolesForOperation(ctx, userID, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, r := range roles {
		if HasPermission(r, p) {
			allowed = true
			break
		}
	}
	if !allowed {
		names := "none"
		if len(roles) > 0 {
			names = ""
			for i, r := range roles {
				if i > 0 {
					names += ", "
				}
				names += string(r)
			}
		}
		return nil, apperr.PermissionDenied(string(p), "roles ["+names+"] are not permitted")
	}
	if IsEngagementBoundPermission(p) && engagementID == "" {
		orgWide := false
		for _, r := range roles {
			if IsOrganisationWideRole(string(r)) {
				orgWide = true
			}
		}
		if !orgWide {
			return nil, apperr.PermissionDenied(string(p), "engagement context is required")
		}
	}
	return roles, nil
}

// AssertEngagementAccess mirrors assertEngagementAccess().
func (c *Checker) AssertEngagementAccess(ctx context.Context, userID, organisationID, engagementID string) ([]Role, error) {
	roles, err := c.RolesForOperation(ctx, userID, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	allClient := true
	for _, r := range roles {
		if !IsClientRole(string(r)) {
			allClient = false
		}
	}
	if len(roles) == 0 || allClient {
		return nil, apperr.EngagementAccess()
	}
	return roles, nil
}

// AssertActorEngagementAccess mirrors assertActorEngagementAccess().
func (c *Checker) AssertActorEngagementAccess(ctx context.Context, a Actor, engagementID string) error {
	if CanSeeAllEngagements(a) {
		return nil
	}
	if a.UserID == "" {
		return apperr.EngagementAccess()
	}
	_, err := c.AssertEngagementAccess(ctx, a.UserID, a.OrganisationID, engagementID)
	return err
}

// AuthorisePrincipal mirrors authorisePrincipal() for API-key actors (the
// session path calls RequireActorPermission directly).
func (c *Checker) AuthorisePrincipal(ctx context.Context, a Actor, p Permission, engagementID string) error {
	if a.IsClient() {
		return apperr.APIAuth("Client accounts must use the restricted client portal", 403, "client_portal_required")
	}
	if a.ServiceAccountID != "" {
		if !ServiceAccountHasPermission(p) {
			msg := "Service account API keys cannot use " + string(p) + "; a human must complete this step"
			if p == FindingApprove || p == ReportPublish {
				msg = "Service account API keys cannot approve or publish; a human reviewer must complete this step"
			}
			return apperr.APIAuth(msg, 403, "service_account_forbidden")
		}
		return nil
	}
	if a.UserID == "" {
		return apperr.APIAuth("API key owner is unavailable", 401, "")
	}
	_, err := c.RequireActorPermission(ctx, a.UserID, a.OrganisationID, p, engagementID)
	return err
}

// ---- SQL visibility fragments (access.ts / visibility.ts) ----------------
//
// These return a SQL boolean expression (or "" for "no restriction") that a
// domain ANDs into its WHERE clause with db.And. Parameters are appended to
// args. The column argument is a trusted, qualified column name such as
// "e.id" — never user input.

// EngagementVisibility mirrors engagementVisibility(actor, column).
func EngagementVisibility(a Actor, engagementIDColumn string, args *db.Args) string {
	if a.IsClient() {
		return "false"
	}
	if CanSeeAllEngagements(a) {
		return ""
	}
	if a.UserID == "" || a.OrganisationID == "" {
		return "false"
	}
	return "exists (select 1 from engagement_members em join engagements ve on ve.id = em.engagement_id and ve.organisation_id = em.organisation_id join clients vc on vc.id = ve.client_id and vc.organisation_id = ve.organisation_id where em.engagement_id = " + engagementIDColumn +
		" and em.organisation_id = " + args.Add(a.OrganisationID) +
		" and em.user_id = " + args.Add(a.UserID) + " and em.deleted_at is null and ve.deleted_at is null and vc.deleted_at is null)"
}

// CanListAllClients mirrors canListAllClients.
func CanListAllClients(a Actor) bool {
	if a.IsClient() {
		return false
	}
	if CanSeeAllEngagements(a) {
		return true
	}
	if a.Role == "" {
		return false
	}
	return HasPermission(Role(a.Role), ClientManage) || HasPermission(Role(a.Role), EngagementCreate)
}

// ClientVisibility mirrors clientVisibility(actor, column).
func ClientVisibility(a Actor, clientIDColumn string, args *db.Args) string {
	if a.UserID == "" && a.Role == "" && a.ServiceAccountID == "" {
		return ""
	}
	if a.IsClient() {
		return "false"
	}
	if CanListAllClients(a) {
		return ""
	}
	if a.UserID == "" || a.OrganisationID == "" {
		return "false"
	}
	org := args.Add(a.OrganisationID)
	return "exists (select 1 from engagement_members em join engagements e on e.id = em.engagement_id and e.organisation_id = em.organisation_id and e.client_id = " +
		clientIDColumn + " join clients vc on vc.id = e.client_id and vc.organisation_id = e.organisation_id where em.organisation_id = " + org + " and em.user_id = " + args.Add(a.UserID) +
		" and em.deleted_at is null and e.deleted_at is null and vc.deleted_at is null)"
}

// VisibleToAuthor mirrors visibleToAuthor(visibility, authorId, userId).
func VisibleToAuthor(visibilityColumn, authorColumn, userID string, args *db.Args) string {
	if userID == "" {
		return visibilityColumn + " <> 'private'"
	}
	return "(" + visibilityColumn + " <> 'private' or " + authorColumn + " = " + args.Add(userID) + ")"
}
