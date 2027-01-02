// Package authz ports src/lib/permissions/** (matrix.ts, access.ts,
// require.ts, portal.ts, visibility.ts) plus the API-key scope list. Every
// domain uses it; do not re-implement role checks elsewhere.
package authz

import (
	"errors"
	"slices"
)

// Role is an organisation/engagement role (organisation_members.role).
type Role string

const (
	PlatformAdministrator     Role = "platform_administrator"
	OrganisationOwner         Role = "organisation_owner"
	OrganisationAdministrator Role = "organisation_administrator"
	EngagementManager         Role = "engagement_manager"
	LeadConsultant            Role = "lead_consultant"
	Consultant                Role = "consultant"
	Reviewer                  Role = "reviewer"
	ClientAdministrator       Role = "client_administrator"
	ClientUser                Role = "client_user"
	ReadOnly                  Role = "read_only"
)

// Roles in rank order (matrix.ts roles).
var Roles = []Role{
	PlatformAdministrator, OrganisationOwner, OrganisationAdministrator,
	EngagementManager, LeadConsultant, Consultant, Reviewer,
	ClientAdministrator, ClientUser, ReadOnly,
}

// IsRole reports whether s is a known role.
func IsRole(s string) bool { return slices.Contains(Roles, Role(s)) }

// Permission is a role permission.
type Permission string

const (
	EngagementCreate        Permission = "engagement:create"
	EngagementEdit          Permission = "engagement:edit"
	EngagementManageMembers Permission = "engagement:manage_members"
	EngagementArchive       Permission = "engagement:archive"
	ScopeManage             Permission = "scope:manage"
	EvidenceUpload          Permission = "evidence:upload"
	EvidenceViewRestricted  Permission = "evidence:view_restricted"
	FindingCreate           Permission = "finding:create"
	FindingApprove          Permission = "finding:approve"
	ReportPublish           Permission = "report:publish"
	ClientManage            Permission = "client:manage"
	UserManage              Permission = "user:manage"
	TemplateManage          Permission = "template:manage"
	DataExport              Permission = "data:export"
	OrganisationExport      Permission = "organisation:export"
	AuditView               Permission = "audit:view"
	IntegrationConfigure    Permission = "integration:configure"
)

// Permissions in declaration order.
var Permissions = []Permission{
	EngagementCreate, EngagementEdit, EngagementManageMembers, EngagementArchive,
	ScopeManage, EvidenceUpload, EvidenceViewRestricted, FindingCreate,
	FindingApprove, ReportPublish, ClientManage, UserManage, TemplateManage,
	DataExport, OrganisationExport, AuditView, IntegrationConfigure,
}

var (
	consultantPerms = []Permission{ScopeManage, EvidenceUpload, FindingCreate}
	leadPerms       = append(slices.Clone(consultantPerms), EngagementEdit, EvidenceViewRestricted, FindingApprove)
	managerPerms    = append(slices.Clone(leadPerms), EngagementManageMembers, EngagementCreate, EngagementArchive, ClientManage, TemplateManage, DataExport, ReportPublish)
)

// Matrix mirrors permissionMatrix.
var Matrix = map[Role][]Permission{
	PlatformAdministrator:     Permissions,
	OrganisationOwner:         Permissions,
	OrganisationAdministrator: Permissions,
	EngagementManager:         managerPerms,
	LeadConsultant:            leadPerms,
	Consultant:                consultantPerms,
	Reviewer:                  {EvidenceViewRestricted, FindingApprove, DataExport},
	ClientAdministrator:       {EvidenceUpload, DataExport},
	ClientUser:                {EvidenceUpload},
	ReadOnly:                  {},
}

// HasPermission mirrors hasPermission.
func HasPermission(role Role, p Permission) bool { return slices.Contains(Matrix[role], p) }

// OrganisationWideRoles mirrors organisationWideRoles.
var OrganisationWideRoles = []Role{PlatformAdministrator, OrganisationOwner, OrganisationAdministrator}

// RoleRank mirrors roleRank.
var RoleRank = map[Role]int{
	PlatformAdministrator: 0, OrganisationOwner: 1, OrganisationAdministrator: 2,
	EngagementManager: 3, LeadConsultant: 4, Consultant: 5, Reviewer: 6,
	ClientAdministrator: 7, ClientUser: 8, ReadOnly: 9,
}

// EngagementBoundPermissions mirrors engagementBoundPermissions.
var EngagementBoundPermissions = []Permission{
	EngagementEdit, EngagementManageMembers, EngagementArchive, ScopeManage,
	EvidenceUpload, EvidenceViewRestricted, FindingCreate, FindingApprove,
	ReportPublish, DataExport,
}

// IsOrganisationWideRole mirrors isOrganisationWideRole.
func IsOrganisationWideRole(role string) bool {
	return slices.Contains(OrganisationWideRoles, Role(role))
}

// IsClientRole is true for client_user / client_administrator.
func IsClientRole(role string) bool {
	return role == string(ClientUser) || role == string(ClientAdministrator)
}

// IsEngagementBoundPermission mirrors isEngagementBoundPermission.
func IsEngagementBoundPermission(p Permission) bool {
	return slices.Contains(EngagementBoundPermissions, p)
}

// ServiceAccountPermissions mirrors serviceAccountPermissions.
var ServiceAccountPermissions = []Permission{FindingCreate, EvidenceUpload}

// ServiceAccountHasPermission mirrors serviceAccountHasPermission.
func ServiceAccountHasPermission(p Permission) bool {
	return slices.Contains(ServiceAccountPermissions, p)
}

// ServiceAccountDeniedPermissions mirrors serviceAccountDeniedPermissions.
func ServiceAccountDeniedPermissions() []Permission {
	var out []Permission
	for _, p := range Permissions {
		if !ServiceAccountHasPermission(p) {
			out = append(out, p)
		}
	}
	return out
}

// CanSeeAllEngagements mirrors canSeeAllEngagements.
func CanSeeAllEngagements(a Actor) bool {
	if a.IsClient() {
		return false
	}
	if a.ServiceAccountID != "" {
		return true
	}
	return a.Role != "" && IsOrganisationWideRole(a.Role)
}

// CanGrantRole mirrors canGrantRole. Unknown roles fail closed instead of
// resolving to zero (PlatformAdministrator's rank).
func CanGrantRole(actor, target Role) bool {
	ar, okA := RoleRank[actor]
	tr, okT := RoleRank[target]
	return okA && okT && tr >= ar
}

// RoleGrantsNoNewAccess reports whether changing an organisation member from
// from to to stays within the member's existing access (no higher rank, no new
// permissions, and no switch between staff and client surfaces).
func RoleGrantsNoNewAccess(from, to Role) bool {
	fr, okF := RoleRank[from]
	tr, okT := RoleRank[to]
	if !okF || !okT {
		return false
	}
	if from == to {
		return true
	}
	if tr < fr {
		return false
	}
	if IsClientRole(string(from)) != IsClientRole(string(to)) {
		return false
	}
	fromPerms := Matrix[from]
	for _, p := range Matrix[to] {
		if !slices.Contains(fromPerms, p) {
			return false
		}
	}
	return true
}

// GrantableRoles mirrors grantableRoles.
func GrantableRoles(actor Role) []Role {
	var out []Role
	for _, r := range Roles {
		if CanGrantRole(actor, r) {
			out = append(out, r)
		}
	}
	return out
}

// EffectiveRoles mirrors effectiveRoles.
func EffectiveRoles(organisationRole, engagementRole Role, engagementID string) []Role {
	if organisationRole == "" {
		return nil
	}
	if organisationRole == ClientUser || organisationRole == ClientAdministrator {
		return []Role{organisationRole}
	}
	if engagementID == "" {
		return []Role{organisationRole}
	}
	if IsOrganisationWideRole(string(organisationRole)) {
		if engagementRole != "" && engagementRole != organisationRole {
			return []Role{organisationRole, engagementRole}
		}
		return []Role{organisationRole}
	}
	if engagementRole == "" {
		return nil
	}
	return []Role{engagementRole}
}

// AssertPermissionMatrix mirrors assertPermissionMatrix.
func AssertPermissionMatrix() error {
	for _, r := range Roles {
		if _, ok := Matrix[r]; !ok {
			return errors.New("Missing permission matrix entry for " + string(r))
		}
	}
	switch {
	case HasPermission(ClientUser, EvidenceViewRestricted):
		return errors.New("Client users must not view restricted evidence")
	case HasPermission(Consultant, ReportPublish):
		return errors.New("Consultants must not publish reports")
	case HasPermission(Reviewer, FindingCreate):
		return errors.New("Reviewer independence guard failed")
	}
	for _, p := range []Permission{FindingApprove, ReportPublish, ScopeManage, DataExport} {
		if ServiceAccountHasPermission(p) {
			return errors.New("Service accounts must not hold " + string(p))
		}
	}
	if CanGrantRole(OrganisationAdministrator, OrganisationOwner) {
		return errors.New("Administrators must not grant owner")
	}
	if CanGrantRole(OrganisationOwner, PlatformAdministrator) {
		return errors.New("Owners must not grant platform administrator")
	}
	if len(EffectiveRoles(Consultant, "", "engagement")) > 0 {
		return errors.New("Consultants must not inherit unassigned engagements")
	}
	return nil
}

// APIScopes mirrors src/lib/api/scopes.ts apiScopes.
var APIScopes = []string{
	"engagements:read", "engagements:write", "clients:read", "findings:read",
	"findings:write", "reports:read", "tasks:read", "tasks:write",
	"evidence:write", "notes:write", "imports:write", "webhooks:manage",
	"notifications:manage",
}

// MCPRecommendedScopes mirrors mcpRecommendedScopes.
var MCPRecommendedScopes = []string{
	"engagements:read", "engagements:write", "findings:read", "findings:write",
	"evidence:write", "notes:write", "imports:write", "tasks:read", "tasks:write",
}
