package authfederation

import (
	"context"
	"strings"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
)

// Ports src/server/services/saml-sso.ts. users, accounts, organisations,
// organisation_members and audit_events have no RLS: the ACS runs before
// any organisation is authorised, on the system path (like TS `db`).

// SAMLResolution mirrors SamlResolution.
type SAMLResolution struct {
	OK          bool
	UserID      string
	Provisioned string // none | user | membership
	Reason      string
}

// SAMLRequestMeta mirrors SamlRequestMeta.
type SAMLRequestMeta struct{ IPAddress, UserAgent, RequestID string }

// SAMLProviderID mirrors samlProviderId.
func SAMLProviderID(organisationID string) string { return "saml:" + organisationID }

// SAMLOrganisation mirrors SamlOrganisation.
type SAMLOrganisation struct {
	ID             string
	Slug           string
	SecurityPolicy SecurityPolicy
}

// SAMLAccountAdapter mirrors SamlAccountAdapter (Better Auth hook-running writes).
type SAMLAccountAdapter interface {
	CreateUser(ctx context.Context, email, name string) (string, error)
	LinkAccount(ctx context.Context, userID, providerID, accountID string) error
}

// SAMLService implements the resolution against the database.
type SAMLService struct {
	DB    *db.DB
	Audit *audit.Logger
	Now   func() time.Time
}

func (s *SAMLService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// FindSAMLOrganisationBySlug mirrors findSamlOrganisationBySlug.
func (s *SAMLService) FindSAMLOrganisationBySlug(ctx context.Context, slug string) (*SAMLOrganisation, error) {
	var o SAMLOrganisation
	var raw []byte
	err := s.DB.System().QueryRow(ctx, `select id, slug, security_policy from organisations where slug = $1 and deleted_at is null limit 1`, slug).Scan(&o.ID, &o.Slug, &raw)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	o.SecurityPolicy = parsePolicy(raw)
	return &o, nil
}

// FindSAMLOrganisationByDomain mirrors findSamlOrganisationByDomain.
func (s *SAMLService) FindSAMLOrganisationByDomain(ctx context.Context, domain string) (string, error) {
	var slug string
	err := s.DB.System().QueryRow(ctx, `select slug from organisations
where deleted_at is null
  and security_policy -> 'sso' ->> 'protocol' = 'saml'
  and jsonb_path_exists(security_policy, '$.scimDomains[*] ? (@.domain == $d && exists(@.verifiedAt))', jsonb_build_object('d', $1::text))
order by created_at asc, id asc
limit 1`, domain).Scan(&slug)
	if db.IsNoRows(err) {
		return "", nil
	}
	return slug, err
}

// RoleForGroups mirrors roleForGroups.
func RoleForGroups(groupRoles map[string]string, groups []string) authz.Role {
	best := authz.ReadOnly
	for _, g := range groups {
		role := groupRoles[g]
		if role != "" && IsIdpAssignableRole(role) && authz.RoleRank[authz.Role(role)] < authz.RoleRank[best] {
			best = authz.Role(role)
		}
	}
	return best
}

// AuditSAML mirrors auditSaml.
func (s *SAMLService) AuditSAML(ctx context.Context, organisationID, action, userID string, meta SAMLRequestMeta, metadata map[string]any) error {
	m := map[string]any{"source": "saml"}
	for k, v := range metadata {
		m[k] = v
	}
	target := "authentication"
	if userID != "" {
		target = "user"
	}
	if strings.Contains(action, "failed") || strings.Contains(action, "rejected") {
		audit.MarkRefusalAudited(ctx)
	}
	return insertAudit(db.WithoutScope(ctx), s.Audit, s.DB, auditRow{
		OrganisationID: organisationID, ActorID: userID, Action: action, TargetType: target, TargetID: userID,
		IPAddress: meta.IPAddress, UserAgent: meta.UserAgent, RequestID: meta.RequestID, Metadata: m,
	})
}

func (s *SAMLService) linkedAccountOwner(ctx context.Context, providerID, accountID string) (string, error) {
	var userID string
	err := s.DB.System().QueryRow(ctx, `select user_id from accounts where provider_id = $1 and account_id = $2 limit 1`, providerID, accountID).Scan(&userID)
	if db.IsNoRows(err) {
		return "", nil
	}
	return userID, err
}

func (s *SAMLService) holdsProtectedRole(ctx context.Context, userID string) (bool, error) {
	var id string
	err := s.DB.System().QueryRow(ctx, `select m.id from organisation_members m
join organisations o on o.id = m.organisation_id
where m.user_id = $1 and m.deleted_at is null and o.deleted_at is null
  and m.role in ('organisation_owner', 'platform_administrator') limit 1`, userID).Scan(&id)
	if db.IsNoRows(err) {
		return false, nil
	}
	return err == nil, err
}

type samlMembership struct {
	ID                string
	DeletedAt         *time.Time
	SessionsRevokedAt *time.Time
}

func (s *SAMLService) loadMembership(ctx context.Context, organisationID, userID string) (*samlMembership, error) {
	var m samlMembership
	err := s.DB.System().QueryRow(ctx, `select id, deleted_at, sessions_revoked_at from organisation_members where organisation_id = $1 and user_id = $2 limit 1`,
		organisationID, userID).Scan(&m.ID, &m.DeletedAt, &m.SessionsRevokedAt)
	if db.IsNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// ResolveSAMLSignIn mirrors resolveSamlSignIn.
func (s *SAMLService) ResolveSAMLSignIn(ctx context.Context, org *SAMLOrganisation, sso *SSOPolicy, identity SAMLIdentity, adapter SAMLAccountAdapter, meta SAMLRequestMeta) (SAMLResolution, error) {
	now := s.now()
	email := identity.Email
	if identity.NameID == "" || email == "" {
		return SAMLResolution{Reason: "missing_identity"}, nil
	}
	if !IsVerifiedScimDomain(org.SecurityPolicy, EmailDomain(email)) {
		return SAMLResolution{Reason: "domain_not_verified"}, nil
	}
	providerID := SAMLProviderID(org.ID)
	linkedUserID, err := s.linkedAccountOwner(ctx, providerID, identity.NameID)
	if err != nil {
		return SAMLResolution{}, err
	}
	var existingID string
	var emailVerified, twoFactor, banned bool
	var disabledAt, banExpires *time.Time
	err = s.DB.System().QueryRow(ctx, `select id, email_verified, two_factor_enabled, disabled_at, banned, ban_expires from users where email = $1 limit 1`, email).
		Scan(&existingID, &emailVerified, &twoFactor, &disabledAt, &banned, &banExpires)
	if err != nil && !db.IsNoRows(err) {
		return SAMLResolution{}, err
	}
	if linkedUserID != "" && linkedUserID != existingID {
		return SAMLResolution{Reason: "subject_conflict", UserID: existingID}, nil
	}
	userID := existingID
	provisioned := "none"
	if existingID != "" {
		if disabledAt != nil || (banned && (banExpires == nil || banExpires.After(now))) {
			return SAMLResolution{Reason: "user_disabled", UserID: userID}, nil
		}
		protected, err := s.holdsProtectedRole(ctx, existingID)
		if err != nil {
			return SAMLResolution{}, err
		}
		if protected {
			return SAMLResolution{Reason: "protected_role", UserID: userID}, nil
		}
		membership, err := s.loadMembership(ctx, org.ID, existingID)
		if err != nil {
			return SAMLResolution{}, err
		}
		if membership != nil && membership.DeletedAt != nil {
			return SAMLResolution{Reason: "membership_inactive", UserID: userID}, nil
		}
		if membership != nil && membership.SessionsRevokedAt != nil && !membership.SessionsRevokedAt.Before(now) {
			return SAMLResolution{Reason: "membership_revoked", UserID: userID}, nil
		}
		if twoFactor && !sso.IdpEnforcesMFA {
			return SAMLResolution{Reason: "two_factor_required", UserID: userID}, nil
		}
		if membership == nil {
			if !sso.JITProvisioning {
				return SAMLResolution{Reason: "not_a_member", UserID: userID}, nil
			}
			if !emailVerified {
				return SAMLResolution{Reason: "unverified_account", UserID: userID}, nil
			}
			provisioned = "membership"
		}
	} else {
		if !sso.JITProvisioning {
			return SAMLResolution{Reason: "not_a_member"}, nil
		}
		name := identity.Name
		if r := []rune(name); len(r) > 200 {
			name = string(r[:200])
		}
		if name == "" {
			name = strings.SplitN(email, "@", 2)[0]
			if name == "" {
				name = email
			}
		}
		created, err := adapter.CreateUser(ctx, email, name)
		if err != nil {
			return SAMLResolution{}, err
		}
		if created == "" {
			return SAMLResolution{Reason: "provisioning_failed"}, nil
		}
		userID, provisioned = created, "user"
		if err := s.AuditSAML(ctx, org.ID, "sso.saml.user_provisioned", userID, meta, nil); err != nil {
			return SAMLResolution{}, err
		}
	}
	if userID == "" {
		return SAMLResolution{Reason: "provisioning_failed"}, nil
	}
	if provisioned != "none" {
		role := RoleForGroups(sso.GroupRoles, identity.Groups)
		var insertedID string
		err := s.DB.System().QueryRow(ctx, `insert into organisation_members (organisation_id, user_id, role, joined_at) values ($1, $2, $3, $4)
on conflict do nothing returning id`, org.ID, userID, string(role), now).Scan(&insertedID)
		if err != nil && !db.IsNoRows(err) {
			return SAMLResolution{}, err
		}
		if insertedID != "" {
			if err := s.AuditSAML(ctx, org.ID, "sso.saml.membership_created", userID, meta, map[string]any{"role": string(role), "existingUser": provisioned == "membership"}); err != nil {
				return SAMLResolution{}, err
			}
		} else {
			m, err := s.loadMembership(ctx, org.ID, userID)
			if err != nil {
				return SAMLResolution{}, err
			}
			if m == nil || m.DeletedAt != nil {
				return SAMLResolution{Reason: "membership_inactive", UserID: userID}, nil
			}
			if m.SessionsRevokedAt != nil && !m.SessionsRevokedAt.Before(now) {
				return SAMLResolution{Reason: "membership_revoked", UserID: userID}, nil
			}
			protected, err := s.holdsProtectedRole(ctx, userID)
			if err != nil {
				return SAMLResolution{}, err
			}
			if protected {
				return SAMLResolution{Reason: "protected_role", UserID: userID}, nil
			}
		}
	}
	if linkedUserID == "" {
		if err := adapter.LinkAccount(ctx, userID, providerID, identity.NameID); err != nil {
			owner, ownerErr := s.linkedAccountOwner(ctx, providerID, identity.NameID)
			if ownerErr != nil {
				return SAMLResolution{}, ownerErr
			}
			if owner != userID {
				if db.IsUniqueViolation(err) {
					return SAMLResolution{Reason: "subject_conflict", UserID: userID}, nil
				}
				return SAMLResolution{}, err
			}
		} else if err := s.AuditSAML(ctx, org.ID, "sso.saml.account_linked", userID, meta, nil); err != nil {
			return SAMLResolution{}, err
		}
	}
	return SAMLResolution{OK: true, UserID: userID, Provisioned: provisioned}, nil
}
