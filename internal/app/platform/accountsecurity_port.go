package platform

import (
	"context"

	"dingodocs/internal/authz"
)

// accountSecurityPort is the subset of auth-core's extended AccountSecurity
// port (authcore.AccountSecurityPort, ARCHITECTURE.md §4) that the settings
// actions use. Platform cannot import authcore, so it type-asserts the
// registered app.AccountSecurity to this structural interface. When auth-core
// is registered (it registers before platform in domains.go) its
// implementation is the single source of truth; the local copies in
// accountsecurity.go only run when it is absent (domain-branch tests).
//
// List helpers (listOrganisationUsers / listPendingInvitations) return
// authcore-owned row types and stay local; they are read-only.
type accountSecurityPort interface {
	RevokeOrganisationUserSessions(ctx context.Context, a authz.Actor, userID string) error
	RevokeOwnSession(ctx context.Context, a authz.Actor, sessionID string) error
	CreateSecureInvitation(ctx context.Context, a authz.Actor, emailAddr, role string) (string, error)
	AcceptSecureInvitation(ctx context.Context, userID, userEmail, token string) (string, error)
	RevokeSecureInvitation(ctx context.Context, a authz.Actor, invitationID string) error
	UpdateOrganisationMemberRole(ctx context.Context, a authz.Actor, userID, role string) (string, error)
}

// security returns auth-core's account-security implementation, or nil when
// it is not registered or does not provide the extended methods.
func (h *handler) security() accountSecurityPort {
	if h.d.Services == nil {
		return nil
	}
	if p, ok := h.d.Services.AccountSecurity().(accountSecurityPort); ok {
		return p
	}
	return nil
}

func (h *handler) revokeOwnSessionVia(ctx context.Context, actor authz.Actor, sessionID string) error {
	if p := h.security(); p != nil {
		return p.RevokeOwnSession(ctx, actor, sessionID)
	}
	return h.RevokeOwnSession(ctx, secActor(actor), sessionID)
}

func (h *handler) revokeUserSessionsVia(ctx context.Context, actor authz.Actor, userID string) error {
	if p := h.d.Services.AccountSecurity(); p != nil {
		return p.RevokeOrganisationUserSessions(ctx, actor, userID)
	}
	_, err := h.RevokeOrganisationUserSessions(ctx, secActor(actor), userID)
	return err
}

func (h *handler) createInvitationVia(ctx context.Context, actor authz.Actor, address, role string) error {
	if p := h.security(); p != nil {
		_, err := p.CreateSecureInvitation(ctx, actor, address, role)
		return err
	}
	_, err := h.CreateSecureInvitation(ctx, secActor(actor), address, role)
	return err
}

func (h *handler) acceptInvitationVia(ctx context.Context, userID, email, token string) error {
	if p := h.security(); p != nil {
		_, err := p.AcceptSecureInvitation(ctx, userID, email, token)
		return err
	}
	_, err := h.AcceptSecureInvitation(ctx, userID, email, token)
	return err
}

func (h *handler) revokeInvitationVia(ctx context.Context, actor authz.Actor, invitationID string) error {
	if p := h.security(); p != nil {
		return p.RevokeSecureInvitation(ctx, actor, invitationID)
	}
	return h.RevokeSecureInvitation(ctx, secActor(actor), invitationID)
}

func (h *handler) updateMemberRoleVia(ctx context.Context, actor authz.Actor, userID, role string) error {
	if p := h.security(); p != nil {
		_, err := p.UpdateOrganisationMemberRole(ctx, actor, userID, role)
		return err
	}
	return h.UpdateOrganisationMemberRole(ctx, secActor(actor), userID, role)
}
