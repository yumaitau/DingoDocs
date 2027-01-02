package authcore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/logx"
)

// AccountSecurity ports src/server/services/account-security.ts and
// implements the full app.AccountSecurity port (internal/app/services.go),
// so platform and portal call it through d.Services.AccountSecurity()
// without importing this package.
type AccountSecurity struct {
	d *app.Deps
}

// AccountSecurityPort is kept as an alias of the shared port for callers
// that type-asserted the earlier extended interface.
type AccountSecurityPort = app.AccountSecurity

var _ app.AccountSecurity = (*AccountSecurity)(nil)

// Device, OrganisationUser and PendingInvitation are the port row types.
type (
	Device            = app.SecurityDevice
	OrganisationUser  = app.OrganisationUser
	PendingInvitation = app.PendingInvitation
)

// PasskeySummary is the safe display metadata for a user's registered passkeys.
type PasskeySummary struct {
	ID         string  `json:"id"`
	Name       *string `json:"name"`
	DeviceType *string `json:"deviceType"`
	BackedUp   bool    `json:"backedUp"`
	// UserVerified is false when the passkey has only been used without a PIN
	// or biometrics, so signing in with it doesn't count as MFA (null = not
	// known yet).
	UserVerified *bool   `json:"userVerified"`
	CreatedAt    db.Time `json:"createdAt"`
}

// ListUserPasskeys lists the user's registered passkeys (passkeys: no RLS), newest first.
func (s *AccountSecurity) ListUserPasskeys(ctx context.Context, userID string) ([]PasskeySummary, error) {
	rows, err := s.d.DB.System().Query(ctx, `select id::text, name, device_type, backed_up, user_verified, created_at
from passkeys where user_id = $1 order by created_at desc, id desc`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PasskeySummary{}
	for rows.Next() {
		var p PasskeySummary
		if err := rows.Scan(&p.ID, &p.Name, &p.DeviceType, &p.BackedUp, &p.UserVerified, &p.CreatedAt.Time); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListUserDevices mirrors listUserDevices (sessions: no RLS).
func (s *AccountSecurity) ListUserDevices(ctx context.Context, userID string) ([]Device, error) {
	rows, err := s.d.DB.System().Query(ctx, `select id, user_agent, ip_address, created_at, updated_at, expires_at
from sessions where user_id = $1 and impersonated_by is null and expires_at > now() and absolute_expires_at > now() order by updated_at desc, id desc`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.UserAgent, &d.IPAddress, &d.CreatedAt.Time, &d.UpdatedAt.Time, &d.ExpiresAt.Time); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *AccountSecurity) audit(ctx context.Context, e audit.Event) error {
	return s.d.Audit.Record(ctx, audit.RequestMeta{}, e)
}

// RevokeOwnSession mirrors revokeOwnSession.
func (s *AccountSecurity) RevokeOwnSession(ctx context.Context, a authz.Actor, sessionID string) error {
	return s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		var id string
		err := s.d.DB.Q(ctx).QueryRow(ctx, `delete from sessions where id = $1 and user_id = $2 and impersonated_by is null returning id`, sessionID, a.UserID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain("Session was not found")
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "authentication.session.revoked",
			TargetType: "session", TargetID: id, Metadata: map[string]any{"initiatedBy": "user"}})
	})
}

func (s *AccountSecurity) actorRole(ctx context.Context, a authz.Actor) (authz.Role, error) {
	var role string
	err := s.d.DB.Q(ctx).QueryRow(ctx, `select m.role from organisation_members m
join organisations o on o.id = m.organisation_id
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null and o.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1 for share of m`,
		a.OrganisationID, a.UserID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", apperr.Domain("User is not an active organisation member")
	}
	return authz.Role(role), err
}

// RevokeOrganisationUserSessions implements app.AccountSecurity.
func (s *AccountSecurity) RevokeOrganisationUserSessions(ctx context.Context, a authz.Actor, userID string) error {
	_, err := s.RevokeOrganisationUserSessionsCount(ctx, a, userID)
	return err
}

// RevokeOrganisationUserSessionsCount mirrors revokeOrganisationUserSessions.
func (s *AccountSecurity) RevokeOrganisationUserSessionsCount(ctx context.Context, a authz.Actor, userID string) (int, error) {
	var count int
	err := s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// Serialise member role mutations per organisation before reading actor
		// role or taking row locks so concurrent owner demotions or SCIM
		// deactivations cannot race or deadlock.
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+a.OrganisationID); err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		var memberID, memberRole string
		err = q.QueryRow(ctx, `select id, role from organisation_members where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`,
			a.OrganisationID, userID).Scan(&memberID, &memberRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain("User is not an active organisation member")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(memberRole)) {
			return apperr.Domain("Cannot revoke sessions for a more privileged member")
		}
		revokedAt := time.Now()
		if err := q.QueryRow(ctx, `select count(*) from sessions where user_id = $1 and created_at <= $2 and expires_at > $2 and absolute_expires_at > $2`, userID, revokedAt).Scan(&count); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update organisation_members set sessions_revoked_at = $2 where id = $1 and organisation_id = $3`, memberID, revokedAt, a.OrganisationID); err != nil {
			return err
		}
		keys, err := q.Exec(ctx, `update api_keys set revoked_at = $3 where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, a.OrganisationID, userID, revokedAt)
		if err != nil {
			return err
		}
		revokedKeys := keys.RowsAffected()
		if userID != a.UserID {
			isClient := memberRole == string(authz.ClientUser) || memberRole == string(authz.ClientAdministrator)
			title := "An administrator ended your active sessions"
			actionURL := "/account/security"
			if isClient {
				actionURL = "/portal/security"
			}
			if revokedKeys == 1 {
				title = "An administrator ended your sessions and revoked 1 personal API/MCP key"
				if !isClient {
					actionURL = "/integrations"
				}
			} else if revokedKeys > 1 {
				title = fmt.Sprintf("An administrator ended your sessions and revoked %d personal API/MCP keys", revokedKeys)
				if !isClient {
					actionURL = "/integrations"
				}
			}
			if _, err := q.Exec(ctx, `insert into notifications (organisation_id, user_id, event_type, title, action_url)
values ($1, $2, 'authentication.sessions.admin_revoked', $3, $4)`, a.OrganisationID, userID, title, actionURL); err != nil {
				return err
			}
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "authentication.sessions.admin_revoked",
			TargetType: "user", TargetID: userID, Metadata: map[string]any{"sessionCount": count, "apiAccessEnded": revokedKeys, "scope": "organisation"}})
	})
	return count, err
}

// ListOrganisationUsers mirrors listOrganisationUsers.
func (s *AccountSecurity) ListOrganisationUsers(ctx context.Context, organisationID string) ([]OrganisationUser, error) {
	rows, err := s.d.DB.System().Query(ctx, `select u.id, u.name, u.email, m.role, m.sessions_revoked_at,
  coalesce((select array_agg(s.created_at) from sessions s where s.user_id = u.id and s.expires_at > now() and s.absolute_expires_at > now()), '{}'),
  (select count(*)::int from api_keys k where k.organisation_id = $1 and k.user_id = u.id and k.kind = 'personal' and k.revoked_at is null and (k.expires_at is null or k.expires_at > now()))
from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
order by u.name asc, u.id asc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OrganisationUser{}
	for rows.Next() {
		var u OrganisationUser
		var revoked *time.Time
		var created []time.Time
		if err := rows.Scan(&u.UserID, &u.Name, &u.Email, &u.Role, &revoked, &created, &u.ActivePersonalAPIKeys); err != nil {
			return nil, err
		}
		for _, c := range created {
			if !authz.SessionRevokedForMembership(c, revoked) {
				u.ActiveSessions++
			}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateSecureInvitation mirrors createSecureInvitation; returns the id.
func (s *AccountSecurity) CreateSecureInvitation(ctx context.Context, a authz.Actor, emailAddr, role string) (string, error) {
	if err := authz.RefuseImpersonation(ctx, a, "invitation:create", "create organisation invitations"); err != nil {
		return "", err
	}
	emailAddr = strings.ToLower(strings.TrimSpace(emailAddr))
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	domain := ""
	if i := strings.LastIndex(emailAddr, "@"); i >= 0 {
		domain = emailAddr[i+1:]
	}
	var id, orgName string
	err := s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+a.OrganisationID); err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return apperr.Domain("Cannot invite a more privileged role")
		}
		if err := s.checkInvitationAllowed(ctx, a, actorRole, emailAddr); err != nil {
			return err
		}
		if err := q.QueryRow(ctx, `select name from organisations where id = $1 and deleted_at is null limit 1`, a.OrganisationID).Scan(&orgName); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return apperr.Domain("Organisation was not found")
			}
			return err
		}
		if err := q.QueryRow(ctx, `insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1, $2, $3, $4, $5, $6) returning id`, a.OrganisationID, emailAddr, role, sha256Hex(token), a.UserID, time.Now().Add(72*time.Hour)).Scan(&id); err != nil {
			return err
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "invitation.created",
			TargetType: "invitation", TargetID: id, Metadata: map[string]any{"emailDomain": domain, "role": role}})
	})
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(strings.TrimSpace(s.d.Config.AuthURL), "/")
	if base == "" {
		base = "http://localhost:3000"
	}
	if err := email.SendInvitation(ctx, s.d.Email, emailAddr, base+"/invite/"+token, orgName); err != nil {
		logx.Error("auth.email.failed", map[string]any{"purpose": string(email.PurposeInvitation), "errorType": fmt.Sprintf("%T", err)})
		// Delivery failed: withdraw the undelivered replacement using a
		// non-cancellable context so a cancelled client request never leaves an
		// undelivered invitation pending, while keeping earlier working links intact.
		cleanupCtx := context.WithoutCancel(ctx)
		_ = s.d.DB.Tx(db.WithoutScope(cleanupCtx), func(ctx context.Context) error {
			q := s.d.DB.Q(ctx)
			if _, revErr := q.Exec(ctx, `update organisation_invitations set revoked_at = now()
where id = $1 and organisation_id = $2 and accepted_at is null and revoked_at is null`, id, a.OrganisationID); revErr != nil {
				return revErr
			}
			return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "invitation.delivery_failed",
				TargetType: "invitation", TargetID: id, Metadata: map[string]any{"emailDomain": domain, "role": role}})
		})
		return "", apperr.Domain("The invitation email could not be sent, so no new invitation was created. Any earlier invitation link still works. Check the mail server settings, then try again.")
	}
	// Delivery succeeded: withdraw older pending invitations for this address
	// so only the newest link and role can be accepted. Use a bounded
	// non-cancellable context so client disconnect after SMTP delivery cannot
	// leave older higher-privilege invitations live.
	reconcileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.withdrawReplacedInvitations(reconcileCtx, a, emailAddr, id); err != nil {
		return "", err
	}
	s.d.Events.Emit(ctx, events.Event{OrganisationID: a.OrganisationID, ActorUserID: a.UserID, EventType: "invitation.sent",
		Title: "Invitation sent", ActionURL: "/team", Payload: map[string]any{"invitationId": id, "role": role}})
	return id, nil
}

// checkInvitationAllowed verifies the address is not already a member and does
// not hold an active invitation for a more privileged role than the actor can
// grant. Pending rows are locked so an acceptance in progress finishes first.
func (s *AccountSecurity) checkInvitationAllowed(ctx context.Context, a authz.Actor, actorRole authz.Role, emailAddr string) error {
	q := s.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select id::text, role::text, expires_at > now() from organisation_invitations
where organisation_id = $1 and email = $2 and accepted_at is null and revoked_at is null for update`, a.OrganisationID, emailAddr)
	if err != nil {
		return err
	}
	type pending struct {
		id, role string
		live     bool
	}
	earlier, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p pending, err error) {
		err = row.Scan(&p.id, &p.role, &p.live)
		return p, err
	})
	if err != nil {
		return err
	}
	// Checked after the rows are locked: an acceptance in progress finishes
	// first, and this then sees the new member.
	var member bool
	if err := q.QueryRow(ctx, `select exists (select 1 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and lower(u.email) = $2 and m.deleted_at is null)`, a.OrganisationID, emailAddr).Scan(&member); err != nil {
		return err
	}
	if member {
		return apperr.Domain(emailAddr + " is already a member of this organisation. Change their role under Members instead.")
	}
	for _, p := range earlier {
		if p.live && !authz.CanGrantRole(actorRole, authz.Role(p.role)) {
			return apperr.Domain("There is already an invitation for a more privileged role. Ask an owner to revoke it first.")
		}
	}
	return nil
}

// withdrawReplacedInvitations revokes older pending invitations for emailAddr
// once the replacement email has been delivered. Under the org advisory lock:
//   - If keepID was already accepted or revoked (for example superseded by a
//     newer concurrent re-invite that finished first), it stops without touching
//     newer links.
//   - If the invitee became an active member mid-send, every pending link for
//     emailAddr (including keepID) is revoked and audited.
//   - Otherwise only older pending invitations that actorRole may grant are
//     revoked and audited; any newer in-flight invitation is left alone so its
//     own reconciliation decides once its delivery outcome is known.
func (s *AccountSecurity) withdrawReplacedInvitations(ctx context.Context, a authz.Actor, emailAddr, keepID string) error {
	return s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+a.OrganisationID); err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		var keepCreated time.Time
		var keepAccepted, keepRevoked *time.Time
		if err := q.QueryRow(ctx, `select created_at, accepted_at, revoked_at from organisation_invitations
where id = $1 and organisation_id = $2 for update`, keepID, a.OrganisationID).Scan(&keepCreated, &keepAccepted, &keepRevoked); err != nil {
			return err
		}
		if keepAccepted != nil || keepRevoked != nil {
			return nil
		}
		rows, err := q.Query(ctx, `select id::text, role::text, created_at, expires_at > now() from organisation_invitations
where organisation_id = $1 and email = $2 and accepted_at is null and revoked_at is null order by created_at asc, id asc for update`,
			a.OrganisationID, emailAddr)
		if err != nil {
			return err
		}
		type pending struct {
			id, role string
			created  time.Time
			live     bool
		}
		allPending, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p pending, err error) {
			err = row.Scan(&p.id, &p.role, &p.created, &p.live)
			return p, err
		})
		if err != nil {
			return err
		}
		var member bool
		if err := q.QueryRow(ctx, `select exists (select 1 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and lower(u.email) = $2 and m.deleted_at is null)`, a.OrganisationID, emailAddr).Scan(&member); err != nil {
			return err
		}
		if member {
			for _, p := range allPending {
				if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, p.id, a.OrganisationID); err != nil {
					return err
				}
				if err := s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "invitation.revoked",
					TargetType: "invitation", TargetID: p.id, Metadata: map[string]any{"alreadyMember": true}}); err != nil {
					return err
				}
			}
			return nil
		}
		for _, p := range allPending {
			if p.id == keepID {
				continue
			}
			if p.created.After(keepCreated) || (p.created.Equal(keepCreated) && p.id > keepID) {
				continue
			}
			if p.live && !authz.CanGrantRole(actorRole, authz.Role(p.role)) {
				continue
			}
			if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, p.id, a.OrganisationID); err != nil {
				return err
			}
			if err := s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "invitation.revoked",
				TargetType: "invitation", TargetID: p.id, Metadata: map[string]any{"replaced": true}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// InvitationView is what a signed-in person may know about a link sent to them.
type InvitationView struct {
	Email            string `json:"email"`
	OrganisationName string `json:"organisationName,omitempty"`
	Role             string `json:"role,omitempty"`
	AlreadyMember    bool   `json:"alreadyMember,omitempty"`
}

// LookupInvitation says whether the signed-in user can accept a link, and if
// not, why and what to do next. Only the invited address learns anything about
// an invitation.
func (s *AccountSecurity) LookupInvitation(ctx context.Context, userID, userEmail, token string) (InvitationView, error) {
	view := InvitationView{Email: userEmail}
	var org, role string
	var accepted, revoked, member bool
	var expired bool
	err := s.d.DB.System().QueryRow(ctx, `select o.name, i.role::text, i.accepted_at is not null, i.revoked_at is not null, i.expires_at <= now(),
  exists (select 1 from organisation_members m where m.organisation_id = i.organisation_id and m.user_id = $3 and m.deleted_at is null)
from organisation_invitations i join organisations o on o.id = i.organisation_id and o.deleted_at is null
where i.token_hash = $1 and i.email = $2`, sha256Hex(token), strings.ToLower(strings.TrimSpace(userEmail)), userID).Scan(&org, &role, &accepted, &revoked, &expired, &member)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return view, apperr.Domain("This invitation link is not for " + userEmail + ". Sign in with the address it was sent to, or ask for a new invitation.")
	case err != nil:
		return view, err
	case member:
		view.OrganisationName, view.AlreadyMember = org, true
		return view, nil
	case revoked:
		return view, apperr.Domain("This invitation was withdrawn or replaced by a newer one. Use the latest email from " + org + ", or ask them for a new invitation.")
	case accepted:
		return view, apperr.Domain("This invitation has already been used. Ask " + org + " for a new one.")
	case expired:
		return view, apperr.Domain("This invitation to " + org + " has expired. Ask them to send you a new one.")
	}
	view.OrganisationName, view.Role = org, role
	return view, nil
}

// ListPendingInvitations mirrors listPendingInvitations.
func (s *AccountSecurity) ListPendingInvitations(ctx context.Context, organisationID string) ([]PendingInvitation, error) {
	rows, err := s.d.DB.System().Query(ctx, `select id, email, role, expires_at from organisation_invitations
where organisation_id = $1 and accepted_at is null and revoked_at is null order by created_at desc, id desc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingInvitation{}
	for rows.Next() {
		var p PendingInvitation
		if err := rows.Scan(&p.ID, &p.Email, &p.Role, &p.ExpiresAt.Time); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

const invalidInvitation = "Invitation is invalid, expired, or belongs to another user"

// AcceptSecureInvitation mirrors acceptSecureInvitation; returns the org id.
func (s *AccountSecurity) AcceptSecureInvitation(ctx context.Context, userID, userEmail, token string) (string, error) {
	var orgID string
	err := s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		now := time.Now()
		var invID, role string
		var invitedBy *string
		err := q.QueryRow(ctx, `update organisation_invitations set accepted_at = $1
where token_hash = $2 and email = $3 and accepted_at is null and revoked_at is null and expires_at > $1
  and exists (select 1 from organisations o where o.id = organisation_invitations.organisation_id and o.deleted_at is null)
returning id, organisation_id, role, invited_by`, now, sha256Hex(token), strings.ToLower(strings.TrimSpace(userEmail))).Scan(&invID, &orgID, &role, &invitedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain(invalidInvitation)
		}
		if err != nil {
			return err
		}
		var activeUser string
		err = q.QueryRow(ctx, `select id from users
where id = $1 and disabled_at is null and not (banned and (ban_expires is null or ban_expires > $2)) limit 1 for share`, userID, now).Scan(&activeUser)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain(invalidInvitation)
		}
		if err != nil {
			return err
		}
		if invitedBy != nil {
			var inviterRole string
			err := q.QueryRow(ctx, `select m.role from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > $3)) limit 1 for share of m`, orgID, *invitedBy, now).Scan(&inviterRole)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !authz.CanGrantRole(authz.Role(inviterRole), authz.Role(role))) {
				return apperr.Domain(invalidInvitation)
			}
			if err != nil {
				return err
			}
		}
		var deletedAt *time.Time
		err = q.QueryRow(ctx, `select deleted_at from organisation_members where organisation_id = $1 and user_id = $2 limit 1 for update`, orgID, userID).Scan(&deletedAt)
		if err == nil && deletedAt == nil {
			return apperr.Domain("User is already a member of this organisation")
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := q.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, invited_by, joined_at)
values ($1, $2, $3, $4, $5)
on conflict (organisation_id, user_id) do update set role = excluded.role, invited_by = excluded.invited_by, joined_at = excluded.joined_at, deleted_at = null`,
			orgID, userID, role, invitedBy, now); err != nil {
			return err
		}
		return s.d.Audit.Record(ctx, audit.RequestMeta{}, audit.Event{OrganisationID: orgID, ActorID: userID, Action: "invitation.accepted",
			TargetType: "invitation", TargetID: invID, Metadata: map[string]any{"role": role}})
	})
	return orgID, err
}

// RevokeSecureInvitation mirrors revokeSecureInvitation.
func (s *AccountSecurity) RevokeSecureInvitation(ctx context.Context, a authz.Actor, invitationID string) error {
	return s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		var id, invRole string
		err := q.QueryRow(ctx, `select id, role::text from organisation_invitations
where id = $1 and organisation_id = $2 and accepted_at is null and revoked_at is null
  and exists (select 1 from organisations o where o.id = organisation_invitations.organisation_id and o.deleted_at is null)
limit 1 for update`, invitationID, a.OrganisationID).Scan(&id, &invRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain("Active invitation was not found")
		}
		if err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(invRole)) {
			return apperr.Domain("Cannot revoke an invitation for a more privileged role")
		}
		if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, id, a.OrganisationID); err != nil {
			return err
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "invitation.revoked", TargetType: "invitation", TargetID: id})
	})
}

// otherActiveOwners counts the enabled, unbanned owners besides userID. It
// locks their rows in id order so that concurrent demotions and removals
// cannot leave an organisation with none.
func (s *AccountSecurity) otherActiveOwners(ctx context.Context, organisationID, userID string) (int, error) {
	rows, err := s.d.DB.Q(ctx).Query(ctx, `select m.id::text from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id <> $2 and m.role = 'organisation_owner' and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by m.id asc for update of m`, organisationID, userID)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return len(ids), err
}

// RemoveOrganisationMember ends someone's access to the organisation at once:
// their membership, engagement and portal access, and personal API keys. Their
// account and everything they wrote stay. If they are invited back they start
// with only what the invitation gives them.
func (s *AccountSecurity) RemoveOrganisationMember(ctx context.Context, a authz.Actor, userID string) error {
	return s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// The same lock as role changes and SCIM deactivation.
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+a.OrganisationID); err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		if userID == a.UserID {
			return apperr.Domain("You cannot remove yourself. Ask another administrator.")
		}
		var memberID, memberRole string
		err = q.QueryRow(ctx, `select id, role from organisation_members where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`,
			a.OrganisationID, userID).Scan(&memberID, &memberRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain("User is not an active organisation member")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(memberRole)) {
			return apperr.Domain("Cannot remove a more privileged member")
		}
		if memberRole == "organisation_owner" {
			others, err := s.otherActiveOwners(ctx, a.OrganisationID, userID)
			if err != nil {
				return err
			}
			if others < 1 {
				return apperr.Domain("Cannot remove the last organisation owner")
			}
		}
		// The application's clock, as for force logout: session start times come
		// from it, so a database clock running behind must not let a session
		// from before the removal outlive it.
		removedAt := time.Now()
		if _, err := q.Exec(ctx, `update organisation_members set deleted_at = $3, sessions_revoked_at = $3 where id = $1 and organisation_id = $2`, memberID, a.OrganisationID, removedAt); err != nil {
			return err
		}
		engagements, err := q.Exec(ctx, `update engagement_members set deleted_at = now() where organisation_id = $1 and user_id = $2 and deleted_at is null`, a.OrganisationID, userID)
		if err != nil {
			return err
		}
		if err := audit.RevokeMemberPortalAccess(ctx, s.d.Audit, a.OrganisationID, userID, a.UserID); err != nil {
			return err
		}
		keys, err := q.Exec(ctx, `update api_keys set revoked_at = now() where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, a.OrganisationID, userID)
		if err != nil {
			return err
		}
		// An invitation still waiting for their address would let them back in.
		invitations, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where organisation_id = $1 and accepted_at is null and revoked_at is null
  and email = (select lower(email) from users where id = $2)`, a.OrganisationID, userID)
		if err != nil {
			return err
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "organisation.member.removed",
			TargetType: "user", TargetID: userID, Metadata: map[string]any{"role": memberRole,
				"engagementsEnded": engagements.RowsAffected(), "apiAccessEnded": keys.RowsAffected(), "invitationsWithdrawn": invitations.RowsAffected()}})
	})
}

// UpdateOrganisationMemberRole mirrors updateOrganisationMemberRole; returns the new role.
func (s *AccountSecurity) UpdateOrganisationMemberRole(ctx context.Context, a authz.Actor, userID, role string) (string, error) {
	var updated string
	err := s.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := s.d.DB.Q(ctx)
		// Serialise member role mutations per organisation before reading actor
		// role or taking row locks so concurrent owner demotions or SCIM
		// deactivations cannot race or deadlock.
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+a.OrganisationID); err != nil {
			return err
		}
		actorRole, err := s.actorRole(ctx, a)
		if err != nil {
			return err
		}
		if userID == a.UserID {
			return apperr.Domain("Cannot change your own role")
		}
		if !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return apperr.Domain("Cannot assign a more privileged role")
		}
		var memberID, memberRole string
		err = q.QueryRow(ctx, `select id, role from organisation_members where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`,
			a.OrganisationID, userID).Scan(&memberID, &memberRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.Domain("User is not an active organisation member")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(memberRole)) {
			return apperr.Domain("Cannot change a more privileged member")
		}
		if !authz.RoleGrantsNoNewAccess(authz.Role(memberRole), authz.Role(role)) {
			if err := authz.RefuseImpersonation(ctx, a, "member:promote", "raise a member's role"); err != nil {
				return err
			}
		}
		if memberRole == "organisation_owner" && role != "organisation_owner" {
			others, err := s.otherActiveOwners(ctx, a.OrganisationID, userID)
			if err != nil {
				return err
			}
			if others < 1 {
				return apperr.Domain("Cannot demote the last organisation owner")
			}
		}
		meta := map[string]any{"from": memberRole, "to": role}
		if memberRole != role {
			revokedAt := time.Now()
			if err := q.QueryRow(ctx, `update organisation_members set role = $2, sessions_revoked_at = $3 where id = $1 and organisation_id = $4 returning role`, memberID, role, revokedAt, a.OrganisationID).Scan(&updated); err != nil {
				return err
			}
			var hasOtherOrg bool
			if err := q.QueryRow(ctx, `select exists (
  select 1 from organisation_members om join organisations oo on oo.id = om.organisation_id
  where om.user_id = $1 and om.organisation_id <> $2 and om.deleted_at is null and oo.deleted_at is null
)`, userID, a.OrganisationID).Scan(&hasOtherOrg); err != nil {
				return err
			}
			if !hasOtherOrg {
				res, err := q.Exec(ctx, `delete from sessions where user_id = $1 or lower(impersonated_by) = lower($1::text)`, userID)
				if err != nil {
					return err
				}
				meta["sessionsEnded"] = res.RowsAffected()
			} else {
				impRes, err := q.Exec(ctx, `delete from sessions where lower(impersonated_by) = lower($1::text)`, userID)
				if err != nil {
					return err
				}
				if n := impRes.RowsAffected(); n > 0 {
					meta["impersonationSessionsEnded"] = n
				}
				var count int
				if err := q.QueryRow(ctx, `select count(*)::int from sessions where user_id = $1 and created_at <= $2 and expires_at > $2 and absolute_expires_at > $2`, userID, revokedAt).Scan(&count); err != nil {
					return err
				}
				meta["sessionsRevoked"] = count
			}
		} else {
			if err := q.QueryRow(ctx, `update organisation_members set role = $2 where id = $1 and organisation_id = $3 returning role`, memberID, role, a.OrganisationID).Scan(&updated); err != nil {
				return err
			}
		}
		if role == string(authz.ReadOnly) {
			eng, err := q.Exec(ctx, `update engagement_members set role = 'read_only' where organisation_id = $1 and user_id = $2 and deleted_at is null and role <> 'read_only'`, a.OrganisationID, userID)
			if err != nil {
				return err
			}
			if n := eng.RowsAffected(); n > 0 {
				meta["engagementRolesDowngraded"] = n
			}
		} else if authz.IsClientRole(role) {
			eng, err := q.Exec(ctx, `update engagement_members set deleted_at = now() where organisation_id = $1 and user_id = $2 and deleted_at is null`, a.OrganisationID, userID)
			if err != nil {
				return err
			}
			keys, err := q.Exec(ctx, `update api_keys set revoked_at = now() where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, a.OrganisationID, userID)
			if err != nil {
				return err
			}
			if n := eng.RowsAffected(); n > 0 {
				meta["engagementsEnded"] = n
			}
			if n := keys.RowsAffected(); n > 0 {
				meta["apiAccessEnded"] = n
			}
		}
		return s.audit(ctx, audit.Event{OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "organisation.member.role_changed",
			TargetType: "user", TargetID: userID, Metadata: meta})
	})
	return updated, err
}
