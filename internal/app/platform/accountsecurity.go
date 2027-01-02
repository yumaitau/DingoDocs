package platform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/events"
	"dingodocs/internal/logx"
)

// Local copies of the src/server/services/account-security.ts functions the
// settings/team pages and security actions call. That file is owned by
// auth-core; only RevokeOrganisationUserSessions is a port
// (app.AccountSecurity), and it is used when auth-core installed it. The
// rest are copied here per ARCHITECTURE.md §4 (the integrator dedupes).
// organisation_members, organisation_invitations, sessions, users and
// audit_events have no RLS, so these run on the system path like the TS.

// SecurityActor mirrors SecurityActor.
type SecurityActor struct{ OrganisationID, UserID, ImpersonatedBy string }

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (h *handler) requireActorRole(ctx context.Context, actor SecurityActor) (authz.Role, error) {
	var role string
	err := h.d.DB.Q(ctx).QueryRow(ctx, `select m.role from organisation_members m
join organisations o on o.id = m.organisation_id
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id = $2 and m.deleted_at is null and o.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now())) limit 1 for share of m`, actor.OrganisationID, actor.UserID).Scan(&role)
	if db.IsNoRows(err) {
		return "", apperr.Domain("User is not an active organisation member")
	}
	return authz.Role(role), err
}

// auditDirect mirrors the TS `db.insert(auditEvents).values(...)` calls: a
// plain insert (no request metadata, no redaction, no SIEM forwarding,
// unlike recordAudit). Runs on Q(ctx) so it commits with the caller.
func (h *handler) auditDirect(ctx context.Context, e audit.Event) error {
	e.Metadata = audit.ApplyImpersonation(ctx, &e.ActorID, e.Metadata)
	metadata := e.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	var prev, next any
	if e.PreviousValues != nil {
		prev = rawJSON(e.PreviousValues)
	}
	if e.NewValues != nil {
		next = rawJSON(e.NewValues)
	}
	_, err := h.d.DB.Q(ctx).Exec(ctx, `insert into audit_events
(organisation_id, actor_id, action, target_type, target_id, metadata, previous_values, new_values)
values ($1, $2, $3, $4, $5, $6, $7, $8)`,
		nullIfEmpty(e.OrganisationID), nullIfEmpty(e.ActorID), e.Action, e.TargetType, nullIfEmpty(e.TargetID),
		rawJSON(metadata), prev, next)
	return err
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// RevokeOrganisationUserSessions mirrors revokeOrganisationUserSessions.
func (h *handler) RevokeOrganisationUserSessions(ctx context.Context, actor SecurityActor, targetUserID string) (int, error) {
	var revoked int
	err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		// Serialise member role mutations per organisation before reading actor
		// role or taking row locks so concurrent owner demotions or SCIM
		// deactivations cannot race or deadlock.
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+actor.OrganisationID); err != nil {
			return err
		}
		actorRole, err := h.requireActorRole(ctx, actor)
		if err != nil {
			return err
		}
		var memberID, memberRole string
		err = q.QueryRow(ctx, `select id, role from organisation_members
where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`, actor.OrganisationID, targetUserID).Scan(&memberID, &memberRole)
		if db.IsNoRows(err) {
			return apperr.Domain("User is not an active organisation member")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(memberRole)) {
			return apperr.Domain("Cannot revoke sessions for a more privileged member")
		}
		revokedAt := time.Now()
		if err := q.QueryRow(ctx, `select count(*)::int from sessions
where user_id = $1 and created_at <= $2 and expires_at > $2 and absolute_expires_at > $2`, targetUserID, revokedAt).Scan(&revoked); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `update organisation_members set sessions_revoked_at = $2 where id = $1 and organisation_id = $3 and deleted_at is null`, memberID, revokedAt, actor.OrganisationID); err != nil {
			return err
		}
		keys, err := q.Exec(ctx, `update api_keys set revoked_at = $3 where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, actor.OrganisationID, targetUserID, revokedAt)
		if err != nil {
			return err
		}
		revokedKeys := keys.RowsAffected()
		if targetUserID != actor.UserID {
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
values ($1, $2, 'authentication.sessions.admin_revoked', $3, $4)`, actor.OrganisationID, targetUserID, title, actionURL); err != nil {
				return err
			}
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "authentication.sessions.admin_revoked", TargetType: "user", TargetID: targetUserID,
			Metadata: map[string]any{"sessionCount": revoked, "apiAccessEnded": revokedKeys, "scope": "organisation"},
		})
	})
	return revoked, err
}

type orgUser struct {
	UserID                string `json:"userId"`
	Name                  string `json:"name"`
	Email                 string `json:"email"`
	Role                  string `json:"role"`
	ActiveSessions        int    `json:"activeSessions"`
	ActivePersonalAPIKeys int    `json:"activePersonalApiKeys"`
}

// ListOrganisationUsers mirrors listOrganisationUsers.
func (h *handler) ListOrganisationUsers(ctx context.Context, organisationID string) ([]orgUser, error) {
	q := h.d.DB.Q(ctx)
	rows, err := q.Query(ctx, `select u.id, u.name, u.email, m.role::text, m.sessions_revoked_at,
  coalesce((select array_agg(s.created_at) from sessions s where s.user_id = u.id and s.expires_at > now() and s.absolute_expires_at > now()), '{}'),
  (select count(*)::int from api_keys k where k.organisation_id = $1 and k.user_id = u.id and k.kind = 'personal' and k.revoked_at is null and (k.expires_at is null or k.expires_at > now()))
from organisation_members m inner join users u on u.id = m.user_id
where m.organisation_id = $1 and m.deleted_at is null
order by u.name asc, u.id asc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []orgUser{}
	for rows.Next() {
		var u orgUser
		var revokedAt *time.Time
		var sessions []time.Time
		if err := rows.Scan(&u.UserID, &u.Name, &u.Email, &u.Role, &revokedAt, &sessions, &u.ActivePersonalAPIKeys); err != nil {
			return nil, err
		}
		for _, created := range sessions {
			if !authz.SessionRevokedForMembership(created, revokedAt) {
				u.ActiveSessions++
			}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateSecureInvitation mirrors createSecureInvitation.
func (h *handler) CreateSecureInvitation(ctx context.Context, actor SecurityActor, emailAddress, role string) (string, error) {
	if err := authz.RefuseImpersonation(ctx, authz.Actor{OrganisationID: actor.OrganisationID, UserID: actor.UserID, ImpersonatedBy: actor.ImpersonatedBy}, "invitation:create", "create organisation invitations"); err != nil {
		return "", err
	}
	addr := strings.ToLower(strings.TrimSpace(emailAddress))
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expiresAt := time.Now().Add(72 * time.Hour)
	domain := ""
	if parts := strings.Split(addr, "@"); len(parts) > 1 {
		domain = parts[1]
	}
	var id, orgName string
	if err := h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+actor.OrganisationID); err != nil {
			return err
		}
		actorRole, err := h.requireActorRole(ctx, actor)
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return apperr.Domain("Cannot invite a more privileged role")
		}
		rows, err := q.Query(ctx, `select role::text, expires_at > now() from organisation_invitations
where organisation_id = $1 and email = $2 and accepted_at is null and revoked_at is null for update`, actor.OrganisationID, addr)
		if err != nil {
			return err
		}
		type pending struct {
			role string
			live bool
		}
		var earlier []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.role, &p.live); err != nil {
				rows.Close()
				return err
			}
			earlier = append(earlier, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var member bool
		if err := q.QueryRow(ctx, `select exists (select 1 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and lower(u.email) = $2 and m.deleted_at is null)`, actor.OrganisationID, addr).Scan(&member); err != nil {
			return err
		}
		if member {
			return apperr.Domain(addr + " is already a member of this organisation. Change their role under Members instead.")
		}
		for _, p := range earlier {
			if p.live && !authz.CanGrantRole(actorRole, authz.Role(p.role)) {
				return apperr.Domain("There is already an invitation for a more privileged role. Ask an owner to revoke it first.")
			}
		}
		if err := q.QueryRow(ctx, `select name from organisations where id = $1 and deleted_at is null limit 1`, actor.OrganisationID).Scan(&orgName); err != nil {
			if db.IsNoRows(err) {
				return apperr.Domain("Organisation was not found")
			}
			return err
		}
		if err := q.QueryRow(ctx, `insert into organisation_invitations
(organisation_id, email, role, token_hash, invited_by, expires_at) values ($1, $2, $3, $4, $5, $6) returning id`,
			actor.OrganisationID, addr, role, hashToken(token), actor.UserID, expiresAt).Scan(&id); err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "invitation.created", TargetType: "invitation", TargetID: id,
			Metadata: map[string]any{"emailDomain": domain, "role": role},
		})
	}); err != nil {
		return "", err
	}
	base := strings.TrimRight(strings.TrimSpace(h.d.Config.AuthURL), "/")
	if base == "" {
		base = "http://localhost:3000"
	}
	if err := email.SendInvitation(ctx, h.d.Email, addr, base+"/invite/"+token, orgName); err != nil {
		logx.Error("auth.email.failed", map[string]any{"purpose": string(email.PurposeInvitation), "errorType": fmt.Sprintf("%T", err)})
		cleanupCtx := context.WithoutCancel(ctx)
		_ = h.d.DB.Tx(cleanupCtx, func(ctx context.Context) error {
			q := h.d.DB.Q(ctx)
			if _, revErr := q.Exec(ctx, `update organisation_invitations set revoked_at = now()
where id = $1 and organisation_id = $2 and accepted_at is null and revoked_at is null`, id, actor.OrganisationID); revErr != nil {
				return revErr
			}
			return h.auditDirect(ctx, audit.Event{
				OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
				Action: "invitation.delivery_failed", TargetType: "invitation", TargetID: id,
				Metadata: map[string]any{"emailDomain": domain, "role": role},
			})
		})
		return "", apperr.Domain("The invitation email could not be sent, so no new invitation was created. Any earlier invitation link still works. Check the mail server settings, then try again.")
	}
	reconcileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := h.d.DB.Tx(reconcileCtx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+actor.OrganisationID); err != nil {
			return err
		}
		actorRole, err := h.requireActorRole(ctx, actor)
		if err != nil {
			return err
		}
		var keepCreated time.Time
		var keepAccepted, keepRevoked *time.Time
		if err := q.QueryRow(ctx, `select created_at, accepted_at, revoked_at from organisation_invitations
where id = $1 and organisation_id = $2 for update`, id, actor.OrganisationID).Scan(&keepCreated, &keepAccepted, &keepRevoked); err != nil {
			return err
		}
		if keepAccepted != nil || keepRevoked != nil {
			return nil
		}
		rows, err := q.Query(ctx, `select id::text, role::text, created_at, expires_at > now() from organisation_invitations
where organisation_id = $1 and email = $2 and accepted_at is null and revoked_at is null order by created_at asc, id asc for update`,
			actor.OrganisationID, addr)
		if err != nil {
			return err
		}
		type pending struct {
			id, role string
			created  time.Time
			live     bool
		}
		var allPending []pending
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.id, &p.role, &p.created, &p.live); err != nil {
				rows.Close()
				return err
			}
			allPending = append(allPending, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var member bool
		if err := q.QueryRow(ctx, `select exists (select 1 from organisation_members m join users u on u.id = m.user_id
where m.organisation_id = $1 and lower(u.email) = $2 and m.deleted_at is null)`, actor.OrganisationID, addr).Scan(&member); err != nil {
			return err
		}
		if member {
			for _, p := range allPending {
				if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, p.id, actor.OrganisationID); err != nil {
					return err
				}
				if err := h.auditDirect(ctx, audit.Event{
					OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
					Action: "invitation.revoked", TargetType: "invitation", TargetID: p.id,
					Metadata: map[string]any{"alreadyMember": true},
				}); err != nil {
					return err
				}
			}
			return nil
		}
		for _, p := range allPending {
			if p.id == id {
				continue
			}
			if p.created.After(keepCreated) || (p.created.Equal(keepCreated) && p.id > id) {
				continue
			}
			if p.live && !authz.CanGrantRole(actorRole, authz.Role(p.role)) {
				continue
			}
			if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, p.id, actor.OrganisationID); err != nil {
				return err
			}
			if err := h.auditDirect(ctx, audit.Event{
				OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
				Action: "invitation.revoked", TargetType: "invitation", TargetID: p.id,
				Metadata: map[string]any{"replaced": true},
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return "", err
	}
	h.d.Events.Emit(ctx, events.Event{
		OrganisationID: actor.OrganisationID, ActorUserID: actor.UserID,
		EventType: "invitation.sent", Title: "Invitation sent", ActionURL: "/team",
		Payload: map[string]any{"invitationId": id, "role": role},
	})
	return id, nil
}

type pendingInvitation struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Role      string  `json:"role"`
	ExpiresAt db.Time `json:"expiresAt"`
	// ExpiresAtLabel is formatDateTime(expiresAt, context.timeZone).
	ExpiresAtLabel string `json:"expiresAtLabel"`
	Expired        bool   `json:"expired"`
}

// ListPendingInvitations mirrors listPendingInvitations.
func (h *handler) ListPendingInvitations(ctx context.Context, organisationID, timeZone string) ([]pendingInvitation, error) {
	rows, err := h.d.DB.Q(ctx).Query(ctx, `select id, email, role::text, expires_at, expires_at <= now() from organisation_invitations
where organisation_id = $1 and accepted_at is null and revoked_at is null order by created_at desc, id desc`, organisationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []pendingInvitation{}
	for rows.Next() {
		var p pendingInvitation
		if err := rows.Scan(&p.ID, &p.Email, &p.Role, &p.ExpiresAt.Time, &p.Expired); err != nil {
			return nil, err
		}
		p.ExpiresAtLabel = FormatDateTime(&p.ExpiresAt.Time, timeZone)
		out = append(out, p)
	}
	return out, rows.Err()
}

const invalidInvitation = "Invitation is invalid, expired, or belongs to another user"

// AcceptSecureInvitation mirrors acceptSecureInvitation (one transaction).
func (h *handler) AcceptSecureInvitation(ctx context.Context, userID, userEmail, token string) (string, error) {
	var organisationID string
	err := h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		now := time.Now()
		var id, role string
		var invitedBy *string
		err := q.QueryRow(ctx, `update organisation_invitations set accepted_at = $1
where token_hash = $2 and email = $3 and accepted_at is null and revoked_at is null and expires_at > $1
  and exists (select 1 from organisations o where o.id = organisation_invitations.organisation_id and o.deleted_at is null)
returning id, organisation_id, role::text, invited_by`,
			now, hashToken(token), strings.ToLower(strings.TrimSpace(userEmail))).Scan(&id, &organisationID, &role, &invitedBy)
		if db.IsNoRows(err) {
			return apperr.Domain(invalidInvitation)
		}
		if err != nil {
			return err
		}
		var activeUser string
		err = q.QueryRow(ctx, `select id from users
where id = $1 and disabled_at is null and not (banned and (ban_expires is null or ban_expires > $2)) limit 1 for share`, userID, now).Scan(&activeUser)
		if db.IsNoRows(err) {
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
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > $3)) limit 1 for share of m`, organisationID, *invitedBy, now).Scan(&inviterRole)
			if db.IsNoRows(err) || (err == nil && !authz.CanGrantRole(authz.Role(inviterRole), authz.Role(role))) {
				return apperr.Domain(invalidInvitation)
			}
			if err != nil {
				return err
			}
		}
		var deletedAt *time.Time
		err = q.QueryRow(ctx, `select deleted_at from organisation_members
where organisation_id = $1 and user_id = $2 limit 1 for update`, organisationID, userID).Scan(&deletedAt)
		if err == nil && deletedAt == nil {
			return apperr.Domain("User is already a member of this organisation")
		}
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if _, err := q.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role, invited_by, joined_at)
values ($1, $2, $3, $4, $5)
on conflict (organisation_id, user_id) do update set role = excluded.role, invited_by = excluded.invited_by, joined_at = excluded.joined_at, deleted_at = null`,
			organisationID, userID, role, invitedBy, now); err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: organisationID, ActorID: userID,
			Action: "invitation.accepted", TargetType: "invitation", TargetID: id,
			Metadata: map[string]any{"role": role},
		})
	})
	if err != nil {
		return "", err
	}
	return organisationID, nil
}

// RevokeSecureInvitation mirrors revokeSecureInvitation.
func (h *handler) RevokeSecureInvitation(ctx context.Context, actor SecurityActor, invitationID string) error {
	return h.d.DB.Tx(ctx, func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		var id, invRole string
		err := q.QueryRow(ctx, `select id, role::text from organisation_invitations
where id = $1 and organisation_id = $2 and accepted_at is null and revoked_at is null
  and exists (select 1 from organisations o where o.id = organisation_invitations.organisation_id and o.deleted_at is null)
limit 1 for update`,
			invitationID, actor.OrganisationID).Scan(&id, &invRole)
		if db.IsNoRows(err) {
			return apperr.Domain("Active invitation was not found")
		}
		if err != nil {
			return err
		}
		actorRole, err := h.requireActorRole(ctx, actor)
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(invRole)) {
			return apperr.Domain("Cannot revoke an invitation for a more privileged role")
		}
		if _, err := q.Exec(ctx, `update organisation_invitations set revoked_at = now() where id = $1 and organisation_id = $2`, id, actor.OrganisationID); err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "invitation.revoked", TargetType: "invitation", TargetID: id,
		})
	})
}

// UpdateOrganisationMemberRole mirrors updateOrganisationMemberRole.
func (h *handler) UpdateOrganisationMemberRole(ctx context.Context, actor SecurityActor, userID, role string) error {
	return h.d.DB.Tx(db.WithoutScope(ctx), func(ctx context.Context) error {
		q := h.d.DB.Q(ctx)
		// Serialise member role mutations per organisation before reading actor
		// role or taking row locks so concurrent owner demotions or SCIM
		// deactivations cannot race or deadlock.
		if _, err := q.Exec(ctx, `select pg_advisory_xact_lock(hashtext($1))`, "org-owner-guard:"+actor.OrganisationID); err != nil {
			return err
		}
		actorRole, err := h.requireActorRole(ctx, actor)
		if err != nil {
			return err
		}
		if userID == actor.UserID {
			return apperr.Domain("Cannot change your own role")
		}
		if !authz.CanGrantRole(actorRole, authz.Role(role)) {
			return apperr.Domain("Cannot assign a more privileged role")
		}
		var memberID, memberRole string
		err = q.QueryRow(ctx, `select id, role::text from organisation_members
where organisation_id = $1 and user_id = $2 and deleted_at is null limit 1 for update`, actor.OrganisationID, userID).Scan(&memberID, &memberRole)
		if db.IsNoRows(err) {
			return apperr.Domain("User is not an active organisation member")
		}
		if err != nil {
			return err
		}
		if !authz.CanGrantRole(actorRole, authz.Role(memberRole)) {
			return apperr.Domain("Cannot change a more privileged member")
		}
		if !authz.RoleGrantsNoNewAccess(authz.Role(memberRole), authz.Role(role)) {
			if err := authz.RefuseImpersonation(ctx, authz.Actor{OrganisationID: actor.OrganisationID, UserID: actor.UserID, ImpersonatedBy: actor.ImpersonatedBy}, "member:promote", "raise a member's role"); err != nil {
				return err
			}
		}
		if memberRole == "organisation_owner" && role != "organisation_owner" {
			rows, err := q.Query(ctx, `select m.id from organisation_members m
join users u on u.id = m.user_id
where m.organisation_id = $1 and m.user_id <> $2 and m.role = 'organisation_owner' and m.deleted_at is null
  and u.disabled_at is null and not (u.banned and (u.ban_expires is null or u.ban_expires > now()))
order by m.id asc for update of m`, actor.OrganisationID, userID)
			if err != nil {
				return err
			}
			otherActiveOwners := 0
			for rows.Next() {
				otherActiveOwners++
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if otherActiveOwners < 1 {
				return apperr.Domain("Cannot demote the last organisation owner")
			}
		}
		meta := map[string]any{"from": memberRole, "to": role}
		if memberRole != role {
			revokedAt := time.Now()
			if _, err := q.Exec(ctx, `update organisation_members set role = $2, sessions_revoked_at = $3 where id = $1 and organisation_id = $4`, memberID, role, revokedAt, actor.OrganisationID); err != nil {
				return err
			}
			var hasOtherOrg bool
			if err := q.QueryRow(ctx, `select exists (
  select 1 from organisation_members om join organisations oo on oo.id = om.organisation_id
  where om.user_id = $1 and om.organisation_id <> $2 and om.deleted_at is null and oo.deleted_at is null
)`, userID, actor.OrganisationID).Scan(&hasOtherOrg); err != nil {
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
			if _, err := q.Exec(ctx, `update organisation_members set role = $2 where id = $1 and organisation_id = $3`, memberID, role, actor.OrganisationID); err != nil {
				return err
			}
		}
		if role == string(authz.ReadOnly) {
			eng, err := q.Exec(ctx, `update engagement_members set role = 'read_only' where organisation_id = $1 and user_id = $2 and deleted_at is null and role <> 'read_only'`, actor.OrganisationID, userID)
			if err != nil {
				return err
			}
			if n := eng.RowsAffected(); n > 0 {
				meta["engagementRolesDowngraded"] = n
			}
		} else if authz.IsClientRole(role) {
			eng, err := q.Exec(ctx, `update engagement_members set deleted_at = now() where organisation_id = $1 and user_id = $2 and deleted_at is null`, actor.OrganisationID, userID)
			if err != nil {
				return err
			}
			keys, err := q.Exec(ctx, `update api_keys set revoked_at = now() where organisation_id = $1 and user_id = $2 and kind = 'personal' and revoked_at is null`, actor.OrganisationID, userID)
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
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "organisation.member.role_changed", TargetType: "user", TargetID: userID,
			Metadata: meta,
		})
	})
}

// RevokeOwnSession mirrors revokeOwnSession.
func (h *handler) RevokeOwnSession(ctx context.Context, actor SecurityActor, sessionID string) error {
	return h.d.DB.Tx(ctx, func(ctx context.Context) error {
		var id string
		err := h.d.DB.Q(ctx).QueryRow(ctx, `delete from sessions where id = $1 and user_id = $2 and impersonated_by is null returning id`, sessionID, actor.UserID).Scan(&id)
		if db.IsNoRows(err) {
			return apperr.Domain("Session was not found")
		}
		if err != nil {
			return err
		}
		return h.auditDirect(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID,
			Action: "authentication.session.revoked", TargetType: "session", TargetID: id,
			Metadata: map[string]any{"initiatedBy": "user"},
		})
	})
}
