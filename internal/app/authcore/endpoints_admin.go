package authcore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
	"dingodocs/internal/email"
	"dingodocs/internal/logx"
)

// Ports the better-auth admin plugin (defaultRole "user", adminRoles
// ["admin"], adminUserIds from BETTER_AUTH_ADMIN_USER_IDS, default roles
// admin/user access control).

var adminPermissions = map[string][]string{
	"user":    {"create", "list", "set-role", "ban", "impersonate", "delete", "set-password", "set-email", "set-phone", "get", "update"},
	"session": {"list", "revoke", "delete"},
}

// hasAdminPermission mirrors hasPermission for the default roles.
func (e *Engine) hasAdminPermission(userID string, role *string, perms map[string][]string) bool {
	if userID != "" && e.adminUserIDs[strings.ToLower(userID)] {
		return true
	}
	r := "user"
	if role != nil && *role != "" {
		r = *role
	}
	for _, one := range strings.Split(r, ",") {
		if one != "admin" {
			continue
		}
		ok := true
		for resource, actions := range perms {
			allowed := adminPermissions[resource]
			for _, a := range actions {
				found := false
				for _, x := range allowed {
					if x == a {
						found = true
					}
				}
				if !found {
					ok = false
				}
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (e *Engine) adminSession(c *rc, resource, action, code, message string) (*userRow, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, statusOnly(401)
	}
	audit.SetPrincipal(c.ctx, audit.Principal{ActorID: s.User.ID})
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("perform platform administrator actions")
	}
	if !e.hasAdminPermission(s.User.ID, s.User.Role, map[string][]string{resource: {action}}) {
		return nil, apiErr(403, code, message)
	}
	u := userFromSession(s.User)
	return &u, nil
}

func (c *rc) requireUserID(key string) (string, error) {
	if err := c.requireObject(); err != nil {
		return "", err
	}
	v, ok := c.body[key]
	switch x := v.(type) {
	case string:
		return x, nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	}
	if !ok {
		return "", validationError(key, "Invalid input")
	}
	return "", validationError(key, "Invalid input")
}

func (e *Engine) adminTarget(c *rc, id string) (*userRow, error) {
	u, err := e.findUserByID(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, apiErr(404, "USER_NOT_FOUND", "User not found")
	}
	return u, nil
}

type userEnvelope struct {
	User userOut `json:"user"`
}

// isPlatformAdmin reports whether userID/role grants platform-administrator
// privileges (either via BETTER_AUTH_ADMIN_USER_IDS or users.role containing
// "admin").
func (e *Engine) isPlatformAdmin(userID string, role *string) bool {
	if userID != "" && e.adminUserIDs[strings.ToLower(userID)] {
		return true
	}
	if role == nil || *role == "" {
		return false
	}
	for _, one := range strings.Split(*role, ",") {
		if one == "admin" {
			return true
		}
	}
	return false
}

// activeOrganisationIDs returns the active organisation IDs for userID using
// the caller's query/transaction context.
func (e *Engine) activeOrganisationIDs(ctx context.Context, userID string) ([]string, error) {
	if !db.IsUUID(userID) {
		return nil, nil
	}
	rows, err := e.q(ctx).Query(ctx, `select m.organisation_id::text from organisation_members m
join organisations o on o.id = m.organisation_id
where m.user_id = $1 and m.deleted_at is null and o.deleted_at is null
order by m.organisation_id asc`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// recordPlatformAdminAudit writes a platform-administrator audit event via the
// shared audit logger (capturing IP, User-Agent, Request-ID and redaction).
// When targetUserID is non-empty and orgIDs is nil, the event is written into
// each active organisation of targetUserID (never the actor's unrelated
// organisations) so tenants see administrative actions touching their members,
// falling back to a single organisation-less row when the target has none.
func (e *Engine) recordPlatformAdminAudit(ctx context.Context, r *http.Request, actorID, action, targetType, targetID, targetUserID string, orgIDs []string, metadata map[string]any) error {
	if orgIDs == nil && targetUserID != "" {
		var err error
		orgIDs, err = e.activeOrganisationIDs(ctx, targetUserID)
		if err != nil {
			return err
		}
	}
	meta := audit.MetaFrom(r)
	if len(orgIDs) == 0 {
		return e.d.Audit.Record(ctx, meta, audit.Event{
			ActorID: actorID, Action: action, TargetType: targetType, TargetID: targetID, Metadata: metadata,
		})
	}
	for _, orgID := range orgIDs {
		if err := e.d.Audit.Record(ctx, meta, audit.Event{
			OrganisationID: orgID, ActorID: actorID, Action: action, TargetType: targetType, TargetID: targetID, Metadata: metadata,
		}); err != nil {
			return err
		}
	}
	return nil
}

type platformAdminRecipient struct {
	ID    string
	Email string
}

const (
	maxAdminNotifyInflight    = 16
	maxAdminNotifyEmailFanout = 4
	defaultAdminNotifyTimeout = 45 * time.Second
	defaultAdminEmailTimeout  = 15 * time.Second
	adminNotifyDBTimeout      = 10 * time.Second
)

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func (e *Engine) adminEnvUUIDs() []string {
	envIDs := make([]string, 0, len(e.adminUserIDs))
	for id := range e.adminUserIDs {
		if db.IsUUID(id) {
			envIDs = append(envIDs, id)
		}
	}
	return envIDs
}

// otherPlatformAdmins returns all active platform administrators other than
// actorID (configured via BETTER_AUTH_ADMIN_USER_IDS or users.role='admin').
func (e *Engine) otherPlatformAdmins(ctx context.Context, actorID string) ([]platformAdminRecipient, error) {
	rows, err := e.d.DB.System().Query(ctx, `select id::text, email from users
where id <> $1
  and disabled_at is null
  and not (banned and (ban_expires is null or ban_expires > $3))
  and (id = any($2::uuid[]) or (',' || coalesce(role, '') || ',') like '%,admin,%')
order by id asc`, actorID, e.adminEnvUUIDs(), e.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []platformAdminRecipient
	for rows.Next() {
		var rec platformAdminRecipient
		if err := rows.Scan(&rec.ID, &rec.Email); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// otherActivePlatformAdminCountTx counts active platform administrators other
// than excludeUserID inside the caller's transaction.
func (e *Engine) otherActivePlatformAdminCountTx(ctx context.Context, excludeUserID string) (int, error) {
	var count int
	if err := e.q(ctx).QueryRow(ctx, `select count(*) from users
where id <> $1
  and disabled_at is null
  and not (banned and (ban_expires is null or ban_expires > $3))
  and (id = any($2::uuid[]) or (',' || coalesce(role, '') || ',') like '%,admin,%')`,
		excludeUserID, e.adminEnvUUIDs(), e.now()).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// ensureNotLastPlatformAdminTx refuses a role update that would remove the
// platform administrator privilege from the last active platform administrator,
// and returns the target's locked role before the mutation.
func (e *Engine) ensureNotLastPlatformAdminTx(ctx context.Context, targetID, nextRole string) (string, error) {
	if _, err := e.q(ctx).Exec(ctx, `select pg_advisory_xact_lock(hashtextextended('platform-admin-guard', 0))`); err != nil {
		return "", err
	}
	var currentRole *string
	err := e.q(ctx).QueryRow(ctx, `select role from users where id = $1 for update`, targetID).Scan(&currentRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", apiErr(404, "USER_NOT_FOUND", "User not found")
	}
	if err != nil {
		return "", err
	}
	prev := ""
	if currentRole != nil {
		prev = *currentRole
	}
	if !e.isPlatformAdmin(targetID, currentRole) || e.isPlatformAdmin(targetID, &nextRole) {
		return prev, nil
	}
	otherCount, err := e.otherActivePlatformAdminCountTx(ctx, targetID)
	if err != nil {
		return "", err
	}
	if otherCount == 0 {
		return "", apiErr(400, "LAST_PLATFORM_ADMIN", "Cannot remove the platform administrator role from the last active platform administrator.")
	}
	return prev, nil
}

// ensureOtherPlatformAdminIfTargetIsAdminTx prevents concurrent ban/remove
// operations from leaving the installation with no active platform admin,
// and returns the target's locked role before the mutation.
func (e *Engine) ensureOtherPlatformAdminIfTargetIsAdminTx(ctx context.Context, targetID string) (string, error) {
	if _, err := e.q(ctx).Exec(ctx, `select pg_advisory_xact_lock(hashtextextended('platform-admin-guard', 0))`); err != nil {
		return "", err
	}
	var currentRole *string
	err := e.q(ctx).QueryRow(ctx, `select role from users where id = $1 for update`, targetID).Scan(&currentRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", apiErr(404, "USER_NOT_FOUND", "User not found")
	}
	if err != nil {
		return "", err
	}
	prev := ""
	if currentRole != nil {
		prev = *currentRole
	}
	if !e.isPlatformAdmin(targetID, currentRole) {
		return prev, nil
	}
	otherCount, err := e.otherActivePlatformAdminCountTx(ctx, targetID)
	if err != nil {
		return "", err
	}
	if otherCount == 0 {
		return "", apiErr(400, "LAST_PLATFORM_ADMIN", "Cannot remove or ban the last active platform administrator.")
	}
	return prev, nil
}

// scheduleNotifyOtherPlatformAdmins queues asynchronous in-app and email
// notices for other active platform administrators to run after the HTTP
// response has been written, using a detached bounded context so slow or
// unreachable mail servers never stall admin actions and client disconnects
// never cancel alerts.
func (e *Engine) scheduleNotifyOtherPlatformAdmins(c *rc, actor *userRow, eventType, summary string) {
	if c == nil || actor == nil {
		return
	}
	snapshot := *actor
	c.after(func() {
		e.dispatchNotifyOtherPlatformAdmins(snapshot, eventType, summary)
	})
}

func (e *Engine) dispatchNotifyOtherPlatformAdmins(actor userRow, eventType, summary string) {
	e.notifyMu.RLock()
	sem := e.notifySem
	overallTimeout := e.notifyTimeout
	emailTimeout := e.notifyEmailTimeout
	e.notifyMu.RUnlock()
	if sem == nil {
		sem = make(chan struct{}, maxAdminNotifyInflight)
	}
	if overallTimeout <= 0 {
		overallTimeout = defaultAdminNotifyTimeout
	}
	if emailTimeout <= 0 {
		emailTimeout = defaultAdminEmailTimeout
	}
	select {
	case sem <- struct{}{}:
	default:
		logx.Warn("auth.admin.notify_dropped", map[string]any{"eventType": eventType, "reason": "queue_full"})
		return
	}
	e.notifyWG.Add(1)
	go func() {
		defer func() {
			<-sem
			e.notifyWG.Done()
		}()
		e.deliverOtherPlatformAdminNotices(actor, eventType, summary, overallTimeout, emailTimeout)
	}()
}

func (e *Engine) waitAdminNotifications() {
	e.notifyWG.Wait()
}

func (e *Engine) deliverOtherPlatformAdminNotices(actor userRow, eventType, summary string, overallTimeout, emailTimeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()

	dbTimeout := adminNotifyDBTimeout
	if overallTimeout < dbTimeout {
		dbTimeout = overallTimeout
	}
	dbCtx, dbCancel := context.WithTimeout(ctx, dbTimeout)
	recipients, err := e.otherPlatformAdmins(dbCtx, actor.ID)
	if err != nil {
		dbCancel()
		logx.Warn("auth.admin.notify_lookup_failed", map[string]any{"eventType": eventType, "errorType": fmt.Sprintf("%T", err)})
		return
	}
	if len(recipients) == 0 {
		dbCancel()
		return
	}
	actorLabel := strings.TrimSpace(actor.Name)
	if actorLabel == "" {
		actorLabel = actor.Email
	}
	title := truncateRunes(fmt.Sprintf("Platform admin %s: %s", actorLabel, summary), 160)
	subject := "DingoDocs platform administrator action: " + summary
	body := fmt.Sprintf("Platform administrator %s (%s) performed %s.\n\nDetails: %s\n\nReview the audit log in DingoDocs for full request metadata.", actorLabel, actor.Email, eventType, summary)

	// Record all in-app notifications first so unreachable SMTP never delays or loses them.
	_, emailIsNoop := e.d.Email.(email.Noop)
	emailEnabled := e.d.Email != nil && !emailIsNoop
	for _, rec := range recipients {
		orgs, err := e.activeOrganisationIDs(dbCtx, rec.ID)
		if err != nil {
			logx.Warn("auth.admin.notify_orgs_failed", map[string]any{"eventType": eventType, "errorType": fmt.Sprintf("%T", err)})
			continue
		}
		if len(orgs) == 0 && (!emailEnabled || rec.Email == "") {
			logx.Warn("auth.admin.notify_no_destination", map[string]any{"eventType": eventType, "recipientId": rec.ID})
		}
		for _, orgID := range orgs {
			if _, err := e.d.DB.System().Exec(dbCtx, `insert into notifications (organisation_id, user_id, event_type, title, action_url)
values ($1, $2, $3, $4, '/audit')`, orgID, rec.ID, eventType, title); err != nil {
				logx.Warn("auth.admin.notify_inbox_failed", map[string]any{"eventType": eventType, "errorType": fmt.Sprintf("%T", err)})
			}
		}
	}
	dbCancel()

	if e.d.Email == nil {
		return
	}
	mailSem := make(chan struct{}, maxAdminNotifyEmailFanout)
	var mailWG sync.WaitGroup
	for _, rec := range recipients {
		if rec.Email == "" {
			continue
		}
		rec := rec
		mailWG.Add(1)
		go func() {
			defer mailWG.Done()
			select {
			case mailSem <- struct{}{}:
			case <-ctx.Done():
				logx.Error("auth.email.failed", map[string]any{
					"purpose":   "platform_admin_alert",
					"eventType": eventType,
					"errorType": fmt.Sprintf("%T", ctx.Err()),
					"timedOut":  errors.Is(ctx.Err(), context.DeadlineExceeded),
				})
				return
			}
			defer func() { <-mailSem }()
			mailCtx, mailCancel := context.WithTimeout(ctx, emailTimeout)
			defer mailCancel()
			if err := email.SendAlert(mailCtx, e.d.Email, rec.Email, subject, body); err != nil {
				logx.Error("auth.email.failed", map[string]any{
					"purpose":   "platform_admin_alert",
					"eventType": eventType,
					"errorType": fmt.Sprintf("%T", err),
					"timedOut":  errors.Is(err, context.DeadlineExceeded) || errors.Is(mailCtx.Err(), context.DeadlineExceeded),
				})
			}
		}()
	}
	mailWG.Wait()
}

func (e *Engine) adminSetRole(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "set-role", "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "You are not allowed to change users role")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	role, err := roleValue(c.body["role"])
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	targetID := target.ID
	var u *userRow
	var deleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		prevRole, err := e.ensureNotLastPlatformAdminTx(ctx, targetID, role)
		if err != nil {
			return err
		}
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set role = $2, updated_at = $3 where id = $1 returning `+userColumns, targetID, role, e.now()))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		deleted, err = e.deleteUserSessionsTx(ctx, targetID)
		if err != nil {
			return err
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.role_changed", "user", targetID, targetID, nil, map[string]any{
			"from":          prevRole,
			"to":            role,
			"sessionsEnded": len(deleted),
		})
	}); err != nil {
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.role_changed", fmt.Sprintf("changed platform role for %s to %s", target.Email, role))
	return userEnvelope{u.out()}, nil
}

func roleValue(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []any:
		parts := []string{}
		for _, p := range x {
			s, ok := p.(string)
			if !ok {
				return "", apiErr(400, "INVALID_ROLE_TYPE", "Invalid role type")
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ","), nil
	}
	return "", validationError("role", "Invalid input")
}

func (e *Engine) adminGetUser(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "get", "YOU_ARE_NOT_ALLOWED_TO_GET_USER", "You are not allowed to get user")
	if err != nil {
		return nil, err
	}
	if !c.query.Has("id") {
		return nil, apiErr(400, "VALIDATION_ERROR", "[query.id] Invalid input: expected string, received undefined")
	}
	u, err := e.adminTarget(c, c.query.Get("id"))
	if err != nil {
		return nil, err
	}
	if err := e.recordPlatformAdminAudit(c.ctx, c.r, actor.ID, "platform_admin.user.viewed", "user", u.ID, u.ID, nil, nil); err != nil {
		return nil, err
	}
	return u.out(), nil
}

func (e *Engine) adminCreateUser(c *rc) (any, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, statusOnly(401)
	}
	if isImpersonatedSession(s) {
		return nil, errImpersonationNotAllowed("perform platform administrator actions")
	}
	if !e.hasAdminPermission(s.User.ID, s.User.Role, map[string][]string{"user": {"create"}}) {
		return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS", "You are not allowed to create users")
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	emailAddr, _, err := c.str("email", true)
	if err != nil {
		return nil, err
	}
	name, _, err := c.str("name", true)
	if err != nil {
		return nil, err
	}
	password, hasPassword, err := c.str("password", false)
	if err != nil {
		return nil, err
	}
	userData := map[string]any{}
	if raw, ok := c.body["data"]; ok && raw != nil {
		m, isMap := raw.(map[string]any)
		if !isMap {
			return nil, validationError("data", "Invalid input: expected record, received "+describe(raw))
		}
		for k, v := range m {
			userData[k] = v
		}
	}
	dataRole, hasDataRole := userData["role"]
	delete(userData, "role")
	requested, hasRequested := c.body["role"]
	if !hasRequested || requested == nil {
		requested, hasRequested = dataRole, hasDataRole && dataRole != nil
	}
	role := "user"
	if hasRequested {
		if !e.hasAdminPermission(s.User.ID, s.User.Role, map[string][]string{"user": {"set-role"}}) {
			return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "You are not allowed to change users role")
		}
		if role, err = roleList(requested); err != nil {
			return nil, err
		}
	}
	for _, key := range []string{"banned", "banReason", "banExpires"} {
		if _, ok := userData[key]; ok {
			if !e.hasAdminPermission(s.User.ID, s.User.Role, map[string][]string{"user": {"ban"}}) {
				return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users")
			}
			break
		}
	}
	// The core fields come from the body (createUser spreads ...userData
	// first, then email/name/role), and the adapter keeps only schema
	// fields; id/createdAt/updatedAt are not client-settable here.
	for _, key := range []string{"email", "name", "role", "id", "createdAt", "updatedAt"} {
		delete(userData, key)
	}
	if err := validateAdminUserData(userData); err != nil {
		return nil, err
	}
	if rawTF, ok := userData["twoFactorEnabled"]; ok {
		if rawTF.(bool) {
			return nil, apiErr(400, "TWO_FACTOR_NOT_ENROLLED", "Cannot enable two-factor authentication because this user does not have a verified authenticator enrolled.")
		}
	}
	emailAddr = strings.ToLower(emailAddr)
	if !isEmail(emailAddr) {
		return nil, errInvalidEmail()
	}
	if hasPassword {
		if err := checkPasswordLength(password, false); err != nil {
			return nil, err
		}
	}
	if existing, err := e.findUserByEmail(c.ctx, emailAddr); err != nil {
		return nil, err
	} else if existing != nil {
		return nil, apiErr(400, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
	}
	hash := ""
	if hasPassword && password != "" {
		if hash, err = c.hashPassword(password); err != nil {
			return nil, err
		}
	}
	var created *userRow
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		u, err := e.createUser(ctx, c, emailAddr, name, false, nil)
		if err != nil {
			return err
		}
		userData["role"] = role
		sets, args := userAssignments(userData, []any{u.ID})
		if _, err := e.q(ctx).Exec(ctx, `update users set `+strings.Join(sets, ", ")+` where id = $1`, args...); err != nil {
			return err
		}
		if u, err = scanUser(e.q(ctx).QueryRow(ctx, `select `+userColumns+` from users where id = $1`, u.ID)); err != nil {
			return err
		}
		created = u
		if hash != "" {
			if err := e.linkCredential(ctx, u.ID, hash); err != nil {
				return err
			}
		}
		return e.recordPlatformAdminAudit(ctx, c.r, s.User.ID, "platform_admin.user.created", "user", u.ID, u.ID, []string{}, map[string]any{
			"role":        role,
			"hasPassword": hash != "",
			"banned":      u.Banned,
		})
	})
	if err != nil {
		return nil, err
	}
	actor := userFromSession(s.User)
	e.scheduleNotifyOtherPlatformAdmins(c, &actor, "platform_admin.user.created", fmt.Sprintf("created user account %s (role %s)", created.Email, role))
	return userEnvelope{created.out()}, nil
}

func (e *Engine) adminUpdateUser(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "update", "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS", "You are not allowed to update users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	data, ok := c.body["data"].(map[string]any)
	if !ok {
		return nil, validationError("data", "Invalid input")
	}
	if len(data) == 0 {
		return nil, apiErr(400, "NO_DATA_TO_UPDATE", "No data to update")
	}
	if _, ok := data["password"]; ok {
		return nil, apiErr(400, "PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER", "Password cannot be updated through update-user. Use the set-user-password endpoint instead")
	}
	if _, ok := data["id"]; ok {
		return nil, apiErr(400, "USER_ID_CANNOT_BE_UPDATED", "User id cannot be updated")
	}
	has := func(key string) bool { _, ok := data[key]; return ok }
	can := func(action string) bool {
		return e.hasAdminPermission(actor.ID, actor.Role, map[string][]string{"user": {action}})
	}
	if has("role") {
		if !can("set-role") {
			return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "You are not allowed to change users role")
		}
		r, err := roleList(data["role"])
		if err != nil {
			return nil, err
		}
		data["role"] = r
	}
	if has("banned") || has("banReason") || has("banExpires") {
		if !can("ban") {
			return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users")
		}
	}
	if has("email") || has("emailVerified") {
		if !can("set-email") {
			return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL", "You are not allowed to update users email")
		}
	}
	if has("phoneNumber") || has("phoneNumberVerified") {
		if !can("set-phone") {
			return nil, apiErr(403, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER", "You are not allowed to update users phone number")
		}
	}
	if err := validateAdminUserData(data); err != nil {
		return nil, err
	}
	before, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	targetID := before.ID
	bannedTrue, _ := data["banned"].(bool)
	if bannedTrue && targetID == actor.ID {
		return nil, apiErr(400, "YOU_CANNOT_BAN_YOURSELF", "You cannot ban yourself")
	}
	if v, ok := data["email"]; ok {
		emailAddr := strings.ToLower(v.(string))
		if !isEmail(emailAddr) {
			return nil, errInvalidEmail()
		}
		if existing, err := e.findUserByEmail(c.ctx, emailAddr); err != nil {
			return nil, err
		} else if existing != nil && existing.ID != targetID {
			return nil, apiErr(400, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
		}
		data["email"] = emailAddr
	}
	sets, args := userAssignments(data, []any{targetID})
	args = append(args, e.now())
	sets = append(sets, "updated_at = $"+strconv.Itoa(len(args)))
	updatedFields := make([]string, 0, len(data))
	for k := range data {
		if _, ok := adminUserColumns[k]; ok {
			updatedFields = append(updatedFields, k)
		}
	}
	sort.Strings(updatedFields)
	endSessions := bannedTrue || has("role") || has("twoFactorEnabled") || has("email")
	enableTwoFactor := false
	disableTwoFactor := false
	if has("twoFactorEnabled") {
		tfBool := data["twoFactorEnabled"].(bool)
		enableTwoFactor = tfBool
		disableTwoFactor = !tfBool
	}
	if disableTwoFactor {
		// Removing an authenticator is removing a second factor, also when the
		// administrator does it to their own account.
		if err := e.requireFactorChange(c, c.session, false); err != nil {
			return nil, err
		}
	}
	var u *userRow
	var deleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if has("role") {
			if _, err := e.ensureNotLastPlatformAdminTx(ctx, targetID, data["role"].(string)); err != nil {
				return err
			}
		}
		if bannedTrue {
			if _, err := e.ensureOtherPlatformAdminIfTargetIsAdminTx(ctx, targetID); err != nil {
				return err
			}
		}
		var lockedRole *string
		var lockedTwoFactor bool
		if err := e.q(ctx).QueryRow(ctx, `select role, two_factor_enabled from users where id = $1 for update`, targetID).Scan(&lockedRole, &lockedTwoFactor); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return apiErr(404, "USER_NOT_FOUND", "User not found")
			}
			return err
		}
		if enableTwoFactor {
			tf, err := e.findTwoFactor(ctx, targetID)
			if err != nil {
				return err
			}
			if tf == nil || !tf.Verified {
				return apiErr(400, "TWO_FACTOR_NOT_ENROLLED", "Cannot enable two-factor authentication because this user does not have a verified authenticator enrolled.")
			}
		}
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set `+strings.Join(sets, ", ")+` where id = $1 returning `+userColumns, args...))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		if disableTwoFactor {
			if _, err := e.q(ctx).Exec(ctx, `delete from two_factor where user_id = $1`, targetID); err != nil {
				return err
			}
		}
		if endSessions {
			deleted, err = e.deleteUserSessionsTx(ctx, targetID)
			if err != nil {
				return err
			}
		}
		meta := map[string]any{
			"fields":        updatedFields,
			"sessionsEnded": len(deleted),
		}
		if has("role") {
			prevRole := ""
			if lockedRole != nil {
				prevRole = *lockedRole
			}
			meta["roleFrom"] = prevRole
			meta["roleTo"] = data["role"]
		}
		if has("twoFactorEnabled") {
			meta["twoFactorFrom"] = lockedTwoFactor
			meta["twoFactorTo"] = u.TwoFactorEnabled
		}
		if has("banned") {
			meta["banned"] = u.Banned
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.updated", "user", targetID, targetID, nil, meta)
	}); err != nil {
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.updated", fmt.Sprintf("updated account %s (%s)", u.Email, strings.Join(updatedFields, ", ")))
	return u.out(), nil
}

// adminUserColumns are the users fields the admin plugin may write (core,
// twoFactor, admin and additionalFields.timeZone); other keys are dropped
// like the adapter's transformInput does.
var adminUserColumns = map[string]string{"name": "name", "email": "email", "emailVerified": "email_verified", "image": "image",
	"role": "role", "banned": "banned", "banReason": "ban_reason", "banExpires": "ban_expires", "timeZone": "time_zone",
	"twoFactorEnabled": "two_factor_enabled"}

// userAssignments builds "col = $n" assignments (sorted for determinism)
// from admin-supplied user data, appending values to args.
func userAssignments(data map[string]any, args []any) ([]string, []any) {
	keys := make([]string, 0, len(data))
	for k := range data {
		if _, ok := adminUserColumns[k]; ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	sets := []string{}
	for _, key := range keys {
		val := data[key]
		if key == "banExpires" && val != nil {
			if t, err := time.Parse(time.RFC3339Nano, toString(val)); err == nil {
				val = t
			}
		}
		args = append(args, val)
		sets = append(sets, adminUserColumns[key]+" = $"+strconv.Itoa(len(args)))
	}
	return sets, args
}

// roleList mirrors the role checks of createUser/adminUpdateUser: every
// role must be a string (INVALID_ROLE_TYPE), then parseRoles joins them.
func roleList(v any) (string, error) {
	list, isList := v.([]any)
	if !isList {
		list = []any{v}
	}
	parts := []string{}
	for _, p := range list {
		s, ok := p.(string)
		if !ok {
			return "", apiErr(400, "INVALID_ROLE_TYPE", "Invalid role type")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ","), nil
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

var listUserFields = map[string]string{"email": "email", "name": "name", "role": "role", "createdAt": "created_at", "updatedAt": "updated_at", "id": "id", "banned": "banned", "emailVerified": "email_verified"}

func (e *Engine) adminListUsers(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "list", "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS", "You are not allowed to list users")
	if err != nil {
		return nil, err
	}
	var args db.Args
	where := []string{}
	if v := c.query.Get("searchValue"); v != "" {
		col := listUserFields[c.query.Get("searchField")]
		if col == "" || (c.query.Get("searchField") != "name") {
			col = "email"
		}
		escaped := escapeLikePattern(v)
		switch c.query.Get("searchOperator") {
		case "starts_with":
			where = append(where, col+` like `+args.Add(escaped+"%")+` escape '\'`)
		case "ends_with":
			where = append(where, col+` like `+args.Add("%"+escaped)+` escape '\'`)
		default:
			where = append(where, col+` like `+args.Add("%"+escaped+"%")+` escape '\'`)
		}
	}
	if c.query.Has("filterValue") {
		col := listUserFields[c.query.Get("filterField")]
		if col == "" {
			col = "email"
		}
		op := map[string]string{"eq": "=", "ne": "<>", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}[c.query.Get("filterOperator")]
		if op == "" {
			op = "="
		}
		where = append(where, col+"::text "+op+" "+args.Add(c.query.Get("filterValue")))
	}
	cond := ""
	if len(where) > 0 {
		cond = " where " + db.And(where...)
	}
	order := " order by created_at asc, id asc"
	if col := listUserFields[c.query.Get("sortBy")]; col != "" {
		dir := "asc"
		if c.query.Get("sortDirection") == "desc" {
			dir = "desc"
		}
		order = " order by " + col + " " + dir
		if col != "id" {
			order += ", id " + dir
		}
	}
	limit := clampAdminListLimit(c.query.Get("limit"))
	offset, _ := strconv.Atoi(c.query.Get("offset"))
	page := ""
	if limit > 0 {
		page += " limit " + strconv.Itoa(limit)
	}
	if offset > 0 {
		page += " offset " + strconv.Itoa(offset)
	}
	type listResp struct {
		Users  []userOut `json:"users"`
		Total  int       `json:"total"`
		Limit  *int      `json:"limit,omitempty"`
		Offset *int      `json:"offset,omitempty"`
	}
	rows, err := e.q(c.ctx).Query(c.ctx, `select `+userColumns+` from users`+cond+order+page, args.Values()...)
	if err != nil {
		return listResp{Users: []userOut{}, Total: 0}, nil
	}
	users := []userOut{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return listResp{Users: []userOut{}, Total: 0}, nil
		}
		users = append(users, u.out())
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return listResp{Users: []userOut{}, Total: 0}, nil
	}
	rows.Close()
	var total int
	if err := e.q(c.ctx).QueryRow(c.ctx, `select count(*) from users`+cond, args.Values()...).Scan(&total); err != nil {
		return listResp{Users: []userOut{}, Total: 0}, nil
	}
	resp := listResp{Users: users, Total: total}
	if limit > 0 {
		resp.Limit = &limit
	}
	if offset > 0 {
		resp.Offset = &offset
	}
	meta := map[string]any{"total": total, "returned": len(users)}
	if limit > 0 {
		meta["limit"] = limit
	}
	if offset > 0 {
		meta["offset"] = offset
	}
	if sf := c.query.Get("searchField"); sf != "" {
		meta["searchField"] = sf
	}
	if ff := c.query.Get("filterField"); ff != "" {
		meta["filterField"] = ff
	}
	if err := e.recordPlatformAdminAudit(c.ctx, c.r, actor.ID, "platform_admin.users.listed", "user", "", "", []string{}, meta); err != nil {
		return nil, err
	}
	return resp, nil
}

func (e *Engine) adminListUserSessions(c *rc) (any, error) {
	actor, err := e.adminSession(c, "session", "list", "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS", "You are not allowed to list users sessions")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	out := []sessionOut{}
	targetID := id
	targetUserID := ""
	if db.IsUUID(id) {
		targetID = strings.ToLower(strings.TrimSpace(id))
		if u, err := e.findUserByID(c.ctx, targetID); err != nil {
			return nil, err
		} else if u != nil {
			targetID = u.ID
		}
		list, err := e.listActiveSessions(c.ctx, targetID)
		if err != nil {
			return nil, err
		}
		for _, s := range list {
			out = append(out, s.out())
		}
		targetUserID = targetID
	}
	if err := e.recordPlatformAdminAudit(c.ctx, c.r, actor.ID, "platform_admin.user_sessions.listed", "user", targetID, targetUserID, nil, map[string]any{"sessionCount": len(out)}); err != nil {
		return nil, err
	}
	return struct {
		Sessions []sessionOut `json:"sessions"`
	}{out}, nil
}

func (e *Engine) adminBanUser(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "ban", "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	reason, _, err := c.str("banReason", false)
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	targetID := target.ID
	if targetID == actor.ID {
		return nil, apiErr(400, "YOU_CANNOT_BAN_YOURSELF", "You cannot ban yourself")
	}
	if reason == "" {
		reason = "No reason"
	}
	var expires *time.Time
	if raw, ok := c.body["banExpiresIn"]; ok && raw != nil {
		dur, set, err := parseBanDuration(raw)
		if err != nil {
			return nil, err
		}
		if set {
			t := e.now().Add(dur)
			expires = &t
		}
	}
	var u *userRow
	var deleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if _, err := e.ensureOtherPlatformAdminIfTargetIsAdminTx(ctx, targetID); err != nil {
			return err
		}
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set banned = true, ban_reason = $2, ban_expires = $3, updated_at = $4 where id = $1 returning `+userColumns, targetID, reason, expires, e.now()))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		deleted, err = e.deleteUserSessionsTx(ctx, targetID)
		if err != nil {
			return err
		}
		meta := map[string]any{"banReason": reason, "sessionsEnded": len(deleted)}
		if expires != nil {
			meta["banExpires"] = expires.UTC().Format(time.RFC3339)
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.banned", "user", targetID, targetID, nil, meta)
	}); err != nil {
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.banned", fmt.Sprintf("banned user account %s", target.Email))
	return userEnvelope{u.out()}, nil
}

func (e *Engine) adminUnbanUser(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "ban", "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	targetID := target.ID
	var u *userRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set banned = false, ban_reason = null, ban_expires = null, updated_at = $2 where id = $1 returning `+userColumns, targetID, e.now()))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.unbanned", "user", targetID, targetID, nil, nil)
	}); err != nil {
		return nil, err
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.unbanned", fmt.Sprintf("unbanned user account %s", target.Email))
	return userEnvelope{u.out()}, nil
}

func (e *Engine) adminImpersonate(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "impersonate", "YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS", "You are not allowed to impersonate users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	isAdmin := e.isPlatformAdmin(target.ID, target.Role)
	if isAdmin && !e.hasAdminPermission(actor.ID, actor.Role, map[string][]string{"user": {"impersonate-admins"}}) {
		return nil, apiErr(403, "YOU_CANNOT_IMPERSONATE_ADMINS", "You cannot impersonate admins")
	}
	cur, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, statusOnly(401)
	}
	expires := e.now().Add(time.Hour)
	s, err := e.createSession(c, target.ID, createSessionOpts{dontRemember: true, impersonatedBy: &actor.ID, expiresAt: &expires, absoluteExpiresAt: &expires, authMethod: "impersonation"})
	if err != nil {
		return nil, err
	}
	if err := e.recordPlatformAdminAudit(c.ctx, c.r, actor.ID, "platform_admin.impersonation.started", "user", target.ID, target.ID, nil, map[string]any{
		"impersonatedBy":        actor.ID,
		"impersonatedByEmail":   actor.Email,
		"impersonatedUserId":    target.ID,
		"impersonatedUserEmail": target.Email,
		"sessionId":             s.ID,
	}); err != nil {
		return nil, err
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.impersonation.started", fmt.Sprintf("started impersonating %s", target.Email))
	c.deleteSessionCookie(false)
	dontRemember, _ := c.signedCookie(e.names.DontRemember)
	c.setSignedCookie(e.cookieName("admin_session"), cur.Session.Token+":"+dontRemember, c.sessionTokenOptions())
	t := true
	c.setSessionCookie(s.Token, &t)
	return struct {
		Session sessionOut `json:"session"`
		User    userOut    `json:"user"`
	}{s.out(), target.out()}, nil
}

func (e *Engine) adminStopImpersonating(c *rc) (any, error) {
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, statusOnly(401)
	}
	if s.Session.ImpersonatedBy == nil || *s.Session.ImpersonatedBy == "" {
		return nil, messageOnly(400, "You are not impersonating anyone")
	}
	adminID := *s.Session.ImpersonatedBy
	admin, err := e.findUserByID(c.ctx, adminID)
	if err != nil {
		return nil, err
	}
	// Ending the impersonation never depends on the administrator's own
	// session. When that one can't be restored, both are over.
	adminSession, dontRemember, refusal, err := e.sessionBehindImpersonation(c, admin)
	if err != nil {
		return nil, err
	}
	meta := map[string]any{
		"impersonatedBy":        adminID,
		"impersonatedUserId":    s.User.ID,
		"impersonatedUserEmail": s.User.Email,
		"sessionId":             s.Session.ID,
		"ownSessionRestored":    refusal == nil,
	}
	actorID := ""
	if admin != nil {
		actorID, meta["impersonatedByEmail"] = admin.ID, admin.Email
	}
	var deleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		rows, err := e.q(ctx).Query(ctx, `delete from sessions where token = $1 returning `+sessionColumns, s.Session.Token)
		if err != nil {
			return err
		}
		deleted, err = scanSessions(rows)
		if err != nil {
			return err
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actorID, "platform_admin.impersonation.stopped", "user", s.User.ID, s.User.ID, nil, meta)
	}); err != nil {
		return nil, err
	}
	for _, ds := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", ds)
	}
	if admin != nil {
		e.scheduleNotifyOtherPlatformAdmins(c, admin, "platform_admin.impersonation.stopped", fmt.Sprintf("stopped impersonating %s", s.User.Email))
	}
	c.expireCookie(e.cookieName("admin_session"), e.authCookieOptions(nil))
	if refusal != nil {
		c.deleteSessionCookie(false)
		return nil, refusal
	}
	c.setSessionCookie(adminSession.Token, &dontRemember)
	return struct {
		Session sessionOut `json:"session"`
		User    userOut    `json:"user"`
	}{adminSession.out(), admin.out()}, nil
}

// sessionBehindImpersonation finds the administrator's own session, to which
// the browser returns when an impersonation ends. refusal says why there is
// none to return to.
func (e *Engine) sessionBehindImpersonation(c *rc, admin *userRow) (own *sessionRow, dontRemember bool, refusal *baError, err error) {
	signInAgain := apiErr(401, "ADMIN_SESSION_ENDED", "The impersonation has ended. Your own session has ended too, so sign in again.")
	if admin == nil {
		return nil, false, signInAgain, nil
	}
	if admin.DisabledAt != nil {
		return nil, false, apiErr(403, "USER_DISABLED", "This account has been disabled."), nil
	}
	if admin.Banned && (admin.BanExpires == nil || !admin.BanExpires.Before(e.now())) {
		return nil, false, apiErr(403, "BANNED_USER", BannedUserMessage), nil
	}
	cookie, ok := c.signedCookie(e.cookieName("admin_session"))
	if !ok {
		return nil, false, signInAgain, nil
	}
	parts := strings.SplitN(cookie, ":", 2)
	own, err = e.findSessionByToken(c.ctx, parts[0])
	if err != nil {
		return nil, false, nil, err
	}
	now := e.now()
	if own == nil || own.UserID != admin.ID || !own.ExpiresAt.After(now) || (!own.AbsoluteExpiresAt.IsZero() && !own.AbsoluteExpiresAt.After(now)) {
		return nil, false, signInAgain, nil
	}
	revoked, err := e.isSessionTokenRevoked(c.ctx, own.Token)
	if err != nil {
		return nil, false, nil, err
	}
	if revoked {
		return nil, false, apiErr(401, SessionRevokedCode, SessionRevokedMessage), nil
	}
	return own, len(parts) == 2 && parts[1] != "", nil, nil
}

type successResponse struct {
	Success bool `json:"success"`
}

func (e *Engine) adminRevokeUserSession(c *rc) (any, error) {
	actor, err := e.adminSession(c, "session", "revoke", "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS", "You are not allowed to revoke users sessions")
	if err != nil {
		return nil, err
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	token, _, err := c.str("sessionToken", true)
	if err != nil {
		return nil, err
	}
	existing, err := e.findSessionByToken(c.ctx, token)
	if err != nil {
		return nil, err
	}
	if err := e.deleteSession(c.ctx, c.r, token); err != nil {
		return nil, err
	}
	targetID, targetUserID := "", ""
	meta := map[string]any{"found": existing != nil}
	if existing != nil {
		targetID = existing.ID
		targetUserID = existing.UserID
		meta["targetUserId"] = existing.UserID
	}
	if err := e.recordPlatformAdminAudit(c.ctx, c.r, actor.ID, "platform_admin.session.revoked", "session", targetID, targetUserID, nil, meta); err != nil {
		return nil, err
	}
	if existing != nil {
		e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.session.revoked", fmt.Sprintf("revoked session %s for user %s", existing.ID, existing.UserID))
	}
	return successResponse{true}, nil
}

func (e *Engine) adminRevokeUserSessions(c *rc) (any, error) {
	actor, err := e.adminSession(c, "session", "revoke", "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS", "You are not allowed to revoke users sessions")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	if db.IsUUID(id) {
		targetID := strings.ToLower(strings.TrimSpace(id))
		if u, err := e.findUserByID(c.ctx, targetID); err != nil {
			return nil, err
		} else if u != nil {
			targetID = u.ID
		}
		var deleted []sessionRow
		totalKeys := 0
		if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
			var err error
			deleted, err = e.deleteUserSessionsTx(ctx, targetID)
			if err != nil {
				return err
			}
			rows, err := e.q(ctx).Query(ctx, `update api_keys set revoked_at = now() where user_id = $1 and kind = 'personal' and revoked_at is null returning organisation_id::text`, targetID)
			if err != nil {
				return err
			}
			byOrg := map[string]int{}
			orgOrder := []string{}
			for rows.Next() {
				var orgID string
				if err := rows.Scan(&orgID); err != nil {
					rows.Close()
					return err
				}
				if _, seen := byOrg[orgID]; !seen {
					orgOrder = append(orgOrder, orgID)
				}
				byOrg[orgID]++
				totalKeys++
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, orgID := range orgOrder {
				if err := e.d.Audit.Record(ctx, audit.MetaFrom(c.r), audit.Event{
					OrganisationID: orgID,
					ActorID:        actor.ID,
					Action:         "authentication.sessions.admin_revoked",
					TargetType:     "user",
					TargetID:       targetID,
					Metadata: map[string]any{
						"apiAccessEnded": byOrg[orgID],
						"scope":          "global_admin",
					},
				}); err != nil {
					return err
				}
			}
			return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.sessions.revoked", "user", targetID, targetID, nil, map[string]any{
				"sessionCount":   len(deleted),
				"apiAccessEnded": totalKeys,
			})
		}); err != nil {
			return nil, err
		}
		for _, s := range deleted {
			e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
		}
		e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.sessions.revoked", fmt.Sprintf("revoked %d session(s) for user %s", len(deleted), targetID))
	}
	return successResponse{true}, nil
}

func (e *Engine) adminRemoveUser(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "delete", "YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS", "You are not allowed to delete users")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	target, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	targetID := target.ID
	if targetID == actor.ID {
		return nil, apiErr(400, "YOU_CANNOT_REMOVE_YOURSELF", "You cannot remove yourself")
	}
	var deleted []sessionRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		prevRole, err := e.ensureOtherPlatformAdminIfTargetIsAdminTx(ctx, targetID)
		if err != nil {
			return err
		}
		orgIDs, err := e.activeOrganisationIDs(ctx, targetID)
		if err != nil {
			return err
		}
		deleted, err = e.deleteUserSessionsTx(ctx, targetID)
		if err != nil {
			return err
		}
		if _, err := e.q(ctx).Exec(ctx, `delete from users where id = $1`, targetID); err != nil {
			return err
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.removed", "user", targetID, "", orgIDs, map[string]any{
			"previousRole":  prevRole,
			"sessionsEnded": len(deleted),
		})
	}); err != nil {
		if db.IsKeptRecord(err) {
			return nil, apiErr(409, "USER_HAS_RECORDS", "This account appears in the audit history or in other records that must keep its name, so it can't be deleted. Ban it instead. Nothing was changed.")
		}
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.removed", fmt.Sprintf("removed user account %s", target.Email))
	return successResponse{true}, nil
}

func (e *Engine) adminSetUserPassword(c *rc) (any, error) {
	actor, err := e.adminSession(c, "user", "set-password", "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD", "You are not allowed to set users password")
	if err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	newPassword, _, err := c.str("newPassword", true)
	if err != nil {
		return nil, err
	}
	if err := checkPasswordLength(newPassword, true); err != nil {
		return nil, err
	}
	user, err := e.adminTarget(c, id)
	if err != nil {
		return nil, err
	}
	hash, err := c.hashPassword(newPassword)
	if err != nil {
		return nil, err
	}
	var deleted []sessionRow
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		accountID, _, err := e.credentialAccount(ctx, user.ID)
		if err != nil {
			return err
		}
		if accountID != "" {
			if err := e.updatePassword(ctx, user.ID, hash); err != nil {
				return err
			}
		} else {
			if err := e.linkCredential(ctx, user.ID, hash); err != nil {
				return err
			}
		}
		deleted, err = e.deleteUserSessionsTx(ctx, user.ID)
		if err != nil {
			return err
		}
		return e.recordPlatformAdminAudit(ctx, c.r, actor.ID, "platform_admin.user.password_set", "user", user.ID, user.ID, nil, map[string]any{
			"sessionsEnded": len(deleted),
		})
	})
	if err != nil {
		return nil, err
	}
	for _, s := range deleted {
		e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
	}
	e.scheduleNotifyOtherPlatformAdmins(c, actor, "platform_admin.user.password_set", fmt.Sprintf("set a new password for %s", user.Email))
	return statusResponse{true}, nil
}

func (e *Engine) adminHasPermission(c *rc) (any, error) {
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	raw, hasPlural := c.body["permissions"].(map[string]any)
	if !hasPlural {
		if _, ok := c.body["permission"]; ok {
			return nil, messageOnly(400, "invalid permission check. no permission(s) were passed.")
		}
		return nil, apiErr(400, "VALIDATION_ERROR", "[body] Invalid input")
	}
	perms := map[string][]string{}
	for k, v := range raw {
		list, _ := v.([]any)
		for _, a := range list {
			if s, ok := a.(string); ok {
				perms[k] = append(perms[k], s)
			}
		}
	}
	s, err := c.currentSession()
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, statusOnly(401)
	}
	ok := e.hasAdminPermissionAll(s.User.ID, s.User.Role, perms)
	return struct {
		Error   any  `json:"error"`
		Success bool `json:"success"`
	}{nil, ok}, nil
}

// hasAdminPermissionAll checks every requested action against the role.
func (e *Engine) hasAdminPermissionAll(userID string, role *string, perms map[string][]string) bool {
	return e.hasAdminPermission(userID, role, perms)
}

const maxAdminListLimit = 1000

func clampAdminListLimit(raw string) int {
	limit, err := strconv.Atoi(raw)
	if err != nil || limit <= 0 {
		return 0
	}
	if limit > maxAdminListLimit {
		return maxAdminListLimit
	}
	return limit
}

var likePatternEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func escapeLikePattern(v string) string {
	return likePatternEscaper.Replace(v)
}

const maxBanDurationSeconds = 36500 * 86400 // ~100 years; prevents time.Duration int64 overflow

func parseBanDuration(raw any) (time.Duration, bool, error) {
	v, ok := raw.(float64)
	if !ok {
		return 0, false, validationError("banExpiresIn", "Invalid input: expected number, received "+describe(raw))
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxBanDurationSeconds {
		return 0, false, validationError("banExpiresIn", "Invalid ban duration")
	}
	if v == 0 {
		return 0, false, nil
	}
	return time.Duration(v * float64(time.Second)), true, nil
}

func validateAdminBanExpires(data map[string]any) error {
	raw, ok := data["banExpires"]
	if !ok || raw == nil {
		return nil
	}
	s, isStr := raw.(string)
	if !isStr || strings.TrimSpace(s) == "" {
		return validationError("banExpires", "Invalid input: expected ISO 8601 timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
		return validationError("banExpires", "Invalid input: expected ISO 8601 timestamp")
	}
	return nil
}

// validateAdminUserData strictly validates the Go type of every writable field
// in adminUserColumns so PostgreSQL text coercion (e.g. "true" for boolean
// columns) cannot bypass Go-side checks.
func validateAdminUserData(data map[string]any) error {
	for _, key := range []string{"banned", "emailVerified", "twoFactorEnabled"} {
		if v, ok := data[key]; ok {
			if _, isBool := v.(bool); !isBool {
				return validationError("data."+key, "Invalid input: expected boolean, received "+describe(v))
			}
		}
	}
	for _, key := range []string{"name", "email", "timeZone"} {
		if v, ok := data[key]; ok {
			if _, isStr := v.(string); !isStr {
				return validationError("data."+key, "Invalid input: expected string, received "+describe(v))
			}
		}
	}
	for _, key := range []string{"image", "banReason"} {
		if v, ok := data[key]; ok && v != nil {
			if _, isStr := v.(string); !isStr {
				return validationError("data."+key, "Invalid input: expected string, received "+describe(v))
			}
		}
	}
	return validateAdminBanExpires(data)
}
