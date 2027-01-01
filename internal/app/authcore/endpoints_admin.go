package authcore

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/db"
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
	if userID != "" && e.adminUserIDs[userID] {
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

func (e *Engine) adminSetRole(c *rc) (any, error) {
	if _, err := e.adminSession(c, "user", "set-role", "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "You are not allowed to change users role"); err != nil {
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
	if _, err := e.adminTarget(c, id); err != nil {
		return nil, err
	}
	u, err := scanUser(e.q(c.ctx).QueryRow(c.ctx, `update users set role = $2, updated_at = $3 where id = $1 returning `+userColumns, id, role, e.now()))
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, apiErr(404, "USER_NOT_FOUND", "User not found")
	}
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
	if _, err := e.adminSession(c, "user", "get", "YOU_ARE_NOT_ALLOWED_TO_GET_USER", "You are not allowed to get user"); err != nil {
		return nil, err
	}
	if !c.query.Has("id") {
		return nil, apiErr(400, "VALIDATION_ERROR", "[query.id] Invalid input: expected string, received undefined")
	}
	u, err := e.adminTarget(c, c.query.Get("id"))
	if err != nil {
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
	if err := validateAdminBanExpires(userData); err != nil {
		return nil, err
	}
	// The core fields come from the body (createUser spreads ...userData
	// first, then email/name/role), and the adapter keeps only schema
	// fields; id/createdAt/updatedAt are not client-settable here.
	for _, key := range []string{"email", "name", "role", "id", "createdAt", "updatedAt"} {
		delete(userData, key)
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
			return e.linkCredential(ctx, u.ID, hash)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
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
		if data["banned"] == true && id == actor.ID {
			return nil, apiErr(400, "YOU_CANNOT_BAN_YOURSELF", "You cannot ban yourself")
		}
		if err := validateAdminBanExpires(data); err != nil {
			return nil, err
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
	if v, ok := data["email"]; ok {
		emailAddr := strings.ToLower(toString(v))
		if !isEmail(emailAddr) {
			return nil, errInvalidEmail()
		}
		if existing, err := e.findUserByEmail(c.ctx, emailAddr); err != nil {
			return nil, err
		} else if existing != nil && existing.ID != id {
			return nil, apiErr(400, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
		}
		data["email"] = emailAddr
	}
	if _, err := e.adminTarget(c, id); err != nil {
		return nil, err
	}
	sets, args := userAssignments(data, []any{id})
	args = append(args, e.now())
	sets = append(sets, "updated_at = $"+strconv.Itoa(len(args)))
	var u *userRow
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set `+strings.Join(sets, ", ")+` where id = $1 returning `+userColumns, args...))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		if data["banned"] == true {
			return e.deleteUserSessions(ctx, c.r, id)
		}
		return nil
	}); err != nil {
		return nil, err
	}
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
	if _, err := e.adminSession(c, "user", "list", "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS", "You are not allowed to list users"); err != nil {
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
	return resp, nil
}

func (e *Engine) adminListUserSessions(c *rc) (any, error) {
	if _, err := e.adminSession(c, "session", "list", "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS", "You are not allowed to list users sessions"); err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	out := []sessionOut{}
	if db.IsUUID(id) {
		list, err := e.listActiveSessions(c.ctx, id)
		if err != nil {
			return nil, err
		}
		for _, s := range list {
			out = append(out, s.out())
		}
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
	if _, err := e.adminTarget(c, id); err != nil {
		return nil, err
	}
	if id == actor.ID {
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
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		updated, err := scanUser(e.q(ctx).QueryRow(ctx, `update users set banned = true, ban_reason = $2, ban_expires = $3, updated_at = $4 where id = $1 returning `+userColumns, id, reason, expires, e.now()))
		if err != nil {
			return err
		}
		if updated == nil {
			return apiErr(404, "USER_NOT_FOUND", "User not found")
		}
		u = updated
		return e.deleteUserSessions(ctx, c.r, id)
	}); err != nil {
		return nil, err
	}
	return userEnvelope{u.out()}, nil
}

func (e *Engine) adminUnbanUser(c *rc) (any, error) {
	if _, err := e.adminSession(c, "user", "ban", "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users"); err != nil {
		return nil, err
	}
	id, err := c.requireUserID("userId")
	if err != nil {
		return nil, err
	}
	if _, err := e.adminTarget(c, id); err != nil {
		return nil, err
	}
	u, err := scanUser(e.q(c.ctx).QueryRow(c.ctx, `update users set banned = false, ban_reason = null, ban_expires = null, updated_at = $2 where id = $1 returning `+userColumns, id, e.now()))
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, apiErr(404, "USER_NOT_FOUND", "User not found")
	}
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
	targetRole := "user"
	if target.Role != nil && *target.Role != "" {
		targetRole = *target.Role
	}
	isAdmin := e.adminUserIDs[target.ID]
	for _, r := range strings.Split(targetRole, ",") {
		if r == "admin" {
			isAdmin = true
		}
	}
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
	s, err := e.createSession(c, target.ID, createSessionOpts{dontRemember: true, impersonatedBy: &actor.ID, expiresAt: &expires})
	if err != nil {
		return nil, err
	}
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
	admin, err := e.findUserByID(c.ctx, *s.Session.ImpersonatedBy)
	if err != nil || admin == nil {
		return nil, messageOnly(500, "Failed to find user")
	}
	if admin.DisabledAt != nil {
		return nil, apiErr(403, "USER_DISABLED", "This account has been disabled.")
	}
	if admin.Banned && (admin.BanExpires == nil || !admin.BanExpires.Before(e.now())) {
		return nil, apiErr(403, "BANNED_USER", BannedUserMessage)
	}
	cookie, ok := c.signedCookie(e.cookieName("admin_session"))
	if !ok {
		return nil, messageOnly(500, "Failed to find admin session")
	}
	parts := strings.SplitN(cookie, ":", 2)
	adminSession, err := e.findSessionByToken(c.ctx, parts[0])
	now := e.now()
	if err != nil || adminSession == nil || adminSession.UserID != admin.ID || !adminSession.ExpiresAt.After(now) || (!adminSession.AbsoluteExpiresAt.IsZero() && !adminSession.AbsoluteExpiresAt.After(now)) {
		return nil, messageOnly(500, "Failed to find admin session")
	}
	revoked, err := e.isSessionTokenRevoked(c.ctx, adminSession.Token)
	if err != nil {
		return nil, err
	}
	if revoked {
		_ = e.deleteSession(c.ctx, c.r, s.Session.Token)
		c.deleteSessionCookie(false)
		c.expireCookie(e.cookieName("admin_session"), e.authCookieOptions(nil))
		return nil, apiErr(401, SessionRevokedCode, SessionRevokedMessage)
	}
	if err := e.deleteSession(c.ctx, c.r, s.Session.Token); err != nil {
		return nil, err
	}
	dr := len(parts) == 2 && parts[1] != ""
	c.setSessionCookie(adminSession.Token, &dr)
	c.expireCookie(e.cookieName("admin_session"), e.authCookieOptions(nil))
	return struct {
		Session sessionOut `json:"session"`
		User    userOut    `json:"user"`
	}{adminSession.out(), admin.out()}, nil
}

type successResponse struct {
	Success bool `json:"success"`
}

func (e *Engine) adminRevokeUserSession(c *rc) (any, error) {
	if _, err := e.adminSession(c, "session", "revoke", "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS", "You are not allowed to revoke users sessions"); err != nil {
		return nil, err
	}
	if err := c.requireObject(); err != nil {
		return nil, err
	}
	token, _, err := c.str("sessionToken", true)
	if err != nil {
		return nil, err
	}
	if err := e.deleteSession(c.ctx, c.r, token); err != nil {
		return nil, err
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
		var deleted []sessionRow
		if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
			var err error
			deleted, err = e.deleteUserSessionsTx(ctx, id)
			if err != nil {
				return err
			}
			rows, err := e.q(ctx).Query(ctx, `update api_keys set revoked_at = now() where user_id = $1 and kind = 'personal' and revoked_at is null returning organisation_id::text`, id)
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
					TargetID:       id,
					Metadata: map[string]any{
						"apiAccessEnded": byOrg[orgID],
						"scope":          "global_admin",
					},
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
		for _, s := range deleted {
			e.auditSession(c.ctx, c.r, "authentication.session.ended", s)
		}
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
	if id == actor.ID {
		return nil, apiErr(400, "YOU_CANNOT_REMOVE_YOURSELF", "You cannot remove yourself")
	}
	if _, err := e.adminTarget(c, id); err != nil {
		return nil, err
	}
	if err := e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		if err := e.deleteUserSessions(ctx, c.r, id); err != nil {
			return err
		}
		_, err := e.q(ctx).Exec(ctx, `delete from users where id = $1`, id)
		return err
	}); err != nil {
		if db.IsKeptRecord(err) {
			return nil, apiErr(409, "USER_HAS_RECORDS", "This account appears in the audit history or in other records that must keep its name, so it can't be deleted. Ban it instead. Nothing was changed.")
		}
		return nil, err
	}
	return successResponse{true}, nil
}

func (e *Engine) adminSetUserPassword(c *rc) (any, error) {
	if _, err := e.adminSession(c, "user", "set-password", "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD", "You are not allowed to set users password"); err != nil {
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
	err = e.d.DB.Tx(c.ctx, func(ctx context.Context) error {
		accountID, _, err := e.credentialAccount(ctx, user.ID)
		if err != nil {
			return err
		}
		if accountID != "" {
			return e.updatePassword(ctx, user.ID, hash)
		}
		return e.linkCredential(ctx, user.ID, hash)
	})
	if err != nil {
		return nil, err
	}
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
