package authcore_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
)

// signIn signs a fresh client in and fails the test otherwise.
func (h *harness) signIn(email, password string, headers map[string]string) *client {
	h.t.Helper()
	c := h.client()
	if r := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": password}, headers); r.status != 200 {
		h.t.Fatalf("sign-in %s: %d %s", email, r.status, r.raw)
	}
	return c
}

func (h *harness) auditCount(where string, args ...any) int {
	var n int
	if err := h.pool.QueryRow(context.Background(), `select count(*) from audit_events where `+where, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func ip(n int) map[string]string {
	return map[string]string{"X-Forwarded-For": "198.18.0." + itoa(n)}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Blocker: with REQUIRE_EMAIL_VERIFICATION, an existing and an unknown
// email must fail the same way on a breached password or an HIBP outage
// (better-auth hashes through haveIBeenPwned before the generic response).
func TestSignUpNoEnumerationThroughHIBP(t *testing.T) {
	var outage bool
	h := newHarnessWith(t, map[string]string{"REQUIRE_EMAIL_VERIFICATION": "true"}, func(_ context.Context, password string) (bool, error) {
		if outage {
			return false, errors.New("hibp down")
		}
		return strings.HasPrefix(password, "Breached-"), nil
	})
	existing := unique("existing")
	h.createUser(existing, pw, true, false)
	signUp := func(email, password string, n int) resp {
		return h.client().do("POST", "/api/auth/sign-up/email", map[string]any{"name": "Probe", "email": email, "password": password}, ip(n))
	}
	breached := "Breached-password-123456"
	a, b := signUp(existing, breached, 1), signUp(unique("unknown"), breached, 2)
	if a.status != 400 || b.status != 400 || a.body["code"] != "PASSWORD_COMPROMISED" || a.raw != b.raw {
		t.Fatalf("breached password must not enumerate: existing=%d %s unknown=%d %s", a.status, a.raw, b.status, b.raw)
	}
	outage = true
	a, b = signUp(existing, pw, 3), signUp(unique("unknown"), pw, 4)
	if a.status != b.status || a.status < 500 {
		t.Fatalf("HIBP outage must not enumerate: existing=%d unknown=%d", a.status, b.status)
	}
	outage = false
	// Generic duplicate response for a clean password.
	a = signUp(existing, pw, 5)
	if a.status != 200 || a.body["token"] != nil {
		t.Fatalf("generic duplicate %d %s", a.status, a.raw)
	}
	fresh := unique("fresh")
	b = signUp(fresh, pw, 6)
	if b.status != 200 || b.body["token"] != nil {
		t.Fatalf("new account %d %s", b.status, b.raw)
	}
	h.userIDs = append(h.userIDs, b.body["user"].(map[string]any)["id"].(string))
	// EMAIL_NOT_VERIFIED on sign-in, and a verification email was sent.
	if r := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": fresh, "password": pw}, ip(7)); r.status != 403 || r.body["code"] != "EMAIL_NOT_VERIFIED" {
		t.Fatal(r.status, r.raw)
	}
	if link := h.mail.last(fresh); !strings.Contains(link, "/api/auth/verify-email?token=") {
		t.Fatal("verification email", link)
	}
	_, _ = h.pool.Exec(context.Background(), `delete from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, fresh)
}

func TestSessionEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("sessions")
	id := h.createUser(email, pw, true, false)
	stranger := unique("stranger")
	h.createUser(stranger, pw, true, false)
	a := h.signIn(email, pw, map[string]string{"User-Agent": "device-a"})
	b := h.signIn(email, pw, map[string]string{"User-Agent": "device-b"})
	cdev := h.signIn(email, pw, map[string]string{"User-Agent": "device-c"})
	s := h.signIn(stranger, pw, nil)

	list := a.do("GET", "/api/auth/list-sessions", nil, nil)
	var sessions []map[string]any
	_ = json.Unmarshal([]byte(list.raw), &sessions)
	if list.status != 200 || len(sessions) != 3 {
		t.Fatalf("list-sessions %d %s", list.status, list.raw)
	}
	keys := []string{}
	for k := range sessions[0] {
		keys = append(keys, k)
	}
	if !strings.HasPrefix(list.raw, `[{"id":`) || !strings.Contains(list.raw, `"impersonatedBy":null`) || len(keys) != 9 {
		t.Fatal("session shape", list.raw)
	}
	tokenOf := func(ua string) string {
		for _, x := range sessions {
			if x["userAgent"] == ua {
				return x["token"].(string)
			}
		}
		t.Fatal("no session for", ua)
		return ""
	}
	if r := (&client{h: h, http: &http.Client{}}).do("GET", "/api/auth/list-sessions", nil, nil); r.status != 401 {
		t.Fatal("signed out list", r.status)
	}
	// list-sessions needs a fresh session (freshAge 1 day).
	// Only the longest possible limit (24 hours) lets a session get that old.
	before := h.deps.Sessions.Limits()
	h.deps.Sessions.SetLimits(24*time.Hour, 24*time.Hour, "configured", true)
	_, _ = h.pool.Exec(context.Background(), `update sessions set created_at = now() - interval '24 hours 20 seconds',
 expires_at = now() + interval '30 seconds', absolute_expires_at = now() + interval '30 seconds' where token = $1`, tokenOf("device-c"))
	if r := cdev.do("GET", "/api/auth/list-sessions", nil, nil); r.status != 403 || r.body["code"] != "SESSION_NOT_FRESH" {
		t.Fatal("fresh", r.status, r.raw)
	}
	h.deps.Sessions.SetLimits(time.Duration(before.IdleSeconds)*time.Second, time.Duration(before.AbsoluteSeconds)*time.Second, before.Source, false)

	// revoke-session: another user's token is ignored (still 200), own works.
	strangerSessions := s.do("GET", "/api/auth/list-sessions", nil, nil)
	var ss []map[string]any
	_ = json.Unmarshal([]byte(strangerSessions.raw), &ss)
	if r := a.do("POST", "/api/auth/revoke-session", map[string]any{"token": ss[0]["token"]}, nil); r.status != 200 || r.raw != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	if g := s.do("GET", "/api/auth/get-session", nil, nil); g.raw == "null" {
		t.Fatal("revoke-session must not delete another user's session")
	}
	if r := a.do("POST", "/api/auth/revoke-session", map[string]any{}, nil); r.status != 400 || r.body["code"] != "VALIDATION_ERROR" {
		t.Fatal(r.status, r.raw)
	}
	ended := h.auditCount(`actor_id = $1 and action = 'authentication.session.ended'`, id)
	if r := a.do("POST", "/api/auth/revoke-session", map[string]any{"token": tokenOf("device-b")}, nil); r.status != 200 {
		t.Fatal(r.status, r.raw)
	}
	if g := b.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" {
		t.Fatal("device b revoked")
	}
	if h.auditCount(`actor_id = $1 and action = 'authentication.session.ended'`, id) != ended+1 {
		t.Fatal("session.ended audit for revoke-session")
	}

	// revoke-other-sessions keeps the current token.
	if r := a.do("POST", "/api/auth/revoke-other-sessions", map[string]any{}, nil); r.status != 200 || r.raw != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	if g := a.do("GET", "/api/auth/get-session", nil, nil); g.raw == "null" || h.sessionCount(id) != 1 {
		t.Fatal("current session kept", g.raw, h.sessionCount(id))
	}
	if g := cdev.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" {
		t.Fatal("other sessions revoked")
	}

	// update-session: nothing updatable.
	if r := a.do("POST", "/api/auth/update-session", map[string]any{}, nil); r.status != 400 || r.raw != `{"message":"No fields to update"}` {
		t.Fatal(r.status, r.raw)
	}

	// revoke-sessions signs out everywhere and clears the cookie.
	b2 := h.signIn(email, pw, nil)
	r := a.do("POST", "/api/auth/revoke-sessions", map[string]any{}, nil)
	if r.status != 200 || h.sessionCount(id) != 0 || !strings.Contains(strings.Join(r.header.Values("Set-Cookie"), "\n"), "better-auth.session_token=;") {
		t.Fatal("revoke-sessions", r.status, r.raw, h.sessionCount(id))
	}
	if g := b2.do("GET", "/api/auth/get-session", nil, nil); g.raw != "null" {
		t.Fatal("revoke-sessions signs out every device")
	}
}

func TestUserEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	email := unique("user")
	id := h.createUser(email, pw, true, false)
	c := h.signIn(email, pw, nil)

	for _, tc := range []struct {
		body map[string]any
		code string
	}{
		{map[string]any{"role": "admin"}, "FIELD_NOT_ALLOWED"},
		{map[string]any{"banned": true}, "FIELD_NOT_ALLOWED"},
		{map[string]any{"timeZone": "UTC"}, "FIELD_NOT_ALLOWED"},
		{map[string]any{"twoFactorEnabled": true}, "FIELD_NOT_ALLOWED"},
		{map[string]any{"email": "x@test.invalid"}, "EMAIL_CAN_NOT_BE_UPDATED"},
	} {
		r := c.do("POST", "/api/auth/update-user", tc.body, nil)
		if r.status != 400 || r.body["code"] != tc.code {
			t.Fatal(tc.body, r.status, r.raw)
		}
	}
	if r := c.do("POST", "/api/auth/update-user", map[string]any{}, nil); r.status != 400 || r.raw != `{"message":"No fields to update"}` {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/update-user", map[string]any{"name": "Renamed User"}, nil); r.status != 200 || r.raw != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	var name, role string
	_ = h.pool.QueryRow(context.Background(), `select name, coalesce(role, '') from users where id = $1`, id).Scan(&name, &role)
	if name != "Renamed User" || role != "user" {
		t.Fatal(name, role)
	}

	if r := c.do("POST", "/api/auth/verify-password", map[string]any{"password": "wrong-password-xyz"}, nil); r.status != 400 || r.body["code"] != "INVALID_PASSWORD" {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/verify-password", map[string]any{"password": pw}, nil); r.status != 200 || r.raw != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/change-email", map[string]any{"newEmail": unique("new")}, nil); r.status != 400 || r.body["code"] != "CHANGE_EMAIL_DISABLED" {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/delete-user", map[string]any{}, nil); r.status != 404 || r.raw != "" {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("GET", "/api/auth/delete-user/callback?token=x", nil, nil); r.status != 404 {
		t.Fatal(r.status, r.raw)
	}

	// Two-factor helpers.
	if r := c.do("POST", "/api/auth/two-factor/get-totp-uri", map[string]any{"password": pw}, nil); r.status != 400 || r.body["code"] != "TOTP_NOT_ENABLED" {
		t.Fatal(r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/two-factor/send-otp", map[string]any{}, nil); r.status != 400 || r.body["code"] != "OTP_NOT_CONFIGURED" {
		t.Fatal(r.status, r.raw)
	}
	en := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, nil)
	if en.status != 200 {
		t.Fatal(en.status, en.raw)
	}
	if r := c.do("POST", "/api/auth/two-factor/get-totp-uri", map[string]any{"password": "wrong-password-xyz"}, nil); r.status != 400 || r.body["code"] != "INVALID_PASSWORD" {
		t.Fatal(r.status, r.raw)
	}
	uri := c.do("POST", "/api/auth/two-factor/get-totp-uri", map[string]any{"password": pw}, nil)
	if uri.status != 200 || uri.body["totpURI"] != en.body["totpURI"] {
		t.Fatal(uri.status, uri.raw)
	}
	// verify-otp without a challenge cookie or session-bound OTP.
	if r := h.client().do("POST", "/api/auth/two-factor/verify-otp", map[string]any{"code": "123456"}, nil); r.status != 401 || r.body["code"] != "INVALID_TWO_FACTOR_COOKIE" {
		t.Fatal(r.status, r.raw)
	}
}

func TestAdminPluginEndpoints(t *testing.T) {
	h := newHarness(t, nil)
	adminEmail, userEmail, targetEmail := unique("admin"), unique("plain"), unique("target")
	adminID := h.createUser(adminEmail, pw, true, false)
	_, _ = h.pool.Exec(context.Background(), `update users set role = 'admin' where id = $1`, adminID)
	userID := h.createUser(userEmail, pw, true, false)
	targetID := h.createUser(targetEmail, pw, true, false)
	admin := h.signIn(adminEmail, pw, nil)
	user := h.signIn(userEmail, pw, nil)

	// Non-admins are refused everywhere; signed-out callers get 401.
	for _, tc := range []struct {
		method, path string
		body         map[string]any
		code         string
	}{
		{"GET", "/api/auth/admin/list-users", nil, "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS"},
		{"GET", "/api/auth/admin/get-user?id=" + targetID, nil, "YOU_ARE_NOT_ALLOWED_TO_GET_USER"},
		{"POST", "/api/auth/admin/create-user", map[string]any{"email": unique("x"), "name": "X"}, "YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS"},
		{"POST", "/api/auth/admin/update-user", map[string]any{"userId": targetID, "data": map[string]any{"name": "x"}}, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS"},
		{"POST", "/api/auth/admin/set-role", map[string]any{"userId": targetID, "role": "admin"}, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE"},
		{"POST", "/api/auth/admin/ban-user", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS"},
		{"POST", "/api/auth/admin/unban-user", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS"},
		{"POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS"},
		{"POST", "/api/auth/admin/list-user-sessions", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS"},
		{"POST", "/api/auth/admin/revoke-user-session", map[string]any{"sessionToken": "x"}, "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS"},
		{"POST", "/api/auth/admin/revoke-user-sessions", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS"},
		{"POST", "/api/auth/admin/remove-user", map[string]any{"userId": targetID}, "YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS"},
		{"POST", "/api/auth/admin/set-user-password", map[string]any{"userId": targetID, "newPassword": "Admin-Set-Password-2026"}, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD"},
	} {
		r := user.do(tc.method, tc.path, tc.body, nil)
		if r.status != 403 || r.body["code"] != tc.code {
			t.Fatalf("non-admin %s: %d %s", tc.path, r.status, r.raw)
		}
		if r := h.client().do(tc.method, tc.path, tc.body, nil); r.status != 401 {
			t.Fatalf("signed out %s: %d %s", tc.path, r.status, r.raw)
		}
	}

	// has-permission.
	if r := user.do("POST", "/api/auth/admin/has-permission", map[string]any{"permissions": map[string]any{"user": []any{"list"}}}, nil); r.status != 200 || r.raw != `{"error":null,"success":false}` {
		t.Fatal(r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/has-permission", map[string]any{"permissions": map[string]any{"user": []any{"list", "ban"}}}, nil); r.raw != `{"error":null,"success":true}` {
		t.Fatal(r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/has-permission", map[string]any{"permissions": map[string]any{"user": []any{"impersonate-admins"}}}, nil); r.raw != `{"error":null,"success":false}` {
		t.Fatal(r.status, r.raw)
	}

	// get-user / list-users.
	g := admin.do("GET", "/api/auth/admin/get-user?id="+targetID, nil, nil)
	if g.status != 200 || g.body["email"] != targetEmail {
		t.Fatal(g.status, g.raw)
	}
	if r := admin.do("GET", "/api/auth/admin/get-user?id="+uuid.NewString(), nil, nil); r.status != 404 || r.body["code"] != "USER_NOT_FOUND" {
		t.Fatal(r.status, r.raw)
	}
	l := admin.do("GET", "/api/auth/admin/list-users?searchValue="+url.QueryEscape(targetEmail)+"&limit=5", nil, nil)
	if l.status != 200 || l.body["total"] != float64(1) || l.body["limit"] != float64(5) || len(l.body["users"].([]any)) != 1 {
		t.Fatal(l.status, l.raw)
	}

	// create-user with data (additional + ban fields) and role from data.
	created := unique("created")
	cr := admin.do("POST", "/api/auth/admin/create-user", map[string]any{"email": strings.ToUpper(created), "name": "Created", "password": "Admin-Created-Password-1",
		"data": map[string]any{"role": "admin", "banned": true, "banReason": "seeded", "timeZone": "Europe/London", "emailVerified": true, "unknownField": "dropped"}}, nil)
	if cr.status != 200 {
		t.Fatal(cr.status, cr.raw)
	}
	cu := cr.body["user"].(map[string]any)
	h.userIDs = append(h.userIDs, cu["id"].(string))
	if cu["email"] != created || cu["role"] != "admin" || cu["banned"] != true || cu["banReason"] != "seeded" || cu["timeZone"] != "Europe/London" || cu["emailVerified"] != true {
		t.Fatal("create-user data", cr.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/create-user", map[string]any{"email": created, "name": "Dup"}, nil); r.status != 400 || r.body["code"] != "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL" {
		t.Fatal(r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/create-user", map[string]any{"email": unique("badrole"), "name": "X", "role": []any{1}}, nil); r.status != 400 || r.body["code"] != "INVALID_ROLE_TYPE" {
		t.Fatal(r.status, r.raw)
	}

	// update-user: validation, then a change.
	for _, tc := range []struct {
		data map[string]any
		code string
	}{
		{map[string]any{}, "NO_DATA_TO_UPDATE"},
		{map[string]any{"password": "x"}, "PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER"},
		{map[string]any{"id": "x"}, "USER_ID_CANNOT_BE_UPDATED"},
		{map[string]any{"banned": true}, ""},
	} {
		target := targetID
		if tc.code == "" {
			target = adminID // banning yourself
			tc.code = "YOU_CANNOT_BAN_YOURSELF"
		}
		r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": target, "data": tc.data}, nil)
		if r.status != 400 || r.body["code"] != tc.code {
			t.Fatal(tc.data, r.status, r.raw)
		}
	}
	if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": targetID, "data": map[string]any{"email": userEmail}}, nil); r.body["code"] != "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL" {
		t.Fatal(r.status, r.raw)
	}
	up := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": targetID, "data": map[string]any{"name": "Updated Target", "role": []any{"user"}}}, nil)
	if up.status != 200 || up.body["name"] != "Updated Target" || up.body["role"] != "user" {
		t.Fatal(up.status, up.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/update-user", map[string]any{"userId": uuid.NewString(), "data": map[string]any{"name": "x"}}, nil); r.status != 404 {
		t.Fatal(r.status, r.raw)
	}

	// set-role.
	if r := admin.do("POST", "/api/auth/admin/set-role", map[string]any{"userId": targetID, "role": "user"}, nil); r.status != 200 || r.body["user"].(map[string]any)["role"] != "user" {
		t.Fatal(r.status, r.raw)
	}

	// Sessions: list, revoke one, revoke all.
	t1 := h.signIn(targetEmail, pw, map[string]string{"User-Agent": "t1"})
	t2 := h.signIn(targetEmail, pw, map[string]string{"User-Agent": "t2"})
	ls := admin.do("POST", "/api/auth/admin/list-user-sessions", map[string]any{"userId": targetID}, nil)
	list := ls.body["sessions"].([]any)
	if ls.status != 200 || len(list) != 2 {
		t.Fatal(ls.status, ls.raw)
	}
	tok := list[0].(map[string]any)["token"].(string)
	if r := admin.do("POST", "/api/auth/admin/revoke-user-session", map[string]any{"sessionToken": tok}, nil); r.status != 200 || r.raw != `{"success":true}` || h.sessionCount(targetID) != 1 {
		t.Fatal(r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/revoke-user-sessions", map[string]any{"userId": targetID}, nil); r.status != 200 || h.sessionCount(targetID) != 0 {
		t.Fatal(r.status, r.raw)
	}
	_ = t1
	_ = t2

	// ban / sign-in refused / unban.
	if r := admin.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": adminID}, nil); r.body["code"] != "YOU_CANNOT_BAN_YOURSELF" {
		t.Fatal(r.status, r.raw)
	}
	h.signIn(targetEmail, pw, ip(41))
	ban := admin.do("POST", "/api/auth/admin/ban-user", map[string]any{"userId": targetID, "banReason": "abuse"}, nil)
	if ban.status != 200 || ban.body["user"].(map[string]any)["banned"] != true || h.sessionCount(targetID) != 0 {
		t.Fatal(ban.status, ban.raw)
	}
	if r := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": targetEmail, "password": pw}, ip(42)); r.status != 403 || r.body["code"] != "BANNED_USER" {
		t.Fatal("banned sign-in", r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/unban-user", map[string]any{"userId": targetID}, nil); r.status != 200 || r.body["user"].(map[string]any)["banned"] != false {
		t.Fatal(r.status, r.raw)
	}
	// An expired ban is lifted by the session-create hook.
	_, _ = h.pool.Exec(context.Background(), `update users set banned = true, ban_expires = now() - interval '1 minute' where id = $1`, targetID)
	h.signIn(targetEmail, pw, ip(43))

	// set-user-password.
	if r := admin.do("POST", "/api/auth/admin/set-user-password", map[string]any{"userId": targetID, "newPassword": "short"}, nil); r.body["code"] != "PASSWORD_TOO_SHORT" {
		t.Fatal(r.status, r.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/set-user-password", map[string]any{"userId": targetID, "newPassword": "Admin-Set-Password-2026"}, nil); r.status != 200 || r.raw != `{"status":true}` {
		t.Fatal(r.status, r.raw)
	}
	h.signIn(targetEmail, "Admin-Set-Password-2026", ip(44))

	// impersonate / stop-impersonating.
	imp := admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, nil)
	if imp.status != 200 || imp.body["user"].(map[string]any)["id"] != targetID || imp.body["session"].(map[string]any)["impersonatedBy"] != adminID {
		t.Fatal(imp.status, imp.raw)
	}
	if g := admin.do("GET", "/api/auth/get-session", nil, nil); g.body["user"].(map[string]any)["id"] != targetID {
		t.Fatal("impersonating", g.raw)
	}
	// Impersonated sessions are hidden from list-sessions (admin after-hook).
	if l := admin.do("GET", "/api/auth/list-sessions", nil, nil); l.status != 200 || strings.Contains(l.raw, adminID) || strings.Count(l.raw, `"impersonatedBy":null`) != strings.Count(l.raw, `"id":`) {
		t.Fatal("list-sessions hides the impersonation session", l.raw)
	}
	stop := admin.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, nil)
	if stop.status != 200 || stop.body["user"].(map[string]any)["id"] != adminID {
		t.Fatal(stop.status, stop.raw)
	}
	if g := admin.do("GET", "/api/auth/get-session", nil, nil); g.body["user"].(map[string]any)["id"] != adminID {
		t.Fatal("back to admin", g.raw)
	}
	if r := admin.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, nil); r.status != 400 {
		t.Fatal(r.status, r.raw)
	}
	otherAdmin := unique("admin2")
	otherAdminID := h.createUser(otherAdmin, pw, true, false)
	_, _ = h.pool.Exec(context.Background(), `update users set role = 'admin' where id = $1`, otherAdminID)
	if r := admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": otherAdminID}, nil); r.status != 403 || r.body["code"] != "YOU_CANNOT_IMPERSONATE_ADMINS" {
		t.Fatal(r.status, r.raw)
	}

	// remove-user.
	if r := admin.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": adminID}, nil); r.body["code"] != "YOU_CANNOT_REMOVE_YOURSELF" {
		t.Fatal(r.status, r.raw)
	}
	// A user with audit history cannot be hard-deleted: audit_events.actor_id
	// is ON DELETE SET NULL and the append-only trigger rejects that update.
	// The refusal says so and leaves the account and its sessions alone.
	var auditRows int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where actor_id = $1`, userID).Scan(&auditRows)
	if auditRows == 0 {
		t.Fatal("the test needs a user with audit history")
	}
	sessions := h.sessionCount(userID)
	if r := admin.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": userID}, nil); r.status != 409 || r.body["code"] != "USER_HAS_RECORDS" || !strings.Contains(r.raw, "Ban it instead") {
		t.Fatal(r.status, r.raw)
	}
	var kept int
	_ = h.pool.QueryRow(context.Background(), `select count(*) from audit_events where actor_id = $1`, userID).Scan(&kept)
	if kept < auditRows || h.sessionCount(userID) != sessions {
		t.Fatal("a refused removal changed something", auditRows, kept, sessions, h.sessionCount(userID))
	}
	removable := h.createUser(unique("removable"), "", true, false)
	if r := admin.do("POST", "/api/auth/admin/remove-user", map[string]any{"userId": removable}, nil); r.status != 200 || r.raw != `{"success":true}` {
		t.Fatal(r.status, r.raw)
	}
	var exists bool
	_ = h.pool.QueryRow(context.Background(), `select exists(select 1 from users where id = $1)`, removable).Scan(&exists)
	if exists {
		t.Fatal("removed")
	}
}

func TestAdminUserIDsGrantAllPermissions(t *testing.T) {
	id := uuid.NewString()
	h := newHarness(t, map[string]string{"BETTER_AUTH_ADMIN_USER_IDS": " " + id + " ,"})
	email := unique("superadmin")
	if _, err := h.pool.Exec(context.Background(), `insert into users (id, name, email, email_verified, role) values ($1, 'Super', $2, true, 'user')`, id, email); err != nil {
		t.Fatal(err)
	}
	h.userIDs = append(h.userIDs, id)
	hash, _ := sessionHash(pw)
	_, _ = h.pool.Exec(context.Background(), `insert into accounts (user_id, account_id, provider_id, password) values ($1::uuid, $1::text, 'credential', $2)`, id, hash)
	c := h.signIn(email, pw, nil)
	if r := c.do("POST", "/api/auth/admin/has-permission", map[string]any{"permissions": map[string]any{"user": []any{"impersonate-admins"}}}, nil); r.raw != `{"error":null,"success":true}` {
		t.Fatal(r.status, r.raw)
	}
}

func securityPort(h *harness) app.AccountSecurity { return h.deps.Services.AccountSecurity() }

func domainMessage(err error) string {
	var ae *apperr.Error
	if errors.As(err, &ae) {
		return ae.Message
	}
	if err == nil {
		return ""
	}
	return "unexpected: " + err.Error()
}

func (h *harness) invitation(org, email, role, invitedBy string) string {
	token := uuid.NewString() + uuid.NewString()
	var inviter any
	if invitedBy != "" {
		inviter = invitedBy
	}
	if _, err := h.pool.Exec(context.Background(), `insert into organisation_invitations (organisation_id, email, role, token_hash, invited_by, expires_at)
values ($1, $2, $3, encode(sha256($4::bytea), 'hex'), $5, now() + interval '1 minute')`, org, email, role, token, inviter); err != nil {
		h.t.Fatal(err)
	}
	return token
}

// Ports src/server/services/security-retention.integration.test.ts
// (account-security cases) and covers updateOrganisationMemberRole,
// revokeSecureInvitation tenant scoping, listOrganisationUsers and
// listPendingInvitations.
func TestAccountSecurityPermissions(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	port := securityPort(h)
	org, otherOrg := h.createOrg("Security org"), h.createOrg("Other org")
	owner := h.createUser(unique("owner"), pw, true, false)
	adminEmail := unique("orgadmin")
	admin := h.createUser(adminEmail, pw, true, false)
	invitedEmail := unique("invited")
	invited := h.createUser(invitedEmail, pw, true, false)
	h.addMember(org, owner, "organisation_owner")
	h.addMember(org, admin, "organisation_administrator")
	h.addMember(otherOrg, owner, "organisation_owner")
	ownerActor := authz.Actor{OrganisationID: org, UserID: owner}
	adminActor := authz.Actor{OrganisationID: org, UserID: admin}

	t.Run("does not grant membership when an invitation is revoked before consumption", func(t *testing.T) {
		token := h.invitation(org, invitedEmail, "organisation_administrator", owner)
		var invID string
		_ = h.pool.QueryRow(ctx, `select id from organisation_invitations where token_hash = encode(sha256($1::bytea), 'hex')`, token).Scan(&invID)
		// Tenant scoping: another organisation cannot revoke it.
		if msg := domainMessage(port.RevokeSecureInvitation(ctx, authz.Actor{OrganisationID: otherOrg, UserID: owner}, invID)); msg != "Active invitation was not found" {
			t.Fatal(msg)
		}
		if err := port.RevokeSecureInvitation(ctx, ownerActor, invID); err != nil {
			t.Fatal(err)
		}
		if msg := domainMessage(port.RevokeSecureInvitation(ctx, ownerActor, invID)); msg != "Active invitation was not found" {
			t.Fatal("double revoke", msg)
		}
		if _, err := port.AcceptSecureInvitation(ctx, invited, invitedEmail, token); !strings.Contains(domainMessage(err), "invalid") {
			t.Fatal(err)
		}
		var n int
		_ = h.pool.QueryRow(ctx, `select count(*) from organisation_members where organisation_id = $1 and user_id = $2`, org, invited).Scan(&n)
		if n != 0 {
			t.Fatal("membership granted")
		}
		if h.auditCount(`organisation_id = $1 and action = 'invitation.revoked' and target_id = $2`, org, invID) != 1 {
			t.Fatal("invitation.revoked audit")
		}

		// Lower-privileged admin cannot revoke an invitation for a more privileged role.
		ownerInvToken := h.invitation(org, "owner-invite@test.invalid", "organisation_owner", owner)
		var ownerInvID string
		_ = h.pool.QueryRow(ctx, `select id from organisation_invitations where token_hash = encode(sha256($1::bytea), 'hex')`, ownerInvToken).Scan(&ownerInvID)
		if msg := domainMessage(port.RevokeSecureInvitation(ctx, adminActor, ownerInvID)); msg != "Cannot revoke an invitation for a more privileged role" {
			t.Fatalf("admin revoking owner invitation = %q", msg)
		}
		if err := port.RevokeSecureInvitation(ctx, ownerActor, ownerInvID); err != nil {
			t.Fatalf("owner revoking owner invitation failed: %v", err)
		}
	})

	t.Run("accepts single-use invitations and allows administrator forced logout", func(t *testing.T) {
		id, err := port.CreateSecureInvitation(ctx, ownerActor, "  "+strings.ToUpper(invitedEmail)+" ", "consultant")
		if err != nil {
			t.Fatal(err)
		}
		var hash, storedEmail string
		_ = h.pool.QueryRow(ctx, `select token_hash, email from organisation_invitations where id = $1`, id).Scan(&hash, &storedEmail)
		if len(hash) != 64 || strings.Contains(hash, invited) || storedEmail != invitedEmail {
			t.Fatal(hash, storedEmail)
		}
		if !strings.HasSuffix(strings.SplitN(h.mail.last(invitedEmail), "/invite/", 2)[0], "") || !strings.Contains(h.mail.last(invitedEmail), "/invite/") {
			t.Fatal("invitation email", h.mail.last(invitedEmail))
		}
		pending, err := port.ListPendingInvitations(ctx, org)
		if err != nil || len(pending) == 0 || pending[0].ID != id || pending[0].Role != "consultant" {
			t.Fatal("pending", pending, err)
		}
		if msg := domainMessage(port.RevokeOrganisationUserSessions(ctx, ownerActor, invited)); msg != "User is not an active organisation member" {
			t.Fatal(msg)
		}
		token := h.invitation(org, invitedEmail, "consultant", owner)
		got, err := port.AcceptSecureInvitation(ctx, invited, invitedEmail, token)
		if err != nil || got != org {
			t.Fatal(got, err)
		}
		if _, err := port.AcceptSecureInvitation(ctx, invited, invitedEmail, token); !strings.Contains(domainMessage(err), "invalid") {
			t.Fatal("single use", err)
		}
		h.signIn(invitedEmail, pw, ip(61))
		n, err := port.RevokeOrganisationUserSessionsCount(ctx, ownerActor, invited)
		if err != nil || n != 1 {
			t.Fatal(n, err)
		}
		var notifTitle, notifURL string
		if err := h.pool.QueryRow(ctx, `select title, action_url from notifications where organisation_id = $1 and user_id = $2 and event_type = 'authentication.sessions.admin_revoked' order by created_at desc limit 1`, org, invited).Scan(&notifTitle, &notifURL); err != nil {
			t.Fatalf("expected force logout notification: %v", err)
		}
		if !strings.Contains(notifTitle, "ended your active sessions") || notifURL != "/account/security" {
			t.Fatalf("unexpected force logout notification: title=%q url=%q", notifTitle, notifURL)
		}
		// When personal API/MCP keys are also revoked, the notification tells
		// the affected member and links straight to /integrations.
		if _, err := h.pool.Exec(ctx, `insert into api_keys (organisation_id, user_id, name, key_prefix, key_hash, kind, scopes)
values ($1, $2, 'MCP Key', 'dd_pat_test', encode(sha256('force-logout-key'::bytea), 'hex'), 'personal', array['findings:read'])`, org, invited); err != nil {
			t.Fatal(err)
		}
		if _, err := port.RevokeOrganisationUserSessionsCount(ctx, ownerActor, invited); err != nil {
			t.Fatal(err)
		}
		if err := h.pool.QueryRow(ctx, `select title, action_url from notifications where organisation_id = $1 and user_id = $2 and event_type = 'authentication.sessions.admin_revoked' order by created_at desc limit 1`, org, invited).Scan(&notifTitle, &notifURL); err != nil {
			t.Fatalf("expected API-key force logout notification: %v", err)
		}
		if !strings.Contains(notifTitle, "revoked 1 personal API/MCP key") || notifURL != "/integrations" {
			t.Fatalf("unexpected API-key force logout notification: title=%q url=%q", notifTitle, notifURL)
		}
		users, err := port.ListOrganisationUsers(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			if u.UserID == invited && (u.ActiveSessions != 0 || u.Role != "consultant") {
				t.Fatal("revoked sessions no longer count", u)
			}
		}
		time.Sleep(5 * time.Millisecond)
		h.signIn(invitedEmail, pw, ip(62))
		users, _ = port.ListOrganisationUsers(ctx, org)
		for _, u := range users {
			if u.UserID == invited && u.ActiveSessions != 1 {
				t.Fatal("new session counts", u)
			}
		}
	})

	t.Run("blocks invitation privilege escalation and membership overwrite", func(t *testing.T) {
		for _, role := range []string{"organisation_owner", "platform_administrator"} {
			if _, err := port.CreateSecureInvitation(ctx, adminActor, "escalate@test.invalid", role); !strings.Contains(domainMessage(err), "more privileged") {
				t.Fatal(role, err)
			}
		}
		if _, err := port.CreateSecureInvitation(ctx, authz.Actor{OrganisationID: org, UserID: uuid.NewString()}, "x@test.invalid", "consultant"); domainMessage(err) != "User is not an active organisation member" {
			t.Fatal(err)
		}
		token := h.invitation(org, invitedEmail, "organisation_owner", owner)
		if _, err := port.AcceptSecureInvitation(ctx, invited, invitedEmail, token); !strings.Contains(domainMessage(err), "already a member") {
			t.Fatal(err)
		}
		var role string
		_ = h.pool.QueryRow(ctx, `select role from organisation_members where organisation_id = $1 and user_id = $2`, org, invited).Scan(&role)
		if role != "consultant" {
			t.Fatal("membership overwritten", role)
		}
		// An invitation whose inviter lost the privilege is refused.
		token = h.invitation(otherOrg, invitedEmail, "organisation_owner", admin)
		if _, err := port.AcceptSecureInvitation(ctx, invited, invitedEmail, token); !strings.Contains(domainMessage(err), "invalid") {
			t.Fatal(err)
		}
		// Administrators cannot revoke an owner's sessions.
		if msg := domainMessage(port.RevokeOrganisationUserSessions(ctx, adminActor, owner)); msg != "Cannot revoke sessions for a more privileged member" {
			t.Fatal(msg)
		}
	})

	t.Run("updateOrganisationMemberRole", func(t *testing.T) {
		cases := []struct {
			actor      authz.Actor
			user, role string
			want       string
		}{
			{ownerActor, owner, "consultant", "Cannot change your own role"},
			{adminActor, invited, "organisation_owner", "Cannot assign a more privileged role"},
			{adminActor, owner, "consultant", "Cannot change a more privileged member"},
			{ownerActor, uuid.NewString(), "consultant", "User is not an active organisation member"},
		}
		for _, tc := range cases {
			if _, err := port.UpdateOrganisationMemberRole(ctx, tc.actor, tc.user, tc.role); domainMessage(err) != tc.want {
				t.Fatal(tc.want, err)
			}
		}
		got, err := port.UpdateOrganisationMemberRole(ctx, adminActor, invited, "reviewer")
		if err != nil || got != "reviewer" {
			t.Fatal(got, err)
		}
		if h.auditCount(`organisation_id = $1 and action = 'organisation.member.role_changed' and target_id = $2 and metadata->>'from' = 'consultant' and metadata->>'to' = 'reviewer'`, org, invited) != 1 {
			t.Fatal("role_changed audit")
		}
		// Demoting to read_only downgrades active engagement_members roles to read_only;
		// moving to a client role ends active engagement_members and revokes personal API keys.
		cascadeClient := uuid.NewString()
		cascadeEng := uuid.NewString()
		cascadeKey := uuid.NewString()
		if _, err := h.pool.Exec(ctx, `insert into clients (id, organisation_id, name) values ($1, $2, 'AuthCore Cascade Client')`, cascadeClient, org); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `insert into engagements (id, organisation_id, client_id, name, reference, type, status) values ($1, $2, $3, 'AuthCore Cascade Eng', $4, 'Web', 'testing')`, cascadeEng, org, cascadeClient, "ACC-"+cascadeEng[:8]); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, org, cascadeEng, invited); err != nil {
			t.Fatal(err)
		}
		if _, err := h.pool.Exec(ctx, `insert into api_keys (id, organisation_id, kind, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, 'personal', $3, $3, 'Role Cascade PAT', 'dd_pat_rc', $4, array['findings:write'])`, cascadeKey, org, invited, strings.Repeat("a", 64)); err != nil {
			t.Fatal(err)
		}
		if got, err := port.UpdateOrganisationMemberRole(ctx, adminActor, invited, "read_only"); err != nil || got != "read_only" {
			t.Fatalf("demote to read_only = (%q, %v)", got, err)
		}
		var engRole string
		if err := h.pool.QueryRow(ctx, `select role::text from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3 and deleted_at is null`, org, cascadeEng, invited).Scan(&engRole); err != nil || engRole != "read_only" {
			t.Fatalf("engagement_members role after read_only demotion = (%q, %v), want read_only", engRole, err)
		}
		if got, err := port.UpdateOrganisationMemberRole(ctx, adminActor, invited, "client_user"); err != nil || got != "client_user" {
			t.Fatalf("change to client_user = (%q, %v)", got, err)
		}
		var engDeleted, keyRevoked bool
		if err := h.pool.QueryRow(ctx, `select deleted_at is not null from engagement_members where organisation_id = $1 and engagement_id = $2 and user_id = $3`, org, cascadeEng, invited).Scan(&engDeleted); err != nil || !engDeleted {
			t.Fatalf("engagement_members deleted_at after client_user = (%v, %v), want true", engDeleted, err)
		}
		if err := h.pool.QueryRow(ctx, `select revoked_at is not null from api_keys where id = $1`, cascadeKey).Scan(&keyRevoked); err != nil || !keyRevoked {
			t.Fatalf("personal api_key revoked_at after client_user = (%v, %v), want true", keyRevoked, err)
		}
		if _, err := port.UpdateOrganisationMemberRole(ctx, adminActor, invited, "reviewer"); err != nil {
			t.Fatal(err)
		}
		// Last-owner demotion is refused; with two owners it works.
		second := h.createUser(unique("owner2"), pw, true, false)
		h.addMember(org, second, "organisation_owner")
		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: org, UserID: second}, owner, "organisation_administrator"); err != nil {
			t.Fatal(err)
		}
		if _, err := port.UpdateOrganisationMemberRole(ctx, adminActor, second, "consultant"); domainMessage(err) != "Cannot change a more privileged member" {
			t.Fatal(err)
		}
		// owner is now an administrator: demoting the last owner (second) is refused.
		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: org, UserID: owner}, second, "organisation_administrator"); domainMessage(err) == "" {
			t.Fatal("administrator demoted an owner")
		}
		platform := h.createUser(unique("platform"), pw, true, false)
		h.addMember(org, platform, "platform_administrator")
		if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: org, UserID: platform}, second, "consultant"); domainMessage(err) != "Cannot demote the last organisation owner" {
			t.Fatal(err)
		}
	})

	t.Run("revokeOwnSession", func(t *testing.T) {
		h.signIn(adminEmail, pw, ip(71))
		devices, err := port.ListUserDevices(ctx, admin)
		if err != nil || len(devices) != 1 {
			t.Fatal(devices, err)
		}
		if msg := domainMessage(port.RevokeOwnSession(ctx, ownerActor, devices[0].ID)); msg != "Session was not found" {
			t.Fatal("cannot revoke another user's session", msg)
		}
		if err := port.RevokeOwnSession(ctx, adminActor, devices[0].ID); err != nil {
			t.Fatal(err)
		}
		if h.sessionCount(admin) != 0 {
			t.Fatal("revoked")
		}
	})
}

// The AuthSessions port runs the auth.ts hooks for federation callers.
func TestAuthSessionsPort(t *testing.T) {
	h := newHarness(t, map[string]string{"SIGN_UP_MODE": "invite"})
	ctx := context.Background()
	port := h.deps.Services.AuthSessions()
	if port == nil {
		t.Fatal("AuthSessions not registered")
	}
	enrolled := h.createUser(unique("enrolled"), "", true, true)
	plain := h.createUser(unique("plain"), "", true, false)
	org := h.createOrg("Hooks org")
	h.addMember(org, plain, "consultant")
	req := httptest.NewRequest("GET", "/api/auth/callback/corp", nil)
	req.Header.Set("User-Agent", "federation-test")

	// Ports second-factor-session.integration.test.ts OAuth-callback cases.
	_, err := port.CreateSession(ctx, req, app.AuthSessionCreate{UserID: enrolled, Path: "/callback/:id"})
	var he *app.AuthHookError
	if !errors.As(err, &he) || he.Status != 302 || !strings.HasSuffix(he.Location, "/sign-in?error=two_factor_required") || h.sessionCount(enrolled) != 0 {
		t.Fatal("an OAuth callback issues no session to a TOTP-enrolled user", err)
	}
	s, err := port.CreateSession(ctx, req, app.AuthSessionCreate{UserID: plain, Path: "/callback/:id"})
	if err != nil || s.Token == "" || h.sessionCount(plain) != 1 || *s.UserAgent != "federation-test" {
		t.Fatal("an OAuth callback still signs in a user without TOTP", err)
	}
	if h.auditCount(`actor_id = $1 and action = 'authentication.session.created' and organisation_id = $2`, plain, org) != 1 {
		t.Fatal("session.created audit")
	}
	// SAML ACS: only when the organisation trusts IdP MFA.
	acs := "/sso/saml/:orgSlug/acs"
	if _, err := port.CreateSession(ctx, req, app.AuthSessionCreate{UserID: enrolled, Path: acs, TrustsIdPMFA: func(context.Context) (bool, error) { return false, nil }}); !errors.As(err, &he) {
		t.Fatal("ACS blocked by default", err)
	}
	if _, err := port.CreateSession(ctx, req, app.AuthSessionCreate{UserID: enrolled, Path: acs, TrustsIdPMFA: func(context.Context) (bool, error) { return true, nil }}); err != nil {
		t.Fatal("ACS trusted IdP MFA", err)
	}
	// Ban check.
	_, _ = h.pool.Exec(ctx, `update users set banned = true where id = $1`, plain)
	if _, err := port.CreateSession(ctx, req, app.AuthSessionCreate{UserID: plain, Path: "/callback/:id"}); !errors.As(err, &he) || he.Status != 403 || he.Code != "BANNED_USER" {
		t.Fatal("banned", err)
	}
	_, _ = h.pool.Exec(ctx, `update users set banned = false where id = $1`, plain)
	// Delete with session.ended audit.
	if err := port.DeleteSessionByToken(ctx, req, s.Token); err != nil || h.auditCount(`actor_id = $1 and action = 'authentication.session.ended'`, plain) != 1 {
		t.Fatal("delete", err)
	}
	// Sign-up policy: invite mode needs the header + a pending invitation.
	invitee := unique("fedinvite")
	token := h.invitation(org, invitee, "consultant", "")
	if err := port.CheckSignUp(ctx, req, "/callback/:id", invitee); !errors.As(err, &he) || he.Code != "SIGN_UP_DISABLED" {
		t.Fatal("no token", err)
	}
	withToken := req.Clone(ctx)
	withToken.Header.Set("x-dingodocs-invitation", " "+token+" ")
	if err := port.CheckSignUp(ctx, withToken, "/callback/:id", strings.ToUpper(invitee)); err != nil {
		t.Fatal("invited", err)
	}
	if err := port.CheckSignUp(ctx, req, acs, unique("saml")); err != nil {
		t.Fatal("ACS is exempt", err)
	}
	// Shared limiter: /sso/ is 60 per 60s per IP.
	rl := httptest.NewRequest("POST", "/api/auth/sso/saml/acme/acs", nil)
	rl.Header.Set("X-Forwarded-For", "198.18.9.9")
	for i := 0; i < 60; i++ {
		if ok, _ := port.RateLimit(rl, "/sso/saml/acme/acs"); !ok {
			t.Fatal("limited early", i)
		}
	}
	if ok, retry := port.RateLimit(rl, "/sso/saml/acme/acs"); ok || retry < 1 || retry > 60 {
		t.Fatal("61st request", ok, retry)
	}
	// Revoked-session guard: a membership revocation blocks /callback/*
	// only for paths outside the allow-list (e.g. /link-social).
	memberEmail := unique("revoked")
	member := h.createUser(memberEmail, pw, true, false)
	h.addMember(org, member, "consultant")
	mc := h.signIn(memberEmail, pw, ip(81))
	_, _ = h.pool.Exec(ctx, `update organisation_members set sessions_revoked_at = now() + interval '1 second' where user_id = $1`, member)
	guarded := httptest.NewRequest("POST", "/api/auth/link-social", nil)
	u, _ := url.Parse(h.base)
	for _, ck := range mc.http.Jar.Cookies(u) {
		guarded.AddCookie(ck)
	}
	if err := port.RevokedSessionGuard(ctx, guarded, "/link-social"); !errors.As(err, &he) || he.Status != 401 || he.Code != "SESSION_REVOKED" {
		t.Fatal("revoked guard", err)
	}
	if err := port.RevokedSessionGuard(ctx, guarded, "/callback/:id"); err != nil {
		t.Fatal("callbacks are allow-listed", err)
	}
	if !port.IsTrustedOrigin(h.base+"/x", false) || port.IsTrustedOrigin("https://evil.invalid", false) || !port.IsTrustedOrigin("/dashboard", true) {
		t.Fatal("IsTrustedOrigin")
	}
}

func TestCatchAllAndAuthConfig(t *testing.T) {
	h := newHarness(t, map[string]string{
		"SIGN_UP_MODE":   "invite",
		"OIDC_CLIENT_ID": "id", "OIDC_CLIENT_SECRET": "secret", "OIDC_DISCOVERY_URL": "http://127.0.0.1:1/.well-known/openid-configuration",
		"OIDC_PROVIDER_ID": "corp", "OIDC_PROVIDER_LABEL": " Corp SSO ",
		"GITHUB_CLIENT_ID": "gh", "GITHUB_CLIENT_SECRET": "ghs",
	})
	c := h.client()
	r := c.do("GET", "/api/auth/not-a-real-endpoint", nil, nil)
	if r.status != 404 || r.raw != "" {
		t.Fatal("bare 404 for unknown auth paths", r.status, r.raw)
	}
	if r := c.do("POST", "/api/auth/also/unknown", map[string]any{}, nil); r.status != 404 || r.raw != "" {
		t.Fatal(r.status, r.raw)
	}
	cfg := c.do("GET", "/api/app/authcore/auth-config", nil, nil)
	if cfg.status != 200 || strings.TrimSpace(cfg.raw) != `{"signUpMode":"invite","providers":[{"id":"github","label":"GitHub","protocol":"social"},{"id":"corp","label":"Corp SSO","protocol":"oauth2"}]}` {
		t.Fatal(cfg.status, cfg.raw)
	}
}

func TestWildcardTrustedOrigins(t *testing.T) {
	h := newHarness(t, map[string]string{"BETTER_AUTH_TRUSTED_ORIGINS": "https://*.trusted.test,", "TRUSTED_ORIGINS": ""})
	email := unique("wildcard")
	h.createUser(email, pw, true, false)
	c := h.client()
	ok := c.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, map[string]string{"Origin": "https://app.trusted.test"})
	if ok.status != 200 {
		t.Fatal("wildcard origin accepted", ok.status, ok.raw)
	}
	bad := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, map[string]string{"Origin": "https://trusted.test.evil.test"})
	if bad.status != 403 || bad.body["code"] != "INVALID_ORIGIN" {
		t.Fatal(bad.status, bad.raw)
	}
	cb := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw, "callbackURL": "https://x.trusted.test/done"}, map[string]string{"Origin": h.base})
	if cb.status != 200 || cb.header.Get("Location") != "https://x.trusted.test/done" {
		t.Fatal(cb.status, cb.raw)
	}
}

func sessionHash(p string) (string, error) { return session.HashPassword(p) }

// Ports sign-out.mjs provider logout: an OIDC account gets the IdP
// end-session URL (id_token_hint, post_logout_redirect_uri, client_id,
// state) with a Location header, unless disableRedirect.
func TestSignOutProviderLogout(t *testing.T) {
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
			"jwks_uri": idp.URL + "/jwks", "end_session_endpoint": idp.URL + "/logout?tenant=a",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	defer idp.Close()
	h := newHarness(t, map[string]string{"OIDC_CLIENT_ID": "dd-client", "OIDC_CLIENT_SECRET": "s", "OIDC_DISCOVERY_URL": idp.URL + "/.well-known/openid-configuration", "OIDC_PROVIDER_ID": "corp"})
	email := unique("oidc")
	id := h.createUser(email, pw, true, false)
	if _, err := h.pool.Exec(context.Background(), `insert into accounts (user_id, account_id, provider_id, id_token, updated_at) values ($1, 'sub-1', 'corp', 'header.payload.sig', now())`, id); err != nil {
		t.Fatal(err)
	}
	c := h.signIn(email, pw, nil)
	r := c.do("POST", "/api/auth/sign-out", map[string]any{"callbackURL": "/sign-in", "state": "xyz"}, nil)
	want := idp.URL + "/logout?tenant=a&id_token_hint=header.payload.sig&post_logout_redirect_uri=" + url.QueryEscape(h.base+"/sign-in") + "&client_id=dd-client&state=xyz"
	if r.status != 200 || r.body["url"] != want || r.body["redirect"] != true || r.header.Get("Location") != want || h.sessionCount(id) != 0 {
		t.Fatalf("provider logout %d %s %s", r.status, r.raw, r.header.Get("Location"))
	}
	if !strings.HasPrefix(r.raw, `{"success":true,"url":`) {
		t.Fatal("key order", r.raw)
	}
	c = h.signIn(email, pw, ip(95))
	r = c.do("POST", "/api/auth/sign-out", map[string]any{"disableRedirect": true}, nil)
	if r.body["redirect"] != false || r.header.Get("Location") != "" || r.body["url"] != idp.URL+"/logout?tenant=a&id_token_hint=header.payload.sig" {
		t.Fatal("disableRedirect", r.raw, r.header.Get("Location"))
	}
	// Credential-only users get {"success":true}.
	plain := unique("plainout")
	h.createUser(plain, pw, true, false)
	pc := h.signIn(plain, pw, ip(96))
	if r := pc.do("POST", "/api/auth/sign-out", map[string]any{}, nil); strings.TrimSpace(r.raw) != `{"success":true}` {
		t.Fatal(r.raw)
	}
	// No session at all.
	if r := h.client().do("POST", "/api/auth/sign-out", nil, nil); r.status != 200 || strings.TrimSpace(r.raw) != `{"success":true}` {
		t.Fatal(r.status, r.raw)
	}
}

// Ports src/test/e2e-rate-limit.test.ts against the Go server: the
// Playwright helper (tests/e2e/support/auth.ts) reads Retry-After first,
// then X-Retry-After, treats only <= 60s as an IP cooldown and never the
// 900s account lockout. This checks the headers the helper consumes.
func TestRateLimitHeadersForE2EHelper(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client()
	var last resp
	for i := 0; i < 31; i++ {
		last = c.do("GET", "/api/auth/ok", nil, map[string]string{"X-Forwarded-For": "198.18.7.7"})
	}
	if last.status != 429 || strings.TrimSpace(last.raw) != `{"message":"Too many requests. Please try again later."}` {
		t.Fatal(last.status, last.raw)
	}
	ra, xra := last.header.Get("Retry-After"), last.header.Get("X-Retry-After")
	n := 0
	_ = json.Unmarshal([]byte(ra), &n)
	if ra == "" || ra != xra || n < 1 || n > 60 {
		t.Fatal("IP cooldown headers", ra, xra)
	}
	// Account lockout: Retry-After 900 (never an IP cooldown).
	email := unique("lock")
	for i := 0; i < 5; i++ {
		_ = h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "wrong-password-x"}, ip(100+i))
	}
	lock := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": "wrong-password-x"}, ip(110))
	if lock.status != 429 || lock.header.Get("Retry-After") != "900" || lock.header.Get("X-Retry-After") != "" {
		t.Fatal("lockout headers", lock.status, lock.header)
	}
	_, _ = h.pool.Exec(context.Background(), `delete from login_attempts where identifier = encode(sha256($1::bytea), 'hex')`, email)
	h.cleanupAuditByTarget(email)
	// Unknown /api/auth paths share the limiter (better-call onRequest).
	for i := 0; i < 30; i++ {
		_ = c.do("GET", "/api/auth/unknown-path", nil, map[string]string{"X-Forwarded-For": "198.18.7.8"})
	}
	if r := c.do("GET", "/api/auth/unknown-path", nil, map[string]string{"X-Forwarded-For": "198.18.7.8"}); r.status != 429 {
		t.Fatal("unknown paths are rate limited", r.status)
	}
}

func TestDisabledUserSignInAndConcurrent2FAAttemptCap(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	// 1. Disabled user cannot sign in and gets no session row.
	disabledEmail := unique("disabled")
	disabledID := h.createUser(disabledEmail, pw, true, false)
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, disabledID); err != nil {
		t.Fatal(err)
	}
	r := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": disabledEmail, "password": pw}, ip(120))
	if r.status != 403 || r.body["code"] != "USER_DISABLED" {
		t.Fatalf("disabled sign-in: %d %s", r.status, r.raw)
	}
	if h.sessionCount(disabledID) != 0 {
		t.Fatalf("disabled user must have 0 sessions, got %d", h.sessionCount(disabledID))
	}

	// 2. Concurrent wrong TOTP attempts during sign-in cannot exceed 5 attempts.
	mfaEmail := unique("mfa-race")
	mfaID := h.createUser(mfaEmail, pw, true, false)
	authed := h.signIn(mfaEmail, pw, ip(121))
	en := authed.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(122))
	if en.status != 200 {
		t.Fatalf("enable 2fa: %d %s", en.status, en.raw)
	}
	if _, err := h.pool.Exec(ctx, `update users set two_factor_enabled = true where id = $1`, mfaID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(ctx, `update two_factor set verified = true where user_id = $1`, mfaID); err != nil {
		t.Fatal(err)
	}
	challenge := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": mfaEmail, "password": pw}, ip(123))
	if challenge.status != 200 || challenge.body["twoFactorRedirect"] != true {
		t.Fatalf("expected 2fa redirect: %d %s", challenge.status, challenge.raw)
	}
	var tfCookie string
	for _, sc := range challenge.header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "better-auth.two_factor=") {
			tfCookie, _, _ = strings.Cut(sc, ";")
			break
		}
	}
	if tfCookie == "" {
		t.Fatalf("missing two_factor cookie: %v", challenge.header.Values("Set-Cookie"))
	}

	const workers = 8
	results := make([]resp, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			headers := map[string]string{
				"Cookie":          tfCookie,
				"Origin":          h.base,
				"X-Forwarded-For": "198.18.9." + itoa(idx+1),
			}
			results[idx] = h.client().do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": "000000"}, headers)
		}(i)
	}
	close(start)
	wg.Wait()

	invalidCodes, tooMany, invalidCookies := 0, 0, 0
	for _, res := range results {
		switch res.body["code"] {
		case "INVALID_CODE":
			invalidCodes++
		case "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE":
			tooMany++
		case "INVALID_TWO_FACTOR_COOKIE":
			invalidCookies++
		default:
			t.Fatalf("unexpected concurrent 2fa response: %d %s", res.status, res.raw)
		}
	}
	if invalidCodes != 5 || tooMany != 1 || invalidCookies != workers-6 {
		t.Fatalf("expected 5 INVALID_CODE, 1 TOO_MANY_ATTEMPTS, %d INVALID_TWO_FACTOR_COOKIE; got %d, %d, %d",
			workers-6, invalidCodes, tooMany, invalidCookies)
	}

	// 3. AccountSecurity rejects mutations when the organisation is soft-deleted.
	orgID := h.createOrg("Deleted Org Test")
	h.addMember(orgID, mfaID, "organisation_owner")
	if _, err := h.pool.Exec(ctx, `update organisations set deleted_at = now() where id = $1`, orgID); err != nil {
		t.Fatal(err)
	}
	_, err := h.deps.Services.AccountSecurity().CreateSecureInvitation(ctx, authz.Actor{
		OrganisationID: orgID, UserID: mfaID, Role: "organisation_owner",
	}, unique("invitee"), "consultant")
	if err == nil {
		t.Fatal("expected invitation creation to fail for soft-deleted organisation")
	}
}

func TestTwoFactorRotatedTokenDisabledUserAndStopImpersonatingRevoked(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()

	// 1. TOTP enrolment returns the rotated live session token in the JSON body.
	email := unique("2fa-rot")
	userID := h.createUser(email, pw, true, false)
	c := h.signIn(email, pw, ip(130))
	en := c.do("POST", "/api/auth/two-factor/enable", map[string]any{"password": pw}, ip(131))
	if en.status != 200 {
		t.Fatalf("enable: %d %s", en.status, en.raw)
	}
	secret := authcore.TOTPSecretFromURI(en.body["totpURI"].(string))
	backups := en.body["backupCodes"].([]any)
	backup0 := backups[0].(string)
	backup1 := backups[1].(string)

	ver := c.do("POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": authcore.TOTPCodeForTests(secret, time.Now())}, ip(132))
	if ver.status != 200 {
		t.Fatalf("verify enrolment: %d %s", ver.status, ver.raw)
	}
	returnedToken, _ := ver.body["token"].(string)
	var liveToken string
	if err := h.pool.QueryRow(ctx, `select token from sessions where user_id = $1`, userID).Scan(&liveToken); err != nil {
		t.Fatal(err)
	}
	if returnedToken == "" || returnedToken != liveToken {
		t.Fatalf("expected rotated live session token %q, got %q", liveToken, returnedToken)
	}

	// 2. Disabled user holding a two_factor sign-in cookie is rejected with 403 USER_DISABLED
	// and backup codes are NOT consumed even when disableSession=true.
	c2 := h.client()
	ch := c2.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw, "callbackURL": "/engagements"}, ip(133))
	if ch.status != 200 || ch.body["twoFactorRedirect"] != true {
		t.Fatalf("challenge: %d %s", ch.status, ch.raw)
	}
	if loc := ch.header.Get("Location"); loc != "" {
		t.Fatalf("2FA challenge must not emit Location header, got %q", loc)
	}
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if r := c2.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup0, "disableSession": true}, ip(134)); r.status != 403 || r.body["code"] != "USER_DISABLED" {
		t.Fatalf("disabled 2fa backup verify: %d %s", r.status, r.raw)
	}

	// Re-enable user and verify backup0 was NOT consumed, and disableSession=true consumes the challenge cookie.
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = null where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	c3 := h.client()
	ch3 := c3.do("POST", "/api/auth/sign-in/email", map[string]any{"email": email, "password": pw}, ip(135))
	var tfCookie string
	for _, sc := range ch3.header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "better-auth.two_factor=") {
			tfCookie, _, _ = strings.Cut(sc, ";")
			break
		}
	}
	if tfCookie == "" {
		t.Fatalf("missing two_factor cookie: %v", ch3.header.Values("Set-Cookie"))
	}
	ok := c3.do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup0, "disableSession": true}, ip(136))
	if ok.status != 200 || ok.body["token"] != nil {
		t.Fatalf("backup disableSession=true: %d %s", ok.status, ok.raw)
	}
	// Replaying the same two_factor cookie with another backup code must fail.
	replay := h.client().do("POST", "/api/auth/two-factor/verify-backup-code", map[string]any{"code": backup1, "disableSession": true}, map[string]string{
		"Cookie":          tfCookie,
		"Origin":          h.base,
		"X-Forwarded-For": "198.18.0.137",
	})
	if replay.status != 401 || replay.body["code"] != "INVALID_TWO_FACTOR_COOKIE" {
		t.Fatalf("expected consumed two_factor cookie on replay, got %d %s", replay.status, replay.raw)
	}

	// 3. admin/update-user rejects malformed banExpires with 400 VALIDATION_ERROR.
	adminEmail := unique("admin-rev")
	adminID := h.createUser(adminEmail, pw, true, false)
	if _, err := h.pool.Exec(ctx, `update users set role = 'admin' where id = $1`, adminID); err != nil {
		t.Fatal(err)
	}
	targetEmail := unique("target-rev")
	targetID := h.createUser(targetEmail, pw, true, false)
	orgID := h.createOrg("Impersonation Revoke Org")
	h.addMember(orgID, adminID, "organisation_owner")
	admin := h.signIn(adminEmail, pw, ip(138))

	badBan := admin.do("POST", "/api/auth/admin/update-user", map[string]any{
		"userId": targetID,
		"data":   map[string]any{"banExpires": "not-a-timestamp"},
	}, ip(139))
	if badBan.status != 400 || badBan.body["code"] != "VALIDATION_ERROR" {
		t.Fatalf("malformed banExpires: %d %s", badBan.status, badBan.raw)
	}

	// 4. admin/stop-impersonating refuses to restore an admin session revoked by an organisation.
	imp := admin.do("POST", "/api/auth/admin/impersonate-user", map[string]any{"userId": targetID}, ip(140))
	if imp.status != 200 {
		t.Fatalf("impersonate: %d %s", imp.status, imp.raw)
	}
	if _, err := h.pool.Exec(ctx, `update organisation_members set sessions_revoked_at = now() + interval '1 second' where organisation_id = $1 and user_id = $2`, orgID, adminID); err != nil {
		t.Fatal(err)
	}
	stop := admin.do("POST", "/api/auth/admin/stop-impersonating", map[string]any{}, ip(141))
	if stop.status != 401 || stop.body["code"] != "SESSION_REVOKED" {
		t.Fatalf("expected 401 SESSION_REVOKED on revoked admin session, got %d %s", stop.status, stop.raw)
	}
}

func TestDeletedOrganisationInvitationsRejected(t *testing.T) {
	h := newHarness(t, map[string]string{"SIGN_UP_MODE": "invite"})
	ctx := context.Background()
	org := h.createOrg("Soft Deleted Invite Org")
	owner := h.createUser(unique("del-inv-owner"), pw, true, false)
	h.addMember(org, owner, "organisation_owner")

	inviteeEmail := unique("del-inv-target")
	token := h.invitation(org, inviteeEmail, "consultant", owner)
	var invID string
	if err := h.pool.QueryRow(ctx, `select id::text from organisation_invitations where organisation_id = $1 and email = $2 limit 1`, org, inviteeEmail).Scan(&invID); err != nil {
		t.Fatal(err)
	}

	// Soft-delete the organisation; pending invitations must no longer unlock invite-only sign-up or be revocable as active.
	if _, err := h.pool.Exec(ctx, `update organisations set deleted_at = now() where id = $1`, org); err != nil {
		t.Fatal(err)
	}
	res := h.client().do("POST", "/api/auth/sign-up/email", map[string]any{
		"email": inviteeEmail, "password": pw, "name": "Blocked Invitee",
	}, map[string]string{
		"Origin":                       h.base,
		"X-Forwarded-For":              "198.18.0.145",
		authcore.InvitationTokenHeader: token,
	})
	if res.status != 403 {
		t.Fatalf("expected 403 sign-up refusal for soft-deleted org invitation, got %d %s", res.status, res.raw)
	}
	port := securityPort(h)
	err := port.RevokeSecureInvitation(ctx, authz.Actor{OrganisationID: org, UserID: owner}, invID)
	if domainMessage(err) != "Active invitation was not found" {
		t.Fatalf("expected Active invitation was not found on soft-deleted org, got %v", err)
	}
}

func TestDisabledAndBannedAccountGuardsAndOwnerInvariants(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	port := securityPort(h)

	// 1. Disabled user cannot reset password with an existing reset token.
	resetEmail := unique("disabled-reset")
	resetID := h.createUser(resetEmail, pw, true, false)
	if r := h.client().do("POST", "/api/auth/request-password-reset", map[string]any{"email": resetEmail, "redirectTo": "/reset-password"}, ip(150)); r.status != 200 {
		t.Fatalf("request reset: %d %s", r.status, r.raw)
	}
	link, _ := url.Parse(h.mail.last(resetEmail))
	cb := h.client().do("GET", link.RequestURI(), nil, ip(151))
	loc, _ := url.Parse(cb.header.Get("Location"))
	resetToken := loc.Query().Get("token")
	if resetToken == "" {
		t.Fatalf("missing reset token: %d %v", cb.status, cb.header)
	}
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, resetID); err != nil {
		t.Fatal(err)
	}
	res := h.client().do("POST", "/api/auth/reset-password", map[string]any{"token": resetToken, "newPassword": "Disabled-Reset-2026-New!"}, ip(152))
	if res.status != 403 || res.body["code"] != "USER_DISABLED" {
		t.Fatalf("expected 403 USER_DISABLED on reset-password, got %d %s", res.status, res.raw)
	}

	// 2. Disabled unverified user cannot mutate email_verified via verify-email.
	verifyEmail := unique("disabled-verify")
	verifyID := h.createUser(verifyEmail, pw, false, false)
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, verifyID); err != nil {
		t.Fatal(err)
	}
	verifyTok := authcore.EmailVerificationTokenForTests("integration-secret-0123456789abcdef", verifyEmail)
	vr := h.client().do("GET", "/api/auth/verify-email?token="+verifyTok+"&callbackURL=%2Fengagements", nil, ip(153))
	if vr.status != 403 || vr.body["code"] != "USER_DISABLED" {
		t.Fatalf("expected 403 USER_DISABLED on verify-email, got %d %s", vr.status, vr.raw)
	}
	var verified bool
	if err := h.pool.QueryRow(ctx, `select email_verified from users where id = $1`, verifyID).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	if verified {
		t.Fatal("disabled user email_verified must not be mutated")
	}

	// 3. Disabled unverified user cannot wipe accounts or verify email via magic-link/verify.
	magicEmail := unique("disabled-magic")
	magicID := h.createUser(magicEmail, pw, false, false)
	if r := h.client().do("POST", "/api/auth/sign-in/magic-link", map[string]any{"email": magicEmail, "callbackURL": "/engagements"}, ip(154)); r.status != 200 {
		t.Fatalf("magic link request: %d %s", r.status, r.raw)
	}
	magicLink, _ := url.Parse(h.mail.last(magicEmail))
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, magicID); err != nil {
		t.Fatal(err)
	}
	mr := h.client().do("GET", magicLink.RequestURI(), nil, ip(155))
	if mr.status != 403 || mr.body["code"] != "USER_DISABLED" {
		t.Fatalf("expected 403 USER_DISABLED on magic-link/verify, got %d %s", mr.status, mr.raw)
	}
	var acctCount int
	if err := h.pool.QueryRow(ctx, `select count(*)::int from accounts where user_id = $1`, magicID).Scan(&acctCount); err != nil {
		t.Fatal(err)
	}
	if acctCount != 1 {
		t.Fatalf("disabled user accounts must not be wiped on magic-link/verify, count=%d", acctCount)
	}

	// 4. AccountSecurity: impersonated session revocation refused, disabled inviter rejected, last active owner protected.
	org := h.createOrg("Account Security Hardening Org")
	ownerA := h.createUser(unique("owner-a"), pw, true, false)
	ownerB := h.createUser(unique("owner-b"), pw, true, false)
	platformAdmin := h.createUser(unique("plat-adm"), pw, true, false)
	inviteeEmail := unique("inv-disabled")
	inviteeID := h.createUser(inviteeEmail, pw, true, false)
	h.addMember(org, ownerA, "organisation_owner")
	h.addMember(org, ownerB, "organisation_owner")
	h.addMember(org, platformAdmin, "platform_administrator")

	// Impersonated session cannot be revoked via RevokeOwnSession.
	var impSessionID string
	if err := h.pool.QueryRow(ctx, `insert into sessions (user_id, token, expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', $3) returning id::text`, ownerA, "imp-tok-"+uuid.NewString(), platformAdmin).Scan(&impSessionID); err != nil {
		t.Fatal(err)
	}
	if msg := domainMessage(port.RevokeOwnSession(ctx, authz.Actor{OrganisationID: org, UserID: ownerA}, impSessionID)); msg != "Session was not found" {
		t.Fatalf("expected Session was not found for impersonated session, got %q", msg)
	}

	// Invitation from a now-disabled inviter is refused.
	invToken := h.invitation(org, inviteeEmail, "consultant", ownerB)
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, ownerB); err != nil {
		t.Fatal(err)
	}
	if _, err := port.AcceptSecureInvitation(ctx, inviteeID, inviteeEmail, invToken); !strings.Contains(domainMessage(err), "invalid") {
		t.Fatalf("expected disabled inviter invitation to fail, got %v", err)
	}

	// Demoting ownerA (the sole active owner) must fail even though disabled ownerB still has an organisation_owner row.
	if _, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: org, UserID: platformAdmin}, ownerA, "consultant"); domainMessage(err) != "Cannot demote the last organisation owner" {
		t.Fatalf("expected last-owner refusal while other owner is disabled, got %v", err)
	}
	// Demoting the disabled ownerB while active ownerA remains must succeed.
	if role, err := port.UpdateOrganisationMemberRole(ctx, authz.Actor{OrganisationID: org, UserID: ownerA}, ownerB, "consultant"); err != nil || role != "consultant" {
		t.Fatalf("expected demoting disabled second owner to succeed, got role=%q err=%v", role, err)
	}

	// Disabled or actively banned invitees cannot accept an invitation, while an expired-ban
	// invitee can accept via HTTP and receives the active-organisation cookie.
	disabledInviteeEmail := unique("disabled-invitee")
	disabledInviteeID := h.createUser(disabledInviteeEmail, pw, true, false)
	disabledInvToken := h.invitation(org, disabledInviteeEmail, "consultant", ownerA)
	if _, err := h.pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, disabledInviteeID); err != nil {
		t.Fatal(err)
	}
	if _, err := port.AcceptSecureInvitation(ctx, disabledInviteeID, disabledInviteeEmail, disabledInvToken); !strings.Contains(domainMessage(err), "invalid") {
		t.Fatalf("expected disabled invitee acceptance to fail, got %v", err)
	}

	bannedInviteeEmail := unique("banned-invitee")
	bannedInviteeID := h.createUser(bannedInviteeEmail, pw, true, false)
	bannedInvToken := h.invitation(org, bannedInviteeEmail, "consultant", ownerA)
	if _, err := h.pool.Exec(ctx, `update users set banned = true, ban_expires = now() + interval '1 day' where id = $1`, bannedInviteeID); err != nil {
		t.Fatal(err)
	}
	if _, err := port.AcceptSecureInvitation(ctx, bannedInviteeID, bannedInviteeEmail, bannedInvToken); !strings.Contains(domainMessage(err), "invalid") {
		t.Fatalf("expected actively banned invitee acceptance to fail, got %v", err)
	}

	// Expire the ban and accept via the SPA endpoint; response must set active org cookie.
	if _, err := h.pool.Exec(ctx, `update users set ban_expires = now() - interval '1 hour' where id = $1`, bannedInviteeID); err != nil {
		t.Fatal(err)
	}
	invClient := h.signIn(bannedInviteeEmail, pw, ip(141))
	acc := invClient.do("POST", "/api/app/authcore/invite/"+bannedInvToken+"/accept", map[string]any{}, ip(142))
	if acc.status != 200 || acc.body["ok"] != true {
		t.Fatalf("accept invitation => %d %s", acc.status, acc.raw)
	}
	foundOrgCookie := false
	for _, sc := range acc.header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, authz.ActiveOrganisationCookie+"="+org+";") {
			foundOrgCookie = true
			break
		}
	}
	if !foundOrgCookie {
		t.Fatalf("expected %s=%s Set-Cookie on accept invitation, got %v", authz.ActiveOrganisationCookie, org, acc.header.Values("Set-Cookie"))
	}
}

// An odd User-Agent neither keeps anybody from signing in nor from the log.
func TestSignInWithOddUserAgent(t *testing.T) {
	h := newHarness(t, nil)
	mail := unique("oddagent")
	id := h.createUser(mail, pw, true, false)
	r := h.client().do("POST", "/api/auth/sign-in/email", map[string]any{"email": mail, "password": pw}, map[string]string{"User-Agent": "Browser/\xff", "X-Forwarded-For": "198.51.100.77"})
	if r.status != 200 || h.sessionCount(id) != 1 {
		t.Fatal(r.status, r.raw)
	}
}
