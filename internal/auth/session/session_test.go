package session

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/db"
)

type fixtures struct {
	Secret    string `json:"secret"`
	Passwords []struct {
		Password string `json:"password"`
		Hash     string `json:"hash"`
		Verifies bool   `json:"verifies"`
	} `json:"passwords"`
	Cookies []struct {
		BaseURL          string `json:"baseURL"`
		CookieName       string `json:"cookieName"`
		DontRememberName string `json:"dontRememberName"`
		SessionDataName  string `json:"sessionDataName"`
		Token            string `json:"token"`
		SetCookie        string `json:"setCookie"`
		CookieValue      string `json:"cookieValue"`
		DecodedValue     string `json:"decodedValue"`
		GetSessionCookie string `json:"getSessionCookie"`
	} `json:"cookies"`
}

// testdata/better-auth-fixtures.json is produced by the real better-auth JS:
// node tools/fixtures/better-auth-fixtures.mjs
func load(t *testing.T) fixtures {
	t.Helper()
	raw, err := os.ReadFile("testdata/better-auth-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixtures
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestVerifyPasswordAgainstBetterAuthHashes(t *testing.T) {
	f := load(t)
	for _, p := range f.Passwords {
		ok, err := VerifyPassword(p.Hash, p.Password)
		if err != nil || !ok {
			t.Fatalf("better-auth hash for %q did not verify: %v", p.Password, err)
		}
		if ok, _ := VerifyPassword(p.Hash, p.Password+"x"); ok {
			t.Fatal("wrong password verified")
		}
	}
	if _, err := VerifyPassword("nocolon", "x"); err != ErrInvalidHash {
		t.Fatal("expected ErrInvalidHash")
	}
}

func TestHashPasswordFormatRoundTrip(t *testing.T) {
	hash, err := HashPassword("Pässwörd-ｆｕｌｌ-width-14+")
	if err != nil {
		t.Fatal(err)
	}
	salt, key, _ := strings.Cut(hash, ":")
	if len(salt) != 32 || len(key) != 128 {
		t.Fatalf("format %q", hash)
	}
	// NFKC: full-width letters normalise to ASCII, as in node's scrypt path.
	ok, _ := VerifyPassword(hash, "Pässwörd-full-width-14+")
	if !ok {
		t.Fatal("NFKC-normalised password must verify")
	}
}

func TestSignedCookieMatchesBetterCall(t *testing.T) {
	f := load(t)
	for _, c := range f.Cookies {
		secure := strings.HasPrefix(c.BaseURL, "https://")
		names := Names(secure)
		if names.SessionToken != c.CookieName || names.DontRemember != c.DontRememberName || names.SessionData != c.SessionDataName {
			t.Fatalf("cookie names %+v vs %s", names, c.CookieName)
		}
		if got := SignCookieValue(c.Token, f.Secret); got != c.CookieValue {
			t.Fatalf("signed value\n got %s\nwant %s", got, c.CookieValue)
		}
		maxAge := 28800
		got := Serialize(names.SessionToken, SignCookieValue(c.Token, f.Secret), SessionCookieOptions(names, false, &maxAge))
		if got != c.SetCookie {
			t.Fatalf("set-cookie\n got %s\nwant %s", got, c.SetCookie)
		}
		if decoded := ParseCookieHeader(c.CookieName + "=" + c.CookieValue)[c.CookieName]; decoded != c.DecodedValue {
			t.Fatalf("decode %s", decoded)
		}
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Cookie", "other=1; "+c.CookieName+"="+c.CookieValue)
		token, ok := ReadSignedToken(req, names, f.Secret)
		if !ok || token != c.Token {
			t.Fatalf("read token %q %v", token, ok)
		}
		if _, ok := ReadSignedToken(req, names, f.Secret+"x"); ok {
			t.Fatal("wrong secret accepted")
		}
		if !HasSessionCookie(req) {
			t.Fatal("HasSessionCookie must match getSessionCookie")
		}
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", "better-auth.session_token=forged.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if _, ok := ReadSignedToken(req, Names(false), f.Secret); ok {
		t.Fatal("forged signature accepted")
	}
}

func TestGenerateID(t *testing.T) {
	id := GenerateID(32)
	if len(id) != 32 || strings.Trim(id, alphaNumeric) != "" {
		t.Fatalf("bad id %q", id)
	}
}

func TestParseCookieHeaderAndUserInactive(t *testing.T) {
	parsed := ParseCookieHeader(`a="quoted"; b="unclosed; a=second; c=foo%20bar`)
	if parsed["a"] != "quoted" {
		t.Fatalf("first quoted value = %q, want quoted", parsed["a"])
	}
	if parsed["b"] != `"unclosed` {
		t.Fatalf("unclosed quote = %q, want %q", parsed["b"], `"unclosed`)
	}
	if parsed["c"] != "foo bar" {
		t.Fatalf("decoded = %q, want foo bar", parsed["c"])
	}

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(time.Minute)
	if UserInactive(User{}, now) {
		t.Fatal("active user marked inactive")
	}
	if !UserInactive(User{DisabledAt: &past}, now) {
		t.Fatal("disabled user must be inactive")
	}
	if !UserInactive(User{Banned: true}, now) {
		t.Fatal("permanently banned user must be inactive")
	}
	if !UserInactive(User{Banned: true, BanExpires: &future}, now) {
		t.Fatal("future-banned user must be inactive")
	}
	if UserInactive(User{Banned: true, BanExpires: &past}, now) {
		t.Fatal("expired ban should allow user")
	}
}

// cookieMaxAge reads the Max-Age of a Set-Cookie header.
func cookieMaxAge(t *testing.T, setCookie string) int {
	t.Helper()
	_, rest, _ := strings.Cut(setCookie, "; Max-Age=")
	value, _, _ := strings.Cut(rest, ";")
	age, err := strconv.Atoi(value)
	if err != nil {
		t.Fatalf("no Max-Age in %q", setCookie)
	}
	return age
}

// Integration: a cookie minted by the real better-auth JS resolves to the
// session row through Store.Get. Needs TEST_DATABASE_URL (migrated, _e2e).
func TestStoreGetWithBetterAuthCookie(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	f := load(t)
	c := f.Cookies[1] // a generateId(32) token, plain cookie name
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	email := "session-fixture-" + GenerateID(8) + "@example.invalid"
	var userID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Fixture', $1, true) returning id`, email).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID) })
	_, _ = pool.Exec(ctx, `delete from sessions where token = $1`, c.Token)
	// Fresh session: expires in 8h, so no sliding refresh.
	if _, err := pool.Exec(ctx, `insert into sessions (user_id, token, expires_at) values ($1, $2, now() + interval '8 hours')`, userID, c.Token); err != nil {
		t.Fatal(err)
	}
	// A clock with nanoseconds, as on Linux. PostgreSQL stores microseconds.
	clock := func() time.Time { return time.Now().Truncate(time.Microsecond).Add(300 * time.Nanosecond) }
	store := &Store{DB: db.New(pool), Secret: f.Secret, Names: Names(false), Now: clock}
	req := httptest.NewRequest("GET", "/api/auth/get-session", nil)
	req.Header.Set("Cookie", c.CookieName+"="+c.CookieValue)
	rec := httptest.NewRecorder()
	got, err := store.Get(ctx, rec, req, Options{})
	if err != nil || got == nil {
		t.Fatalf("session not found: %v", err)
	}
	if got.User.Email != email || got.Session.Token != c.Token {
		t.Fatalf("wrong session %+v", got.User)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("fresh session must not be refreshed")
	}

	// Old enough to need a sliding refresh: expiresAt - 8h + 1h <= now.
	if _, err := pool.Exec(ctx, `update sessions set expires_at = now() + interval '6 hours' where token = $1`, c.Token); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, req, Options{})
	if err != nil || got == nil {
		t.Fatal("refresh lookup failed")
	}
	if time.Until(got.Session.ExpiresAt) < 7*time.Hour+50*time.Minute {
		t.Fatal("session was not refreshed")
	}
	// The stored end is rounded down, so the cookie may end a little earlier than
	// the eight hours, but never later.
	sc := rec.Header().Get("Set-Cookie")
	if age := cookieMaxAge(t, sc); !strings.HasPrefix(sc, c.CookieName+"="+c.CookieValue+"; Max-Age=") || age > 28800 || age < 28795 {
		t.Fatalf("refresh cookie %q", sc)
	}

	// Sliding refresh near absolute_expires_at must cap both expires_at and cookie Max-Age.
	if _, err := pool.Exec(ctx, `update sessions set expires_at = now() + interval '30 minutes', absolute_expires_at = now() + interval '45 minutes' where token = $1`, c.Token); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, req, Options{})
	if err != nil || got == nil {
		t.Fatalf("capped refresh lookup failed: %v", err)
	}
	if got.Session.ExpiresAt.After(got.Session.AbsoluteExpiresAt) {
		t.Fatalf("expires_at %v exceeded absolute_expires_at %v", got.Session.ExpiresAt, got.Session.AbsoluteExpiresAt)
	}
	if time.Until(got.Session.ExpiresAt) > 46*time.Minute {
		t.Fatalf("capped expires_at was not bounded by absolute_expires_at: %v", got.Session.ExpiresAt)
	}
	sc = rec.Header().Get("Set-Cookie")
	if maxAge := cookieMaxAge(t, sc); maxAge < 2500 || maxAge > 2700 {
		t.Fatalf("expected capped Max-Age near 2700s, got %d (%q)", maxAge, sc)
	}

	// Impersonation sessions must never slide/extend even when dont_remember is absent,
	// and must stop working immediately if the impersonator becomes banned or disabled.
	var adminID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified, role) values ('Imp Admin', $1, true, 'user') returning id`,
		"imp-admin-"+GenerateID(8)+"@example.invalid").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from users where id = $1`, adminID) })
	impTok := GenerateID(32)
	impExp := time.Now().Add(45 * time.Minute).Truncate(time.Second)
	if _, err := pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, $3, $3, $4)`, userID, impTok, impExp, adminID); err != nil {
		t.Fatal(err)
	}
	impCookie := SignCookieValue(impTok, f.Secret)
	impReq := httptest.NewRequest("GET", "/api/auth/get-session", nil)
	impReq.Header.Set("Cookie", store.Names.SessionToken+"="+impCookie)
	impRec := httptest.NewRecorder()
	got, err = store.Get(ctx, impRec, impReq, Options{})
	if err != nil || got == nil {
		t.Fatalf("impersonation session not found: %v", err)
	}
	if impRec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("impersonation session must not refresh cookie: %q", impRec.Header().Get("Set-Cookie"))
	}
	if got.Session.ExpiresAt.After(impExp.Add(time.Second)) {
		t.Fatalf("impersonation session extended from %v to %v", impExp, got.Session.ExpiresAt)
	}
	if _, err := pool.Exec(ctx, `update users set banned = true where id = $1`, adminID); err != nil {
		t.Fatal(err)
	}
	impRec = httptest.NewRecorder()
	got, err = store.Get(ctx, impRec, impReq, Options{})
	if err != nil || got != nil {
		t.Fatalf("impersonation session remained valid after impersonator was banned: got=%+v err=%v", got, err)
	}

	// Banned user => no session.
	_, _ = pool.Exec(ctx, `update users set banned = true where id = $1`, userID)
	if got, _ := store.Get(ctx, nil, req, Options{}); got != nil {
		t.Fatal("banned user must have no session")
	}
	_, _ = pool.Exec(ctx, `update users set banned = false where id = $1`, userID)

	// Past absolute expiry => deleted.
	_, _ = pool.Exec(ctx, `update sessions set absolute_expires_at = now() - interval '1 minute' where token = $1`, c.Token)
	if got, _ := store.Get(ctx, nil, req, Options{}); got != nil {
		t.Fatal("absolute expiry must end the session")
	}
	var n int
	_ = pool.QueryRow(ctx, `select count(*) from sessions where token = $1`, c.Token).Scan(&n)
	if n != 0 {
		t.Fatal("expired session row must be deleted")
	}
	_ = http.StatusOK
}

func TestGenerateIDNonPositiveSize(t *testing.T) {
	if got := GenerateID(0); got != "" {
		t.Fatalf("GenerateID(0) = %q, want empty", got)
	}
	if got := GenerateID(-5); got != "" {
		t.Fatalf("GenerateID(-5) = %q, want empty", got)
	}
	if got := GenerateRandomString(0); got != "" {
		t.Fatalf("GenerateRandomString(0) = %q, want empty", got)
	}
}

func TestMultiHeaderCookieParsing(t *testing.T) {
	const secret = "test-secret-for-multi-header-cookies"
	names := Names(false)
	signed := SignCookieValue("tok-multi-header", secret)

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Add("Cookie", "   ")
	req.Header.Add("Cookie", "other=1")
	req.Header.Add("Cookie", names.SessionToken+"="+signed)

	if got := CookieHeader(req); got != "other=1; "+names.SessionToken+"="+signed {
		t.Fatalf("CookieHeader = %q", got)
	}
	if !HasSessionCookie(req) {
		t.Fatal("HasSessionCookie must detect session cookie on later Cookie header")
	}
	token, ok := ReadSignedToken(req, names, secret)
	if !ok || token != "tok-multi-header" {
		t.Fatalf("ReadSignedToken = (%q, %v), want (tok-multi-header, true)", token, ok)
	}
	if got := CookieHeader(nil); got != "" {
		t.Fatalf("CookieHeader(nil) = %q, want empty", got)
	}
}

func TestSlideThresholdAndDualSecretCookies(t *testing.T) {
	cases := []struct {
		idle time.Duration
		want time.Duration
	}{
		{0, time.Hour},                       // default 8h -> 1h
		{8 * time.Hour, time.Hour},           // 8h/5=96m capped at 1h
		{15 * time.Minute, 3 * time.Minute},  // 15m/5=3m
		{60 * time.Second, 30 * time.Second}, // 60s/5=12s floored at 30s
	}
	for _, tc := range cases {
		st := &Store{IdleTimeout: tc.idle}
		if got := st.SlideThreshold(); got != tc.want {
			t.Fatalf("SlideThreshold(%v) = %v, want %v", tc.idle, got, tc.want)
		}
	}

	secretA := "test-cookie-key-alpha-" + strings.Repeat("a", 20)
	secretB := "test-cookie-key-bravo-" + strings.Repeat("b", 20)
	names := Names(false)
	signedA := SignCookieValue("tok-rotate", secretA)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", names.SessionToken+"="+signedA)

	tok, idx, ok := ReadSignedTokenAny(req, names, []string{secretB, secretA})
	if !ok || tok != "tok-rotate" || idx != 1 {
		t.Fatalf("ReadSignedTokenAny = (%q, %d, %v), want (tok-rotate, 1, true)", tok, idx, ok)
	}
	if _, _, ok := ReadSignedTokenAny(req, names, []string{secretB}); ok {
		t.Fatal("cookie signed with A must fail once A is removed")
	}
}

func TestStoreIdleLimitsBackgroundPollDontRememberAndSecretResign(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	email := "session-idle-" + GenerateID(8) + "@example.invalid"
	var userID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Idle User', $1, true) returning id`, email).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID) })

	now := time.Now().UTC().Truncate(time.Second)
	secretA := "test-session-key-alpha-" + strings.Repeat("a", 20)
	secretB := "test-session-key-bravo-" + strings.Repeat("b", 20)
	store := &Store{
		DB:              db.New(pool),
		Secret:          secretA,
		Names:           Names(false),
		IdleTimeout:     15 * time.Minute,
		AbsoluteTimeout: 12 * time.Hour,
		PolicySource:    SourceNewDefault,
		Now:             func() time.Time { return now },
	}

	// 1. dontRemember session must STILL be capped at 15m idle (not 24h) and 12h absolute.
	sess, err := store.Create(ctx, userID, "127.0.0.1", "TestUA", true)
	if err != nil {
		t.Fatal(err)
	}
	if diff := sess.ExpiresAt.Sub(now); diff != 15*time.Minute {
		t.Fatalf("dontRemember expires_at delta = %v, want 15m", diff)
	}
	if diff := sess.AbsoluteExpiresAt.Sub(now); diff != 12*time.Hour {
		t.Fatalf("absolute_expires_at delta = %v, want 12h", diff)
	}

	makeReq := func(tok, sigSecret string, dontRemember, background bool) *http.Request {
		r := httptest.NewRequest("GET", "/api/app/session", nil)
		c := store.Names.SessionToken + "=" + SignCookieValue(tok, sigSecret)
		if dontRemember {
			c += "; " + store.Names.DontRemember + "=" + SignCookieValue("true", sigSecret)
		}
		r.Header.Set("Cookie", c)
		if background {
			r.Header.Set(BackgroundHeader, "1")
		}
		return r
	}

	// 2. After 4 minutes (> 3m scaled updateAge): background poll MUST NOT extend expires_at.
	now = now.Add(4 * time.Minute)
	rec := httptest.NewRecorder()
	got, err := store.Get(ctx, rec, makeReq(sess.Token, secretA, true, true), Options{})
	if err != nil || got == nil {
		t.Fatalf("background poll get failed: %v", err)
	}
	if !got.Session.ExpiresAt.Equal(sess.ExpiresAt) {
		t.Fatalf("background poll extended expires_at from %v to %v", sess.ExpiresAt, got.Session.ExpiresAt)
	}

	// 3. Human request at +4 minutes DOES slide dontRemember session to now+15m, and omits Max-Age.
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, makeReq(sess.Token, secretA, true, false), Options{})
	if err != nil || got == nil {
		t.Fatalf("human get failed: %v", err)
	}
	if !got.Session.ExpiresAt.Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("dontRemember session did not slide: got %v want %v", got.Session.ExpiresAt, now.Add(15*time.Minute))
	}
	if sc := rec.Header().Get("Set-Cookie"); sc == "" || strings.Contains(sc, "Max-Age=") {
		t.Fatalf("dontRemember refresh cookie must omit Max-Age, got %q", sc)
	}

	// 4. Rotate secret to [B, A]: cookie signed with A is accepted and re-signed with B.
	store.Secret = secretB
	store.PreviousSecret = secretA
	now = now.Add(1 * time.Minute) // < 3m slide threshold, so refresh does not trigger; re-sign still must!
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, makeReq(sess.Token, secretA, true, false), Options{})
	if err != nil || got == nil {
		t.Fatalf("dual-secret get failed: %v", err)
	}
	setCookies := rec.Header().Values("Set-Cookie")
	wantSessionCookie := store.Names.SessionToken + "=" + SignCookieValue(sess.Token, secretB)
	foundResigned := false
	for _, sc := range setCookies {
		if strings.HasPrefix(sc, wantSessionCookie) && !strings.Contains(sc, "Max-Age=") {
			foundResigned = true
		}
	}
	if !foundResigned {
		t.Fatalf("expected cookie re-signed with secret B without Max-Age, got %v", setCookies)
	}

	// 5. After 16 minutes idle without human activity: session expires and is deleted.
	now = now.Add(16 * time.Minute)
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, makeReq(sess.Token, secretB, true, false), Options{})
	if err != nil || got != nil {
		t.Fatalf("expected nil after 16m idle, got %+v err=%v", got, err)
	}
	var count int
	_ = pool.QueryRow(ctx, `select count(*) from sessions where token = $1`, sess.Token).Scan(&count)
	if count != 0 {
		t.Fatal("expired idle session row must be deleted")
	}

	// 6. Impersonation session under IdleTimeout > 1h (e.g. 8h) and AbsoluteTimeout = 12h
	// MUST NEVER slide/extend (even without dont_remember cookie), and when re-signed
	// during secret rotation must omit Max-Age.
	var impAdminID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified, role) values ('Imp Rot Admin', $1, true, 'admin') returning id`,
		"imp-rot-"+GenerateID(8)+"@example.invalid").Scan(&impAdminID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from users where id = $1`, impAdminID) })
	store.IdleTimeout = 8 * time.Hour
	store.AbsoluteTimeout = 12 * time.Hour
	impTok := GenerateID(32)
	impExp := now.Add(40 * time.Minute)
	if _, err := pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by, auth_method)
values ($1, $2, $3, $3, $4, 'impersonation')`, userID, impTok, impExp, impAdminID); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	got, err = store.Get(ctx, rec, makeReq(impTok, secretA, false, false), Options{})
	if err != nil || got == nil {
		t.Fatalf("impersonation get under dual secrets failed: %v", err)
	}
	if !got.Session.ExpiresAt.Equal(impExp) {
		t.Fatalf("impersonation session extended under 8h idle limit: before=%v after=%v", impExp, got.Session.ExpiresAt)
	}
	resignedImp := false
	for _, sc := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(sc, store.Names.SessionToken+"="+SignCookieValue(impTok, secretB)) {
			if strings.Contains(sc, "Max-Age=") {
				t.Fatalf("re-signed impersonation cookie must omit Max-Age: %q", sc)
			}
			resignedImp = true
		}
	}
	if !resignedImp {
		t.Fatalf("expected impersonation cookie re-signed under secret B without Max-Age, got %v", rec.Header().Values("Set-Cookie"))
	}
}

func TestSessionProvenanceForcesImpersonation(t *testing.T) {
	adminID := "11111111-1111-4111-8111-111111111111"
	saml := "saml"
	passkey := "passkey"
	provID := "saml:22222222-2222-4222-8222-222222222222"
	issuer := "https://idp.example/saml"
	clientID := "oidc-client"

	for _, staleMethod := range []*string{&saml, &passkey, nil} {
		s := Session{
			ImpersonatedBy: &adminID,
			AuthMethod:     staleMethod,
			AuthProviderID: &provID,
			AuthIssuer:     &issuer,
			AuthClientID:   &clientID,
		}
		got := s.Provenance()
		if got != (AuthProvenance{Method: "impersonation"}) {
			t.Fatalf("impersonated Session.Provenance() = %+v, want {Method: impersonation} with empty IdP fields", got)
		}
	}

	// Non-impersonated session preserves its provenance fields.
	blank := "   "
	regular := Session{
		ImpersonatedBy: &blank,
		AuthMethod:     &saml,
		AuthProviderID: &provID,
		AuthIssuer:     &issuer,
		AuthClientID:   &clientID,
	}
	got := regular.Provenance()
	if got.Method != saml || got.ProviderID != provID || got.Issuer != issuer || got.ClientID != clientID {
		t.Fatalf("regular Session.Provenance() = %+v", got)
	}
}

func TestStoreClampOnReadAndMultiReplicaTTLRefresh(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	var prevIdle, prevAbs int
	var prevSource string
	if err := pool.QueryRow(ctx, `select session_idle_seconds, session_absolute_seconds, session_limits_source from installation_settings where id = true`).Scan(&prevIdle, &prevAbs, &prevSource); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `update installation_settings set session_idle_seconds = $1, session_absolute_seconds = $2, session_limits_source = $3 where id = true`, prevIdle, prevAbs, prevSource)
	})
	if _, err := pool.Exec(ctx, `update installation_settings set session_idle_seconds = 28800, session_absolute_seconds = 43200, session_limits_source = 'legacy_preserved' where id = true`); err != nil {
		t.Fatal(err)
	}

	var userID, adminID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Clamp User', $1, true) returning id`,
		"clamp-user-"+GenerateID(8)+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified, role) values ('Clamp Admin', $1, true, 'admin') returning id`,
		"clamp-admin-"+GenerateID(8)+"@example.invalid").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `update users set role = 'user', disabled_at = now() where id = $1`, adminID)
		_, _ = pool.Exec(context.Background(), `delete from sessions where user_id in ($1, $2) or impersonated_by = $2::text`, userID, adminID)
		_, _ = pool.Exec(context.Background(), `delete from users where id in ($1, $2)`, userID, adminID)
	})

	now := time.Now().UTC().Truncate(time.Second)
	secret := "test-clamp-secret-" + strings.Repeat("x", 24)
	database := db.New(pool)

	// Replica B starts on legacy 8h/12h with a 30s TTL refresh.
	replicaB := &Store{
		DB:               database,
		Secret:           secret,
		Names:            Names(false),
		Now:              func() time.Time { return now },
		LimitsRefreshTTL: 30 * time.Second,
	}
	replicaB.SetLimits(8*time.Hour, 12*time.Hour, SourceLegacy, false)

	// Also build an env-overridden store to prove !EnvOverride is respected.
	envStore := &Store{
		DB:               database,
		Secret:           secret,
		Names:            Names(false),
		Now:              func() time.Time { return now },
		LimitsRefreshTTL: 30 * time.Second,
	}
	envStore.SetLimits(2*time.Hour, 12*time.Hour, SourceConfigured, true)

	// Seed a regular session expiring in 7h (well before legacy 8h SlideThreshold)
	// and an impersonated session expiring in 45m.
	regTok := GenerateID(32)
	regOrigExp := now.Add(7 * time.Hour)
	regAbsExp := now.Add(12 * time.Hour)
	if _, err := pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, created_at, updated_at)
values ($1, $2, $3, $4, $5, $5)`, userID, regTok, regOrigExp, regAbsExp, now); err != nil {
		t.Fatal(err)
	}
	impTok := GenerateID(32)
	impOrigExp := now.Add(45 * time.Minute)
	if _, err := pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by, auth_method, created_at, updated_at)
values ($1, $2, $3, $3, $4, 'impersonation', $5, $5)`, userID, impTok, impOrigExp, adminID, now); err != nil {
		t.Fatal(err)
	}

	makeReq := func(tok string, background bool) *http.Request {
		r := httptest.NewRequest("GET", "/api/app/session", nil)
		r.Header.Set("Cookie", replicaB.Names.SessionToken+"="+SignCookieValue(tok, secret))
		if background {
			r.Header.Set(BackgroundHeader, "1")
		}
		return r
	}

	// Simulate Replica A adopting 15m/12h in installation_settings.
	if _, err := pool.Exec(ctx, `update installation_settings set session_idle_seconds = 900, session_absolute_seconds = 43200, session_limits_source = 'configured', updated_at = now() where id = true`); err != nil {
		t.Fatal(err)
	}

	// Before TTL (10s): Replica B still sees cached 8h/legacy_preserved.
	now = now.Add(10 * time.Second)
	if lim := replicaB.Limits(); lim.IdleSeconds != 28800 || lim.Source != SourceLegacy {
		t.Fatalf("replicaB refreshed before TTL: %+v", lim)
	}

	// After TTL (35s total): Replica B converges onto adopted 900s/configured,
	// while envStore keeps its env override (7200s).
	now = now.Add(25 * time.Second)
	if lim := replicaB.Limits(); lim.IdleSeconds != 900 || lim.AbsoluteSeconds != 43200 || lim.Source != SourceConfigured {
		t.Fatalf("replicaB did not converge after TTL: %+v", lim)
	}
	if lim := envStore.Limits(); lim.IdleSeconds != 7200 {
		t.Fatalf("envStore ignored EnvOverride on TTL: %+v", lim)
	}

	// Taking over the new limits shortens the sessions that exist, in the
	// database and without anybody using them.
	var taken time.Time
	var takenLimit *int
	if err := pool.QueryRow(ctx, `select expires_at, idle_limit_seconds from sessions where token = $1`, regTok).Scan(&taken, &takenLimit); err != nil {
		t.Fatal(err)
	}
	if !taken.UTC().Equal(now.Add(15*time.Minute)) || takenLimit == nil || *takenLimit != 900 {
		t.Fatalf("existing session after taking over 15m = (%v, %v), want (%v, 900)", taken.UTC(), takenLimit, now.Add(15*time.Minute))
	}
	// A server that still holds the long limits may create one afterwards.
	if _, err := pool.Exec(ctx, `update sessions set expires_at = $2, idle_limit_seconds = 28800, updated_at = $3 where token = $1`, regTok, regOrigExp, now); err != nil {
		t.Fatal(err)
	}

	// Reading the 7h regular session on Replica B (even via background poll!)
	// must IMMEDIATELY clamp expires_at down to now+15m in DB and update cookie Max-Age=900.
	rec := httptest.NewRecorder()
	got, err := replicaB.Get(ctx, rec, makeReq(regTok, true), Options{})
	if err != nil || got == nil {
		t.Fatalf("replicaB.Get clamp failed: %v", err)
	}
	wantClamped := now.Add(15 * time.Minute)
	if !got.Session.ExpiresAt.Equal(wantClamped) {
		t.Fatalf("clamped session ExpiresAt = %v, want %v", got.Session.ExpiresAt, wantClamped)
	}
	var dbExp time.Time
	if err := pool.QueryRow(ctx, `select expires_at from sessions where token = $1`, regTok).Scan(&dbExp); err != nil {
		t.Fatal(err)
	}
	if !dbExp.UTC().Equal(wantClamped) {
		t.Fatalf("DB expires_at not clamped: got %v want %v", dbExp.UTC(), wantClamped)
	}
	if sc := rec.Header().Get("Set-Cookie"); !strings.Contains(sc, "Max-Age=900") {
		t.Fatalf("clamped cookie must update Max-Age=900, got %q", sc)
	}

	// Clamping must also respect a tighter absolute_expires_at (e.g. abs = now+10m < idle 15m).
	tightAbs := now.Add(10 * time.Minute)
	if _, err := pool.Exec(ctx, `update sessions set expires_at = $2, absolute_expires_at = $3 where token = $1`,
		regTok, now.Add(30*time.Minute), tightAbs); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	got, err = replicaB.Get(ctx, rec, makeReq(regTok, false), Options{})
	if err != nil || got == nil {
		t.Fatalf("tight-abs clamp failed: %v", err)
	}
	if !got.Session.ExpiresAt.Equal(tightAbs) {
		t.Fatalf("tight-abs clamped ExpiresAt = %v, want %v", got.Session.ExpiresAt, tightAbs)
	}
	if sc := rec.Header().Get("Set-Cookie"); !strings.Contains(sc, "Max-Age=600") {
		t.Fatalf("tight-abs clamped cookie must update Max-Age=600, got %q", sc)
	}

	// Impersonated session (45m remaining > 15m idle) must keep its fixed 1h bound untouched.
	rec = httptest.NewRecorder()
	got, err = replicaB.Get(ctx, rec, makeReq(impTok, false), Options{})
	if err != nil || got == nil {
		t.Fatalf("impersonated get under 15m idle failed: %v", err)
	}
	if !got.Session.ExpiresAt.Equal(impOrigExp) {
		t.Fatalf("impersonated session altered under 15m idle: got %v want %v", got.Session.ExpiresAt, impOrigExp)
	}
}

// Every kind of session at once, as the start-up step sees them.
func TestShortenExistingSessions(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var userID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Shorten', $1, true) returning id`, "shorten-"+GenerateID(8)+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID) })
	now := time.Now().UTC().Truncate(time.Second)
	seed := func(created, used, expires, absolute time.Duration, limit any, impersonator any) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `insert into sessions (user_id, token, created_at, updated_at, expires_at, absolute_expires_at, idle_limit_seconds, impersonated_by)
values ($1, $2, $3, $4, $5, $6, $7, $8) returning id::text`, userID, GenerateID(32), now.Add(created), now.Add(used), now.Add(expires), now.Add(absolute), limit, impersonator).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	read := func(id string) (expires, absolute time.Duration, limit *int) {
		t.Helper()
		var e, a time.Time
		if err := pool.QueryRow(ctx, `select expires_at, absolute_expires_at, idle_limit_seconds from sessions where id = $1`, id).Scan(&e, &a, &limit); err != nil {
			t.Fatal(err)
		}
		return e.Sub(now), a.Sub(now), limit
	}
	const h, m = time.Hour, time.Minute
	store := func(idle, abs time.Duration, source string) *Store {
		s := &Store{DB: db.New(pool), Now: func() time.Time { return now }}
		s.SetLimits(idle, abs, source, source == SourceConfigured)
		return s
	}
	apply := func(s *Store) {
		t.Helper()
		if _, err := s.ShortenExistingSessions(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// An installation that keeps its limits changes nothing, not even a
	// session with "Remember me" switched off.
	notRemembered := seed(-h, -h, 11*h, 11*h, nil, nil)
	remembered := seed(-h, -30*m, 7*h+30*m, 11*h, nil, nil)
	apply(store(8*h, 12*h, SourceLegacy))
	if e, a, l := read(notRemembered); e != 11*h || a != 11*h || l != nil {
		t.Fatalf("earlier limits changed a session: %v %v %v", e, a, l)
	}
	if e, a, l := read(remembered); e != 7*h+30*m || a != 11*h || l != nil {
		t.Fatalf("earlier limits changed a session: %v %v %v", e, a, l)
	}

	// 15 minutes and 4 hours.
	inactive := seed(-6*h, -5*h, 3*h, 6*h, nil, nil)
	impersonated := seed(-10*m, -10*m, 50*m, 50*m, nil, userID)
	already := seed(-h, -2*m, 13*m, 3*h, 900, nil)
	apply(store(15*m, 4*h, SourceConfigured))
	if e, _, _ := read(inactive); e > 0 {
		t.Fatalf("inactive for 5 hours, still valid for %v", e)
	}
	for name, id := range map[string]string{"remembered": remembered, "not remembered": notRemembered} {
		if e, a, l := read(id); e != 15*m || a != 3*h || l == nil || *l != 900 {
			t.Fatalf("%s: %v idle, %v total, limit %v; want 15m, 3h, 900", name, e, a, l)
		}
	}
	if e, a, _ := read(already); e != 13*m || a != 3*h {
		t.Fatalf("a session within the limits changed: %v %v", e, a)
	}
	if e, a, l := read(impersonated); e != 50*m || a != 50*m || l != nil {
		t.Fatalf("impersonation session changed: %v %v %v", e, a, l)
	}

	// Applying it again, or with higher limits, changes nothing.
	apply(store(15*m, 4*h, SourceConfigured))
	apply(store(10*h, 20*h, SourceConfigured))
	if e, a, l := read(remembered); e != 15*m || a != 3*h || *l != 900 {
		t.Fatalf("higher limits changed a session: %v %v %v", e, a, *l)
	}
}
