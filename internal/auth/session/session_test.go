package session

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
	defer pool.Close()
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
	store := &Store{DB: db.New(pool), Secret: f.Secret, Names: Names(false)}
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
	if sc := rec.Header().Get("Set-Cookie"); !strings.HasPrefix(sc, c.CookieName+"="+c.CookieValue+"; Max-Age=28800") {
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
	sc := rec.Header().Get("Set-Cookie")
	if sc == "" || strings.Contains(sc, "Max-Age=28800") {
		t.Fatalf("expected capped Max-Age, got %q", sc)
	}
	var maxAge int
	if _, rest, ok := strings.Cut(sc, "Max-Age="); !ok {
		t.Fatalf("missing Max-Age in %q", sc)
	} else {
		val, _, _ := strings.Cut(rest, ";")
		for _, ch := range val {
			if ch < '0' || ch > '9' {
				t.Fatalf("invalid Max-Age %q in %q", val, sc)
			}
			maxAge = maxAge*10 + int(ch-'0')
		}
	}
	_ = maxAge

	// Impersonation sessions must never slide/extend even when dont_remember is absent,
	// and must stop working immediately if the impersonator becomes banned or disabled.
	var adminID string
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified, role) values ('Imp Admin', $1, true, 'admin') returning id`,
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
	if maxAge < 2500 || maxAge > 2705 {
		t.Fatalf("expected capped Max-Age near 2700s, got %d (%q)", maxAge, sc)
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
