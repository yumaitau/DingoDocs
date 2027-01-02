package authcore

import (
	"bytes"
	"context"
	"encoding/base32"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/config"
	"dingodocs/internal/db"
)

func TestValidateReencryptConfigRejectsPlaceholderPrimarySecret(t *testing.T) {
	cfg := &config.Config{
		Production:         true,
		AuthSecret:         "replace-with-at-least-32-random-bytes",
		PreviousAuthSecret: "real-previous-secret-0123456789abcdef012345",
	}
	if err := ValidateReencryptConfig(cfg); err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("expected placeholder primary secret rejected in production, got %v", err)
	}
}

func TestReencryptAuthSecretsVersionedEnvelopeValidationCASAndDryRunSafety(t *testing.T) {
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

	secretA := "reencrypt-audit-key-alpha-" + strings.Repeat("a", 24)
	secretB := "reencrypt-audit-key-bravo-" + strings.Repeat("b", 24)

	mustEncrypt := func(secret, plain string) string {
		t.Helper()
		enc, err := symmetricEncrypt(secret, plain)
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}

	// Create test users (cleaned up on exit).
	mkUser := func(tag string) string {
		id := uuid.NewString()
		if _, err := pool.Exec(ctx, `insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`,
			id, "Reenc "+tag, "reenc-"+tag+"-"+id[:8]+"@test.invalid"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `delete from two_factor where user_id = $1`, id)
			_, _ = pool.Exec(context.Background(), `delete from accounts where user_id = $1`, id)
			_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, id)
		})
		return id
	}

	uValid := mkUser("valid")
	uCorrupt := mkUser("corrupt")
	uCAS := mkUser("cas")

	// 1. Valid rows:
	// - $ba$1$<hex> versioned ciphertext under secretA for two_factor.secret ("base32:...")
	// - $ba$2$<hex> versioned ciphertext under secretB for two_factor.backup_codes (needs canonicalisation to bare hex)
	// - $ba$1$<hex> OAuth access_token under secretA + bare hex refresh_token under secretA
	// - legacy short hex plaintext OAuth token (64 hex chars < 80) + non-hex plaintext OAuth token
	b32Key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef0123"))
	verB32Secret := "$ba$1$" + mustEncrypt(secretA, "base32:"+b32Key)
	verBackupsPrimary := "$ba$2$" + mustEncrypt(secretB, `["code1-abcde","code2-fghij"]`)
	var tfValidID string
	if err := pool.QueryRow(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true) returning id::text`,
		uValid, verB32Secret, verBackupsPrimary).Scan(&tfValidID); err != nil {
		t.Fatal(err)
	}

	verAccessToken := "$ba$1$" + mustEncrypt(secretA, "oauth-ba-access-token")
	bareRefreshToken := mustEncrypt(secretA, "oauth-bare-refresh-token")
	shortHexPlain := strings.Repeat("ab", 32) // 64 hex chars (< 80 minEncryptedHexLen)
	var acctEncID, acctPlainID string
	if err := pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token, updated_at)
values ($1, 'google', $2, $3, $4, now() - interval '1 hour') returning id::text`,
		uValid, "sub-enc-"+uValid[:8], verAccessToken, bareRefreshToken).Scan(&acctEncID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token, updated_at)
values ($1, 'github', $2, $3, 'ghr_plain_refresh_token', now() - interval '1 hour') returning id::text`,
		uValid, "sub-plain-"+uValid[:8], shortHexPlain).Scan(&acctPlainID); err != nil {
		t.Fatal(err)
	}

	// 2. Corrupt / malformed rows (must fail closed without mutating DB):
	// - corrupt base32: TOTP secret
	// - invalid backup_codes JSON ("not-json")
	// - malformed $ba$ OAuth access_token
	corruptB32 := mustEncrypt(secretA, "base32:!!!not-base32!!!")
	corruptBackups := mustEncrypt(secretA, "not-a-json-array")
	var tfCorruptID, acctBadBAID string
	if err := pool.QueryRow(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true) returning id::text`,
		uCorrupt, corruptB32, corruptBackups).Scan(&tfCorruptID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token)
values ($1, 'google', $2, '$ba$bad-envelope-without-second-dollar') returning id::text`,
		uCorrupt, "sub-badba-"+uCorrupt[:8]).Scan(&acctBadBAID); err != nil {
		t.Fatal(err)
	}

	// Snapshot timestamps/values before --dry-run.
	var acctEncUpdatedBefore time.Time
	if err := pool.QueryRow(ctx, `select updated_at from accounts where id = $1`, acctEncID).Scan(&acctEncUpdatedBefore); err != nil {
		t.Fatal(err)
	}

	// 3. Create a READ-ONLY PostgreSQL role (SELECT only on two_factor & accounts)
	// to prove --dry-run NEVER issues any write statement to PostgreSQL!
	roRole := "dd_reenc_ro_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	roPass := "ReadOnlyReencPass123!"
	if _, err := pool.Exec(ctx, fmt.Sprintf(`create role %s login password '%s' nosuperuser nocreatedb nocreaterole nobypassrls`, roRole, roPass)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf(`revoke all privileges on all tables in schema public from %s`, roRole))
		_, _ = pool.Exec(context.Background(), fmt.Sprintf(`revoke usage on schema public from %s`, roRole))
		_, _ = pool.Exec(context.Background(), fmt.Sprintf(`drop role if exists %s`, roRole))
	})
	if _, err := pool.Exec(ctx, fmt.Sprintf(`grant usage on schema public to %s`, roRole)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, fmt.Sprintf(`grant select on table two_factor, accounts to %s`, roRole)); err != nil {
		t.Fatal(err)
	}
	roURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	roURL.User = url.UserPassword(roRole, roPass)
	roPool, err := pgxpool.New(ctx, roURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(roPool.Close)

	var dryBuf bytes.Buffer
	dryRep, err := ReencryptAuthSecrets(ctx, db.New(roPool), secretB, secretA, ReencryptOptions{DryRun: true}, &dryBuf)
	if err != nil {
		t.Fatalf("--dry-run failed on read-only role (must never write DB): %v", err)
	}
	if dryRep.TwoFactorSecrets.Reencrypted < 1 || dryRep.TwoFactorSecrets.Failed < 1 {
		t.Fatalf("dry-run TwoFactorSecrets = %+v, want >=1 reencrypted and >=1 failed", dryRep.TwoFactorSecrets)
	}
	if dryRep.TwoFactorBackupCodes.Reencrypted < 1 || dryRep.TwoFactorBackupCodes.Failed < 1 {
		t.Fatalf("dry-run TwoFactorBackupCodes = %+v, want >=1 reencrypted ($ba$ primary) and >=1 failed", dryRep.TwoFactorBackupCodes)
	}
	if dryRep.AccountAccessTokens.Reencrypted < 1 || dryRep.AccountAccessTokens.SkippedPlaintext < 1 || dryRep.AccountAccessTokens.Failed < 1 {
		t.Fatalf("dry-run AccountAccessTokens = %+v, want >=1 reencrypted, >=1 skippedPlaintext, >=1 failed", dryRep.AccountAccessTokens)
	}
	if dryRep.AccountRefreshTokens.Reencrypted < 1 || dryRep.AccountRefreshTokens.SkippedPlaintext < 1 {
		t.Fatalf("dry-run AccountRefreshTokens = %+v", dryRep.AccountRefreshTokens)
	}

	// Verify DB values and updated_at are completely untouched after --dry-run.
	var gotSecret, gotBackups, gotAT string
	var acctEncUpdatedAfter time.Time
	_ = pool.QueryRow(ctx, `select secret, backup_codes from two_factor where id = $1`, tfValidID).Scan(&gotSecret, &gotBackups)
	_ = pool.QueryRow(ctx, `select access_token, updated_at from accounts where id = $1`, acctEncID).Scan(&gotAT, &acctEncUpdatedAfter)
	if gotSecret != verB32Secret || gotBackups != verBackupsPrimary || gotAT != verAccessToken || !acctEncUpdatedAfter.Equal(acctEncUpdatedBefore) {
		t.Fatalf("--dry-run mutated database state!")
	}

	// Running with DryRun=false on the read-only role must return a fatal DB error
	// AND record TotalFailed >= 1 in the returned report.
	failRep, failErr := ReencryptAuthSecrets(ctx, db.New(roPool), secretB, secretA, ReencryptOptions{DryRun: false}, nil)
	if failErr == nil || failRep.TotalFailed < 1 {
		t.Fatalf("expected fatal DB error with TotalFailed >= 1 on read-only role, got err=%v rep=%+v", failErr, failRep)
	}

	// 4. Real run on writable pool: valid rows upgrade to canonical bare hex under secretB;
	// corrupt rows are reported as Failed and left untouched.
	runRep, err := ReencryptAuthSecrets(ctx, db.New(pool), secretB, secretA, ReencryptOptions{DryRun: false}, nil)
	if err != nil {
		t.Fatalf("real reencrypt returned unexpected error: %v", err)
	}
	if runRep.TotalFailed != 3 {
		t.Fatalf("expected exactly 3 failed fields (corrupt base32, corrupt backup JSON, malformed $ba$), got %+v", runRep)
	}
	_ = pool.QueryRow(ctx, `select secret, backup_codes from two_factor where id = $1`, tfValidID).Scan(&gotSecret, &gotBackups)
	if strings.HasPrefix(gotSecret, "$ba$") || strings.HasPrefix(gotBackups, "$ba$") {
		t.Fatalf("expected $ba$ envelopes normalised to bare hex: secret=%q backups=%q", gotSecret, gotBackups)
	}
	if plain, err := symmetricDecrypt(secretB, gotSecret); err != nil || plain != "base32:"+b32Key {
		t.Fatalf("reencrypted base32: secret = %q err=%v, want %q", plain, err, "base32:"+b32Key)
	}
	if plain, err := symmetricDecrypt(secretB, gotBackups); err != nil || plain != `["code1-abcde","code2-fghij"]` {
		t.Fatalf("reencrypted backup_codes = %q err=%v", plain, err)
	}
	var gotRT string
	_ = pool.QueryRow(ctx, `select access_token, refresh_token from accounts where id = $1`, acctEncID).Scan(&gotAT, &gotRT)
	if strings.HasPrefix(gotAT, "$ba$") {
		t.Fatalf("expected $ba$ access_token normalised to bare hex, got %q", gotAT)
	}
	if plain, err := symmetricDecrypt(secretB, gotAT); err != nil || plain != "oauth-ba-access-token" {
		t.Fatalf("reencrypted $ba$ access_token = %q err=%v", plain, err)
	}
	if plain, err := symmetricDecrypt(secretB, gotRT); err != nil || plain != "oauth-bare-refresh-token" {
		t.Fatalf("reencrypted refresh_token = %q err=%v", plain, err)
	}
	// Plaintext tokens untouched.
	var plainAT, plainRT string
	_ = pool.QueryRow(ctx, `select access_token, refresh_token from accounts where id = $1`, acctPlainID).Scan(&plainAT, &plainRT)
	if plainAT != shortHexPlain || plainRT != "ghr_plain_refresh_token" {
		t.Fatalf("plaintext OAuth tokens altered: at=%q rt=%q", plainAT, plainRT)
	}

	// Clean up corrupt rows so the CAS test checks clean counts.
	_, _ = pool.Exec(ctx, `delete from two_factor where id = $1`, tfCorruptID)
	_, _ = pool.Exec(ctx, `delete from accounts where id = $1`, acctBadBAID)

	// 5. Optimistic CAS concurrency tests using reencryptBeforeUpdateHook:
	// - tfCAS.secret: concurrently updated with a NEW ciphertext encrypted under secretA (retry must succeed and keep the newer value!)
	// - tfCAS.backup_codes: concurrently upgraded under secretB (must report AlreadyCurrent and keep live value!)
	// - acctDel: concurrently deleted before CAS update (must not fail or count as AlreadyCurrent!)
	var tfCASID, acctDelID string
	oldCASSecret := mustEncrypt(secretA, "base32:"+b32Key)
	newerB32Key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("fedcba98765432109876"))
	concurrentSecretA := mustEncrypt(secretA, "base32:"+newerB32Key)
	oldCASBackups := mustEncrypt(secretA, `["old11-11111","old22-22222"]`)
	concurrentBackupsB := mustEncrypt(secretB, `["old22-22222"]`)
	if err := pool.QueryRow(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true) returning id::text`,
		uCAS, oldCASSecret, oldCASBackups).Scan(&tfCASID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token) values ($1, 'google', $2, $3) returning id::text`,
		uCAS, "sub-del-"+uCAS[:8], mustEncrypt(secretA, "to-be-deleted")).Scan(&acctDelID); err != nil {
		t.Fatal(err)
	}

	fired := map[string]bool{}
	reencryptBeforeUpdateHook = func(table, col, id string) {
		key := table + "." + col + "." + id
		if fired[key] {
			return
		}
		fired[key] = true
		switch {
		case table == "two_factor" && col == "secret" && id == tfCASID:
			_, _ = pool.Exec(ctx, `update two_factor set secret = $2 where id = $1`, tfCASID, concurrentSecretA)
		case table == "two_factor" && col == "backup_codes" && id == tfCASID:
			_, _ = pool.Exec(ctx, `update two_factor set backup_codes = $2 where id = $1`, tfCASID, concurrentBackupsB)
		case table == "accounts" && col == "access_token" && id == acctDelID:
			_, _ = pool.Exec(ctx, `delete from accounts where id = $1`, acctDelID)
		}
	}
	t.Cleanup(func() { reencryptBeforeUpdateHook = nil })

	casRep, err := ReencryptAuthSecrets(ctx, db.New(pool), secretB, secretA, ReencryptOptions{DryRun: false}, nil)
	if err != nil {
		t.Fatalf("CAS reencrypt error: %v", err)
	}
	if casRep.TotalFailed != 0 {
		t.Fatalf("expected 0 failures after CAS handling, got %+v", casRep)
	}
	if casRep.TwoFactorSecrets.Reencrypted != 1 {
		t.Fatalf("expected CAS retry to re-encrypt concurrent secretA update once, got %+v", casRep.TwoFactorSecrets)
	}
	if casRep.TwoFactorBackupCodes.AlreadyCurrent < 2 {
		t.Fatalf("expected concurrent secretB backup_codes upgrade counted as AlreadyCurrent, got %+v", casRep.TwoFactorBackupCodes)
	}
	var finalSecret, finalBackups string
	_ = pool.QueryRow(ctx, `select secret, backup_codes from two_factor where id = $1`, tfCASID).Scan(&finalSecret, &finalBackups)
	if plain, err := symmetricDecrypt(secretB, finalSecret); err != nil || plain != "base32:"+newerB32Key {
		t.Fatalf("CAS retry clobbered concurrent secret update: got %q err=%v want %q", plain, err, "base32:"+newerB32Key)
	}
	if finalBackups != concurrentBackupsB {
		t.Fatalf("CAS clobbered concurrent primary-secret backup_codes update")
	}
}

func TestReencryptAuthSecretsKeysetPagination(t *testing.T) {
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

	prevBatch := reencryptBatchSize
	reencryptBatchSize = 2
	t.Cleanup(func() { reencryptBatchSize = prevBatch })

	secretA := "reencrypt-page-key-alpha-" + strings.Repeat("a", 24)
	secretB := "reencrypt-page-key-bravo-" + strings.Repeat("b", 24)
	mustEncrypt := func(secret, plain string) string {
		t.Helper()
		enc, err := symmetricEncrypt(secret, plain)
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}

	const count = 5 // 3 pages (2 + 2 + 1) with batchSize=2
	type seeded struct {
		userID    string
		tfID      string
		acctID    string
		totpPlain string
		bakPlain  string
		atPlain   string
		rtPlain   string
	}
	var items []seeded
	for i := 0; i < count; i++ {
		uid := uuid.NewString()
		if _, err := pool.Exec(ctx, `insert into users (id, name, email, email_verified) values ($1, $2, $3, true)`,
			uid, fmt.Sprintf("PageUser %d", i), fmt.Sprintf("page-%d-%s@test.invalid", i, uid[:8])); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `delete from two_factor where user_id = $1`, uid)
			_, _ = pool.Exec(context.Background(), `delete from accounts where user_id = $1`, uid)
			_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, uid)
		})
		b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(fmt.Sprintf("page-secret-0123456%d", i)))
		totpPlain := "base32:" + b32
		bakPlain := fmt.Sprintf(`["p%d-11111","p%d-22222"]`, i, i)
		atPlain := fmt.Sprintf("oauth-page-access-%d", i)
		rtPlain := fmt.Sprintf("oauth-page-refresh-%d", i)
		var tfID, acctID string
		if err := pool.QueryRow(ctx, `insert into two_factor (user_id, secret, backup_codes, verified) values ($1, $2, $3, true) returning id::text`,
			uid, mustEncrypt(secretA, totpPlain), mustEncrypt(secretA, bakPlain)).Scan(&tfID); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `insert into accounts (user_id, provider_id, account_id, access_token, refresh_token) values ($1, 'google', $2, $3, $4) returning id::text`,
			uid, "sub-page-"+uid[:8], mustEncrypt(secretA, atPlain), mustEncrypt(secretA, rtPlain)).Scan(&acctID); err != nil {
			t.Fatal(err)
		}
		items = append(items, seeded{uid, tfID, acctID, totpPlain, bakPlain, atPlain, rtPlain})
	}

	rep, err := ReencryptAuthSecrets(ctx, db.New(pool), secretB, secretA, ReencryptOptions{DryRun: false}, nil)
	if err != nil {
		t.Fatalf("paginated reencrypt error: %v", err)
	}
	if rep.TotalFailed != 0 ||
		rep.TwoFactorSecrets.Reencrypted < count ||
		rep.TwoFactorBackupCodes.Reencrypted < count ||
		rep.AccountAccessTokens.Reencrypted < count ||
		rep.AccountRefreshTokens.Reencrypted < count {
		t.Fatalf("paginated reencrypt did not cover all %d rows across pages: %+v", count, rep)
	}
	for _, it := range items {
		var sec, bak, at, rt string
		if err := pool.QueryRow(ctx, `select secret, backup_codes from two_factor where id = $1`, it.tfID).Scan(&sec, &bak); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `select access_token, refresh_token from accounts where id = $1`, it.acctID).Scan(&at, &rt); err != nil {
			t.Fatal(err)
		}
		if p, err := symmetricDecrypt(secretB, sec); err != nil || p != it.totpPlain {
			t.Fatalf("tf %s secret = %q err=%v want %q", it.tfID, p, err, it.totpPlain)
		}
		if p, err := symmetricDecrypt(secretB, bak); err != nil || p != it.bakPlain {
			t.Fatalf("tf %s backup_codes = %q err=%v want %q", it.tfID, p, err, it.bakPlain)
		}
		if p, err := symmetricDecrypt(secretB, at); err != nil || p != it.atPlain {
			t.Fatalf("acct %s access_token = %q err=%v want %q", it.acctID, p, err, it.atPlain)
		}
		if p, err := symmetricDecrypt(secretB, rt); err != nil || p != it.rtPlain {
			t.Fatalf("acct %s refresh_token = %q err=%v want %q", it.acctID, p, err, it.rtPlain)
		}
	}
}
