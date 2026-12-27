package authz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/db"
)

func TestRolesForOperationSkipsSoftDeletedOrganisation(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Test Org "+suffix, "authz-test-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Authz Test', $1, true) returning id`,
		"authz-test-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`,
		orgID, userID); err != nil {
		t.Fatal(err)
	}

	checker := &Checker{DB: db.New(pool)}
	roles, err := checker.RolesForOperation(ctx, userID, orgID, "")
	if err != nil {
		t.Fatalf("active org roles: %v", err)
	}
	if !slices.Equal(roles, []Role{OrganisationOwner}) {
		t.Fatalf("active org roles = %v, want [organisation_owner]", roles)
	}

	if _, err := pool.Exec(ctx, `update organisations set deleted_at = now() where id = $1`, orgID); err != nil {
		t.Fatal(err)
	}

	roles, err = checker.RolesForOperation(ctx, userID, orgID, "")
	if err != nil {
		t.Fatalf("deleted org roles: %v", err)
	}
	if len(roles) != 0 {
		t.Fatalf("soft-deleted org must grant no roles, got %v", roles)
	}
	_, err = checker.RequireActorPermission(ctx, userID, orgID, EngagementEdit, "")
	if e, ok := apperr.As(err); !ok || e.Status != 403 || e.Code != "permission_denied" {
		t.Fatalf("expected 403 permission_denied for soft-deleted org, got %v", err)
	}
}

func TestAuthenticateAPIKeyChecksOwnerBeforeScope(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID, keyID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"APIKey Order Org "+suffix, "apikey-order-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('APIKey User', $1, true) returning id`,
		"apikey-order-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	plaintext := "dd_pat_" + uuid.NewString()[:8] + "0123456789abcdef"
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, user_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, $2, 'Test key', 'dd_pat_test', $3, $4) returning id`, orgID, userID, TokenHash(plaintext), []string{"engagements:read"}).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, keyID)
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	d := db.New(pool)
	req := httptest.NewRequest("GET", "/api/v1/reports", nil)
	req.Header.Set("Authorization", "Bearer "+plaintext)

	// Active owner lacking requiredScope gets 403 insufficient_scope.
	_, err = AuthenticateAPIKey(ctx, d, req, "reports:read")
	if e, ok := apperr.As(err); !ok || e.Status != 403 || e.Code != "insufficient_scope" {
		t.Fatalf("active owner missing scope: got %v, want 403 insufficient_scope", err)
	}

	// Disabled owner gets 401 before scope evaluation (no scope/key leak).
	if _, err := pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	_, err = AuthenticateAPIKey(ctx, d, req, "reports:read")
	if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("disabled owner missing scope: got %v, want 401", err)
	}

	// Removed member also gets 401 before scope evaluation.
	if _, err := pool.Exec(ctx, `update users set disabled_at = null where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `update organisation_members set deleted_at = now() where organisation_id = $1 and user_id = $2`, orgID, userID); err != nil {
		t.Fatal(err)
	}
	_, err = AuthenticateAPIKey(ctx, d, req, "reports:read")
	if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("removed member missing scope: got %v, want 401", err)
	}

	// Disabled service account gets 401 before scope evaluation.
	var saID, saKeyID string
	if err := pool.QueryRow(ctx, `insert into service_accounts (organisation_id, name, created_by) values ($1, 'CI Bot', $2) returning id`, orgID, userID).Scan(&saID); err != nil {
		t.Fatal(err)
	}
	saPlain := "dd_svc_" + uuid.NewString()[:8] + "0123456789abcdef"
	if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, kind, service_account_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, 'service', $2, $3, 'Service key', 'dd_svc_test', $4, $5) returning id`, orgID, saID, userID, TokenHash(saPlain), []string{"engagements:read"}).Scan(&saKeyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, saKeyID)
		_, _ = pool.Exec(context.Background(), `delete from service_accounts where id = $1`, saID)
	})
	saReq := httptest.NewRequest("GET", "/api/v1/reports", nil)
	saReq.Header.Set("Authorization", "Bearer "+saPlain)
	if _, err := AuthenticateAPIKey(ctx, d, saReq, "reports:read"); err == nil {
		t.Fatal("expected active service key without scope to fail")
	} else if e, ok := apperr.As(err); !ok || e.Status != 403 || e.Code != "insufficient_scope" {
		t.Fatalf("active service key missing scope = %v, want 403 insufficient_scope", err)
	}
	if _, err := pool.Exec(ctx, `update service_accounts set disabled_at = now() where id = $1`, saID); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateAPIKey(ctx, d, saReq, "reports:read"); err == nil {
		t.Fatal("expected disabled service key to fail")
	} else if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("disabled service key = %v, want 401", err)
	}
}

func TestDisabledAndBannedUsersHaveNoRolesOrActiveOrganisation(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Active User Org "+suffix, "authz-active-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Active User', $1, true) returning id`,
		"authz-active-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
		t.Fatal(err)
	}

	d := db.New(pool)
	checker := &Checker{DB: d}
	now := time.Now()

	// Disabled user gets no roles and no active organisation.
	if _, err := pool.Exec(ctx, `update users set disabled_at = now() where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if roles, err := checker.RolesForOperation(ctx, userID, orgID, ""); err != nil || len(roles) != 0 {
		t.Fatalf("disabled user roles = %v, err = %v", roles, err)
	}
	if org, err := ResolveActiveOrganisation(ctx, d, userID, now, orgID); err != nil || org != nil {
		t.Fatalf("disabled user active org = %v, err = %v", org, err)
	}

	// Actively banned user gets no roles and no active organisation.
	if _, err := pool.Exec(ctx, `update users set disabled_at = null, banned = true, ban_expires = now() + interval '1 hour' where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if roles, err := checker.RolesForOperation(ctx, userID, orgID, ""); err != nil || len(roles) != 0 {
		t.Fatalf("banned user roles = %v, err = %v", roles, err)
	}
	if org, err := ResolveActiveOrganisation(ctx, d, userID, now, orgID); err != nil || org != nil {
		t.Fatalf("banned user active org = %v, err = %v", org, err)
	}

	// Expired ban restores roles and active organisation.
	if _, err := pool.Exec(ctx, `update users set ban_expires = now() - interval '1 minute' where id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if roles, err := checker.RolesForOperation(ctx, userID, orgID, ""); err != nil || !slices.Equal(roles, []Role{Consultant}) {
		t.Fatalf("expired ban roles = %v, err = %v", roles, err)
	}
	if org, err := ResolveActiveOrganisation(ctx, d, userID, now, orgID); err != nil || org == nil || org.OrganisationID != orgID {
		t.Fatalf("expired ban active org = %v, err = %v", org, err)
	}
}

func assertNoPGError(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		t.Fatalf("unexpected PostgreSQL error (SQLSTATE %s): %v", pgErr.Code, err)
	}
}

func TestAuthenticateAPIKeyPrincipalKindAndHeaderHardening(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID, saID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Key Kind Org "+suffix, "authz-key-kind-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Key User', $1, true) returning id`,
		"authz-key-kind-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into service_accounts (organisation_id, name, created_by) values ($1, 'Scanner Bot', $2) returning id`, orgID, userID).Scan(&saID); err != nil {
		t.Fatal(err)
	}

	var keyIDs []string
	t.Cleanup(func() {
		for _, kid := range keyIDs {
			_, _ = pool.Exec(context.Background(), `delete from api_keys where id = $1`, kid)
		}
		_, _ = pool.Exec(context.Background(), `delete from service_accounts where id = $1`, saID)
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	insertKey := func(kind string, uid, sid *string, revokedAt, expiresAt *time.Time) (string, string) {
		t.Helper()
		plain := "dd_pat_" + uuid.NewString()[:8] + "0123456789abcdef"
		var kid string
		if err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, kind, user_id, service_account_id, created_by, name, key_prefix, key_hash, scopes, revoked_at, expires_at)
values ($1, $2, $3, $4, $5, 'Key', 'dd_pat_test', $6, $7, $8, $9) returning id`,
			orgID, kind, uid, sid, userID, TokenHash(plain), []string{"engagements:read"}, revokedAt, expiresAt).Scan(&kid); err != nil {
			t.Fatal(err)
		}
		keyIDs = append(keyIDs, kid)
		return kid, plain
	}

	d := db.New(pool)

	// Valid personal key succeeds and records last_used_at.
	personalKeyID, personalPlain := insertKey("personal", &userID, nil, nil, nil)
	req := httptest.NewRequest("GET", "/api/v1/engagements", nil)
	req.Header.Set("Authorization", "Bearer "+personalPlain)
	actor, err := AuthenticateAPIKey(ctx, d, req, "engagements:read")
	if err != nil || actor == nil {
		t.Fatalf("valid personal key failed: actor=%v err=%v", actor, err)
	}
	if actor.UserID != userID || actor.Role != "consultant" || actor.ServiceAccountID != "" || actor.APIKeyID != personalKeyID {
		t.Fatalf("unexpected personal actor: %+v", actor)
	}
	var personalLastUsed *time.Time
	if err := pool.QueryRow(ctx, `select last_used_at from api_keys where id = $1`, personalKeyID).Scan(&personalLastUsed); err != nil {
		t.Fatal(err)
	}
	if personalLastUsed == nil {
		t.Fatal("successful authentication must record last_used_at")
	}

	// Valid service key succeeds with empty Role and populated ServiceAccountID.
	svcKeyID, svcPlain := insertKey("service", nil, &saID, nil, nil)
	svcReq := httptest.NewRequest("GET", "/api/v1/engagements", nil)
	svcReq.Header.Set("Authorization", "Bearer "+svcPlain)
	svcActor, err := AuthenticateAPIKey(ctx, d, svcReq, "engagements:read")
	if err != nil || svcActor == nil {
		t.Fatalf("valid service key failed: actor=%v err=%v", svcActor, err)
	}
	if svcActor.ServiceAccountID != saID || svcActor.Role != "" || svcActor.UserID != userID || svcActor.APIKeyID != svcKeyID {
		t.Fatalf("unexpected service actor: %+v", svcActor)
	}

	// Hybrid and kind-mismatched active keys are rejected by api_keys_principal_check
	// (migration 0006); AuthenticateAPIKey re-checks the same invariant as defence in depth.
	badCases := []struct {
		name string
		kind string
		uid  *string
		sid  *string
	}{
		{"hybrid personal", "personal", &userID, &saID},
		{"hybrid service", "service", &userID, &saID},
		{"service kind with user only", "service", &userID, nil},
		{"personal kind with service only", "personal", nil, &saID},
		{"unknown kind with user", "legacy", &userID, nil},
	}
	for _, bc := range badCases {
		plain := "dd_pat_" + uuid.NewString()[:8] + "0123456789abcdef"
		var kid string
		err := pool.QueryRow(ctx, `insert into api_keys (organisation_id, kind, user_id, service_account_id, created_by, name, key_prefix, key_hash, scopes)
values ($1, $2, $3, $4, $5, 'Key', 'dd_pat_test', $6, $7) returning id`,
			orgID, bc.kind, bc.uid, bc.sid, userID, TokenHash(plain), []string{"engagements:read"}).Scan(&kid)
		if err == nil {
			keyIDs = append(keyIDs, kid)
			t.Fatalf("%s: active key violating the principal invariant was accepted by the database", bc.name)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("%s: insert err = %v, want check_violation 23514", bc.name, err)
		}
	}

	// Duplicate Authorization headers must return 401 malformed (never silently fall back to nil, nil),
	// even though the legacy BearerToken helper would still pick the first header.
	dupEmpty := httptest.NewRequest("GET", "/api/v1/engagements", nil)
	dupEmpty.Header.Add("Authorization", "")
	dupEmpty.Header.Add("Authorization", "Bearer "+personalPlain)
	if got, err := AuthenticateAPIKey(ctx, d, dupEmpty, ""); err == nil || got != nil {
		t.Fatalf("empty + valid duplicate Authorization header must fail: actor=%v err=%v", got, err)
	} else if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("expected 401 for duplicate headers, got %v", err)
	}

	dupTwo := httptest.NewRequest("GET", "/api/v1/engagements", nil)
	dupTwo.Header.Add("Authorization", "Bearer "+personalPlain)
	dupTwo.Header.Add("Authorization", "Bearer "+svcPlain)
	if got, err := AuthenticateAPIKey(ctx, d, dupTwo, ""); err == nil || got != nil {
		t.Fatalf("two valid Authorization headers must fail: actor=%v err=%v", got, err)
	} else if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("expected 401 for duplicate headers, got %v", err)
	}

	// Oversized Bearer token returns 401 malformed.
	hugeReq := httptest.NewRequest("GET", "/api/v1/engagements", nil)
	hugeReq.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 300))
	if _, err := AuthenticateAPIKey(ctx, d, hugeReq, ""); err == nil {
		t.Fatal("oversized token must fail")
	} else if e, ok := apperr.As(err); !ok || e.Status != 401 {
		t.Fatalf("expected 401 for oversized token, got %v", err)
	}

	// Revoked and expired keys return 401 and leave last_used_at NULL.
	past := time.Now().Add(-time.Minute)
	revKid, revPlain := insertKey("personal", &userID, nil, &past, nil)
	expKid, expPlain := insertKey("personal", &userID, nil, nil, &past)
	for _, tc := range []struct {
		name, kid, plain string
	}{
		{"revoked", revKid, revPlain},
		{"expired", expKid, expPlain},
	} {
		r := httptest.NewRequest("GET", "/api/v1/engagements", nil)
		r.Header.Set("Authorization", "Bearer "+tc.plain)
		if _, err := AuthenticateAPIKey(ctx, d, r, ""); err == nil {
			t.Fatalf("%s key must fail", tc.name)
		} else if e, ok := apperr.As(err); !ok || e.Status != 401 {
			t.Fatalf("%s key got %v, want 401", tc.name, err)
		}
		var lastUsed *time.Time
		if err := pool.QueryRow(ctx, `select last_used_at from api_keys where id = $1`, tc.kid).Scan(&lastUsed); err != nil {
			t.Fatal(err)
		}
		if lastUsed != nil {
			t.Fatalf("%s key must not update last_used_at", tc.name)
		}
	}
}

func TestAuthzMalformedUUIDsFailClosedWithout22P02(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, ownerID, consultantID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz UUID Org "+suffix, "authz-uuid-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Owner', $1, true) returning id`,
		"authz-uuid-owner-"+suffix+"@example.invalid").Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Consultant', $1, true) returning id`,
		"authz-uuid-cons-"+suffix+"@example.invalid").Scan(&consultantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id in ($1, $2)`, ownerID, consultantID)
	})
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner'), ($1, $3, 'consultant')`,
		orgID, ownerID, consultantID); err != nil {
		t.Fatal(err)
	}

	d := db.New(pool)
	checker := &Checker{DB: d}

	// Malformed userID / organisationID fail closed with zero roles and no 22P02.
	if roles, err := checker.RolesForOperation(ctx, "not-a-uuid", orgID, ""); err != nil || len(roles) != 0 {
		assertNoPGError(t, err)
		t.Fatalf("bad userID: roles=%v err=%v", roles, err)
	}
	if roles, err := checker.RolesForOperation(ctx, ownerID, "not-a-uuid", ""); err != nil || len(roles) != 0 {
		assertNoPGError(t, err)
		t.Fatalf("bad orgID: roles=%v err=%v", roles, err)
	}

	// Malformed engagementID avoids 22P02: consultant gets denied (403), org owner keeps org-wide role.
	if _, err := checker.RequireActorPermission(ctx, consultantID, orgID, FindingCreate, "not-a-uuid"); err == nil {
		t.Fatal("consultant with malformed engagementID must be denied")
	} else {
		assertNoPGError(t, err)
		if e, ok := apperr.As(err); !ok || e.Status != 403 {
			t.Fatalf("consultant malformed engagementID = %v, want 403", err)
		}
	}
	if _, err := checker.AssertEngagementAccess(ctx, consultantID, orgID, "not-a-uuid"); err == nil {
		t.Fatal("consultant engagement access with malformed engagementID must be denied")
	} else {
		assertNoPGError(t, err)
		if e, ok := apperr.As(err); !ok || e.Status != 404 || e.Name != "EngagementAccessError" {
			t.Fatalf("consultant engagement access = %v, want 404 EngagementAccessError", err)
		}
	}
	roles, err := checker.RolesForOperation(ctx, ownerID, orgID, "not-a-uuid")
	assertNoPGError(t, err)
	if err != nil || !slices.Equal(roles, []Role{OrganisationOwner}) {
		t.Fatalf("owner malformed engagementID: roles=%v err=%v", roles, err)
	}

	// ResolveActiveOrganisation, LoadMFAEnforcement, and RequirePortalEngagement avoid 22P02.
	if org, err := ResolveActiveOrganisation(ctx, d, "not-a-uuid", time.Now(), ""); err != nil || org != nil {
		assertNoPGError(t, err)
		t.Fatalf("ResolveActiveOrganisation malformed userID: org=%v err=%v", org, err)
	}
	if dec, err := LoadMFAEnforcement(ctx, d, "not-a-uuid", orgID, "consultant"); err != nil || !dec.Blocked {
		assertNoPGError(t, err)
		t.Fatalf("LoadMFAEnforcement malformed userID must fail closed: dec=%+v err=%v", dec, err)
	}
	if dec, err := LoadMFAEnforcement(ctx, d, ownerID, "not-a-uuid", "organisation_owner"); err != nil || !dec.Blocked {
		assertNoPGError(t, err)
		t.Fatalf("LoadMFAEnforcement malformed orgID must fail closed: dec=%+v err=%v", dec, err)
	}
	for _, tc := range [][3]string{
		{"not-a-uuid", ownerID, uuid.NewString()},
		{orgID, "not-a-uuid", uuid.NewString()},
		{orgID, ownerID, "not-a-uuid"},
	} {
		_, err := RequirePortalEngagement(ctx, d, tc[0], tc[1], tc[2], false)
		assertNoPGError(t, err)
		if e, ok := apperr.As(err); !ok || e.Status != 404 || e.Name != "PortalNotFoundError" {
			t.Fatalf("RequirePortalEngagement(%v) = %v, want 404 PortalNotFoundError", tc, err)
		}
	}
}

func TestTenantScopeMismatchFailsClosed(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgA, orgB, userID, clientB, engB, contactB string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Scope A "+suffix, "authz-scope-a-"+suffix).Scan(&orgA); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Scope B "+suffix, "authz-scope-b-"+suffix).Scan(&orgB); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Scope User', $1, true) returning id`,
		"authz-scope-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'organisation_owner')`, orgB, userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into clients (organisation_id, name) values ($1, 'Client B') returning id`, orgB).Scan(&clientB); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Eng B', $3, 'web_app', 'testing') returning id`, orgB, clientB, "ENG-B-"+suffix).Scan(&engB); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into client_contacts (organisation_id, client_id, user_id, name, email)
values ($1, $2, $3, 'Contact B', $4) returning id`, orgB, clientB, userID, "contact-b-"+suffix+"@example.invalid").Scan(&contactB); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, 'standard')`, orgB, engB, contactB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from engagement_contacts where organisation_id = $1`, orgB)
		_, _ = pool.Exec(context.Background(), `delete from client_contacts where organisation_id = $1`, orgB)
		_, _ = pool.Exec(context.Background(), `delete from engagements where organisation_id = $1`, orgB)
		_, _ = pool.Exec(context.Background(), `delete from clients where organisation_id = $1`, orgB)
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id in ($1, $2)`, orgA, orgB)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id in ($1, $2)`, orgA, orgB)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	d := db.New(pool)
	checker := &Checker{DB: d}

	// Inside orgA tenant transaction, lookups targeting orgB must fail closed.
	err = d.WithTenant(ctx, orgA, func(txCtx context.Context) error {
		roles, err := checker.RolesForOperation(txCtx, userID, orgB, "")
		if err != nil {
			return err
		}
		if len(roles) != 0 {
			t.Fatalf("cross-tenant RolesForOperation leaked roles: %v", roles)
		}
		_, err = RequirePortalEngagement(txCtx, d, orgB, userID, engB, false)
		if e, ok := apperr.As(err); !ok || e.Status != 404 || e.Name != "PortalNotFoundError" {
			t.Fatalf("cross-tenant RequirePortalEngagement = %v, want 404 PortalNotFoundError", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Inside orgB tenant transaction, both lookups succeed.
	err = d.WithTenant(ctx, orgB, func(txCtx context.Context) error {
		roles, err := checker.RolesForOperation(txCtx, userID, orgB, "")
		if err != nil {
			return err
		}
		if !slices.Equal(roles, []Role{OrganisationOwner}) {
			t.Fatalf("same-tenant roles = %v, want [organisation_owner]", roles)
		}
		grant, err := RequirePortalEngagement(txCtx, d, orgB, userID, engB, true)
		if err != nil {
			return err
		}
		if grant.ID != engB || grant.AccessLevel != "standard" {
			t.Fatalf("unexpected same-tenant grant: %+v", grant)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVisibilityQueriesIsolateDemotedClientsAndDeletedClients(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID, activeClientID, deletedClientID, activeEngID, deletedClientEngID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Vis Org "+suffix, "authz-vis-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Vis User', $1, true) returning id`,
		"authz-vis-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into clients (organisation_id, name) values ($1, 'Active Client') returning id`, orgID).Scan(&activeClientID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into clients (organisation_id, name, deleted_at) values ($1, 'Deleted Client', now()) returning id`, orgID).Scan(&deletedClientID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Active Eng', $3, 'web_app', 'testing') returning id`, orgID, activeClientID, "ENG-ACT-"+suffix).Scan(&activeEngID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Deleted Client Eng', $3, 'web_app', 'testing') returning id`, orgID, deletedClientID, "ENG-DEL-"+suffix).Scan(&deletedClientEngID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into engagement_members (organisation_id, engagement_id, user_id, role)
values ($1, $2, $4, 'consultant'), ($1, $3, $4, 'consultant')`, orgID, activeEngID, deletedClientEngID, userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from engagement_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from engagements where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from clients where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	d := db.New(pool)
	queryIDs := func(txCtx context.Context, sqlStr string, args []any) []string {
		t.Helper()
		rows, err := d.Q(txCtx).Query(txCtx, sqlStr, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	err = d.WithTenant(ctx, orgID, func(txCtx context.Context) error {
		consultant := Actor{OrganisationID: orgID, UserID: userID, Role: string(Consultant)}

		var ea db.Args
		eVis := EngagementVisibility(consultant, "e.id", &ea)
		gotEngs := queryIDs(txCtx, `select e.id from engagements e where `+db.And("e.organisation_id = "+ea.Add(orgID), eVis), ea.Values())
		if !slices.Equal(gotEngs, []string{activeEngID}) {
			t.Fatalf("consultant EngagementVisibility = %v, want [%s]", gotEngs, activeEngID)
		}

		var ca db.Args
		cVis := ClientVisibility(consultant, "c.id", &ca)
		gotClients := queryIDs(txCtx, `select c.id from clients c where `+db.And("c.organisation_id = "+ca.Add(orgID), cVis), ca.Values())
		if !slices.Equal(gotClients, []string{activeClientID}) {
			t.Fatalf("consultant ClientVisibility = %v, want [%s]", gotClients, activeClientID)
		}

		// Demoted client account still has leftover engagement_members rows but must see 0 internal records.
		for _, role := range []string{string(ClientUser), string(ClientAdministrator)} {
			clientActor := Actor{OrganisationID: orgID, UserID: userID, Role: role}
			var cea db.Args
			ceVis := EngagementVisibility(clientActor, "e.id", &cea)
			if got := queryIDs(txCtx, `select e.id from engagements e where `+db.And("e.organisation_id = "+cea.Add(orgID), ceVis), cea.Values()); len(got) != 0 {
				t.Fatalf("demoted %s EngagementVisibility leaked %v", role, got)
			}
			var cca db.Args
			ccVis := ClientVisibility(clientActor, "c.id", &cca)
			if got := queryIDs(txCtx, `select c.id from clients c where `+db.And("c.organisation_id = "+cca.Add(orgID), ccVis), cca.Values()); len(got) != 0 {
				t.Fatalf("demoted %s ClientVisibility leaked %v", role, got)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRequirePortalEngagementDeterministicMultiContactGrant(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID, clientID, engID, roContactID, stdContactID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug) values ($1, $2) returning id`,
		"Authz Portal Org "+suffix, "authz-portal-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified) values ('Portal User', $1, true) returning id`,
		"authz-portal-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into clients (organisation_id, name) values ($1, 'Portal Client') returning id`, orgID).Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into engagements (organisation_id, client_id, name, reference, type, status)
values ($1, $2, 'Portal Eng', $3, 'web_app', 'testing') returning id`, orgID, clientID, "ENG-PORT-"+suffix).Scan(&engID); err != nil {
		t.Fatal(err)
	}
	// Insert read_only contact first so heap order would pick read_only without deterministic ordering.
	if err := pool.QueryRow(ctx, `insert into client_contacts (organisation_id, client_id, user_id, name, email)
values ($1, $2, $3, 'Read Only Contact', $4) returning id`, orgID, clientID, userID, "ro-"+suffix+"@example.invalid").Scan(&roContactID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into client_contacts (organisation_id, client_id, user_id, name, email)
values ($1, $2, $3, 'Standard Contact', $4) returning id`, orgID, clientID, userID, "std-"+suffix+"@example.invalid").Scan(&stdContactID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into engagement_contacts (organisation_id, engagement_id, contact_id, access_level)
values ($1, $2, $3, 'read_only'), ($1, $2, $4, 'standard')`, orgID, engID, roContactID, stdContactID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from engagement_contacts where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from client_contacts where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from engagements where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from clients where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	d := db.New(pool)
	err = d.WithTenant(ctx, orgID, func(txCtx context.Context) error {
		grant, err := RequirePortalEngagement(txCtx, d, orgID, userID, engID, true)
		if err != nil {
			return err
		}
		if grant.AccessLevel != "standard" || grant.ContactID != stdContactID {
			t.Fatalf("expected standard grant (%s), got %+v", stdContactID, grant)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Soft-deleting the standard contact leaves only read_only: read works, write fails with 404.
	if _, err := pool.Exec(ctx, `update client_contacts set deleted_at = now() where id = $1`, stdContactID); err != nil {
		t.Fatal(err)
	}
	err = d.WithTenant(ctx, orgID, func(txCtx context.Context) error {
		grant, err := RequirePortalEngagement(txCtx, d, orgID, userID, engID, false)
		if err != nil {
			return err
		}
		if grant.AccessLevel != "read_only" || grant.ContactID != roContactID {
			t.Fatalf("expected read_only grant (%s), got %+v", roContactID, grant)
		}
		_, err = RequirePortalEngagement(txCtx, d, orgID, userID, engID, true)
		if e, ok := apperr.As(err); !ok || e.Status != 404 || e.Name != "PortalNotFoundError" {
			t.Fatalf("write on read_only portal grant = %v, want 404 PortalNotFoundError", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSessionCacheConcurrencyAndMFARawPathGuard(t *testing.T) {
	urlStr := os.Getenv("TEST_DATABASE_URL")
	if urlStr == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, urlStr)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	suffix := uuid.NewString()[:8]
	var orgID, userID string
	if err := pool.QueryRow(ctx, `insert into organisations (name, slug, security_policy) values ($1, $2, '{"mfaMode":"all_users_required","mfaGracePeriodDays":0}'::jsonb) returning id`,
		"Authz MFA Org "+suffix, "authz-mfa-"+suffix).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `insert into users (name, email, email_verified, two_factor_enabled) values ('MFA User', $1, true, false) returning id`,
		"authz-mfa-"+suffix+"@example.invalid").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into organisation_members (organisation_id, user_id, role) values ($1, $2, 'consultant')`, orgID, userID); err != nil {
		t.Fatal(err)
	}

	d := db.New(pool)
	store := &session.Store{
		DB:     d,
		Secret: "test-session-" + uuid.NewString(),
		Names:  session.Names(false),
	}
	sess, err := store.Create(ctx, userID, "127.0.0.1", "authz-test", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `delete from sessions where id = $1`, sess.ID)
		_, _ = pool.Exec(context.Background(), `delete from organisation_members where organisation_id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from organisations where id = $1`, orgID)
		_, _ = pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	rec := httptest.NewRecorder()
	maxAge := 3600
	session.SetSessionCookie(rec, store.Names, false, store.Secret, sess.Token, &maxAge)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected signed session cookie")
	}

	res := &Resolver{DB: d, Sessions: store, Checker: &Checker{DB: d}}

	// Transient cancelled context error must not poison per-request sessionCache.
	var cachedReq *http.Request
	CacheMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cachedReq = r
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/account/security", nil))
	for _, c := range cookies {
		cachedReq.AddCookie(c)
	}
	cancelledCtx, cancel := context.WithCancel(cachedReq.Context())
	cancel()
	if _, err := res.Session(nil, cachedReq.WithContext(cancelledCtx)); err == nil {
		t.Fatal("expected cancelled context session lookup to fail")
	}
	gotSess, err := res.Session(nil, cachedReq)
	if err != nil || gotSess == nil || gotSess.User.ID != userID {
		t.Fatalf("subsequent session lookup after transient error failed: sess=%v err=%v", gotSess, err)
	}

	// Concurrent cold-fill and cached reads against a shared sessionCache must be race-free.
	var freshReq *http.Request
	CacheMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		freshReq = r
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/account/security", nil))
	for _, c := range cookies {
		freshReq.AddCookie(c)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := res.Session(nil, freshReq)
			if err != nil {
				errCh <- err
				return
			}
			if s == nil || s.User.ID != userID {
				errCh <- errors.New("missing cached session")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// MFA-blocked user is allowed on GET /account/security, but denied on encoded RawPath traversal.
	allowReq := httptest.NewRequest("GET", "/account/security", nil)
	for _, c := range cookies {
		allowReq.AddCookie(c)
	}
	if _, err := res.OrganisationContext(nil, allowReq); err != nil {
		t.Fatalf("MFA-blocked user should be allowed on GET /account/security, got %v", err)
	}

	traversalReq := httptest.NewRequest("GET", "/api/auth/session", nil)
	traversalReq.URL = &url.URL{
		Path:    "/api/auth/session",
		RawPath: "/api/auth/%2e%2e/v1/findings",
	}
	for _, c := range cookies {
		traversalReq.AddCookie(c)
	}
	if _, err := res.OrganisationContext(nil, traversalReq); err == nil {
		t.Fatal("encoded RawPath traversal must be denied when MFA is required")
	} else if e, ok := apperr.As(err); !ok || e.Status != 403 || e.Code != "mfa_required" {
		t.Fatalf("encoded RawPath traversal got %v, want 403 mfa_required", err)
	}
}
