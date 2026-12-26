package authz

import (
	"context"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/apperr"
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
