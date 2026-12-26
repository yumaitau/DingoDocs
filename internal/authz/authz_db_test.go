package authz

import (
	"context"
	"os"
	"slices"
	"testing"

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
