package integrationsops

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"dingodocs/internal/jobs"
)

// Enqueue = .onConflictDoNothing() (report.generate, retention.process):
// a duplicate key is skipped. EnqueueStrict = plain insert (evidence.scan,
// retention.delete): a duplicate raises 23505 and rolls the caller's
// transaction back, as TS did.
func TestEnqueueConflictSemantics(t *testing.T) {
	f := newFixture(t, nil)
	port := &JobsPort{Service: f.svc, Registry: jobs.NewRegistry()}
	ctx := context.Background()
	key := "report.generate:" + uuid.NewString()
	first, err := port.Enqueue(ctx, f.org, "report.generate", map[string]any{"reportVersionId": "v1"}, key)
	if err != nil || first == "" {
		t.Fatalf("first %q %v", first, err)
	}
	again, err := port.Enqueue(ctx, f.org, "report.generate", map[string]any{"reportVersionId": "v2"}, key)
	if err != nil || again != "" {
		t.Fatalf("duplicate Enqueue must be skipped: %q %v", again, err)
	}

	scanKey := "evidence.scan:" + uuid.NewString()
	if _, err := port.EnqueueStrict(ctx, f.org, "evidence.scan", map[string]any{"evidenceId": "e"}, scanKey); err != nil {
		t.Fatal(err)
	}
	marker := uuid.NewString()
	err = f.deps.DB.WithTenant(ctx, f.org, func(ctx context.Context) error {
		if _, err := f.deps.DB.Q(ctx).Exec(ctx, `insert into audit_events (organisation_id, action, target_type, metadata) values ($1, 'test.marker', 'test', jsonb_build_object('marker', $2::text))`, f.org, marker); err != nil {
			return err
		}
		_, err := port.EnqueueStrict(ctx, f.org, "evidence.scan", map[string]any{"evidenceId": "e"}, scanKey)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate EnqueueStrict: %v", err)
	}
	var kept int
	f.pool.QueryRow(ctx, `select count(*) from audit_events where metadata->>'marker' = $1`, marker).Scan(&kept)
	var rows int
	f.pool.QueryRow(ctx, `select count(*) from background_jobs where idempotency_key in ($1, $2)`, key, scanKey).Scan(&rows)
	if kept != 0 || rows != 2 {
		t.Fatalf("transaction not rolled back (marker %d) or rows %d", kept, rows)
	}
}
