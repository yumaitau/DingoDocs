// Package db owns the PostgreSQL pool and the tenant scoping contract that
// reproduces src/db/index.ts + src/db/tenant.ts:
//
//   - Outside a tenant scope, Q(ctx) is the owner pool ("system" path). Only
//     use it for tables without row-level security (auth, membership, audit,
//     jobs) or genuine system work, with a comment saying why — the same rule
//     as withSystemDb().
//   - WithTenant(ctx, orgID, fn) opens a transaction, runs
//     `select set_config('role','dingodocs_tenant',true), set_config('app.organisation_id',$1,true)`
//     (role only when the tenant role is usable) and calls fn with a ctx that
//     carries the transaction. Inside fn, Q(ctx) returns that transaction, so
//     helpers never need a tx parameter.
//   - Nested WithTenant for the same organisation runs in a savepoint; a
//     different organisation returns ErrTenantScopeMismatch.
//   - Tx(ctx, fn) is db.transaction(): a savepoint inside a scope, a plain
//     owner transaction outside one.
//   - A ctx whose scope has ended (deferred goroutine) gets pgx.ErrTxClosed
//     from the closed tx instead of silently widening to the owner pool.
//   - SavepointIfScoped mirrors savepointIfScoped for best-effort work.
package db

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/logx"
)

// TenantRole is the NOLOGIN role created by migration 0016.
const TenantRole = "dingodocs_tenant"

// ErrTenantScopeMismatch mirrors TenantScopeMismatchError.
var ErrTenantScopeMismatch = errors.New("A tenant scope for another organisation is already active")

var uuidPattern = regexp.MustCompile(`^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsUUID reports whether s is a UUID (any version), like z.string().uuid().
func IsUUID(s string) bool { return uuidPattern.MatchString(s) }

// Querier is satisfied by *pgxpool.Pool, *pgxpool.Conn and pgx.Tx.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// DB wraps the owner pool.
type DB struct {
	Pool *pgxpool.Pool

	roleMu      sync.Mutex
	roleChecked bool
	roleUsable  bool
}

// Open creates a pool from DATABASE_URL semantics (pool size 20 in
// production, 5 otherwise; 10s connect timeout; 30s idle) like postgres-js.
func Open(ctx context.Context, databaseURL string, production bool) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL is invalid: %w", err)
	}
	if production {
		cfg.MaxConns = 20
	} else {
		cfg.MaxConns = 5
	}
	cfg.MaxConnIdleTime = 30 * time.Second
	cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &DB{Pool: pool}, nil
}

// New wraps an existing pool (tests).
func New(pool *pgxpool.Pool) *DB { return &DB{Pool: pool} }

// Close closes the pool.
func (d *DB) Close() {
	if d != nil && d.Pool != nil {
		d.Pool.Close()
	}
}

type scopeKey struct{}

// Scope is the active tenant scope carried in a context.
type Scope struct {
	OrganisationID string
	Tx             pgx.Tx
}

// ScopeFrom returns the tenant scope on ctx, if any.
func ScopeFrom(ctx context.Context) (*Scope, bool) {
	s, ok := ctx.Value(scopeKey{}).(*Scope)
	if !ok || s == nil {
		return nil, false
	}
	return s, true
}

// CurrentOrganisationID mirrors currentTenantOrganisationId().
func CurrentOrganisationID(ctx context.Context) string {
	if s, ok := ScopeFrom(ctx); ok {
		return s.OrganisationID
	}
	return ""
}

// HasTx reports whether ctx currently carries an active database transaction
// (either a tenant transaction from WithTenant or a system transaction from Tx).
func HasTx(ctx context.Context) bool {
	s, ok := ScopeFrom(ctx)
	return ok && s.Tx != nil
}

// Q returns the tenant transaction when ctx carries a scope, else the owner
// pool. Every domain query goes through Q(ctx).
func (d *DB) Q(ctx context.Context) Querier {
	if s, ok := ScopeFrom(ctx); ok {
		return s.Tx
	}
	return d.Pool
}

// System returns the owner pool regardless of scope (withSystemDb). Every
// call site must say why RLS does not apply.
func (d *DB) System() Querier { return d.Pool }

// WithoutScope strips any tenant scope from ctx (withSystemDb for helpers
// that take ctx).
func WithoutScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeKey{}, (*Scope)(nil))
}

// TenantRoleAvailable mirrors tenantRoleAvailable(): checked once per
// process; a transient error is not cached.
func (d *DB) TenantRoleAvailable(ctx context.Context) (bool, error) {
	d.roleMu.Lock()
	defer d.roleMu.Unlock()
	if d.roleChecked {
		return d.roleUsable, nil
	}
	usable, err := d.checkTenantRole(ctx)
	if err != nil {
		return false, err
	}
	d.roleChecked, d.roleUsable = true, usable
	return usable, nil
}

// ResetTenantRoleCheck is a test hook.
func (d *DB) ResetTenantRoleCheck() {
	d.roleMu.Lock()
	d.roleChecked = false
	d.roleMu.Unlock()
}

func (d *DB) checkTenantRole(ctx context.Context) (bool, error) {
	var member bool
	err := d.Pool.QueryRow(ctx, `select exists (
      select 1 from pg_roles
      where rolname = $1
        and pg_has_role(current_user, oid, 'MEMBER')
    ) as member`, TenantRole).Scan(&member)
	if err != nil {
		return false, err
	}
	reason := "role is missing or not granted to the connecting user"
	if member {
		tx, err := d.Pool.Begin(ctx)
		if err != nil {
			return false, err
		}
		_, probeErr := tx.Exec(ctx, "set local role "+TenantRole)
		_ = tx.Rollback(ctx)
		if probeErr == nil {
			return true, nil
		}
		reason = "connecting user cannot SET ROLE to it"
	}
	logx.Warn("db.tenant_rls.inactive", map[string]any{
		"role":   TenantRole,
		"reason": reason + "; tenant row-level security is not enforced",
	})
	return false, nil
}

// CheckAuditTablePrivilege reports whether the connecting database role is (or
// inherits membership in) a PostgreSQL superuser, owns (or inherits ownership
// of) the audit_events table, or holds UPDATE/DELETE/TRUNCATE privileges on
// audit_events. Production deployments should connect as a non-owner runtime
// role (such as dingodocs_app) that holds only SELECT and INSERT on
// audit_events.
func (d *DB) CheckAuditTablePrivilege(ctx context.Context) (roleName string, isSuperuser, isAuditOwner, hasMutablePrivilege bool, err error) {
	err = d.Pool.QueryRow(ctx, `select current_user,
  exists (
    select 1 from pg_roles r
    where r.rolsuper and pg_has_role(current_user, r.oid, 'MEMBER')
  ),
  coalesce((
    select pg_has_role(current_user, c.relowner, 'MEMBER')
    from pg_class c
    where c.oid = to_regclass('audit_events')
  ), false),
  coalesce((
    select has_table_privilege(current_user, c.oid, 'UPDATE')
        or has_table_privilege(current_user, c.oid, 'DELETE')
        or has_table_privilege(current_user, c.oid, 'TRUNCATE')
    from pg_class c
    where c.oid = to_regclass('audit_events')
  ), false)`).Scan(&roleName, &isSuperuser, &isAuditOwner, &hasMutablePrivilege)
	return roleName, isSuperuser, isAuditOwner, hasMutablePrivilege, err
}

// WithTenant mirrors withTenant(). Keep fn short and free of outbound I/O.
func (d *DB) WithTenant(ctx context.Context, organisationID string, fn func(ctx context.Context) error) error {
	if !IsUUID(organisationID) {
		return errors.New("withTenant requires an organisation UUID")
	}
	// A system (owner) transaction is not a tenant scope: like TS, open a
	// separate tenant transaction rather than re-roling the owner tx.
	if s, ok := ScopeFrom(ctx); ok && s.OrganisationID != "" {
		if s.OrganisationID != organisationID {
			return ErrTenantScopeMismatch
		}
		return d.Tx(ctx, fn)
	}
	enforce, err := d.TenantRoleAvailable(ctx)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(WithoutScope(ctx), d.Pool, func(tx pgx.Tx) error {
		if enforce {
			_, err = tx.Exec(ctx, `select set_config('role', $1, true), set_config('app.organisation_id', $2, true)`, TenantRole, organisationID)
		} else {
			_, err = tx.Exec(ctx, `select set_config('app.organisation_id', $1, true)`, organisationID)
		}
		if err != nil {
			return err
		}
		return fn(context.WithValue(ctx, scopeKey{}, &Scope{OrganisationID: organisationID, Tx: tx}))
	})
}

// Tx mirrors db.transaction(): savepoint inside a scope, owner transaction
// outside. Inside fn, Q(ctx) is the (sub)transaction.
func (d *DB) Tx(ctx context.Context, fn func(ctx context.Context) error) error {
	if s, ok := ScopeFrom(ctx); ok {
		return pgx.BeginFunc(ctx, s.Tx, func(sp pgx.Tx) error {
			return fn(context.WithValue(ctx, scopeKey{}, &Scope{OrganisationID: s.OrganisationID, Tx: sp}))
		})
	}
	return pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		// Owner transaction: no tenant organisation, but Q(ctx) must still
		// resolve to tx. OrganisationID "" marks a system transaction.
		return fn(context.WithValue(ctx, scopeKey{}, &Scope{Tx: tx}))
	})
}

// SavepointIfScoped mirrors savepointIfScoped().
func (d *DB) SavepointIfScoped(ctx context.Context, work func(ctx context.Context) error) error {
	if _, ok := ScopeFrom(ctx); ok {
		return d.Tx(ctx, work)
	}
	return work(ctx)
}

// Args builds positional parameters for hand-written SQL fragments.
//
//	var a db.Args
//	where := "organisation_id = " + a.Add(orgID)
//	rows, err := q.Query(ctx, "select ... where "+where, a.Values()...)
type Args struct{ values []any }

// Add appends v and returns its placeholder ($n).
func (a *Args) Add(v any) string {
	a.values = append(a.values, v)
	return "$" + strconv.Itoa(len(a.values))
}

// Values returns the collected arguments.
func (a *Args) Values() []any { return a.values }

// And joins non-empty SQL conditions with AND (drizzle and()).
func And(conditions ...string) string {
	var parts []string
	for _, c := range conditions {
		if strings.TrimSpace(c) != "" {
			parts = append(parts, "("+c+")")
		}
	}
	return strings.Join(parts, " and ")
}

// IsNoRows reports pgx.ErrNoRows.
func IsNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// IsUniqueViolation reports SQLSTATE 23505.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// IsKeptRecord reports that a delete was refused because other records still
// need the row: a foreign key that restricts it, or the append-only audit
// history (migration 0013), which a foreign key may not clear either.
func IsKeptRecord(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.Code == "23503" || pgErr.Code == "23001" ||
		pgErr.Code == "P0001" && pgErr.Message == "audit_events is append-only"
}
