package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"dingodocs/internal/db"
	"dingodocs/internal/db/migrations"
)

// The guide (docs/deployment.md, "PostgreSQL roles and row-level security")
// names one file for the hand-over. These tests run that file, and the guide's
// way back, against an installation that one superuser has owned so far and
// against an empty database. Roles belong to the whole server, so the two
// sign-in roles get names of their own here.

const handOverScript = "deploy/postgres/separate-roles.sql"

type rolesFixture struct {
	t                    *testing.T
	ctx                  context.Context
	admin                *pgxpool.Pool // the test database, as the superuser
	base                 *url.URL
	password             string
	ownerRole, appRole   string
	names                *strings.Replacer
	ownerPool, appPool   *pgxpool.Pool
	script, guide, dbURL string
}

func newRolesFixture(t *testing.T) *rolesFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	base, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var random [6]byte
	_, _ = rand.Read(random[:])
	suffix := hex.EncodeToString(random[:])
	f := &rolesFixture{
		t: t, ctx: context.Background(), base: base, password: "pw_" + suffix,
		ownerRole: "dd_owner_" + suffix, appRole: "dd_app_" + suffix,
	}
	f.names = strings.NewReplacer("dingodocs_migrator", f.ownerRole, "dingodocs_app", f.appRole)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	f.script, f.guide = f.names.Replace(read(handOverScript)), read("docs/deployment.md")

	server, err := pgxpool.New(f.ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	var super bool
	if err := server.QueryRow(f.ctx, `select rolsuper from pg_roles where rolname = current_user`).Scan(&super); err != nil {
		t.Fatal(err)
	}
	if !super {
		t.Skip("TEST_DATABASE_URL does not connect as a superuser")
	}
	name := "dingodocs_roles_" + suffix + "_e2e"
	if _, err := server.Exec(f.ctx, "create database "+name+" template template0"); err != nil {
		t.Fatal(err)
	}
	// Roles can only be dropped once the database with their objects is gone.
	t.Cleanup(func() {
		for _, stmt := range []string{
			"drop database if exists " + name + " with (force)",
			"drop role if exists " + f.appRole, "drop role if exists " + f.ownerRole,
		} {
			if _, err := server.Exec(context.Background(), stmt); err != nil {
				t.Errorf("%s: %v", stmt, err)
			}
		}
	})
	u := *base
	u.Path = "/" + name
	f.dbURL = u.String()
	f.admin = f.connect(nil)
	return f
}

func (f *rolesFixture) connect(user *url.Userinfo) *pgxpool.Pool {
	f.t.Helper()
	u, _ := url.Parse(f.dbURL)
	if user != nil {
		u.User = user
	}
	pool, err := pgxpool.New(f.ctx, u.String())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(pool.Close)
	return pool
}

// runSQL sends a whole file at once, as psql -f does statement by statement.
func (f *rolesFixture) runSQL(sql string) {
	f.t.Helper()
	conn, err := pgx.Connect(f.ctx, f.dbURL)
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close(f.ctx)
	if _, err := conn.Exec(f.ctx, sql, pgx.QueryExecModeSimpleProtocol); err != nil {
		f.t.Fatal(err)
	}
}

// setPasswords is the guide's \password step, and opens both connections.
func (f *rolesFixture) setPasswords() {
	f.t.Helper()
	for _, role := range []string{f.ownerRole, f.appRole} {
		f.runSQL("alter role " + role + " password '" + f.password + "'")
	}
	f.ownerPool = f.connect(url.UserPassword(f.ownerRole, f.password))
	f.appPool = f.connect(url.UserPassword(f.appRole, f.password))
}

func (f *rolesFixture) migrate(pool *pgxpool.Pool, fsys fs.FS, want ...string) {
	f.t.Helper()
	result, err := Run(f.ctx, pool, fsys)
	if err != nil {
		f.t.Fatalf("migrate: %v", err)
	}
	if strings.Join(result.Applied, ",") != strings.Join(want, ",") {
		f.t.Fatalf("applied %v, want %v", result.Applied, want)
	}
}

func refused(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501"
}

// checkApplication does what `dingodocs serve` needs, and what it must not do.
func (f *rolesFixture) checkApplication() {
	f.t.Helper()
	database := db.New(f.appPool)
	_, super, owner, mutable, err := database.CheckAuditTablePrivilege(f.ctx)
	if err != nil || super || owner || mutable {
		f.t.Fatalf("audit table: superuser %v, owner %v, can change %v, err %v", super, owner, mutable, err)
	}
	if active, err := database.TenantRoleAvailable(f.ctx); err != nil || !active {
		f.t.Fatalf("row-level security active %v, err %v", active, err)
	}
	var org string
	if err := f.appPool.QueryRow(f.ctx, `insert into organisations (name, slug) values ('Roles', $1) returning id`, "roles-"+f.password).Scan(&org); err != nil {
		f.t.Fatalf("create organisation: %v", err)
	}
	if err := database.WithTenant(f.ctx, org, func(ctx context.Context) error {
		if _, err := database.Q(ctx).Exec(ctx, `insert into clients (organisation_id, name) values ($1, 'Roles client')`, org); err != nil {
			return err
		}
		_, err := database.Q(ctx).Exec(ctx, `insert into audit_events (organisation_id, action, target_type) values ($1, 'roles.tested', 'organisation')`, org)
		return err
	}); err != nil {
		f.t.Fatalf("write inside the organisation: %v", err)
	}
	// Adopting session limits changes this row; work inside an organisation may not.
	if _, err := f.appPool.Exec(f.ctx, `update installation_settings set updated_at = now()`); err != nil {
		f.t.Errorf("session limits as the application: %v", err)
	}
	if err := pgx.BeginFunc(f.ctx, f.appPool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, "set local role dingodocs_tenant"); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `update installation_settings set updated_at = now()`)
		return err
	}); !refused(err) {
		f.t.Errorf("session limits as dingodocs_tenant: %v, want permission denied", err)
	}
	// The server tidies the delivery queue; work inside an organisation may not.
	if _, err := f.appPool.Exec(f.ctx, `delete from siem_deliveries where status = 'delivered'`); err != nil {
		f.t.Errorf("tidy deliveries as the application: %v", err)
	}
	if err := pgx.BeginFunc(f.ctx, f.appPool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, "set local role dingodocs_tenant"); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `delete from siem_deliveries`)
		return err
	}); !refused(err) {
		f.t.Errorf("tidy deliveries as dingodocs_tenant: %v, want permission denied", err)
	}
	// Background work reads across organisations.
	var clients, events int
	if err := f.appPool.QueryRow(f.ctx, `select (select count(*) from clients where organisation_id=$1), (select count(*) from audit_events where organisation_id=$1)`, org).Scan(&clients, &events); err != nil || clients != 1 || events != 1 {
		f.t.Fatalf("read %d clients and %d events, err %v", clients, events, err)
	}
	for _, role := range []string{f.appRole, "dingodocs_tenant"} {
		for _, stmt := range []string{
			`update audit_events set action = 'changed'`, `delete from audit_events`, `truncate audit_events cascade`,
			`alter table audit_events disable trigger all`, `delete from installation_settings`, `create table public.extra (id int)`,
		} {
			err := pgx.BeginFunc(f.ctx, f.appPool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(f.ctx, "set local role "+role); err != nil {
					return err
				}
				_, err := tx.Exec(f.ctx, stmt)
				return err
			})
			if !refused(err) {
				f.t.Errorf("%s as %s: %v, want permission denied", stmt, role, err)
			}
		}
	}
}

// migrationsWith returns the embedded migrations up to and including last,
// plus one more file when extra is set.
func migrationsWith(t *testing.T, last, extra string) fs.FS {
	t.Helper()
	files := fstest.MapFS{}
	all, err := Read(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	add := func(tag string, when int64, body []byte) {
		files[tag+".sql"] = &fstest.MapFile{Data: body}
		entries = append(entries, map[string]any{"idx": len(entries), "when": when, "tag": tag, "breakpoints": true})
	}
	for _, m := range all {
		body, _ := fs.ReadFile(migrations.FS, m.Tag+".sql")
		add(m.Tag, m.FolderMillis, body)
		if m.Tag == last {
			break
		}
	}
	if extra != "" {
		add("9999_next", all[len(all)-1].FolderMillis+1, []byte(extra))
	}
	raw, _ := json.Marshal(map[string]any{"entries": entries})
	files["meta/_journal.json"] = &fstest.MapFile{Data: raw}
	return files
}

func tagsAfter(t *testing.T, last string) []string {
	t.Helper()
	all, err := Read(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for i, m := range all {
		if m.Tag == last {
			for _, later := range all[i+1:] {
				tags = append(tags, later.Tag)
			}
			return tags
		}
	}
	t.Fatalf("no migration %s", last)
	return nil
}

// The last migration before the guide recommended separate roles.
const oldInstallation = "0025_cleanup_items"

const nextMigration = `CREATE TABLE "roles_next" ("id" serial PRIMARY KEY, "note" text);--> statement-breakpoint
ALTER TABLE "clients" ADD COLUMN "roles_next" text;--> statement-breakpoint
ALTER TYPE "public"."severity" ADD VALUE IF NOT EXISTS 'roles_next';--> statement-breakpoint
CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$;`

func TestHandOverOfAnExistingInstallation(t *testing.T) {
	f := newRolesFixture(t)
	f.migrate(f.admin, migrationsWith(t, oldInstallation, ""), func() []string {
		all, _ := Read(migrationsWith(t, oldInstallation, ""))
		var tags []string
		for _, m := range all {
			tags = append(tags, m.Tag)
		}
		return tags
	}()...)

	// New roles alone are not enough: the tables still belong to the superuser.
	f.runSQL("create role " + f.ownerRole + " login; create role " + f.appRole + " login bypassrls;" +
		"grant all on schema public to " + f.ownerRole + ";" +
		"do $$ begin execute format('grant create on database %I to " + f.ownerRole + "', current_database()); end $$")
	f.setPasswords()
	if _, err := Run(f.ctx, f.ownerPool, migrations.FS); !refused(err) || !strings.Contains(err.Error(), "drizzle") {
		t.Fatalf("migrate without the hand-over: %v, want permission denied for schema drizzle", err)
	}

	f.runSQL(f.script)
	f.migrate(f.ownerPool, migrations.FS, tagsAfter(t, oldInstallation)...)
	f.runSQL(f.script)
	f.checkApplication()

	var left int
	if err := f.admin.QueryRow(f.ctx, `select count(*) from (
		select relowner o from pg_class where relnamespace in ('public'::regnamespace, 'drizzle'::regnamespace)
		union all select typowner from pg_type where typnamespace in ('public'::regnamespace, 'drizzle'::regnamespace)
		union all select proowner from pg_proc where pronamespace in ('public'::regnamespace, 'drizzle'::regnamespace)
		union all select nspowner from pg_namespace where nspname in ('public', 'drizzle')
	) x where pg_get_userbyid(o) <> $1`, f.ownerRole).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d objects not handed over, err %v", left, err)
	}

	// The migration after that needs no further step.
	f.migrate(f.ownerPool, migrations.FS)
	f.migrate(f.ownerPool, migrationsWith(t, "", nextMigration), "9999_next")
	if _, err := f.appPool.Exec(f.ctx, `insert into roles_next (note) values ('x')`); err != nil {
		t.Fatalf("application and a later table: %v", err)
	}

	// The guide's way back, as the superuser that owned everything before.
	block := regexp.MustCompile("(?s)```sql\n([^`]*REASSIGN OWNED BY[^`]*)```").FindStringSubmatch(f.guide)
	if block == nil {
		t.Fatal("docs/deployment.md has no block with REASSIGN OWNED BY")
	}
	f.appPool.Close()
	f.ownerPool.Close()
	f.runSQL(f.names.Replace(block[1]))
	f.migrate(f.admin, migrationsWith(t, "", nextMigration))
	var roles int
	if err := f.admin.QueryRow(f.ctx, `select count(*) from pg_roles where rolname in ($1, $2)`, f.ownerRole, f.appRole).Scan(&roles); err != nil || roles != 0 {
		t.Fatalf("%d roles left after going back, err %v", roles, err)
	}
}

func TestSeparateRolesOnANewDatabase(t *testing.T) {
	f := newRolesFixture(t)
	f.runSQL(f.script)
	f.setPasswords()
	all, _ := Read(migrations.FS)
	var tags []string
	for _, m := range all {
		tags = append(tags, m.Tag)
	}
	f.migrate(f.ownerPool, migrations.FS, tags...)
	f.runSQL(f.script)
	f.checkApplication()
	f.migrate(f.ownerPool, migrations.FS)
}

func TestHandOverRefusesAnApplicationRoleWithTheRightsOfTheOwner(t *testing.T) {
	f := newRolesFixture(t)
	f.runSQL(f.script)
	f.runSQL("grant " + f.ownerRole + " to " + f.appRole)
	if _, err := f.admin.Exec(f.ctx, f.script, pgx.QueryExecModeSimpleProtocol); err == nil || !strings.Contains(err.Error(), "is a member of") {
		t.Fatalf("got %v, want a refusal", err)
	}
}

// The guide has to name the file that the tests above run.
func TestGuideNamesTheHandOverScript(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "deployment.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(guide), handOverScript) {
		t.Fatalf("docs/deployment.md does not name %s", handOverScript)
	}
}
