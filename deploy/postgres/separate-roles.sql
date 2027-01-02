-- Separate PostgreSQL roles for DingoDocs.
--
-- The steps around this file are in docs/deployment.md, "PostgreSQL roles and
-- row-level security". Run it while DingoDocs is stopped, in the DingoDocs
-- database, as a superuser. On managed PostgreSQL, run it as the administrator
-- of the server. Run it once before `dingodocs migrate` and once after it:
--
--   psql "<administrator connection URI>" -v ON_ERROR_STOP=1 -f separate-roles.sql
--
-- It works on a new, empty database and on one that is in use. It can be run
-- again at any time. Everything happens in one transaction: after an error,
-- nothing has changed. It reads and changes no rows.
--
--   dingodocs_migrator  owns the tables and runs `dingodocs migrate`
--   dingodocs_app       runs `dingodocs serve`, owns nothing, and can only read
--                       and add audit events
--   dingodocs_tenant    row-level security; nobody signs in with it
--
-- New roles have no password, so nobody can sign in with them until you set one.
-- The database must belong to DingoDocs alone: everything in the schemas
-- public and drizzle is handed over, except what belongs to an extension.

BEGIN;

-- Give up instead of waiting behind a DingoDocs that is still running.
SET LOCAL lock_timeout = '15s';
SET LOCAL search_path = pg_catalog;

DO $roles$
DECLARE
  owner_role constant name := 'dingodocs_migrator';
  app_role constant name := 'dingodocs_app';
  -- This name is fixed in the application.
  tenant_role constant name := 'dingodocs_tenant';

  is_superuser constant boolean := (SELECT rolsuper FROM pg_roles WHERE rolname = current_user);
  -- PostgreSQL 15 has no separate right to switch to a role.
  switch_right constant text :=
    CASE WHEN current_setting('server_version_num')::int >= 160000 THEN 'SET' ELSE 'MEMBER' END;
  item record;
BEGIN
  -- The lock that `dingodocs migrate` takes.
  PERFORM pg_advisory_xact_lock(1376323284);

  IF current_user IN (owner_role, app_role) THEN
    RAISE EXCEPTION 'run this as the administrator of the server, not as %', current_user;
  END IF;
  FOR item IN SELECT rolname FROM pg_roles WHERE rolname IN (owner_role, app_role, tenant_role) AND rolsuper LOOP
    RAISE EXCEPTION 'role % is a superuser, so it cannot be one of the separate roles', item.rolname;
  END LOOP;

  -- 1. Roles
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = owner_role) THEN
    EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', owner_role);
  END IF;
  -- Sign-in, API keys, SCIM and background jobs work across organisations, so
  -- the application role needs BYPASSRLS. Work inside an organisation switches
  -- to dingodocs_tenant, which has no BYPASSRLS.
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = app_role) THEN
    EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS', app_role);
  ELSIF NOT (SELECT rolbypassrls FROM pg_roles WHERE rolname = app_role) THEN
    EXECUTE format('ALTER ROLE %I BYPASSRLS', app_role);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = tenant_role) THEN
    EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', tenant_role);
  END IF;
  FOR item IN SELECT unnest(ARRAY[owner_role, app_role]) AS member LOOP
    IF NOT pg_has_role(item.member, tenant_role, switch_right) THEN
      EXECUTE format('GRANT %I TO %I', tenant_role, item.member);
    END IF;
  END LOOP;

  -- Without a superuser, only a member of both the present and the new owner
  -- may hand something over.
  IF NOT is_superuser THEN
    FOR item IN
      SELECT owner_role AS role_name
      UNION
      SELECT r.rolname
      FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
      WHERE c.relnamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('public', 'drizzle'))
        AND c.relkind IN ('r', 'p')
        AND r.rolname <> current_user
        AND NOT EXISTS (SELECT 1 FROM pg_depend d
          WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
    LOOP
      EXECUTE format('GRANT %I TO %I', item.role_name, current_user);
    END LOOP;
  END IF;

  -- 2. Database and schemas
  EXECUTE format('GRANT CONNECT, CREATE, TEMPORARY ON DATABASE %I TO %I', current_database(), owner_role);
  EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', current_database(), app_role);
  IF (SELECT pg_get_userbyid(datdba) = app_role FROM pg_database WHERE datname = current_database()) THEN
    EXECUTE format('ALTER DATABASE %I OWNER TO %I', current_database(), owner_role);
  END IF;
  FOR item IN
    SELECT nspname FROM pg_namespace
    WHERE nspname IN ('public', 'drizzle') AND pg_get_userbyid(nspowner) <> owner_role
  LOOP
    EXECUTE format('ALTER SCHEMA %I OWNER TO %I', item.nspname, owner_role);
  END LOOP;
  EXECUTE format('REVOKE CREATE ON SCHEMA public FROM PUBLIC, %I', app_role);
  EXECUTE format('GRANT USAGE ON SCHEMA public TO %I, %I', app_role, tenant_role);

  -- 3. Hand over what exists. Indexes, and sequences that belong to a column,
  -- follow their table.
  FOR item IN
    SELECT c.oid::regclass AS object
    FROM pg_class c
    WHERE c.relnamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('public', 'drizzle'))
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
      AND pg_get_userbyid(c.relowner) <> owner_role
      AND NOT EXISTS (SELECT 1 FROM pg_depend d
        WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
          AND (d.deptype = 'e' OR (c.relkind = 'S' AND d.deptype IN ('a', 'i') AND d.refobjsubid > 0)))
    ORDER BY c.oid
  LOOP
    EXECUTE format('ALTER TABLE %s OWNER TO %I', item.object, owner_role);
  END LOOP;
  FOR item IN
    SELECT t.oid::regtype AS object
    FROM pg_type t LEFT JOIN pg_class c ON c.oid = t.typrelid
    WHERE t.typnamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('public', 'drizzle'))
      AND (t.typtype IN ('e', 'd', 'r') OR (t.typtype = 'c' AND c.relkind = 'c'))
      AND pg_get_userbyid(t.typowner) <> owner_role
      AND NOT EXISTS (SELECT 1 FROM pg_depend d
        WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('ALTER TYPE %s OWNER TO %I', item.object, owner_role);
  END LOOP;
  FOR item IN
    SELECT p.oid::regprocedure AS object
    FROM pg_proc p
    WHERE p.pronamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('public', 'drizzle'))
      AND pg_get_userbyid(p.proowner) <> owner_role
      AND NOT EXISTS (SELECT 1 FROM pg_depend d
        WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('ALTER ROUTINE %s OWNER TO %I', item.object, owner_role);
  END LOOP;

  -- 4. Rights on what exists, and on what later migrations create
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I, %I', app_role, tenant_role);
  EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I, %I', app_role, tenant_role);
  EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
    'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I, %I', owner_role, app_role, tenant_role);
  EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
    'GRANT USAGE, SELECT ON SEQUENCES TO %I, %I', owner_role, app_role, tenant_role);

  -- 5. Tables with fewer rights. They are missing before the first migration,
  -- which is one reason to run this file again after it.
  IF to_regclass('public.audit_events') IS NOT NULL THEN
    EXECUTE format('REVOKE ALL ON TABLE public.audit_events FROM PUBLIC, %I, %I', app_role, tenant_role);
    EXECUTE format('GRANT SELECT, INSERT ON TABLE public.audit_events TO %I, %I', app_role, tenant_role);
  END IF;
  IF to_regclass('public.siem_deliveries') IS NOT NULL THEN
    EXECUTE format('REVOKE ALL ON TABLE public.siem_deliveries FROM PUBLIC, %I, %I', app_role, tenant_role);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.siem_deliveries TO %I', app_role);
    EXECUTE format('GRANT INSERT ON TABLE public.siem_deliveries TO %I', tenant_role);
  END IF;
  IF to_regclass('public.installation_settings') IS NOT NULL THEN
    EXECUTE format('REVOKE ALL ON TABLE public.installation_settings FROM PUBLIC, %I, %I', app_role, tenant_role);
    EXECUTE format('GRANT SELECT, UPDATE ON TABLE public.installation_settings TO %I', app_role);
    EXECUTE format('GRANT SELECT ON TABLE public.installation_settings TO %I', tenant_role);
  END IF;

  -- 6. Check the result. An error here undoes everything above.
  IF pg_has_role(app_role, owner_role, 'MEMBER') THEN
    RAISE EXCEPTION '% is a member of %, so it has the rights of the owner. Revoke that membership first', app_role, owner_role;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolsuper AND pg_has_role(app_role, oid, 'MEMBER')) THEN
    RAISE EXCEPTION '% is a member of a superuser role. Revoke that membership first', app_role;
  END IF;
  IF to_regclass('public.audit_events') IS NOT NULL
    AND (has_table_privilege(app_role, 'public.audit_events', 'UPDATE, DELETE, TRUNCATE')
      OR has_any_column_privilege(app_role, 'public.audit_events', 'UPDATE')) THEN
    RAISE EXCEPTION '% can still change audit_events through another role. Revoke that membership first', app_role;
  END IF;
  RAISE NOTICE 'DingoDocs roles: % owns the tables, % runs the application', owner_role, app_role;
  IF to_regclass('public.siem_deliveries') IS NULL THEN
    RAISE NOTICE 'Next: run dingodocs migrate as %, then this file again', owner_role;
  END IF;
END
$roles$;

COMMIT;
