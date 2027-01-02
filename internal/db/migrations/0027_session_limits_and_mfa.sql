-- Installation-wide session limits and session authentication provenance.
--
-- New installations default to a 15-minute idle timeout and a 12-hour absolute
-- limit. Existing installations (any populated users, organisations or
-- audit_events table) preserve the prior 8-hour idle / 12-hour absolute limits
-- so upgrades do not unexpectedly shorten active sessions.
--
-- installation_settings is a singleton configuration table without RLS.
CREATE TABLE IF NOT EXISTS "installation_settings" (
	"id" boolean PRIMARY KEY DEFAULT true NOT NULL,
	"session_idle_seconds" integer NOT NULL,
	"session_absolute_seconds" integer NOT NULL,
	"session_limits_source" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "installation_settings_singleton" CHECK ("id"),
	CONSTRAINT "installation_settings_idle_range" CHECK ("session_idle_seconds" BETWEEN 60 AND 86400),
	CONSTRAINT "installation_settings_absolute_range" CHECK ("session_absolute_seconds" BETWEEN 900 AND 86400),
	CONSTRAINT "installation_settings_idle_lte_absolute" CHECK ("session_idle_seconds" <= "session_absolute_seconds"),
	CONSTRAINT "installation_settings_source_valid" CHECK ("session_limits_source" IN ('new_install_default', 'legacy_preserved', 'configured'))
);
--> statement-breakpoint
INSERT INTO "installation_settings" ("id", "session_idle_seconds", "session_absolute_seconds", "session_limits_source")
SELECT
	true,
	CASE
		WHEN EXISTS (SELECT 1 FROM "users")
		  OR EXISTS (SELECT 1 FROM "organisations")
		  OR EXISTS (SELECT 1 FROM "audit_events")
		THEN 28800
		ELSE 900
	END,
	43200,
	CASE
		WHEN EXISTS (SELECT 1 FROM "users")
		  OR EXISTS (SELECT 1 FROM "organisations")
		  OR EXISTS (SELECT 1 FROM "audit_events")
		THEN 'legacy_preserved'
		ELSE 'new_install_default'
	END
ON CONFLICT ("id") DO NOTHING;
--> statement-breakpoint
REVOKE ALL ON TABLE "installation_settings" FROM PUBLIC;
--> statement-breakpoint
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_tenant') THEN
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE "installation_settings" FROM dingodocs_tenant;
    GRANT SELECT ON TABLE "installation_settings" TO dingodocs_tenant;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE WARNING 'dingodocs: cannot update privileges on installation_settings for dingodocs_tenant (%)', SQLERRM;
END $$;
--> statement-breakpoint
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dingodocs_app') THEN
    GRANT SELECT, UPDATE ON TABLE "installation_settings" TO dingodocs_app;
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE WARNING 'dingodocs: cannot grant SELECT, UPDATE on installation_settings to dingodocs_app (%)', SQLERRM;
END $$;
--> statement-breakpoint
-- Nullable session authentication provenance columns (forward- and
-- backward-compatible on rollback).
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "auth_method" text;
--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "auth_provider_id" text;
--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "auth_issuer" text;
--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "auth_client_id" text;
--> statement-breakpoint
-- Verified tenant claim of the identity provider (Google hd, Microsoft tid).
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "auth_tenant" text;
--> statement-breakpoint
-- The longest inactivity this session may ever have. It is only ever lowered,
-- so a server that still holds longer limits can't lengthen the session again.
-- NULL (row written by an earlier version) means the limits of that version.
ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "idle_limit_seconds" integer;
--> statement-breakpoint
-- true: the authenticator has verified the user (PIN, fingerprint or face) at
-- least once. false: it has only been used without. NULL: not known yet.
ALTER TABLE "passkeys" ADD COLUMN IF NOT EXISTS "user_verified" boolean;
