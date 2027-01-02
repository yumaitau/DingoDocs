# Backup and restore runbook

Treat PostgreSQL and object storage as one recovery set. Pause application writes or use storage and database snapshots with a shared recovery timestamp. Encrypt backups, restrict their service account, record checksums, copy them off-host, and test restoration on a schedule matching the organisation's recovery objectives.

Before restoring access, reconcile [client erasures](client-erasure.md) made after the backup. Database dumps and object archives remain until the operator expires them. Record the actual rotation dates for each store.

## Backup

1. Record the running release or image digest and check migration state:

```bash
DATABASE_URL="$DATABASE_URL" dingodocs migrate status
```

2. Dump PostgreSQL in custom format (`pg_dump -Fc`). Custom format supports selective restore and clean drops:

```bash
pg_dump -Fc "$DATABASE_URL" > dingodocs.dump
```

Or under Docker Compose:

```bash
docker compose exec -T postgres pg_dump -U dingodocs -Fc dingodocs > dingodocs.dump
```

3. Archive or snapshot the object store at the same recovery point, preserving object keys and permissions (`0700`/`0600` for local storage):

```bash
# Local volume under Docker Compose
docker run --rm -v dingodocs_app_storage:/data -v "$PWD":/backup alpine \
  tar -czf /backup/dingodocs-storage.tgz -C /data .
```

```bash
# Standalone binary with STORAGE_PROVIDER=local
tar -czf dingodocs-storage.tgz -C "$LOCAL_STORAGE_ROOT" .
```

For S3, MinIO, R2, or Azure Blob Storage, take a bucket/container snapshot or version-consistent replication checkpoint covering the exact prefix used by DingoDocs.

4. Record SHA-256 checksums for both artefacts and store them together off-host:

```bash
sha256sum dingodocs.dump dingodocs-storage.tgz > backup.sha256
```

5. Keep `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY` in your secret manager, apart from the backup files. Neither is in the dump. Without the same values, nobody who uses an authenticator app can sign in to the restored server: the page answers **That code was not accepted** and the log shows `auth.endpoint.error` for `/two-factor/verify-totp`. Stored integration credentials cannot be read either.

## Restore onto a fresh server

1. Provision an empty PostgreSQL 16+ server and an empty storage root with the recorded application release. Step 2 creates the database. If your provider has already created it, leave out the line `CREATE DATABASE`.
2. **Pre-create the tenant RLS role before running `pg_restore`.** `pg_dump` backs up a single database and does not include PostgreSQL cluster-wide roles. If `dingodocs_tenant` does not exist on the target server, `GRANT ... TO dingodocs_tenant` statements in the dump fail and row-level security will stay inactive. The application user is missing on a new server too. As a PostgreSQL superuser, run (substituting your application database user for `dingodocs_app`):

```sql
CREATE DATABASE dingodocs;
\c dingodocs
CREATE ROLE dingodocs_app LOGIN PASSWORD '<strong-random-password>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER DATABASE dingodocs OWNER TO dingodocs_app;
ALTER SCHEMA public OWNER TO dingodocs_app;
CREATE ROLE dingodocs_tenant NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT dingodocs_tenant TO dingodocs_app;
```

This sets up one account for everything. If the original server used [separate roles](deployment.md#separate-the-roles), create the database, run `deploy/postgres/separate-roles.sql` and set both passwords instead. Restore the dump as the superuser, with its connection instead of `$DATABASE_URL` in step 3. Then run the file again: it gives the restored tables to the right account. Migrate as `dingodocs_migrator`.

3. Verify backup checksums, then restore PostgreSQL and the matching storage archive:

```bash
sha256sum -c backup.sha256
pg_restore --clean --if-exists -d "$DATABASE_URL" dingodocs.dump
tar -xzf dingodocs-storage.tgz -C "$LOCAL_STORAGE_ROOT"
```

4. Check migration state and apply only migrations newer than the restored schema (if upgrading during recovery):

```bash
DATABASE_URL="$DATABASE_URL" dingodocs migrate status
DATABASE_URL="$DATABASE_URL" dingodocs migrate
```

5. Verify object storage integrity against the restored database before opening traffic (both commands are strictly read-only and exit `0` when clean or `1` when any file is missing or checksum-corrupted):

```bash
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-evidence
DATABASE_URL="$DATABASE_URL" STORAGE_PROVIDER="$STORAGE_PROVIDER" dingodocs verify-report-exports
```

For local storage, pass `LOCAL_STORAGE_ROOT="$LOCAL_STORAGE_ROOT"`; for S3, MinIO, R2, or Azure Blob Storage, pass the same `S3_*` or `AZURE_*` variables used by `dingodocs serve`. Use `--org <uuid>` to check one organisation, `--include-deleted` on `verify-evidence` to include soft-deleted non-destroyed evidence rows, or `--json` for machine-readable output.

6. Set the original `BETTER_AUTH_SECRET` and `INTEGRATION_ENCRYPTION_KEY`, start one application instance (`dingodocs serve`) and verify:
   - Startup logs show `db.tenant_rls.active` (not `db.tenant_rls.inactive`).
   - `GET /api/ready` returns HTTP `200` with `database: "ok"` and `storage: "ok"`.
   - Existing users can sign in, including one with an authenticator app, client portal boundaries still isolate clients, sampled evidence downloads and published report PDF/DOCX exports open cleanly, and background job counts look healthy.
7. Rotate any temporary recovery credentials and record the restore drill or incident outcome.

Never restore a database and object snapshot from different recovery points without a documented reconciliation; doing so can orphan or misassociate sensitive evidence.

## Organisation migration export

An organisation owner can download a checksummed migration export from **Imports & Exports**. It contains the organisation, member mappings, clients, engagements, approved and draft domain records, finding templates and provenance, findings, assets, scope versions and items, evidence metadata, report versions, notes, tasks, runbooks, audit events, and time entries. It deliberately excludes passwords, sessions, API and webhook secrets, encrypted provider credentials, and evidence or report binary objects.

Treat the JSON export and the matching private object-storage archive as one encrypted migration set. Verify the response `x-content-sha256` checksum, transfer both artefacts, and retain the source release and migration number. A migration restore must validate every referenced user and object checksum in an isolated environment before cutover. The operational `pg_dump` plus object snapshot remains the authoritative full disaster-recovery backup.
