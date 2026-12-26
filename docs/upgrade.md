# Upgrade runbook

Read release notes and migration SQL, confirm supported Go and PostgreSQL versions (plus Node.js if building the SPA from source), and create a coordinated database/storage backup. Rehearse the upgrade on a restored staging copy and run migrations, seed idempotency checks, unit/integration tests, a production build, browser tests, and a representative report export.

For deployment, drain writes, run the one-shot migration service once, deploy the pinned image digest, then verify liveness, readiness/job counts, sign-in and MFA, tenant boundaries, evidence access, report checksums, SMTP, and configured identity providers. Watch structured logs and dead-letter jobs through the observation window.

Application images can roll back only while the migrated schema remains backward compatible. Otherwise stop the service and restore the coordinated backup. Never reverse migration SQL against production data without a separately reviewed recovery plan.

## Evidence custody and report revisions (migration 0017)

Drain the old web and worker processes before resuming writes. Apply 0017, then start both from the same release. An older retention worker can still record destruction before storage succeeds. On versioned S3-compatible buckets, the worker needs permission to list bucket versions and delete object versions for the evidence prefix. Object Lock or missing permissions leave evidence pending. Inspect and retry dead-lettered `retention.delete` jobs after resolving the provider error.

For historical destruction records, run this read-only inventory on the restored database. Compare each exact storage key against the matching local object root or bucket, including all object versions and delete markers. Confirm bucket identity and listing permissions before treating an absent key as destroyed.

```sql
SELECT e.organisation_id, e.id, e.storage_provider, e.storage_key,
       e.retention_status, e.deleted_at,
       EXISTS (SELECT 1 FROM evidence_legal_holds h
               WHERE h.evidence_id = e.id AND h.released_at IS NULL) AS active_hold
FROM evidence e
WHERE e.retention_status IN ('destroyed', 'deletion_pending')
ORDER BY e.organisation_id, e.id;
```

Preserve remaining objects with active holds. Reconcile mismatches with the records owner and retain the original audit history. Archived reports disappear from portal views after this upgrade. Existing sign-offs and delivered exports require separate review where the approved version, summary or redaction is in doubt.

Migration 0017 snapshots the currently configured redaction terms for each report’s current version. Earlier releases did not record terms removed before the upgrade. Restore any such terms to the effective report configuration before refreshing or creating revisions. Each new snapshot carries its effective terms forward, including terms later removed from the defaults. An already delivered copy keeps its original contents.
