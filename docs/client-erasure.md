# Client erasure on local storage

Use this procedure after the organisation approves removal of a client's live work. It permanently deletes data. Removing a member, unlinking a contact or purging expired evidence alone leaves other client records in place.

## Review as the organisation owner

1. Open **Clients**, select the client and scroll to **Client erasure review**. Check the organisation, client and counts, including archived work. The counts include cleanup items, the record of what a test left in the client's systems. Read [Record what was left behind](user-guide.md#record-what-was-left-behind) and settle any item still in place first, because erasure deletes that record and not the item. The panel is read-only. Only the organisation owner sees it.
2. Check active evidence holds and the latest stored retain-until date in UTC across evidence, findings, reports and engagements. One future date or open hold blocks the whole client. A hold has no automatic end date. Follow the authorised hold process and wait for the recorded period to expire. Changing defaults does not change existing dates.
3. Ask your records lead to document any applicable legal or contractual retention, its basis and end date. DingoDocs cannot determine legal obligations. A blank date means no recorded deadline. It does not grant permission to delete.
4. If the client is owed a copy of its work, collect it first. In the portal, a contact can save the PDF and DOCX of each shared report and the findings as CSV or XLSX. Do not hand over the download from **Imports & Exports**. It holds the whole organisation, including your other clients.
5. Give the operator the preview command shown on the page. Agree a maintenance window and record approval against the organisation and client IDs. Identify copies outside the application and record their expiry separately.

![Owner review of a synthetic client's records and retention dates](screenshots/client-erasure.png)

## Preview as the installation operator

Use the installed binary with the application's PostgreSQL database and mounted local evidence and export volume. The command requires operator access to both. Web permissions alone do not run it. Use the normal private configuration for `DATABASE_URL`. Set `STORAGE_PROVIDER=local` (the default) and explicitly set `LOCAL_STORAGE_ROOT` to the absolute path of the existing volume. The server's relative default of `./storage/data` is insufficient here. Remote providers and mixed storage require a separate provider-specific review.

Use the owner's command or substitute the two UUIDs below. Neither ID has a default. Omitting `--confirm` previews without deleting. The preview includes file and job counts. Jobs include completed and queued records. Active workers must finish before removal.

```sh
dingodocs erase-client --org "$ORG_ID" --client "$CLIENT_ID"
```

The removal covers the profile, contacts, portal grants, engagements and their dependent records, findings and revisions, evidence and annotations, imports, reports and versions, client report templates, programs, opportunities, risk matrices and SLA policies. It includes linked comments, client and engagement saved views, AI drafts linked through audit events, identifiable notification and webhook deliveries and associated jobs. It removes **every file** in the local organisation/client directory, including superseded exports no longer listed in the database. Verify the directory belongs solely to this client.

## Remove and verify

1. Stop all servers, dispatchers, scheduled tasks and other writers using this installation. Check the storage mount. Repeat the preview offline. Resolve missing files, storage mismatches or running jobs before proceeding. Use `verify-evidence` and `verify-report-exports --all` for storage discrepancies. If anything has changed, review it with the owner again.
2. Only after approval, supply `--confirm` with `ERASE:` followed by the same lowercase client UUID. Use a new, protected receipt file outside the client directory.

```sh
umask 077
dingodocs erase-client --org "$ORG_ID" --client "$CLIENT_ID" \
  --confirm "ERASE:$CLIENT_ID" > client-removal.json
```

3. Require a successful exit and a receipt with `status` equal to `completed`. Repeat the preview to retrieve the stored receipt. Check the identifiers, UTC timestamp, counts and exclusions. Verify the client directory is absent. Restart services and check the client list, search, portal and report links. Audit entries `client.erasure.pending` and `client.erasure.completed` record the operation. Record the operator and approval reference in your change log. In **Settings**, remove the client's portal accounts under **Members, roles, and sessions**. They stay active members of your organisation until you do, although no engagement is left for them to open.
4. If the status is `storage pending`, the database removal has committed. Keep writers stopped. Restore access to the original volume and repeat the same confirmed command. The empty `.erasure-*.pending` file at the storage root identifies the original volume. Leave it in place. If the marker is missing, reconcile storage and audit records before taking further action. A blocked or pending preview is never a completion receipt.

## What the client record proves

Give the client the reviewed completion JSON with the separate records decision and backup expiry schedule. It confirms removal of the scoped live records and local directory. It does not certify physical overwriting or complete erasure everywhere.

- Audit events of cleanup items keep the hosts, descriptions and names that were recorded or changed.
- Append-only audit history remains, including earlier events that may contain names or email addresses. Shared accounts, past invitations with their email addresses and organisation-wide records remain. Removing a member ends their access but does not delete the account. Review disconnected free text, unlinked AI drafts, reused templates and shared identities separately.
- Check downloads, sent messages, external integrations, forwarded logs, snapshots, replicas and exports outside the directory. DingoDocs cannot recall delivered copies.
- Existing database dumps, transaction logs and storage backups can still contain the client. DingoDocs sets **no automatic expiry** for operator-created backups. Without an external rotation policy, copies may remain indefinitely. Record the last affected copy and its actual expiry for each store. If unknown, report it as unknown. After a [restore](backup-restore.md), reconcile all subsequent erasures before reopening access.

## Upgrade

No migration, automatic deletion, permission change or new server setting. Upgrade the server and operator binary together. The review includes older and soft-deleted rows. Backups of earlier versions still require the same reconciliation.
