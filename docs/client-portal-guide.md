# Client portal guide

Client users receive a short-lived invitation for a named email address. Sign in with that same verified address, accept the invitation once, and enable MFA or a passkey. Contact the engagement team if the invitation expires or was sent to the wrong address; links must not be forwarded.

Client access is constrained to named contacts explicitly assigned to an engagement. To onboard a client contact, an administrator invites the client user from **Security and operations**, adds a contact on the client record (`/clients/<id>`) linked to that active client account, and grants per-engagement access from the engagement's **Client Portal** tab.

After signing in, use **Engagements** in the client portal to search shared records (use **Reset** to clear an active search) and review the latest approved scope, findings that have both been published and explicitly shared, permitted report versions, and evidence classified as client visible (which can be previewed or downloaded directly). On an engagement page, you can filter published findings by identifier, title, owner, asset, severity, and status, and download shared findings as **CSV** or **XLSX**. Draft findings, internal notes and QA comments, restricted or internal evidence, and unshared reports never appear. Client accounts and client-owned API keys cannot use organisation-wide application or REST routes.

Each finding lists the assets it affects, and the finding search and downloads include them. For each shared finding, select an explicit remediation state: open, in progress, remediated, partially remediated, not remediated, or risk accepted. You can record the remediation owner and update note, upload client-visible remediation evidence, add a client discussion comment, and request a retest. These submissions are append-only history; a later update does not replace the earlier one. The engagement team sees each update with its note, owner and submitter on the finding.

A finding can have one open retest at a time, and a closed finding cannot be retested. **Cancel retest** withdraws a request, and you can ask again later. Comments show the names of your own contacts; replies from the engagement team appear as "Assessment team".

Shared report versions can be previewed in the browser, downloaded as **PDF** or **DOCX**, commented on, and approved from the portal while in client review. A client approval records the approving account and time. Published and superseded report versions remain available only while the engagement team keeps that version shared.

When a retest is requested, DingoDocs snapshots the original finding version and the latest remediation submission. The engagement team can schedule and assign the retest, attach evidence, keep internal notes separate from client-visible notes, record a comparison, and select an explicit outcome. They can also cancel it, with a reason you can read, and you are told when that happens. A cancelled retest leaves the finding as it was. Completing a retest versions the finding and creates a draft revision from the latest published report without changing the original report.

Use organisation-approved channels for urgent disclosure. Do not include credentials in filenames, comments, or support messages. Revoke unfamiliar sessions from **Security** and notify the engagement contact immediately.
