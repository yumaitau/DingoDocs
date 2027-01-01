# Client portal guide

Client users receive a short-lived invitation for a named email address. Sign in with that same verified address, accept the invitation once, and enable MFA or a passkey. Contact the engagement team if the invitation expires or was sent to the wrong address; links must not be forwarded. If the firm requires an authenticator app, the first page after you accept is **Account security**. Set the app up there, save the recovery codes, then choose **Engagements**.

Client access is constrained to named contacts explicitly assigned to an engagement. To onboard a client contact, an administrator invites the client user from **Security and operations**, adds a contact on the client record (`/clients/<id>`) linked to that active client account, and grants per-engagement access from the engagement's **Client Portal** tab.

After signing in, use **Engagements** in the client portal to search shared records (use **Reset** to clear an active search) and review the latest approved scope, findings that have both been published and explicitly shared, permitted report versions, and evidence classified as client visible (which can be previewed or downloaded directly). On an engagement page, you can filter published findings by identifier, title, owner, asset, severity, and status, and download shared findings as **CSV** or **XLSX**. Draft findings, internal notes and QA comments, restricted or internal evidence, and unshared reports never appear. Client accounts and client-owned API keys cannot use organisation-wide application or REST routes.

### Read and save a report on a phone or keyboard

1. Open the shared engagement. Under **Published findings**, choose **Reset** if visible. This clears the search, status and severity. Set **Filter severity** to **Critical**, then switch to **High**. The count shows how many shared findings match.
2. With standard or administrator access, find the identifier, read **Recommended remediation** and enter a question under **Add comment**. Select **Post comment** once and check **Client discussion**. Changing filters temporarily hides the unfinished form. Reset the filters to return to it. Save before leaving or reloading. Read-only readers can ask their engagement contact for help.
3. Under **Reports**, check the title, version and publication state. Use **View report** for a browser preview, **PDF** to save a printable copy or **DOCX** for Word. Open the saved PDF and choose Print or Save as PDF in the viewer. Check the version on the pages before distributing it.
4. With a keyboard, use Tab and Shift+Tab to move between controls, arrow keys to choose a severity and Enter to follow a link or submit a focused button. Pressing Enter in a multiline comment starts another line. If a report disappears, ask the engagement team to check the account and version still shared.

![A Critical severity filter showing one of two published findings at 390 pixels](screenshots/portal-critical.png)

Each finding lists the assets it affects, and the finding search and downloads include them. For each shared finding, select an explicit remediation state: open, in progress, remediated, partially remediated, not remediated, or risk accepted. You can record the remediation owner and update note, upload client-visible remediation evidence (with immediate confirmation beside the upload control and automatic notification to the engagement team that proof of a fix has arrived), add a client discussion comment, and request a retest. When your assessing organisation has configured a Jira integration, you can also send a finding to Jira directly from the portal; otherwise the Jira button is hidden. These submissions are append-only history; a later update does not replace the earlier one. The engagement team sees each update with its note, owner and submitter on the finding.

A finding can have one open retest at a time, and a closed finding cannot be retested. **Cancel retest** withdraws a request, and you can ask again later. Comments show the names of your own contacts; replies from the engagement team appear as "Assessment team".

Shared report versions can be previewed in the browser, downloaded as **PDF** or **DOCX**, commented on, and approved from the portal while in client review. A client approval records the approving account and time. Published and superseded report versions remain available only while the engagement team keeps that version shared.

If **Approve report** says a screenshot is missing, the report stays in client review. Tell the report author which title and version you were reading. Open the corrected report and check the screenshot before approving it.

When a retest is requested, DingoDocs snapshots the original finding version and the latest remediation submission. The engagement team can schedule and assign the retest, attach evidence, keep internal notes separate from client-visible notes, record a comparison, and select an explicit outcome. They can also cancel it, with a reason you can read, and you are told when that happens. A cancelled retest leaves the finding as it was. Completing a retest versions the finding and creates a draft revision from the latest published report without changing the original report.

### Cleanup after testing

The engagement team can share what the test left in your systems, such as files, accounts or changed settings. Nothing is shared until they choose to. When they do, the engagement page shows **Cleanup after testing** with the type, host, description and status of each item, and who removed and checked it.

**Left in place** means the item is recorded as still there. **Removed** means somebody recorded its removal. **Verified removed** means somebody also checked that it is gone. You can read this list but not change it. If your own staff remove an item, tell the engagement team who did it and when. If the section is missing, no items have been shared. Ask the team if you need to know whether anything was left.

If a remediation upload hits the rate limit, wait for the displayed number of seconds and retry. If storage is full, keep the original file and contact the assessment team. A failed upload is not proof of delivery. Check that the filename appears under the finding.

For corrections, comment on the affected finding or contact the team. Check **Reports** for the published version and compare its number with the PDF or Word footer. A superseded copy is historical. Older downloads may have no printed version. Download the intended copy from the portal if unsure.

Use organisation-approved channels for urgent disclosure. Do not include credentials in filenames, comments, or support messages. Revoke unfamiliar sessions from **Security** and notify the engagement contact immediately.
