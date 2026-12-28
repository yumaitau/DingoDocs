package engagements

import (
	"testing"

	"dingodocs/internal/httpx"
)

// A step's links are the record of what a test found, so an update that does
// not mention them must not remove them.
func TestRunbookStepUpdateKeepsUnmentionedLinks(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, consultant := e.user("Links Owner"), e.user("Links Consultant")
	e.member(org, owner, "organisation_owner")
	e.member(org, consultant, "consultant")
	client := e.client(org, "Harbour Links Co")
	eng := e.engagement(org, client, "testing", "")
	e.engagementMember(org, eng, consultant, "consultant")
	finding, evidence, task, runbook, step := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
	e.exec(`insert into findings (id, organisation_id, engagement_id, identifier, title, severity) values ($1,$2,$3,'L-1','Linked finding','high')`, finding, org, eng)
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title) values ($1,$2,$3,'Linked task')`, task, org, eng)
	e.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, classification, malware_scan_status)
values ($1,$2,$3,$4,'restricted.txt','local','links-1','text/plain',5,repeat('a',64),'restricted','clean')`, evidence, org, client, eng)
	e.exec(`insert into engagement_runbooks (id, organisation_id, engagement_id, template_name, template_version, created_by) values ($1,$2,$3,'Links runbook',1,$4)`, runbook, org, eng, owner)
	e.exec(`insert into engagement_runbook_steps (id, organisation_id, engagement_runbook_id, position, title, procedure, finding_id, evidence_id, task_id, notes)
values ($1,$2,$3,1,'Step','Do it',$4,$5,$6,'Original notes')`, step, org, runbook, finding, evidence, task)

	links := func() string {
		return stringify(e.scalar(`select concat_ws(',', finding_id, evidence_id, task_id, notes) from engagement_runbook_steps where id = $1`, step))
	}
	all := finding + "," + evidence + "," + task + ",Original notes"
	cookies := e.sessionCookie(consultant, org)
	api := "/api/v1/engagements/" + eng + "/runbook-steps/" + step
	form := "/api/app/engagements/engagements/" + eng + "/runbook-steps/" + step + "/update"

	// The API and MCP mark a step done without repeating its links.
	if r := e.do("POST", api, map[string]any{"status": "completed"}, cookies, ""); r.Status != 200 || links() != all {
		t.Fatalf("status only => %d %s, links %s", r.Status, r.Raw, links())
	}
	completed := stringify(e.scalar(`select completed_by::text || completed_at::text from engagement_runbook_steps where id = $1`, step))
	// The page sends every field back, including evidence this consultant
	// cannot open.
	if r := e.do("POST", form, map[string]any{"status": "completed", "notes": "Original notes", "findingId": finding, "evidenceId": evidence, "taskId": task},
		e.sessionCookie(owner, org), ""); r.Status != 200 {
		t.Fatalf("owner save => %d %s", r.Status, r.Raw)
	}
	if r := e.do("POST", form, map[string]any{"status": "completed", "notes": "Original notes", "findingId": finding, "evidenceId": evidence, "taskId": task},
		cookies, ""); r.Status != 200 || links() != all {
		t.Fatalf("form save => %d %s, links %s", r.Status, r.Raw, links())
	}
	if again := stringify(e.scalar(`select completed_by::text || completed_at::text from engagement_runbook_steps where id = $1`, step)); again != completed {
		t.Fatalf("completion changed from %s to %s", completed, again)
	}
	// Null, or an empty choice in the form, removes a link.
	if r := e.do("POST", api, map[string]any{"status": "completed", "taskId": nil}, cookies, ""); r.Status != 200 || links() != finding+","+evidence+",Original notes" {
		t.Fatalf("null task => %d %s, links %s", r.Status, r.Raw, links())
	}
	if r := e.do("POST", form, map[string]any{"status": "in_progress", "notes": "Original notes", "findingId": finding, "evidenceId": "", "taskId": ""}, cookies, ""); r.Status != 200 || links() != finding+",Original notes" {
		t.Fatalf("empty evidence => %d %s, links %s", r.Status, r.Raw, links())
	}
	// Linking evidence the consultant cannot open is still refused.
	if r := e.do("POST", api, map[string]any{"evidenceId": evidence}, cookies, ""); r.Status == 200 || links() != finding+",Original notes" {
		t.Fatalf("restricted evidence => %d %s, links %s", r.Status, r.Raw, links())
	}
}
