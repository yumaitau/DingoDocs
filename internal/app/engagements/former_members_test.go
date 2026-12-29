package engagements

import (
	"encoding/json"
	"testing"
)

// Work by someone who has left still says who did it.
func TestWorkspaceNamesPeopleWhoLeft(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner, leaver, stayer := e.user("Stay Owner"), e.user("Left Tester"), e.user("Stay Tester")
	e.member(org, owner, "organisation_owner")
	e.member(org, leaver, "consultant")
	e.member(org, stayer, "consultant")
	eng := e.engagement(org, e.client(org, "Leaver Co"), "testing", "")
	e.engagementMember(org, eng, leaver, "consultant")
	e.engagementMember(org, eng, stayer, "consultant")
	e.exec(`insert into tasks (organisation_id, engagement_id, title, assignee_id, created_by) values ($1,$2,'Orphaned',$3,$4)`, org, eng, leaver, owner)
	e.exec(`update organisation_members set deleted_at = now() where organisation_id = $1 and user_id = $2`, org, leaver)
	e.exec(`update engagement_members set deleted_at = now() where organisation_id = $1 and user_id = $2`, org, leaver)

	ws, err := e.svc.GetEngagementWorkspace(e.ctx, Actor{OrganisationID: org, UserID: owner}, eng)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ws.FormerMembers)
	if len(ws.FormerMembers) != 1 || ws.FormerMembers[0].UserID != leaver || ws.FormerMembers[0].Name != "Left Tester" {
		t.Fatalf("former members %s", raw)
	}
}
