package engagements

import (
	"slices"
	"testing"

	"dingodocs/internal/events"
)

func TestPeopleAreToldAboutTasksAndEngagementsThatBecomeTheirs(t *testing.T) {
	e := newEnv(t)
	sent := &events.Recorder{}
	e.deps.Events = sent
	org := e.org()
	owner, tester, other := e.user("Notify Owner"), e.user("Notify Tester"), e.user("Notify Other")
	e.member(org, owner, "organisation_owner")
	e.member(org, tester, "consultant")
	e.member(org, other, "consultant")
	eng := e.engagement(org, e.client(org, "Notify Co"), "testing", "")
	a := Actor{OrganisationID: org, UserID: owner}
	expect := func(what string, want ...string) {
		t.Helper()
		got := []string{}
		for _, ev := range sent.Events {
			got = append(got, ev.EventType+" "+ev.ActionURL+" "+ev.Recipients[0])
		}
		sent.Events = nil
		if !slices.Equal(got, want) {
			t.Fatalf("%s: got %q, want %q", what, got, want)
		}
	}
	joined, task := "engagement.member_added /engagements/"+eng+" ", "task.assigned /engagements/"+eng+"?view=tasks "

	for _, id := range []string{tester, other} {
		if _, err := e.svc.AssignEngagementMember(e.ctx, a, eng, id, "consultant"); err != nil {
			t.Fatal(err)
		}
	}
	expect("joining", joined+tester, joined+other)
	if _, err := e.svc.AssignEngagementMember(e.ctx, a, eng, tester, "lead_consultant"); err != nil {
		t.Fatal(err)
	}
	expect("a role change")
	e.exec(`update engagement_members set deleted_at = now() where engagement_id = $1 and user_id = $2`, eng, tester)
	if _, err := e.svc.AssignEngagementMember(e.ctx, a, eng, tester, "consultant"); err != nil {
		t.Fatal(err)
	}
	expect("rejoining", joined+tester)

	created, err := e.svc.CreateWorkspaceTask(e.ctx, a, TaskInput{EngagementID: eng, Title: "Check the login page", AssigneeID: tester})
	if err != nil {
		t.Fatal(err)
	}
	expect("a new task", task+tester)
	if _, err := e.svc.CreateWorkspaceTask(e.ctx, a, TaskInput{EngagementID: eng, Title: "Nobody yet"}); err != nil {
		t.Fatal(err)
	}
	expect("an unassigned task")
	status := "in_progress"
	if _, _, err := e.svc.updateTask(e.ctx, a, created.ID, TaskPatch{Status: &status}); err != nil {
		t.Fatal(err)
	}
	expect("a status change")
	if _, _, err := e.svc.updateTask(e.ctx, a, created.ID, TaskPatch{AssigneeID: patchValue[string]{set: true, value: &other}}); err != nil {
		t.Fatal(err)
	}
	expect("reassignment", task+other)
}
