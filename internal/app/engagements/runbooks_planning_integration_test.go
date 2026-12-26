package engagements

import (
	"context"
	"testing"

	"dingodocs/internal/httpx"
)

// Port of src/server/services/runbooks.integration.test.ts.
func TestRunbooksIntegration(t *testing.T) {
	e := newEnv(t)
	actorID, outsider := e.user("Runbook Manager"), e.user("Other Tenant Manager")
	orgA, orgB := e.org(), e.org()
	client := e.client(orgA, "Runbook Client")
	engagement := e.engagement(orgA, client, "testing", "")
	actor := actorFor(orgA, actorID)
	s := e.svc
	in := func(org string, fn func(ctx context.Context) error) error { return e.db.WithTenant(e.ctx, org, fn) }

	t.Run("publishes, snapshots, executes, and audits a tenant-scoped runbook", func(t *testing.T) {
		objective, evidence := "Identify reachable entry points", "Route inventory"
		description := "Repeatable attack surface validation"
		var template RunbookTemplate
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			template, err = s.CreateRunbookTemplate(ctx, actor, TemplateInput{
				Name: "Web application methodology", Description: &description,
				AssessmentTypes: []string{"Web Application Assessment"}, Tags: []string{"owasp"},
				Steps: []TemplateStepInput{
					{Title: "Map the attack surface", Objective: &objective, Procedure: "Enumerate authenticated and unauthenticated routes.", ExpectedEvidence: &evidence},
					{Title: "Validate access controls", Procedure: "Test role and tenant boundaries."},
				},
			})
			return err
		}))
		// globalSearch (platform) assertions are not ported here.
		err := in(orgB, func(ctx context.Context) error {
			_, err := s.PublishRunbookTemplate(ctx, actorFor(orgB, outsider), template.ID)
			return err
		})
		mustErr(t, err, "Runbook is not available in the active organisation")
		var applied EngagementRunbook
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			if _, err = s.PublishRunbookTemplate(ctx, actor, template.ID); err != nil {
				return err
			}
			applied, err = s.ApplyRunbookTemplate(ctx, actor, engagement, template.ID)
			return err
		}))
		err = in(orgA, func(ctx context.Context) error {
			_, err := s.ApplyRunbookTemplate(ctx, actor, engagement, template.ID)
			return err
		})
		mustErr(t, err, "This runbook version is already applied to the engagement")
		e.exec(`update runbook_template_steps set title = 'Changed after application' where template_id = $1 and position = 1`, template.ID)
		var runbooks []EngagementRunbook
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			runbooks, err = s.ListEngagementRunbooks(ctx, orgA, engagement)
			return err
		}))
		rb := runbooks[0]
		if rb.TemplateName != "Web application methodology" || rb.Steps[0].Title != "Map the attack surface" || len(rb.Steps) != 2 {
			t.Fatal(rb)
		}
		bogus := httpx.NewUUID()
		err = in(orgA, func(ctx context.Context) error {
			_, err := s.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: engagement, StepID: rb.Steps[0].ID, Status: "completed", FindingID: &bogus})
			return err
		})
		mustErr(t, err, "Linked record is unavailable")
		notes := "Execution evidence reviewed."
		for _, step := range rb.Steps {
			ok0(t, in(orgA, func(ctx context.Context) error {
				_, err := s.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: engagement, StepID: step.ID, Status: "completed", Notes: &notes})
				return err
			}))
		}
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			runbooks, err = s.ListEngagementRunbooks(ctx, orgA, engagement)
			return err
		}))
		done := runbooks[0]
		if done.ID != applied.ID || done.Status != "complete" || done.CompletedAt == nil {
			t.Fatal(done)
		}
		for _, st := range done.Steps {
			if st.CompletedBy == nil || *st.CompletedBy != actorID {
				t.Fatal(st)
			}
		}
		rows, err := e.db.Pool.Query(e.ctx, `select distinct action from audit_events where organisation_id = $1 and action = any($2)`, orgA,
			[]string{"runbook_template.created", "runbook_template.published", "engagement_runbook.applied", "engagement_runbook_step.updated"})
		got, err := collectStrings(rows, err)
		if err != nil || len(got) != 4 {
			t.Fatal(got, err)
		}
		// Health refreshed after step updates: 2/2 steps complete => 100%.
		if p := e.scalar(`select progress from engagements where id = $1`, engagement); p != int32(100) {
			t.Fatal(p)
		}

		// Quarantined/infected evidence must be omitted from link options and rejected when linking.
		cleanEvID, infectedEvID := httpx.NewUUID(), httpx.NewUUID()
		e.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, malware_scan_status)
values ($1, $2, $3, $4, 'clean.txt', 'local', 'k1', 'text/plain', 5, repeat('a', 64), 'clean'),
       ($5, $2, $3, $4, 'infected.txt', 'local', 'k2', 'text/plain', 5, repeat('b', 64), 'infected')`,
			cleanEvID, orgA, client, engagement, infectedEvID)
		var opts LinkOptions
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			opts, err = s.GetRunbookLinkOptions(ctx, orgA, engagement)
			return err
		}))
		if len(opts.Evidence) != 1 || opts.Evidence[0].ID != cleanEvID {
			t.Fatalf("unexpected evidence link options: %+v", opts.Evidence)
		}
		err = in(orgA, func(ctx context.Context) error {
			_, err := s.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: engagement, StepID: rb.Steps[0].ID, Status: "completed", EvidenceID: &infectedEvID})
			return err
		})
		mustErr(t, err, "Linked record is unavailable")
	})
}

// Port of src/server/actions/planning.integration.test.ts, driven through
// the HTTP action endpoints with real sessions.
func TestPlanningActionsIntegration(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	member, nonMember, clientUser := e.user("Member"), e.user("Non member"), e.user("Client user")
	e.member(org, member, "consultant")
	e.member(org, nonMember, "engagement_manager")
	e.member(org, clientUser, "client_user")
	client := e.client(org, "Client")
	engagement := httpx.NewUUID()
	e.exec(`insert into engagements (id, organisation_id, client_id, name, reference, type, start_date, end_date, recurrence)
values ($1, $2, $3, 'Recurring assessment', $4, 'Web application', '2026-01-01', '2026-01-10', 'monthly')`, engagement, org, client, "PLN-"+engagement[:8])
	e.engagementMember(org, engagement, member, "consultant")
	task := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title) values ($1, $2, $3, 'Scoping call')`, task, org, engagement)
	status := func() string { return e.scalar(`select status::text from tasks where id = $1`, task).(string) }
	update := func(user, to string) resp {
		return e.do("POST", "/api/app/engagements/update-task-status", map[string]any{"taskId": task, "status": to}, e.sessionCookie(user, org), "")
	}

	t.Run("denies task status changes to non-members and client users", func(t *testing.T) {
		if r := update(nonMember, "done"); r.Status != 403 || r.errCode() != "permission_denied" {
			t.Fatal(r.Status, string(r.Raw))
		}
		r := update(clientUser, "done")
		if r.Status != 403 || !contains(r.errMessage(), "client portal") {
			t.Fatal(r.Status, string(r.Raw))
		}
		if status() != "todo" {
			t.Fatal(status())
		}
		if r := update(member, "in_progress"); r.Status != 200 || r.Body["ok"] != true {
			t.Fatal(r.Status, string(r.Raw))
		}
		if status() != "in_progress" {
			t.Fatal(status())
		}
	})

	t.Run("lets the assignee move their own task", func(t *testing.T) {
		e.exec(`update tasks set assignee_id = $1 where id = $2`, nonMember, task)
		if r := update(nonMember, "blocked"); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if status() != "blocked" {
			t.Fatal(status())
		}
	})

	t.Run("hides the source engagement from non-members creating the next occurrence", func(t *testing.T) {
		r := e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": engagement}, e.sessionCookie(nonMember, org), "")
		if r.Status != 422 || r.errMessage() != "Engagement not found" {
			t.Fatal(r.Status, string(r.Raw))
		}
		// A member with engagement:create... the consultant lacks it; an
		// owner creates the next occurrence with shifted dates.
		owner := e.user("Owner")
		e.member(org, owner, "organisation_owner")
		r = e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": engagement}, e.sessionCookie(owner, org), "")
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		got := e.scalar(`select start_date::text || '/' || end_date::text || '/' || status::text from engagements
where organisation_id = $1 and id <> $2 and name = 'Recurring assessment'`, org, engagement)
		if got != "2026-02-01/2026-02-10/proposed" {
			t.Fatal(got)
		}
	})
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
