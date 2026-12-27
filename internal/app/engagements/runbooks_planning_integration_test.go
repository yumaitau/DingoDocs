package engagements

import (
	"context"
	"sync"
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
		origCompletedAt := done.CompletedAt.Time
		updatedNotes := "Added follow-up review note."
		ok0(t, in(orgA, func(ctx context.Context) error {
			_, err := s.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: engagement, StepID: rb.Steps[0].ID, Status: "completed", Notes: &updatedNotes})
			return err
		}))
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			runbooks, err = s.ListEngagementRunbooks(ctx, orgA, engagement)
			return err
		}))
		if runbooks[0].CompletedAt == nil || !runbooks[0].CompletedAt.Time.Equal(origCompletedAt) {
			t.Fatalf("runbook completed_at changed on note edit: got %v, want %v", runbooks[0].CompletedAt, origCompletedAt)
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

		// Actor-scoped runbook link options and step linking enforce restricted-evidence,
		// named-user, and pending-scan boundaries.
		consultantID := e.user("Runbook Consultant")
		e.member(orgA, actorID, "organisation_owner")
		e.member(orgA, consultantID, "consultant")
		e.exec(`insert into engagement_members (organisation_id, engagement_id, user_id, role) values ($1, $2, $3, 'consultant')`, orgA, engagement, consultantID)
		internalEvID, namedEvID, pendingEvID := httpx.NewUUID(), httpx.NewUUID(), httpx.NewUUID()
		e.exec(`insert into evidence (id, organisation_id, client_id, engagement_id, original_filename, storage_provider, storage_key, media_type, size_bytes, sha256, classification, restrictions, malware_scan_status)
values ($1, $2, $3, $4, 'internal.txt', 'local', 'k3', 'text/plain', 5, repeat('c', 64), 'internal', '{}'::jsonb, 'clean'),
       ($5, $2, $3, $4, 'named.txt', 'local', 'k4', 'text/plain', 5, repeat('d', 64), 'internal', jsonb_build_object('userIds', jsonb_build_array($6::text)), 'clean'),
       ($7, $2, $3, $4, 'pending.txt', 'local', 'k5', 'text/plain', 5, repeat('e', 64), 'internal', '{}'::jsonb, 'pending')`,
			internalEvID, orgA, client, engagement, namedEvID, actorID, pendingEvID)
		var consultantOpts, ownerOpts LinkOptions
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			consultantOpts, err = s.GetRunbookLinkOptionsForActor(ctx, actorFor(orgA, consultantID), engagement)
			return err
		}))
		if len(consultantOpts.Evidence) != 1 || consultantOpts.Evidence[0].ID != internalEvID {
			t.Fatalf("consultant saw restricted/named/pending evidence: %+v", consultantOpts.Evidence)
		}
		ok0(t, in(orgA, func(ctx context.Context) (err error) {
			ownerOpts, err = s.GetRunbookLinkOptionsForActor(ctx, actor, engagement)
			return err
		}))
		if len(ownerOpts.Evidence) != 3 {
			t.Fatalf("owner expected 3 accessible evidence items (clean restricted + internal + named), got %+v", ownerOpts.Evidence)
		}
		for _, blockedID := range []string{cleanEvID, namedEvID, pendingEvID} {
			idCopy := blockedID
			err = in(orgA, func(ctx context.Context) error {
				_, err := s.UpdateEngagementRunbookStep(ctx, actorFor(orgA, consultantID), StepUpdate{EngagementID: engagement, StepID: rb.Steps[0].ID, Status: "completed", EvidenceID: &idCopy})
				return err
			})
			mustErr(t, err, "Linked record is unavailable")
		}
		ok0(t, in(orgA, func(ctx context.Context) error {
			_, err := s.UpdateEngagementRunbookStep(ctx, actorFor(orgA, consultantID), StepUpdate{EngagementID: engagement, StepID: rb.Steps[0].ID, Status: "completed", EvidenceID: &internalEvID})
			return err
		}))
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
		// owner creates the next occurrence with shifted dates, client retention,
		// audit logging, and drops a soft-deleted source program link.
		owner := e.user("Owner")
		e.member(org, owner, "organisation_owner")
		deletedProgram := httpx.NewUUID()
		e.exec(`insert into programs (id, organisation_id, client_id, name, year, deleted_at) values ($1, $2, $3, 'Retired Program', 2025, now())`, deletedProgram, org, client)
		e.exec(`update clients set retention_policy = '{"engagementDays":180}'::jsonb where id = $1`, client)
		e.exec(`update engagements set program_id = $1 where id = $2`, deletedProgram, engagement)
		r = e.do("POST", "/api/app/engagements/create-next-occurrence", map[string]any{"engagementId": engagement}, e.sessionCookie(owner, org), "")
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		got := e.scalar(`select start_date::text || '/' || end_date::text || '/' || status::text from engagements
where organisation_id = $1 and id <> $2 and name = 'Recurring assessment'`, org, engagement)
		if got != "2026-02-01/2026-02-10/proposed" {
			t.Fatal(got)
		}
		nextID := e.scalar(`select id::text from engagements where organisation_id = $1 and id <> $2 and name = 'Recurring assessment'`, org, engagement).(string)
		if prog := e.scalar(`select program_id::text from engagements where id = $1`, nextID); prog != nil {
			t.Fatalf("recurring engagement inherited soft-deleted program_id = %v, want nil", prog)
		}
		if hasRetain := e.scalar(`select retain_until is not null from engagements where id = $1`, nextID); hasRetain != true {
			t.Fatalf("recurring engagement missing retain_until from client retention policy: %v", hasRetain)
		}
		if audited := e.scalar(`select count(*)::int from audit_events where organisation_id = $1 and action = 'engagement.created' and target_id = $2`, org, nextID); audited != int32(1) {
			t.Fatalf("recurring engagement audit count = %v, want 1", audited)
		}
	})

	t.Run("refreshes health on task completion, rejects read-only recurrence/program edits, and serialises concurrent SLA upserts", func(t *testing.T) {
		owner := e.user("Planning Owner")
		e.member(org, owner, "organisation_owner")
		ownerCookie := e.sessionCookie(owner, org)

		// Completing the sole engagement task refreshes progress to 100%.
		if r := update(member, "done"); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if p := e.scalar(`select progress from engagements where id = $1`, engagement); p != int32(100) {
			t.Fatalf("engagement progress after task done = %v, want 100", p)
		}

		// Archived engagement rejects recurrence and program assignment edits instead of silently succeeding.
		archived := e.engagement(org, client, "archived", "archived")
		programID := httpx.NewUUID()
		e.exec(`insert into programs (id, organisation_id, client_id, name, year) values ($1, $2, $3, 'Annual', 2026)`, programID, org, client)
		if r := e.do("POST", "/api/app/engagements/set-engagement-recurrence", map[string]any{"engagementId": archived, "recurrence": "monthly"}, ownerCookie, ""); r.Status != 409 {
			t.Fatalf("archived set-engagement-recurrence status = %d, want 409 (%s)", r.Status, string(r.Raw))
		}
		if r := e.do("POST", "/api/app/engagements/assign-engagement-program", map[string]any{"engagementId": archived, "programId": programID}, ownerCookie, ""); r.Status != 409 {
			t.Fatalf("archived assign-engagement-program status = %d, want 409 (%s)", r.Status, string(r.Raw))
		}

		// Cross-client program assignment must be rejected.
		otherClient := e.client(org, "Other Client")
		otherProgramID := httpx.NewUUID()
		e.exec(`insert into programs (id, organisation_id, client_id, name, year) values ($1, $2, $3, 'Other Client Program', 2026)`, otherProgramID, org, otherClient)
		if r := e.do("POST", "/api/app/engagements/assign-engagement-program", map[string]any{"engagementId": engagement, "programId": otherProgramID}, ownerCookie, ""); r.Status != 422 || r.errMessage() != "Program does not belong to the engagement's client" {
			t.Fatalf("cross-client assign-engagement-program = %d %s", r.Status, string(r.Raw))
		}

		// /programs exposes clientId and archived state on engagement rows so the UI can scope dropdowns accurately.
		progsResp := e.do("GET", "/api/app/engagements/programs", nil, ownerCookie, "")
		if progsResp.Status != 200 {
			t.Fatalf("programs status = %d %s", progsResp.Status, string(progsResp.Raw))
		}
		var sawActiveClient, sawArchivedFlag bool
		for _, raw := range progsResp.Body["engagements"].([]any) {
			row := raw.(map[string]any)
			if row["id"] == engagement && row["clientId"] == client && row["archived"] == nil {
				sawActiveClient = true
			}
			if row["id"] == archived && row["clientId"] == client && row["archived"] == true {
				sawArchivedFlag = true
			}
		}
		if !sawActiveClient || !sawArchivedFlag {
			t.Fatalf("expected clientId and archived flag in /programs engagements, got %s", string(progsResp.Raw))
		}

		// /schedule exposes archived state so the UI can disable read-only recurrence edits.
		schedResp := e.do("GET", "/api/app/engagements/schedule", nil, ownerCookie, "")
		if schedResp.Status != 200 {
			t.Fatalf("schedule status = %d %s", schedResp.Status, string(schedResp.Raw))
		}
		var sawSchedActive, sawSchedArchived bool
		for _, raw := range schedResp.Body["rows"].([]any) {
			row := raw.(map[string]any)
			if row["id"] == engagement && row["archived"] == nil {
				sawSchedActive = true
			}
			if row["id"] == archived && row["archived"] == true {
				sawSchedArchived = true
			}
		}
		if !sawSchedActive || !sawSchedArchived {
			t.Fatalf("expected archived flag in /schedule rows, got %s", string(schedResp.Raw))
		}

		// Opportunity stage updates work for visible opportunities, audit transitions, and reject invalid/hidden targets.
		oppID := httpx.NewUUID()
		e.exec(`insert into opportunities (id, organisation_id, client_id, name, stage) values ($1, $2, $3, 'API Assessment', 'lead')`, oppID, org, client)
		if r := e.do("POST", "/api/app/engagements/update-opportunity-stage", map[string]any{"opportunityId": oppID, "stage": "proposal"}, ownerCookie, ""); r.Status != 200 {
			t.Fatalf("update-opportunity-stage = %d %s", r.Status, string(r.Raw))
		}
		if got := e.scalar(`select stage from opportunities where id = $1`, oppID); got != "proposal" {
			t.Fatalf("opportunity stage = %v, want proposal", got)
		}
		if r := e.do("POST", "/api/app/engagements/update-opportunity-stage", map[string]any{"opportunityId": oppID, "stage": "bogus"}, ownerCookie, ""); r.Status != 400 {
			t.Fatalf("invalid opportunity stage = %d, want 400", r.Status)
		}
		hiddenOppID := httpx.NewUUID()
		e.exec(`insert into opportunities (id, organisation_id, client_id, name, stage) values ($1, $2, $3, 'Deleted Client Opp', 'lead')`, hiddenOppID, org, otherClient)
		e.exec(`update clients set deleted_at = now() where id = $1`, otherClient)
		if r := e.do("POST", "/api/app/engagements/update-opportunity-stage", map[string]any{"opportunityId": hiddenOppID, "stage": "won"}, ownerCookie, ""); r.Status != 422 {
			t.Fatalf("deleted-client opportunity update = %d, want 422 (%s)", r.Status, string(r.Raw))
		}

		// Concurrent first-time SLA policy upserts for the same (org, client, severity) must create one row.
		const workers = 4
		statuses := make([]int, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				r := e.do("POST", "/api/app/engagements/upsert-sla-policy",
					map[string]any{"severity": "critical", "days": "7", "clientId": client}, ownerCookie, "")
				statuses[idx] = r.Status
			}(i)
		}
		close(start)
		wg.Wait()
		for i, st := range statuses {
			if st != 200 {
				t.Fatalf("concurrent upsert-sla-policy %d status = %d", i, st)
			}
		}
		if n := e.scalar(`select count(*)::int from sla_policies where organisation_id = $1 and client_id = $2 and severity = 'critical'`, org, client); n != int32(1) {
			t.Fatalf("sla_policies row count = %v, want 1", n)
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
