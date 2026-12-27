package engagements

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/httpx"
)

func TestHardeningConcurrentHealthRefreshAndLockOrder(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	e.member(org, owner, "organisation_owner")
	client := e.client(org, "Concurrency Client")
	ownerCookies := e.sessionCookie(owner, org)
	actor := actorFor(org, owner)

	t.Run("concurrent update-task-status refreshes health without deadlocks", func(t *testing.T) {
		eng := e.engagement(org, client, "testing", "")
		e.engagementMember(org, eng, owner, "engagement_manager")

		const workers = 4
		taskIDs := make([]string, workers)
		for i := range workers {
			id := httpx.NewUUID()
			e.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, created_by) values ($1, $2, $3, $4, 'todo', $5)`,
				id, org, eng, "Task", owner)
			taskIDs[i] = id
		}

		results := make([]resp, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx] = e.do("POST", "/api/app/engagements/update-task-status",
					map[string]any{"taskId": taskIDs[idx], "status": "done"}, ownerCookies, "")
			}(i)
		}
		close(start)
		wg.Wait()

		for i, r := range results {
			if r.Status != 200 {
				t.Fatalf("concurrent update-task-status %d = %d %s", i, r.Status, string(r.Raw))
			}
		}
		if progress := e.scalar(`select progress from engagements where id = $1`, eng); progress != int32(100) {
			t.Fatalf("engagement progress after concurrent task completions = %v, want 100", progress)
		}
	})

	t.Run("concurrent runbook step updates and task creation avoid deadlocks and preserve accurate progress", func(t *testing.T) {
		eng := e.engagement(org, client, "testing", "")
		e.engagementMember(org, eng, owner, "engagement_manager")

		var rb EngagementRunbook
		var stepIDs []string
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			tpl, err := e.svc.CreateRunbookTemplate(ctx, actor, TemplateInput{
				Name: "Concurrent Runbook " + httpx.NewUUID()[:8],
				Steps: []TemplateStepInput{
					{Title: "Step 1", Procedure: "Check boundary 1"},
					{Title: "Step 2", Procedure: "Check boundary 2"},
				},
			})
			if err != nil {
				return err
			}
			if _, err := e.svc.PublishRunbookTemplate(ctx, actor, tpl.ID); err != nil {
				return err
			}
			rb, err = e.svc.ApplyRunbookTemplate(ctx, actor, eng, tpl.ID)
			if err != nil {
				return err
			}
			rows, err := e.db.Q(ctx).Query(ctx, `select id::text from engagement_runbook_steps where engagement_runbook_id = $1 order by position asc`, rb.ID)
			stepIDs, err = collectStrings(rows, err)
			return err
		}))
		if len(stepIDs) != 2 {
			t.Fatalf("expected 2 steps, got %v", stepIDs)
		}

		errs := make([]error, 4)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[idx] = e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
					_, err := e.svc.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{
						EngagementID: eng, StepID: stepIDs[idx], Status: "completed",
					})
					return err
				})
			}(i)
		}
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[2+idx] = e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
					_, err := e.svc.CreateWorkspaceTask(ctx, actor, TaskInput{
						EngagementID: eng, Title: "Concurrent task",
					})
					return err
				})
			}(i)
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("concurrent worker %d failed: %v", i, err)
			}
		}
		if st := e.scalar(`select status from engagement_runbooks where id = $1`, rb.ID); st != "complete" {
			t.Fatalf("runbook status = %v, want complete", st)
		}
		if hasTimestamps := e.scalar(`select (started_at is not null and completed_at is not null) from engagement_runbooks where id = $1`, rb.ID); hasTimestamps != true {
			t.Fatalf("runbook missing started_at or completed_at")
		}
		// 2/2 steps complete (1.0) and 0/2 tasks complete (0.0) => average 50%.
		if progress := e.scalar(`select progress from engagements where id = $1`, eng); progress != int32(50) {
			t.Fatalf("engagement progress = %v, want 50", progress)
		}
	})

	t.Run("concurrent apply-runbook-template and task creation serialise cleanly", func(t *testing.T) {
		eng := e.engagement(org, client, "testing", "")
		e.engagementMember(org, eng, owner, "engagement_manager")

		tplIDs := make([]string, 2)
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			for i := range 2 {
				tpl, err := e.svc.CreateRunbookTemplate(ctx, actor, TemplateInput{
					Name:  "Parallel Apply " + httpx.NewUUID()[:8],
					Steps: []TemplateStepInput{{Title: "Step", Procedure: "Execute"}},
				})
				if err != nil {
					return err
				}
				if _, err := e.svc.PublishRunbookTemplate(ctx, actor, tpl.ID); err != nil {
					return err
				}
				tplIDs[i] = tpl.ID
			}
			return nil
		}))

		errs := make([]error, 4)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[idx] = e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
					_, err := e.svc.ApplyRunbookTemplate(ctx, actor, eng, tplIDs[idx])
					return err
				})
			}(i)
		}
		for i := range 2 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[2+idx] = e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
					_, err := e.svc.CreateWorkspaceTask(ctx, actor, TaskInput{
						EngagementID: eng, Title: "Parallel task",
					})
					return err
				})
			}(i)
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("parallel apply/task worker %d failed: %v", i, err)
			}
		}
		if n := e.scalar(`select count(*)::int from engagement_runbooks where engagement_id = $1`, eng); n != int32(2) {
			t.Fatalf("applied runbooks = %v, want 2", n)
		}
		if n := e.scalar(`select count(*)::int from tasks where engagement_id = $1`, eng); n != int32(2) {
			t.Fatalf("created tasks = %v, want 2", n)
		}
	})

	t.Run("TransitionEngagement returns refreshed health after terminal transition", func(t *testing.T) {
		eng := e.engagement(org, client, "client_review", "")
		e.exec(`update engagements set end_date = '2020-01-01', health = 'at_risk' where id = $1`, eng)

		var updated Engagement
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) (err error) {
			updated, err = e.svc.TransitionEngagement(ctx, actor, eng, "complete", nil)
			return err
		}))
		if updated.Status != "complete" || updated.Health != "on_track" {
			t.Fatalf("returned engagement = (status=%s, health=%s), want (complete, on_track)", updated.Status, updated.Health)
		}
	})
}

func TestHardeningDuplicateUniqueConstraintsReturnConflict(t *testing.T) {
	e := newEnv(t)
	orgA, orgB := e.org(), e.org()
	ownerA, ownerB := e.user("Owner A"), e.user("Owner B")
	e.member(orgA, ownerA, "organisation_owner")
	e.member(orgB, ownerB, "organisation_owner")
	cookiesA := e.sessionCookie(ownerA, orgA)
	cookiesB := e.sessionCookie(ownerB, orgB)
	writeKeyA := e.apiKey(orgA, ownerA, []string{"engagements:write"}, false)

	// Duplicate client name in same org -> 409 conflict; another org succeeds.
	if r := e.do("POST", "/api/app/engagements/create-client", map[string]any{"name": "Unique Corp"}, cookiesA, ""); r.Status != 200 {
		t.Fatalf("first create-client = %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-client", map[string]any{"name": "Unique Corp"}, cookiesA, ""); r.Status != 409 || r.errCode() != "conflict" || r.errMessage() != "A client with this name already exists" {
		t.Fatalf("duplicate create-client = %d %s, want 409 conflict", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-client", map[string]any{"name": "Unique Corp"}, cookiesB, ""); r.Status != 200 {
		t.Fatalf("other org create-client = %d %s, want 200", r.Status, string(r.Raw))
	}

	clientA := e.client(orgA, "Ref Client")
	engA := e.engagement(orgA, clientA, "testing", "")
	e.engagementMember(orgA, engA, ownerA, "engagement_manager")

	// Duplicate engagement reference on /api/v1/engagements -> 409 conflict (not 500).
	ref := "DUP-REF-" + httpx.NewUUID()[:8]
	body := map[string]any{"clientId": clientA, "name": "First Eng", "reference": ref, "type": "API Assessment"}
	if r := e.do("POST", "/api/v1/engagements", body, nil, writeKeyA); r.Status != 201 {
		t.Fatalf("first v1 engagement = %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/v1/engagements", body, nil, writeKeyA); r.Status != 409 || r.errCode() != "conflict" || r.errMessage() != "An engagement with this reference already exists" {
		t.Fatalf("duplicate v1 engagement = %d %s, want 409 conflict", r.Status, string(r.Raw))
	}

	// Duplicate asset identifier on /api/v1 and /api/app -> 409 conflict (not 500 / opaque 422).
	assetBody := map[string]any{"name": "Web App", "type": "web", "identifier": "app.dup.invalid"}
	if r := e.do("POST", "/api/v1/engagements/"+engA+"/assets", assetBody, nil, writeKeyA); r.Status != 201 {
		t.Fatalf("first v1 asset = %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/v1/engagements/"+engA+"/assets", assetBody, nil, writeKeyA); r.Status != 409 || r.errCode() != "conflict" || r.errMessage() != "An asset with this identifier already exists on this engagement" {
		t.Fatalf("duplicate v1 asset = %d %s, want 409 conflict", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/engagements/"+engA+"/create-asset", map[string]any{"name": "Web App", "type": "web", "identifier": "app.dup.invalid"}, cookiesA, ""); r.Status != 409 || r.errCode() != "conflict" || r.errMessage() != "An asset with this identifier already exists on this engagement" {
		t.Fatalf("duplicate app asset = %d %s, want 409 conflict", r.Status, string(r.Raw))
	}

	// Duplicate runbook template name -> 409 conflict.
	tplBody := map[string]any{
		"name":          "Duplicate Runbook",
		"stepTitle":     []any{"Step one"},
		"stepProcedure": []any{"Verify step one"},
	}
	if r := e.do("POST", "/api/app/engagements/create-runbook-template", tplBody, cookiesA, ""); r.Status != 200 {
		t.Fatalf("first create-runbook-template = %d %s", r.Status, string(r.Raw))
	}
	if r := e.do("POST", "/api/app/engagements/create-runbook-template", tplBody, cookiesA, ""); r.Status != 409 || r.errCode() != "conflict" || r.errMessage() != "A runbook template with this name already exists" {
		t.Fatalf("duplicate create-runbook-template = %d %s, want 409 conflict", r.Status, string(r.Raw))
	}
}

func TestHardeningAuthzVisibilityAndTenantScoping(t *testing.T) {
	e := newEnv(t)
	orgA, orgB := e.org(), e.org()
	owner := e.user("Owner")
	lead := e.user("Lead")
	consultant := e.user("Consultant")
	demoted := e.user("Demoted Client User")
	e.member(orgA, owner, "organisation_owner")
	e.member(orgA, lead, "lead_consultant")
	e.member(orgA, consultant, "consultant")
	e.member(orgA, demoted, "client_user")

	client := e.client(orgA, "Scoped Client")
	engVisible := e.engagement(orgA, client, "scoping", "")
	engHidden := e.engagement(orgA, client, "testing", "")
	e.engagementMember(orgA, engVisible, owner, "engagement_manager")
	e.engagementMember(orgA, engVisible, lead, "lead_consultant")
	e.engagementMember(orgA, engVisible, consultant, "consultant")
	// Simulate leftover engagement_members row after demotion to client_user.
	e.engagementMember(orgA, engVisible, demoted, "consultant")

	t.Run("programs finding roll-up enforces engagement visibility", func(t *testing.T) {
		programID := httpx.NewUUID()
		e.exec(`insert into programs (id, organisation_id, client_id, name, year) values ($1, $2, $3, 'Visibility Program', 2026)`, programID, orgA, client)
		e.exec(`update engagements set program_id = $1 where id in ($2, $3)`, programID, engVisible, engHidden)
		e.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, author_id) values
($1, $2, 'VIS-1', 'Visible finding', 'high', 'draft', $4),
($1, $3, 'HID-1', 'Hidden finding 1', 'critical', 'draft', $4),
($1, $3, 'HID-2', 'Hidden finding 2', 'high', 'draft', $4),
($1, $3, 'HID-3', 'Hidden finding 3', 'medium', 'draft', $4)`, orgA, engVisible, engHidden, owner)

		consResp := e.do("GET", "/api/app/engagements/programs", nil, e.sessionCookie(consultant, orgA), "")
		if consResp.Status != 200 {
			t.Fatalf("consultant programs = %d %s", consResp.Status, string(consResp.Raw))
		}
		progs := consResp.Body["programs"].([]any)
		if len(progs) != 1 {
			t.Fatalf("expected 1 program, got %v", progs)
		}
		p := progs[0].(map[string]any)
		if p["engagementCount"] != float64(1) || p["findingCount"] != float64(1) {
			t.Fatalf("consultant program counts leaked hidden engagement findings: got %v, want engagementCount=1 findingCount=1", p)
		}

		ownerResp := e.do("GET", "/api/app/engagements/programs", nil, e.sessionCookie(owner, orgA), "")
		if ownerResp.Status != 200 {
			t.Fatalf("owner programs = %d %s", ownerResp.Status, string(ownerResp.Raw))
		}
		op := ownerResp.Body["programs"].([]any)[0].(map[string]any)
		if op["engagementCount"] != float64(2) || op["findingCount"] != float64(4) {
			t.Fatalf("owner program counts = %v, want engagementCount=2 findingCount=4", op)
		}
	})

	t.Run("demoted client_user with leftover engagement_members row cannot be assigned a task", func(t *testing.T) {
		r := e.do("POST", "/api/app/engagements/engagements/"+engVisible+"/create-workspace-task",
			map[string]any{"title": "Client task", "priority": "normal", "assigneeId": demoted}, e.sessionCookie(owner, orgA), "")
		if r.Status != 404 || r.errMessage() != "Assignee is not on the engagement" {
			t.Fatalf("assign task to demoted client_user = %d %s, want 404 Assignee is not on the engagement", r.Status, string(r.Raw))
		}
	})

	t.Run("service-layer ApproveRules and TransitionEngagement enforce permissions", func(t *testing.T) {
		var rules Rules
		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) (err error) {
			rules, err = e.svc.CreateRulesVersion(ctx, actorFor(orgA, owner), RulesInput{EngagementID: engVisible})
			return err
		}))

		// Assigned consultant lacks engagement:edit for ApproveRules and TransitionEngagement.
		err := e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			_, err := e.svc.ApproveRules(ctx, actorFor(orgA, consultant), engVisible, rules.ID)
			return err
		})
		if ae := mustErr(t, err, "engagement:edit"); ae == nil || ae.Status != 403 {
			t.Fatalf("consultant ApproveRules = %v, want 403", err)
		}

		err = e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			_, err := e.svc.TransitionEngagement(ctx, actorFor(orgA, consultant), engVisible, "scheduled", nil)
			return err
		})
		if ae := mustErr(t, err, "engagement:edit"); ae == nil || ae.Status != 403 {
			t.Fatalf("consultant TransitionEngagement = %v, want 403", err)
		}

		// Assigned lead_consultant has engagement:edit but lacks engagement:archive.
		err = e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			_, err := e.svc.TransitionEngagement(ctx, actorFor(orgA, lead), engVisible, "cancelled", nil)
			return err
		})
		if ae := mustErr(t, err, "engagement:archive"); ae == nil || ae.Status != 403 {
			t.Fatalf("lead cancel TransitionEngagement = %v, want 403", err)
		}

		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			_, err := e.svc.TransitionEngagement(ctx, actorFor(orgA, lead), engVisible, "scheduled", nil)
			return err
		}))
	})

	t.Run("GetEngagementWorkspace hides private notes from service actors", func(t *testing.T) {
		var privNote, teamNote Note
		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) (err error) {
			if privNote, err = e.svc.CreateWorkspaceNote(ctx, actorFor(orgA, owner), NoteInput{
				EngagementID: engVisible, Title: "Owner private", Body: "Secret", Kind: "note", Visibility: "private",
			}); err != nil {
				return err
			}
			teamNote, err = e.svc.CreateWorkspaceNote(ctx, actorFor(orgA, owner), NoteInput{
				EngagementID: engVisible, Title: "Team note", Body: "Shared", Kind: "note", Visibility: "team",
			})
			return err
		}))
		var ws *Workspace
		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) (err error) {
			svcActor := Actor{OrganisationID: orgA, UserID: owner, ServiceAccountID: httpx.NewUUID()}
			ws, err = e.svc.GetEngagementWorkspace(ctx, svcActor, engVisible)
			return err
		}))
		sawPriv, sawTeam := false, false
		for _, n := range ws.Notes {
			if n.ID == privNote.ID {
				sawPriv = true
			}
			if n.ID == teamNote.ID {
				sawTeam = true
			}
		}
		if sawPriv || !sawTeam {
			t.Fatalf("service actor workspace notes: sawPriv=%v sawTeam=%v, want false/true", sawPriv, sawTeam)
		}
	})

	t.Run("ReadClientReportDefaults enforces tenant scope and panel/runbook queries hide soft-deleted records", func(t *testing.T) {
		e.exec(`update clients set report_preferences = '{"redactionTerms":"secret-term"}'::jsonb where id = $1`, client)
		// Cross-tenant lookup from orgB must fail even if client ID is known.
		err := e.db.WithTenant(e.ctx, orgB, func(ctx context.Context) error {
			_, err := e.svc.ReadClientReportDefaults(ctx, client)
			return err
		})
		mustErr(t, err, "Client was not found")

		// Seed QA finding, audit event, and runbook on a client we will soft-delete.
		retiredClient := e.client(orgA, "Retired Panel Client")
		retiredEng := e.engagement(orgA, retiredClient, "testing", "")
		e.exec(`insert into findings (organisation_id, engagement_id, identifier, title, severity, status, author_id)
values ($1, $2, 'QA-1', 'QA Finding', 'high', 'ready_for_review', $3)`, orgA, retiredEng, owner)
		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			tpl, err := e.svc.CreateRunbookTemplate(ctx, actorFor(orgA, owner), TemplateInput{
				Name:  "Panel Runbook " + httpx.NewUUID()[:8],
				Steps: []TemplateStepInput{{Title: "Check", Procedure: "Verify"}},
			})
			if err != nil {
				return err
			}
			if _, err := e.svc.PublishRunbookTemplate(ctx, actorFor(orgA, owner), tpl.ID); err != nil {
				return err
			}
			if _, err := e.svc.ApplyRunbookTemplate(ctx, actorFor(orgA, owner), retiredEng, tpl.ID); err != nil {
				return err
			}
			return e.svc.record(ctx, auditInput{
				OrganisationID: orgA, ActorID: owner, Action: "engagement.updated", TargetType: "engagement", TargetID: retiredEng,
			})
		}))

		e.exec(`update clients set deleted_at = now() where id = $1`, retiredClient)

		ok0(t, e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			qa, err := e.svc.ListEngagementQAFindings(ctx, orgA, retiredEng)
			if err != nil || len(qa) != 0 {
				t.Fatalf("ListEngagementQAFindings on soft-deleted client = (%v, %v), want empty", qa, err)
			}
			audits, err := e.svc.ListEngagementAuditEvents(ctx, orgA, retiredEng)
			if err != nil || len(audits) != 0 {
				t.Fatalf("ListEngagementAuditEvents on soft-deleted client = (%v, %v), want empty", audits, err)
			}
			rbs, err := e.svc.ListEngagementRunbooks(ctx, orgA, retiredEng)
			if err != nil || len(rbs) != 0 {
				t.Fatalf("ListEngagementRunbooks on soft-deleted client = (%v, %v), want empty", rbs, err)
			}
			return nil
		}))
	})
}

func TestHardeningInvalidUUIDsAndInputBounds(t *testing.T) {
	e := newEnv(t)
	org := e.org()
	owner := e.user("Owner")
	e.member(org, owner, "organisation_owner")
	client := e.client(org, "Bounds Client")
	eng := e.engagement(org, client, "scoping", "")
	e.engagementMember(org, eng, owner, "engagement_manager")
	actor := actorFor(org, owner)
	cookies := e.sessionCookie(owner, org)
	port := Port{S: e.svc}

	t.Run("service and port methods reject malformed UUIDs without Postgres 22P02", func(t *testing.T) {
		bad := "not-a-uuid"
		ok0(t, e.db.WithTenant(e.ctx, org, func(ctx context.Context) error {
			draft, err := e.svc.CreateScopeDraft(ctx, actor, eng, "Bounds draft")
			if err != nil {
				return err
			}
			tpl, err := e.svc.CreateRunbookTemplate(ctx, actor, TemplateInput{
				Name:  "Bounds Runbook " + httpx.NewUUID()[:8],
				Steps: []TemplateStepInput{{Title: "S1", Procedure: "Proc"}},
			})
			if err != nil {
				return err
			}
			if _, err := e.svc.PublishRunbookTemplate(ctx, actor, tpl.ID); err != nil {
				return err
			}
			rb, err := e.svc.ApplyRunbookTemplate(ctx, actor, eng, tpl.ID)
			if err != nil {
				return err
			}
			var stepID string
			if err := e.db.Q(ctx).QueryRow(ctx, `select id::text from engagement_runbook_steps where engagement_runbook_id = $1 limit 1`, rb.ID).Scan(&stepID); err != nil {
				return err
			}

			mustNotBeDBErr := func(name string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: expected error, got nil", name)
				}
				if httpx.IsDatabaseError(err) {
					t.Fatalf("%s: leaked raw Postgres error: %v", name, err)
				}
			}

			mustNotBeDBErr("Port.AssertWritable", port.AssertWritable(ctx, org, bad))
			_, err = e.svc.ReadClientReportDefaults(ctx, bad)
			mustNotBeDBErr("ReadClientReportDefaults", err)
			_, err = e.svc.CreateScopeDraft(ctx, actor, bad, "x")
			mustNotBeDBErr("CreateScopeDraft", err)
			_, err = e.svc.AddScopeItem(ctx, actor, ScopeItemInput{EngagementID: eng, ScopeVersionID: bad, Name: "A", Type: "host", Value: "a.test", ScopeStatus: "in_scope"})
			mustNotBeDBErr("AddScopeItem bad version", err)
			_, err = e.svc.UpdateScopeItem(ctx, actor, UpdateScopeItemInput{EngagementID: eng, ScopeVersionID: draft.ID, ItemID: bad, Name: "A", Value: "a.test", ScopeStatus: "in_scope"})
			mustNotBeDBErr("UpdateScopeItem bad item", err)
			_, err = e.svc.ApproveScopeVersion(ctx, actor, bad, draft.ID)
			mustNotBeDBErr("ApproveScopeVersion bad eng", err)
			_, err = e.svc.CreateAsset(ctx, actor, AssetInput{EngagementID: eng, Name: "A", Type: "host", Identifier: "x.test", ScopeItemIDs: []string{bad}})
			mustNotBeDBErr("CreateAsset bad scopeItemId", err)
			_, err = e.svc.ApproveRules(ctx, actor, eng, bad)
			mustNotBeDBErr("ApproveRules bad rulesId", err)
			_, err = e.svc.AcknowledgeRules(ctx, actor, eng, bad)
			mustNotBeDBErr("AcknowledgeRules bad rulesId", err)
			_, err = e.svc.AssignEngagementMember(ctx, actor, eng, bad, "consultant")
			mustNotBeDBErr("AssignEngagementMember bad userId", err)
			_, err = e.svc.CreateWorkspaceNote(ctx, actor, NoteInput{EngagementID: eng, Title: "T", Body: "B", Kind: "note", AssetIDs: []string{bad}})
			mustNotBeDBErr("CreateWorkspaceNote bad assetId", err)
			_, err = e.svc.CreateWorkspaceTask(ctx, actor, TaskInput{EngagementID: eng, Title: "T", AssigneeID: bad})
			mustNotBeDBErr("CreateWorkspaceTask bad assigneeId", err)
			_, err = e.svc.TransitionEngagement(ctx, actor, bad, "scheduled", nil)
			mustNotBeDBErr("TransitionEngagement bad eng", err)
			_, err = e.svc.PublishRunbookTemplate(ctx, actor, bad)
			mustNotBeDBErr("PublishRunbookTemplate bad tpl", err)
			_, err = e.svc.ApplyRunbookTemplate(ctx, actor, eng, bad)
			mustNotBeDBErr("ApplyRunbookTemplate bad tpl", err)
			_, err = e.svc.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: eng, StepID: bad, Status: "completed"})
			mustNotBeDBErr("UpdateEngagementRunbookStep bad step", err)
			_, err = e.svc.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: eng, StepID: stepID, Status: "completed", FindingID: &bad})
			mustNotBeDBErr("UpdateEngagementRunbookStep bad findingId", err)
			_, err = e.svc.UpdateEngagementRunbookStep(ctx, actor, StepUpdate{EngagementID: eng, StepID: stepID, Status: "bogus_status"})
			mustNotBeDBErr("UpdateEngagementRunbookStep bogus status", err)

			if err := e.svc.RefreshHealth(ctx, org, bad); err != nil {
				t.Fatalf("RefreshHealth bad UUID = %v, want nil", err)
			}
			if allowed, err := e.svc.HasEngagementAccess(ctx, actor, bad); err != nil || allowed {
				t.Fatalf("HasEngagementAccess bad UUID = (%v, %v), want (false, nil)", allowed, err)
			}
			if ws, err := e.svc.GetEngagementWorkspace(ctx, actor, bad); err != nil || ws != nil {
				t.Fatalf("GetEngagementWorkspace bad UUID = (%v, %v), want (nil, nil)", ws, err)
			}
			if rows, err := e.svc.ListEngagementReports(ctx, org, bad); err != nil || len(rows) != 0 {
				t.Fatalf("ListEngagementReports bad UUID = (%v, %v)", rows, err)
			}
			if rows, err := e.svc.ListEngagementQAFindings(ctx, org, bad); err != nil || len(rows) != 0 {
				t.Fatalf("ListEngagementQAFindings bad UUID = (%v, %v)", rows, err)
			}
			if rows, err := e.svc.ListEngagementAuditEvents(ctx, org, bad); err != nil || len(rows) != 0 {
				t.Fatalf("ListEngagementAuditEvents bad UUID = (%v, %v)", rows, err)
			}
			if rows, err := e.svc.ListEngagementRunbooks(ctx, org, bad); err != nil || len(rows) != 0 {
				t.Fatalf("ListEngagementRunbooks bad UUID = (%v, %v)", rows, err)
			}
			if opts, err := e.svc.GetRunbookLinkOptions(ctx, org, bad); err != nil || len(opts.Findings) != 0 || len(opts.Evidence) != 0 || len(opts.Tasks) != 0 {
				t.Fatalf("GetRunbookLinkOptions bad UUID = (%+v, %v)", opts, err)
			}
			return nil
		}))
	})

	t.Run("form actions bound list sizes and array lengths", func(t *testing.T) {
		manyIDs := make([]any, 101)
		for i := range manyIDs {
			manyIDs[i] = httpx.NewUUID()
		}
		base := "/api/app/engagements/engagements/" + eng
		if r := e.do("POST", base+"/create-asset", map[string]any{
			"name": "Bounded", "type": "host", "identifier": "bounded.invalid", "scopeItemIds": manyIDs,
		}, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatalf("create-asset 101 scopeItemIds = %d %s, want 400 validation_error", r.Status, string(r.Raw))
		}
		if r := e.do("POST", base+"/create-workspace-note", map[string]any{
			"title": "Bounded", "body": "Body", "kind": "note", "visibility": "team", "assetIds": manyIDs,
		}, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatalf("create-workspace-note 101 assetIds = %d %s, want 400 validation_error", r.Status, string(r.Raw))
		}
		oversized := strings.Repeat("a", 10_001)
		if r := e.do("POST", base+"/create-rules-version", map[string]any{
			"sourceIpAddresses": oversized, "stopTestingProcedure": "Stop", "escalationProcedure": "Esc",
			"evidenceHandling": "Keep", "dataDestruction": "Shred",
		}, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatalf("create-rules-version oversized list = %d %s, want 400 validation_error", r.Status, string(r.Raw))
		}
		if r := e.do("POST", base+"/add-scope-item", map[string]any{
			"scopeVersionId": httpx.NewUUID(), "name": "Portal", "type": "web", "value": "p.invalid",
			"scopeStatus": "in_scope", "approvedMethods": oversized,
		}, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatalf("add-scope-item oversized approvedMethods = %d %s, want 400 validation_error", r.Status, string(r.Raw))
		}
		if r := e.do("POST", "/api/app/engagements/create-runbook-template", map[string]any{
			"name": "Oversized Tags", "tags": oversized, "stepTitle": []any{"Step 1"}, "stepProcedure": []any{"Do check"},
		}, cookies, ""); r.Status != 400 || r.errCode() != "validation_error" {
			t.Fatalf("create-runbook-template oversized tags = %d %s, want 400 validation_error", r.Status, string(r.Raw))
		}
	})
}

func TestHardeningPortAssertWritableBlocksConcurrentArchivalTOCTOU(t *testing.T) {
	e := newEnv(t)
	orgA, orgB := e.org(), e.org()
	client := e.client(orgA, "Lock Client")
	eng := e.engagement(orgA, client, "complete", "")
	port := Port{S: e.svc}

	// Cross-org rejected cleanly.
	err := e.db.WithTenant(e.ctx, orgB, func(ctx context.Context) error {
		return port.AssertWritable(ctx, orgB, eng)
	})
	if ae, ok := apperr.As(err); !ok || ae.Status != 404 {
		t.Fatalf("cross-org AssertWritable = %v, want 404", err)
	}

	// Hold FOR UPDATE on the engagement in tx1 while archiving it; AssertWritable
	// in tx2 must wait for tx1's FOR SHARE conflict and observe the archived state.
	tx1, err := e.db.Pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx1.Rollback(e.ctx) }()

	var lockedID string
	if err := tx1.QueryRow(e.ctx, `select id::text from engagements where id = $1 for update`, eng).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		done <- e.db.WithTenant(e.ctx, orgA, func(ctx context.Context) error {
			return port.AssertWritable(ctx, orgA, eng)
		})
	}()

	// Verify tx2 is blocked waiting on the engagement lock.
	select {
	case err := <-done:
		t.Fatalf("Port.AssertWritable returned before concurrent archival lock released: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	if _, err := tx1.Exec(e.ctx, `update engagements set status = 'archived', archived_at = now() where id = $1`, eng); err != nil {
		t.Fatal(err)
	}
	if err := tx1.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		ae, ok := apperr.As(err)
		if !ok || ae.Name != "EngagementReadOnlyError" || ae.Status != 409 {
			t.Fatalf("Port.AssertWritable after concurrent archival = %v, want 409 EngagementReadOnlyError", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Port.AssertWritable after tx1 committed")
	}
}
