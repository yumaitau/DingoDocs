package engagements

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dingodocs/internal/apperr"
)

// Port of src/server/services/engagement-workspace.integration.test.ts.
// Each case calls the Go services the same way the TS test called the TS
// services (inside a tenant scope, as runInOrganisation does for actions).

type wsFixture struct {
	*env
	orgA, orgB                            string
	actor, consultant, outsider, approver string
	client, engagement, archived          string
}

func newWorkspaceFixture(t *testing.T) *wsFixture {
	e := newEnv(t)
	f := &wsFixture{env: e}
	f.actor, f.consultant, f.outsider, f.approver = e.user("Workspace Manager"), e.user("Workspace Consultant"), e.user("Other Tenant User"), e.user("Scope Approver")
	f.orgA, f.orgB = e.org(), e.org()
	e.member(f.orgA, f.actor, "organisation_owner")
	e.member(f.orgA, f.consultant, "consultant")
	e.member(f.orgB, f.outsider, "organisation_owner")
	e.member(f.orgA, f.approver, "organisation_administrator")
	f.client = e.client(f.orgA, "Workspace Client")
	f.engagement = e.engagement(f.orgA, f.client, "scoping", "")
	f.archived = e.engagement(f.orgA, f.client, "archived", "archived")
	e.engagementMember(f.orgA, f.engagement, f.actor, "engagement_manager")
	return f
}

// in runs fn inside the organisation's tenant scope.
func (f *wsFixture) in(org string, fn func(ctx context.Context) error) error {
	return f.db.WithTenant(f.ctx, org, fn)
}

func mustErr(t *testing.T, err error, contains string) *apperr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q", contains)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err.Error(), contains)
	}
	e, _ := apperr.As(err)
	return e
}

func ok0(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceIntegration(t *testing.T) {
	f := newWorkspaceFixture(t)
	actor, approver := actorFor(f.orgA, f.actor), actorFor(f.orgA, f.approver)
	s := f.svc

	t.Run("clones approved scope into a new immutable draft", func(t *testing.T) {
		var first, second ScopeVersion
		var item ScopeItem
		ok0(t, f.in(f.orgA, func(ctx context.Context) (err error) {
			first, err = s.CreateScopeDraft(ctx, actor, f.engagement, "Initial test scope")
			if err != nil {
				return err
			}
			item, err = s.AddScopeItem(ctx, actor, ScopeItemInput{EngagementID: f.engagement, ScopeVersionID: first.ID,
				Name: "Customer portal", Type: "web_application", Value: "portal.workspace.test", ScopeStatus: "in_scope"})
			return err
		}))
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.ApproveScopeVersion(ctx, actor, f.engagement, first.ID)
			return err
		})
		mustErr(t, err, "someone other than its author")
		err = f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.ApproveScopeVersion(ctx, actorFor(f.orgA, f.consultant), f.engagement, first.ID)
			return err
		})
		mustErr(t, err, "engagement:edit")
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.ApproveScopeVersion(ctx, approver, f.engagement, first.ID)
			return err
		}))
		ok0(t, f.in(f.orgA, func(ctx context.Context) (err error) {
			second, err = s.CreateScopeDraft(ctx, actor, f.engagement, "Exclude the legacy host")
			return err
		}))
		if second.Version != 2 {
			t.Fatal(second.Version)
		}
		var clonedID, clonedValue, clonedStatus, clonedName string
		if err := f.db.Pool.QueryRow(f.ctx, `select id, value, scope_status, name from scope_items where scope_version_id = $1`, second.ID).
			Scan(&clonedID, &clonedValue, &clonedStatus, &clonedName); err != nil {
			t.Fatal(err)
		}
		if clonedValue != item.Value || clonedStatus != "in_scope" {
			t.Fatal(clonedValue, clonedStatus)
		}
		reason := "Legacy system is outside the authorised window"
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.UpdateScopeItem(ctx, actor, UpdateScopeItemInput{EngagementID: f.engagement, ScopeVersionID: second.ID,
				ItemID: clonedID, Name: clonedName, Value: clonedValue, ScopeStatus: "excluded", ExclusionReason: &reason})
			return err
		}))
		if got := f.scalar(`select scope_status from scope_items where id = $1`, item.ID); got != "in_scope" {
			t.Fatal(got)
		}
		err = f.in(f.orgB, func(ctx context.Context) error {
			_, err := s.AddScopeItem(ctx, actorFor(f.orgB, f.outsider), ScopeItemInput{EngagementID: f.engagement, ScopeVersionID: second.ID,
				Name: "Cross tenant", Type: "host", Value: "forbidden.test", ScopeStatus: "in_scope"})
			return err
		})
		// TS: rejects.toBeInstanceOf(WorkspaceScopeError) — the outsider has
		// no org-A membership, so assertEngagementAccess fails first with the
		// 404-mapped EngagementAccessError (the TS assertion was not awaited).
		if e, okE := apperr.As(err); !okE || e.Status != 404 {
			t.Fatal(err)
		}
	})

	t.Run("enforces engagement roles and approved Rules of Engagement", func(t *testing.T) {
		times := "09:00–17:00 Australia/Sydney"
		stop, esc, ev, dd := "Stop immediately and contact the client.", "Call the nominated incident contact.", "Store evidence as restricted.", "Destroy after the retention period."
		var rules Rules
		ok0(t, f.in(f.orgA, func(ctx context.Context) (err error) {
			rules, err = s.CreateRulesVersion(ctx, actor, RulesInput{EngagementID: f.engagement, PermittedTestTimes: &times,
				SourceIPAddresses: []string{"192.0.2.10"}, ApprovedTooling: []string{"Burp Suite"}, ProhibitedTechniques: []string{"Denial of service"},
				StopTestingProcedure: &stop, EscalationProcedure: &esc, EvidenceHandling: &ev, DataDestruction: &dd})
			return err
		}))
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.AcknowledgeRules(ctx, actor, f.engagement, rules.ID)
			return err
		})
		if e := mustErr(t, err, "Rules must be approved first"); e.Status != 409 {
			t.Fatal(e.Status)
		}
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			if _, err := s.ApproveRules(ctx, actor, f.engagement, rules.ID); err != nil {
				return err
			}
			_, err := s.AcknowledgeRules(ctx, actor, f.engagement, rules.ID)
			return err
		}))
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.AssignEngagementMember(ctx, actor, f.engagement, f.consultant, "consultant")
			return err
		}))
		err = f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.AssignEngagementMember(ctx, actor, f.engagement, f.outsider, "consultant")
			return err
		})
		if e := mustErr(t, err, "User is not an active member"); e.Status != 404 {
			t.Fatal(e.Status)
		}
		err = f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.AssignEngagementMember(ctx, actor, f.engagement, f.consultant, "organisation_owner")
			return err
		})
		if e := mustErr(t, err, "Role cannot be assigned"); e.Status != 409 {
			t.Fatal(e.Status)
		}
	})

	t.Run("prevents leads from promoting themselves to engagement manager", func(t *testing.T) {
		f.exec(`update organisation_members set role = 'lead_consultant' where user_id = $1`, f.consultant)
		defer f.exec(`update organisation_members set role = 'consultant' where user_id = $1`, f.consultant)
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.AssignEngagementMember(ctx, actorFor(f.orgA, f.consultant), f.engagement, f.consultant, "engagement_manager")
			return err
		})
		mustErr(t, err, "Permission denied")
	})

	t.Run("keeps private notes out of other members' workspace and API", func(t *testing.T) {
		var privateNote, teamNote Note
		ok0(t, f.in(f.orgA, func(ctx context.Context) (err error) {
			if privateNote, err = s.CreateWorkspaceNote(ctx, actor, NoteInput{EngagementID: f.engagement, Title: "Cobaltprivatecanary",
				Body: "Confidential author note", Kind: "note", Visibility: "private"}); err != nil {
				return err
			}
			teamNote, err = s.CreateWorkspaceNote(ctx, actor, NoteInput{EngagementID: f.engagement, Title: "Shared note",
				Body: "Shared body", Kind: "note", Visibility: "team"})
			return err
		}))
		noteIDs := func(user string) []string {
			var ws *Workspace
			ok0(t, f.in(f.orgA, func(ctx context.Context) (err error) {
				ws, err = s.GetEngagementWorkspace(ctx, actorFor(f.orgA, user), f.engagement)
				return err
			}))
			ids := []string{}
			for _, n := range ws.Notes {
				ids = append(ids, n.ID)
			}
			return ids
		}
		has := func(ids []string, id string) bool {
			for _, x := range ids {
				if x == id {
					return true
				}
			}
			return false
		}
		if !has(noteIDs(f.actor), privateNote.ID) {
			t.Fatal("author must see private note")
		}
		other := noteIDs(f.consultant)
		if has(other, privateNote.ID) || !has(other, teamNote.ID) {
			t.Fatal(other)
		}
		// globalSearch is platform's; not ported here (see parity notes).
		for _, owner := range []string{f.actor, f.consultant} {
			key := f.apiKey(f.orgA, owner, []string{"engagements:read"}, false)
			res := f.do("GET", "/api/v1/engagements/"+f.engagement+"/notes", nil, nil, key)
			if res.Status != 200 {
				t.Fatal(res.Status, string(res.Raw))
			}
			found := false
			for _, n := range res.Body["data"].([]any) {
				if n.(map[string]any)["id"] == privateNote.ID {
					found = true
				}
			}
			if found != (owner == f.actor) {
				t.Fatalf("owner %s saw private note: %v", owner, found)
			}
			// The total must not give away a note the caller can't see.
			if total := res.Body["pagination"].(map[string]any)["total"]; total != float64(len(res.Body["data"].([]any))) {
				t.Fatalf("owner %s: total %v for %d notes", owner, total, len(res.Body["data"].([]any)))
			}
		}
	})

	t.Run("stops service principals releasing timeline entries to the client", func(t *testing.T) {
		err := f.in(f.orgA, func(ctx context.Context) error {
			a := actor
			a.ServiceAccountID = "00000000-0000-4000-8000-000000000001"
			_, err := s.CreateTimelineEntry(ctx, a, TimelineInput{EngagementID: f.engagement, OccurredAt: time.Now(),
				Phase: "testing", Description: "Agent entry", ClientVisible: true})
			return err
		})
		mustErr(t, err, "service accounts cannot make timeline entries")
		key := f.apiKey(f.orgA, f.actor, []string{"notes:write"}, true)
		post := func(visible bool) resp {
			return f.do("POST", "/api/v1/engagements/"+f.engagement+"/timeline",
				map[string]any{"phase": "testing", "description": "Agent timeline entry", "clientVisible": visible}, nil, key)
		}
		denied := post(true)
		if denied.Status != 403 || denied.errCode() != "service_account_forbidden" {
			t.Fatal(denied.Status, string(denied.Raw))
		}
		allowed := post(false)
		if allowed.Status != 201 || allowed.Body["data"].(map[string]any)["clientVisible"] != false {
			t.Fatal(allowed.Status, string(allowed.Raw))
		}
	})

	t.Run("stops service principals creating client-visible notes and rejects sub-cent time", func(t *testing.T) {
		err := f.in(f.orgA, func(ctx context.Context) error {
			a := actor
			a.ServiceAccountID = "00000000-0000-4000-8000-000000000001"
			_, err := s.CreateWorkspaceNote(ctx, a, NoteInput{EngagementID: f.engagement, Title: "Agent note", Body: "Body", Kind: "note", Visibility: "client"})
			return err
		})
		mustErr(t, err, "service accounts cannot make notes client visible")
		key := f.apiKey(f.orgA, f.actor, []string{"notes:write"}, true)
		denied := f.do("POST", "/api/v1/engagements/"+f.engagement+"/notes",
			map[string]any{"title": "Agent note", "body": "Body", "visibility": "client"}, nil, key)
		if denied.Status != 403 || denied.errCode() != "service_account_forbidden" {
			t.Fatalf("service client note = %d %s", denied.Status, string(denied.Raw))
		}
		allowed := f.do("POST", "/api/v1/engagements/"+f.engagement+"/notes",
			map[string]any{"title": "Agent team note", "body": "Body", "visibility": "team"}, nil, key)
		if allowed.Status != 201 || allowed.Body["data"].(map[string]any)["visibility"] != "team" {
			t.Fatalf("service team note = %d %s", allowed.Status, string(allowed.Raw))
		}
		// Consultants without finding:approve cannot release notes to client visibility.
		consultantErr := f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.CreateWorkspaceNote(ctx, actorFor(f.orgA, f.consultant), NoteInput{
				EngagementID: f.engagement, Title: "Unapproved client note", Body: "Body", Kind: "note", Visibility: "client",
			})
			return err
		})
		mustErr(t, consultantErr, "Permission denied")
		consultantKey := f.apiKey(f.orgA, f.consultant, []string{"notes:write"}, false)
		consultantDenied := f.do("POST", "/api/v1/engagements/"+f.engagement+"/notes",
			map[string]any{"title": "Unapproved client note", "body": "Body", "visibility": "client"}, nil, consultantKey)
		if consultantDenied.Status != 403 {
			t.Fatalf("consultant client note = %d %s", consultantDenied.Status, string(consultantDenied.Raw))
		}
		ownerClientNote, err := func() (Note, error) {
			var n Note
			err := f.in(f.orgA, func(ctx context.Context) (err error) {
				n, err = s.CreateWorkspaceNote(ctx, actor, NoteInput{
					EngagementID: f.engagement, Title: "Approved client note", Body: "Body", Kind: "note", Visibility: "client",
				})
				return err
			})
			return n, err
		}()
		if err != nil || ownerClientNote.Visibility != "client" {
			t.Fatalf("owner client note = (%+v, %v)", ownerClientNote, err)
		}
		err = f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.LogWorkspaceTime(ctx, actor, TimeInput{EngagementID: f.engagement, Category: "Testing", Hours: "0.004", StartedAt: time.Now()})
			return err
		})
		mustErr(t, err, "Hours must be greater than 0 and at most 24")
	})

	t.Run("persists linked work records and audited status transitions", func(t *testing.T) {
		var asset Asset
		var note Note
		var task Task
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			ws, err := s.GetEngagementWorkspace(ctx, actor, f.engagement)
			if err != nil {
				return err
			}
			var scopeIDs []string
			if len(ws.CurrentScopeItems) > 0 {
				scopeIDs = []string{ws.CurrentScopeItems[0].ID}
			}
			crit := "high"
			if asset, err = s.CreateAsset(ctx, actor, AssetInput{EngagementID: f.engagement, Name: "Workspace portal", Type: "application",
				Identifier: "portal-" + f.engagement + ".test", Criticality: &crit, ScopeItemIDs: scopeIDs}); err != nil {
				return err
			}
			if note, err = s.CreateWorkspaceNote(ctx, actor, NoteInput{EngagementID: f.engagement, Title: "Testing journal",
				Body: "Validated tenant boundaries.", Kind: "testing_journal", AssetIDs: []string{asset.ID}}); err != nil {
				return err
			}
			if task, err = s.CreateWorkspaceTask(ctx, actor, TaskInput{EngagementID: f.engagement, Title: "Complete authenticated testing",
				AssigneeID: f.consultant, AssetIDs: []string{asset.ID}}); err != nil {
				return err
			}
			if _, err = s.CreateTimelineEntry(ctx, actor, TimelineInput{EngagementID: f.engagement, OccurredAt: time.Now(),
				Phase: "Testing", Description: "Authenticated assessment started"}); err != nil {
				return err
			}
			_, err = s.LogWorkspaceTime(ctx, actor, TimeInput{EngagementID: f.engagement, Category: "Testing", Hours: "1.5", StartedAt: time.Now()})
			return err
		}))
		if n := f.scalar(`select count(*)::int from asset_notes where note_id = $1`, note.ID); n != int32(1) {
			t.Fatal(n)
		}
		if n := f.scalar(`select count(*)::int from asset_tasks where task_id = $1`, task.ID); n != int32(1) {
			t.Fatal(n)
		}
		if n := f.scalar(`select hours::text from time_entries where engagement_id = $1`, f.engagement); n != "1.50" {
			t.Fatal(n)
		}
		err := f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.TransitionEngagement(ctx, actor, f.engagement, "testing", nil)
			return err
		})
		if e := mustErr(t, err, "Cannot transition engagement from scoping to testing"); e.Status != 409 {
			t.Fatal(e.Status)
		}
		reason := "Scope and team are ready"
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			_, err := s.TransitionEngagement(ctx, actor, f.engagement, "scheduled", &reason)
			return err
		}))
		var from, to string
		var n int
		if err := f.db.Pool.QueryRow(f.ctx, `select count(*) over (), from_status::text, to_status::text from engagement_transitions
where organisation_id = $1 and engagement_id = $2`, f.orgA, f.engagement).Scan(&n, &from, &to); err != nil {
			t.Fatal(err)
		}
		if n != 1 || from != "scoping" || to != "scheduled" {
			t.Fatal(n, from, to)
		}
		if got := f.scalar(`select new_values->>'status' from audit_events where action = 'engagement.status.changed' and target_id = $1`, f.engagement); got != "scheduled" {
			t.Fatal(got)
		}
	})

	t.Run("keeps archived engagements readable but rejects new content", func(t *testing.T) {
		writes := []func(ctx context.Context) error{
			func(ctx context.Context) error {
				_, err := s.CreateWorkspaceNote(ctx, actor, NoteInput{EngagementID: f.archived, Title: "Late note", Body: "Should not be written", Kind: "note"})
				return err
			},
			func(ctx context.Context) error {
				_, err := s.CreateWorkspaceTask(ctx, actor, TaskInput{EngagementID: f.archived, Title: "Late task"})
				return err
			},
			func(ctx context.Context) error {
				_, err := s.CreateTimelineEntry(ctx, actor, TimelineInput{EngagementID: f.archived, OccurredAt: time.Now(), Phase: "Testing", Description: "Late entry"})
				return err
			},
			func(ctx context.Context) error {
				_, err := s.CreateScopeDraft(ctx, actor, f.archived, "Late scope")
				return err
			},
		}
		var rulesID string
		if err := f.db.Pool.QueryRow(f.ctx, `insert into rules_of_engagement (organisation_id, engagement_id, version, created_by)
values ($1, $2, 1, $3) returning id`, f.orgA, f.archived, f.actor).Scan(&rulesID); err != nil {
			t.Fatal(err)
		}
		writes = append(writes,
			func(ctx context.Context) error {
				_, err := s.ApproveRules(ctx, approver, f.archived, rulesID)
				return err
			},
			func(ctx context.Context) error {
				_, err := s.AcknowledgeRules(ctx, actor, f.archived, rulesID)
				return err
			})
		for i, write := range writes {
			err := f.in(f.orgA, write)
			e, isApp := apperr.As(err)
			if !isApp || e.Name != "EngagementReadOnlyError" {
				t.Fatalf("write %d: %v", i, err)
			}
		}
		// Findings/evidence writes on archived engagements are the findings
		// domain's (see parity notes). Reads still work:
		ok0(t, f.in(f.orgA, func(ctx context.Context) error {
			ws, err := s.GetEngagementWorkspace(ctx, actor, f.archived)
			if err == nil && (ws == nil || ws.Engagement.ID != f.archived) {
				t.Fatal("archived workspace not readable")
			}
			return err
		}))
	})

	t.Run("serialises concurrent scope draft and rules version creation", func(t *testing.T) {
		fresh := f.env.engagement(f.orgA, f.client, "scoping", "")
		f.engagementMember(f.orgA, fresh, f.actor, "engagement_manager")

		const workers = 4
		draftIDs := make([]string, workers)
		draftErrs := make([]error, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				draftErrs[idx] = f.in(f.orgA, func(ctx context.Context) error {
					v, err := s.CreateScopeDraft(ctx, actor, fresh, "Concurrent draft")
					draftIDs[idx] = v.ID
					return err
				})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range draftErrs {
			if err != nil {
				t.Fatalf("concurrent CreateScopeDraft %d failed: %v", i, err)
			}
			if draftIDs[i] == "" || draftIDs[i] != draftIDs[0] {
				t.Fatalf("concurrent CreateScopeDraft IDs diverged: %v", draftIDs)
			}
		}
		if n := f.scalar(`select count(*)::int from scope_versions where engagement_id = $1`, fresh); n != int32(1) {
			t.Fatalf("scope_versions count = %v, want 1", n)
		}

		rulesVersions := make([]int, workers)
		rulesErrs := make([]error, workers)
		rulesStart := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-rulesStart
				rulesErrs[idx] = f.in(f.orgA, func(ctx context.Context) error {
					r, err := s.CreateRulesVersion(ctx, actor, RulesInput{EngagementID: fresh})
					rulesVersions[idx] = r.Version
					return err
				})
			}(i)
		}
		close(rulesStart)
		wg.Wait()
		for i, err := range rulesErrs {
			if err != nil {
				t.Fatalf("concurrent CreateRulesVersion %d failed: %v", i, err)
			}
		}
		slices.Sort(rulesVersions)
		if !slices.Equal(rulesVersions, []int{1, 2, 3, 4}) {
			t.Fatalf("rules versions = %v, want [1 2 3 4]", rulesVersions)
		}
	})
}
