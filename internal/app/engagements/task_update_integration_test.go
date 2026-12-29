package engagements

import (
	"strings"
	"sync"
	"testing"

	"dingodocs/internal/httpx"
)

// PATCH /api/v1/tasks/{id}.

type taskEnv struct {
	*env
	org, client, engagement     string
	owner, consultant, reviewer string
	ownerKey                    string
}

func newTaskEnv(t *testing.T) *taskEnv {
	t.Helper()
	e := &taskEnv{env: newEnv(t)}
	e.org = e.env.org()
	e.owner, e.consultant, e.reviewer = e.user("Owner"), e.user("Consultant"), e.user("Reviewer")
	e.member(e.org, e.owner, "organisation_owner")
	e.member(e.org, e.consultant, "consultant")
	e.member(e.org, e.reviewer, "reviewer")
	e.client = e.env.client(e.org, "Task Client")
	e.engagement = e.env.engagement(e.org, e.client, "testing", "")
	e.engagementMember(e.org, e.engagement, e.consultant, "consultant")
	e.engagementMember(e.org, e.engagement, e.reviewer, "reviewer")
	e.ownerKey = e.taskKey(e.owner, false)
	return e
}

func (e *taskEnv) taskKey(user string, service bool) string {
	return e.apiKey(e.org, user, []string{"tasks:write"}, service)
}

// task inserts a fully populated task; engagement and assignee may be "".
func (e *taskEnv) task(engagement, assignee string) string {
	id := httpx.NewUUID()
	e.exec(`insert into tasks (id, organisation_id, engagement_id, title, description, status, priority, assignee_id, due_at, created_by)
values ($1, $2, $3, 'Original title', 'Original description', 'todo', 'normal', $4, '2026-10-20T00:00:00Z', $5)`,
		id, e.org, nullable(engagement), nullable(assignee), e.owner)
	return id
}

func (e *taskEnv) patch(id string, body any, key string) resp {
	e.t.Helper()
	return e.do("PATCH", "/api/v1/tasks/"+id, body, nil, key)
}

// row is every column of a task, to prove a refused patch changed nothing.
func (e *taskEnv) row(id string) string {
	e.t.Helper()
	return e.scalar(`select row_to_json(t)::text from tasks t where id = $1`, id).(string)
}

func (e *taskEnv) audits(id string) int32 {
	e.t.Helper()
	return e.scalar(`select count(*)::int from audit_events where action = 'task.updated' and target_id = $1`, id).(int32)
}

// refused asserts the status, code and message, and that nothing was written.
func (e *taskEnv) refused(id string, body any, key string, status int, code, message string) {
	e.t.Helper()
	before := e.row(id)
	r := e.patch(id, body, key)
	if r.Status != status || r.errCode() != code || (message != "" && r.errMessage() != message) {
		e.t.Fatalf("%v => %d %s, want %d %s %q", body, r.Status, r.Raw, status, code, message)
	}
	if after := e.row(id); after != before {
		e.t.Fatalf("%v changed the task:\nbefore %s\nafter  %s", body, before, after)
	}
	if n := e.audits(id); n != 0 {
		e.t.Fatalf("%v wrote %d audit events", body, n)
	}
}

func TestUpdateTaskV1Fields(t *testing.T) {
	e := newTaskEnv(t)
	for _, c := range []struct {
		field string
		value any
		want  any
		// audited is false for free text, which is audited by name only.
		audited  bool
		previous any
	}{
		{"status", "in_progress", "in_progress", true, "todo"},
		{"priority", "urgent", "urgent", true, "normal"},
		{"title", "  New title  ", "New title", false, nil},
		{"description", "New description", "New description", false, nil},
		{"dueAt", "2026-11-01T09:30:00Z", "2026-11-01T09:30:00.000Z", true, "2026-10-20T00:00:00.000Z"},
		{"assigneeId", e.consultant, e.consultant, true, e.reviewer},
		{"description", nil, nil, false, nil},
		{"dueAt", nil, nil, true, "2026-10-20T00:00:00.000Z"},
		{"assigneeId", nil, nil, true, e.reviewer},
	} {
		name := c.field
		if c.value == nil {
			name += " cleared"
		}
		t.Run(name, func(t *testing.T) {
			id := e.task(e.engagement, e.reviewer)
			want := map[string]any{
				"id": id, "organisationId": e.org, "engagementId": e.engagement, "title": "Original title", "description": "Original description",
				"status": "todo", "priority": "normal", "assigneeId": e.reviewer, "dueAt": "2026-10-20T00:00:00.000Z", "createdBy": e.owner,
			}
			want[c.field] = c.want
			r := e.patch(id, map[string]any{c.field: c.value}, e.ownerKey)
			if r.Status != 200 || strings.Join(orderedKeys(t, r.Raw), ",") != "data,requestId" {
				t.Fatal(r.Status, string(r.Raw))
			}
			data := r.Body["data"].(map[string]any)
			for k, v := range want {
				if data[k] != v {
					t.Errorf("%s = %v, want %v", k, data[k], v)
				}
			}
			listed := e.do("GET", "/api/v1/tasks?engagementId="+e.engagement, nil, nil, e.apiKey(e.org, e.owner, []string{"tasks:read"}, false))
			for _, row := range listed.Body["data"].([]any) {
				if m := row.(map[string]any); m["id"] == id && m[c.field] != c.want {
					t.Errorf("stored %s = %v, want %v", c.field, m[c.field], c.want)
				}
			}

			var actor, metadata, previous, next string
			if err := e.db.Pool.QueryRow(e.ctx, `select actor_id::text, metadata::text, previous_values::text, new_values::text from audit_events
where organisation_id = $1 and action = 'task.updated' and target_type = 'task' and target_id = $2`, e.org, id).Scan(&actor, &metadata, &previous, &next); err != nil {
				t.Fatal(err)
			}
			if actor != e.owner || metadata != `{"fields": ["`+c.field+`"], "engagementId": "`+e.engagement+`"}` {
				t.Errorf("audit actor %s metadata %s", actor, metadata)
			}
			wantPrevious, wantNext := `{}`, `{}`
			if c.audited {
				wantPrevious = `{"` + c.field + `": ` + string(mustJSON(c.previous)) + `}`
				wantNext = `{"` + c.field + `": ` + string(mustJSON(c.want)) + `}`
			}
			if previous != wantPrevious || next != wantNext {
				t.Errorf("audit values %s -> %s, want %s -> %s", previous, next, wantPrevious, wantNext)
			}
		})
	}

	t.Run("several fields at once refresh engagement health", func(t *testing.T) {
		engagement := e.env.engagement(e.org, e.client, "testing", "")
		id := e.task(engagement, "")
		r := e.patch(id, map[string]any{"status": "done", "priority": "low", "dueAt": nil}, e.ownerKey)
		if r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if progress := e.scalar(`select progress from engagements where id = $1`, engagement); progress != int32(100) {
			t.Fatalf("progress = %v, want 100", progress)
		}
		if n := e.audits(id); n != 1 {
			t.Fatalf("audit events = %d, want 1", n)
		}
	})
}

func TestUpdateTaskV1Validation(t *testing.T) {
	e := newTaskEnv(t)
	id := e.task(e.engagement, "")
	for _, body := range []any{
		map[string]any{},
		map[string]any{"clientVisible": true, "engagementId": e.engagement}, // not patchable, so nothing to do
		map[string]any{"status": "published"},
		map[string]any{"status": nil},
		map[string]any{"priority": "critical"},
		map[string]any{"priority": nil},
		map[string]any{"title": "x"},
		map[string]any{"title": nil},
		map[string]any{"title": strings.Repeat("x", 201)},
		map[string]any{"description": strings.Repeat("x", 10_001)},
		map[string]any{"description": 5},
		map[string]any{"dueAt": "2026-10-20"},
		map[string]any{"dueAt": ""},
		map[string]any{"assigneeId": "not-a-uuid"},
		map[string]any{"assigneeId": ""},
		map[string]any{"status": "done", "title": "x"}, // one bad field refuses the whole patch
		[]any{},
	} {
		e.refused(id, body, e.ownerKey, 400, "validation_error", "Request validation failed")
	}
	if r := e.patch(id, map[string]any{}, e.ownerKey); !strings.Contains(string(r.Raw), "Provide at least one field to update") {
		t.Fatal(string(r.Raw))
	}
}

func TestUpdateTaskV1HidesTasksTheCallerCannotSee(t *testing.T) {
	e := newTaskEnv(t)
	otherOrg, outsider := e.env.org(), e.user("Other owner")
	e.member(otherOrg, outsider, "organisation_owner")
	hidden := e.env.engagement(e.org, e.client, "testing", "")
	retired := e.env.client(e.org, "Retired client")
	orphan := e.task(e.env.engagement(e.org, retired, "testing", ""), "")
	e.exec(`update clients set deleted_at = now() where id = $1`, retired)
	const message = "Task was not found"

	for name, c := range map[string]struct{ id, key string }{
		"another tenant":                         {e.task(e.engagement, ""), e.apiKey(otherOrg, outsider, []string{"tasks:write"}, false)},
		"another tenant's service account":       {e.task(e.engagement, ""), e.apiKey(otherOrg, outsider, []string{"tasks:write"}, true)},
		"invisible engagement":                   {e.task(hidden, ""), e.taskKey(e.consultant, false)},
		"assignee no longer on the engagement":   {e.task(hidden, e.consultant), e.taskKey(e.consultant, false)},
		"service account's creator lacks access": {e.task(hidden, ""), e.taskKey(e.consultant, true)},
		"no engagement and no organisation role": {e.task("", e.consultant), e.taskKey(e.consultant, false)},
		"deleted client":                         {orphan, e.ownerKey},
	} {
		t.Run(name, func(t *testing.T) {
			e.refused(c.id, map[string]any{"status": "done"}, c.key, 404, "not_found", message)
		})
	}
	for _, id := range []string{httpx.NewUUID(), "not-a-uuid"} {
		if r := e.patch(id, map[string]any{"status": "done"}, e.ownerKey); r.Status != 404 || r.errCode() != "not_found" || r.errMessage() != message {
			t.Fatalf("%s => %d %s", id, r.Status, r.Raw)
		}
	}
}

func TestUpdateTaskV1RefusesReadOnlyEngagements(t *testing.T) {
	e := newTaskEnv(t)
	for _, engagement := range []string{
		e.env.engagement(e.org, e.client, "archived", "archived"),
		e.env.engagement(e.org, e.client, "cancelled", ""),
	} {
		for _, body := range []map[string]any{{"status": "done"}, {"title": "New title"}} {
			e.refused(e.task(engagement, ""), body, e.ownerKey, 409, "conflict", "The engagement is archived or cancelled and is read-only")
		}
	}
}

func TestUpdateTaskV1Permissions(t *testing.T) {
	e := newTaskEnv(t)
	done := map[string]any{"status": "done"}

	t.Run("credentials", func(t *testing.T) {
		id := e.task(e.engagement, "")
		e.refused(id, done, "", 401, "authentication_required", "")
		e.refused(id, done, e.apiKey(e.org, e.owner, []string{"tasks:read", "engagements:write"}, false), 403, "insufficient_scope", "API key does not grant tasks:write")
	})

	t.Run("scope:manage or assignee", func(t *testing.T) {
		if r := e.patch(e.task(e.engagement, ""), map[string]any{"status": "done", "title": "Consultant edit"}, e.taskKey(e.consultant, false)); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		key := e.taskKey(e.reviewer, false)
		e.refused(e.task(e.engagement, ""), done, key, 403, "permission_denied", "")
		// The assignee may move their task, as in the browser, but not rewrite it.
		own := e.task(e.engagement, e.reviewer)
		e.refused(own, map[string]any{"title": "Reviewer edit"}, key, 403, "permission_denied", "")
		e.refused(own, map[string]any{"status": "done", "assigneeId": e.consultant}, key, 403, "permission_denied", "")
		if r := e.patch(own, done, key); r.Status != 200 || r.Body["data"].(map[string]any)["status"] != "done" {
			t.Fatal(r.Status, string(r.Raw))
		}
	})

	t.Run("service accounts follow the creation rule", func(t *testing.T) {
		id := e.task(e.engagement, "")
		if r := e.patch(id, map[string]any{"status": "in_progress", "assigneeId": e.consultant}, e.taskKey(e.consultant, true)); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if actor := e.scalar(`select actor_id::text from audit_events where action = 'task.updated' and target_id = $1`, id); actor != e.consultant {
			t.Fatalf("audit actor = %v, want the key's creator", actor)
		}
		// Creation only asks that the creator can access the engagement.
		key := e.taskKey(e.reviewer, true)
		if r := e.do("POST", "/api/v1/tasks", map[string]any{"engagementId": e.engagement, "title": "Service task"}, nil, key); r.Status != 201 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if r := e.patch(e.task(e.engagement, ""), map[string]any{"title": "Service edit"}, key); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
	})

	t.Run("tasks without an engagement need an organisation-wide role", func(t *testing.T) {
		if r := e.patch(e.task("", ""), done, e.ownerKey); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		if r := e.patch(e.task("", ""), done, e.taskKey(e.owner, true)); r.Status != 200 {
			t.Fatal(r.Status, string(r.Raw))
		}
		e.refused(e.task("", ""), done, e.taskKey(e.consultant, true), 403, "permission_denied", "")
		e.refused(e.task("", ""), map[string]any{"assigneeId": e.consultant}, e.ownerKey, 404, "not_found", "Assignee is not on the engagement")
	})
}

func TestUpdateTaskV1RejectsInvalidAssignees(t *testing.T) {
	e := newTaskEnv(t)
	notOnEngagement, disabled, removed, clientUser := e.user("Elsewhere"), e.user("Disabled"), e.user("Removed"), e.user("Client user")
	e.member(e.org, notOnEngagement, "consultant")
	e.member(e.org, disabled, "consultant")
	e.member(e.org, removed, "consultant")
	e.member(e.org, clientUser, "client_user")
	for _, u := range []string{disabled, removed, clientUser} {
		e.engagementMember(e.org, e.engagement, u, "consultant")
	}
	e.exec(`update users set disabled_at = now() where id = $1`, disabled)
	e.exec(`update organisation_members set deleted_at = now() where organisation_id = $1 and user_id = $2`, e.org, removed)
	for _, assignee := range []string{notOnEngagement, disabled, removed, clientUser, httpx.NewUUID()} {
		// The valid status change in the same patch must not survive either.
		e.refused(e.task(e.engagement, ""), map[string]any{"status": "done", "assigneeId": assignee}, e.ownerKey, 404, "not_found", "Assignee is not on the engagement")
	}
	// Editing a task whose existing assignee has since left the engagement
	// preserves that unchanged assignee while still blocking reassignment to a
	// different non-member.
	formerMember := e.user("Former member")
	e.member(e.org, formerMember, "consultant")
	e.engagementMember(e.org, e.engagement, formerMember, "consultant")
	formerTask := e.task(e.engagement, formerMember)
	e.exec(`update engagement_members set deleted_at = now() where organisation_id = $1 and engagement_id = $2 and user_id = $3`, e.org, e.engagement, formerMember)
	r := e.patch(formerTask, map[string]any{"title": "Updated while keeping assignee", "assigneeId": formerMember}, e.ownerKey)
	if r.Status != 200 {
		t.Fatalf("preserving unchanged former assignee => %d %s, want 200", r.Status, string(r.Raw))
	}
	if data := r.Body["data"].(map[string]any); data["title"] != "Updated while keeping assignee" || data["assigneeId"] != formerMember {
		t.Fatalf("task after preserving former assignee = %+v", data)
	}
	if rejected := e.patch(formerTask, map[string]any{"title": "Reassign to outsider", "assigneeId": notOnEngagement}, e.ownerKey); rejected.Status != 404 || !strings.Contains(string(rejected.Raw), "Assignee is not on the engagement") {
		t.Fatalf("reassigning to outsider => %d %s, want 404 Assignee is not on the engagement", rejected.Status, string(rejected.Raw))
	}
}

// The browser action and the API share updateTask, so concurrent writes from
// both must neither deadlock nor leave stale progress.
func TestTaskUpdatesFromBrowserAndAPIAreConcurrencySafe(t *testing.T) {
	e := newTaskEnv(t)
	cookies := e.sessionCookie(e.owner, e.org)
	results := make([]resp, 8)
	ids := make([]string, len(results))
	for i := range ids {
		ids[i] = e.task(e.engagement, "")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if i%2 == 0 {
				results[i] = e.patch(ids[i], map[string]any{"status": "done", "assigneeId": e.consultant}, e.ownerKey)
			} else {
				results[i] = e.do("POST", "/api/app/engagements/update-task-status", map[string]any{"taskId": ids[i], "status": "done"}, cookies, "")
			}
		}()
	}
	close(start)
	wg.Wait()
	for i, r := range results {
		if r.Status != 200 {
			t.Fatalf("worker %d => %d %s", i, r.Status, r.Raw)
		}
	}
	if progress := e.scalar(`select progress from engagements where id = $1`, e.engagement); progress != int32(100) {
		t.Fatalf("progress = %v, want 100", progress)
	}
	// The browser action keeps its own wording for a missing task.
	r := e.do("POST", "/api/app/engagements/update-task-status", map[string]any{"taskId": httpx.NewUUID(), "status": "done"}, cookies, "")
	if r.Status != 422 || r.errCode() != "action_failed" || r.errMessage() != "Task not found" {
		t.Fatal(r.Status, string(r.Raw))
	}
}
