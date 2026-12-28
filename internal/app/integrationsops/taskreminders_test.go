package integrationsops

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRemindDueTasks(t *testing.T) {
	a := newAudienceFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	add := func(title, status, assignee string, engagement any, due time.Duration) string {
		id := uuid.NewString()
		a.exec(`insert into tasks (id, organisation_id, engagement_id, title, status, assignee_id, due_at) values ($1, $2, $3, $4, $5, $6, $7)`,
			id, a.org, engagement, title, status, assignee, now.Add(due))
		return id
	}
	today := add("Write the summary", "todo", a.member, a.engagementA, 10*time.Hour)
	add("Chase the client", "blocked", a.member, a.engagementA, -48*time.Hour)
	own := add("Renew certificate", "in_progress", a.nonMember, nil, time.Hour)
	add("Next week", "todo", a.member, a.engagementA, 72*time.Hour)
	add("Long forgotten", "todo", a.member, a.engagementA, -30*24*time.Hour)
	add("Finished", "done", a.member, a.engagementA, time.Hour)
	add("No longer on the engagement", "todo", a.nonMember, a.engagementA, time.Hour)
	reminders := func(at time.Time) map[string]string {
		t.Helper()
		for range 2 {
			if err := RemindDueTasks(ctx, a.pool, at); err != nil {
				t.Fatal(err)
			}
		}
		out := map[string]string{}
		rows, err := a.pool.Query(ctx, `select title, user_id::text || ' ' || action_url from notifications where organisation_id = $1 and event_type = 'task.due'`, a.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var title, rest string
			if err := rows.Scan(&title, &rest); err != nil {
				t.Fatal(err)
			}
			if _, twice := out[title]; twice {
				t.Fatalf("%q was raised twice", title)
			}
			out[title] = rest
		}
		return out
	}

	got := reminders(now)
	if len(got) != 3 || got["Task due: Write the summary"] != a.member+" /engagements/"+a.engagementA+"?view=tasks&task="+today ||
		got["Task overdue: Chase the client"] == "" || got["Task due: Renew certificate"] != a.nonMember+" /tasks?task="+own {
		t.Fatal(got)
	}
	// The next day adds only what has newly come due.
	if got = reminders(now.Add(50 * time.Hour)); len(got) != 4 || got["Task due: Next week"] == "" {
		t.Fatal(got)
	}
	// A new due date earns a new reminder.
	a.exec(`update tasks set due_at = $2 where id = $1`, today, now.Add(120*time.Hour))
	a.exec(`update tasks set title = 'Write the summary again' where id = $1`, today)
	if got = reminders(now.Add(110 * time.Hour)); got["Task due: Write the summary again"] == "" {
		t.Fatal(got)
	}
}
