package engagements

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/http"
	"regexp"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/httpx"
)

type timeExportRow struct {
	startedAt                            time.Time
	person, category, hours, description string
	billable                             bool
}

// exportTime downloads an engagement's time entries as CSV, for invoicing. It
// shows what the Time Tracking tab shows, to the same people.
func (h *handlers) exportTime(w http.ResponseWriter, r *http.Request) {
	actor, id, ok := h.engagementID(w, r)
	if !ok {
		return
	}
	var reference string
	var body []byte
	err := h.d.Auth.RunInOrganisation(r.Context(), actor, func(ctx context.Context) error {
		allowed, err := h.s.HasEngagementAccess(ctx, actorOf(actor), id)
		if err != nil {
			return err
		}
		if !allowed {
			return apperr.NotFound("Engagement was not found")
		}
		q := h.d.DB.Q(ctx)
		if err := q.QueryRow(ctx, `select reference from engagements where id = $1 and organisation_id = $2 and deleted_at is null`,
			id, actor.OrganisationID).Scan(&reference); err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select t.started_at, coalesce(u.name, 'Former member'), t.category, t.hours::text, coalesce(t.description, ''), t.billable
from time_entries t left join users u on u.id = t.user_id
where t.organisation_id = $1 and t.engagement_id = $2 order by t.started_at, t.id`, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		var entries []timeExportRow
		for rows.Next() {
			var e timeExportRow
			if err := rows.Scan(&e.startedAt, &e.person, &e.category, &e.hours, &e.description, &e.billable); err != nil {
				return err
			}
			entries = append(entries, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if body, err = timeEntriesCSV(entries, actor.TimeZone); err != nil {
			return err
		}
		return h.s.record(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "time_entries.exported",
			TargetType: "engagement", TargetID: id, Metadata: map[string]any{"entries": len(entries)},
		})
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+timeExportFilename(reference)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

var (
	unsafeFilename = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	formulaStart   = regexp.MustCompile(`^\s*[=+\-@]|^[\t\r\n]`)
)

func timeExportFilename(reference string) string {
	name := strings.Trim(unsafeFilename.ReplaceAllString(reference, "-"), "-.")
	if name == "" {
		name = "engagement"
	}
	return "time-" + name + ".csv"
}

func timeEntriesCSV(entries []timeExportRow, timeZone string) ([]byte, error) {
	location, err := time.LoadLocation(timeZone)
	if err != nil {
		location = time.UTC
	}
	// A spreadsheet must not run typed text as a formula.
	text := func(value string) string {
		if formulaStart.MatchString(value) {
			return "'" + value
		}
		return value
	}
	var out bytes.Buffer
	out.WriteString("\ufeff") // Excel reads names with accents correctly only with a BOM.
	w := csv.NewWriter(&out)
	w.UseCRLF = true
	_ = w.Write([]string{"Started", "Person", "Category", "Hours", "Billable", "Description"})
	for _, e := range entries {
		billable := "No"
		if e.billable {
			billable = "Yes"
		}
		_ = w.Write([]string{e.startedAt.In(location).Format("2006-01-02 15:04"), text(e.person), text(e.category), e.hours, billable, text(e.description)})
	}
	w.Flush()
	return out.Bytes(), w.Error()
}
