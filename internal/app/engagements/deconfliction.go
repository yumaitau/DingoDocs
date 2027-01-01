package engagements

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/httpx"
)

// exportDeconfliction downloads every log entry with its comparison against
// the rules of engagement, for a blue team to match against what it saw. It
// leaves out descriptions, commands, output, notes and evidence names.
func (h *handlers) exportDeconfliction(w http.ResponseWriter, r *http.Request) {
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
		rules, err := h.s.engagementRules(ctx, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		rows, err := q.Query(ctx, `select `+prefixColumns("te", timelineColumns)+` from timeline_events te
where te.organisation_id = $1 and te.engagement_id = $2 order by te.occurred_at asc, te.id asc`, actor.OrganisationID, id)
		entries, err := collect(rows, err, scanTimeline)
		if err != nil {
			return err
		}
		names := map[string]string{}
		people, err := q.Query(ctx, `select id::text, name from users where id in (select consultant_id from timeline_events
where organisation_id = $1 and engagement_id = $2)`, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		for people.Next() {
			var userID, name string
			if err := people.Scan(&userID, &name); err != nil {
				people.Close()
				return err
			}
			names[userID] = name
		}
		people.Close()
		if err := people.Err(); err != nil {
			return err
		}
		outside, notChecked := 0, 0
		for i := range entries {
			check := checkRules(rules, entries[i])
			entries[i].RulesCheck = &check
			if deref(entries[i].Operator) == "" {
				name := names[deref(entries[i].ConsultantID)]
				entries[i].Operator = &name
			}
			switch check.Result {
			case checkOutside:
				outside++
			case checkNot:
				notChecked++
			}
		}
		if body, err = deconflictionCSV(entries); err != nil {
			return err
		}
		return h.s.record(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "timeline.deconfliction.exported",
			TargetType: "engagement", TargetID: id,
			Metadata: map[string]any{"entries": len(entries), "outside": outside, "notChecked": notChecked},
		})
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.Replace(oplogExportFilename(reference), "oplog-", "deconfliction-", 1)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

var checkLabels = map[string]string{
	checkOutside: "Outside the rules", checkNot: "Not checked", checkWithin: "Within the rules",
	checkListed: "Listed", checkUnlist: "Not listed",
}

func deconflictionCSV(entries []TimelineEvent) ([]byte, error) {
	var out bytes.Buffer
	out.WriteString("\ufeff")
	w := csv.NewWriter(&out)
	w.UseCRLF = true
	_ = w.Write([]string{"Start (UTC)", "End (UTC)", "Operator", "Source Host", "Destination Host", "Tool", "Phase",
		"ATT&CK Mappings", "Result", "Source Check", "Source Rule", "Time Check", "Time Rule", "Rules Version"})
	for _, e := range entries {
		ended, version := "", ""
		if e.EndedAt != nil {
			ended = e.EndedAt.Time.UTC().Format(time.RFC3339)
		}
		if e.RulesCheck.RulesVersion != nil {
			version = strconv.Itoa(*e.RulesCheck.RulesVersion)
			if e.RulesCheck.ApprovedLater {
				version += " (approved after this activity)"
			}
		}
		var mappings []string
		_ = json.Unmarshal([]byte(e.AttackMappings), &mappings)
		timeLabel := checkLabels[e.RulesCheck.Time]
		if e.RulesCheck.Time != checkNot {
			timeLabel = map[string]string{checkWithin: "Within permitted times", checkOutside: "Outside permitted times"}[e.RulesCheck.Time]
		}
		_ = w.Write([]string{
			e.OccurredAt.Time.UTC().Format(time.RFC3339), ended, csvText(deref(e.Operator)), csvText(deref(e.SourceHost)),
			csvText(deref(e.DestinationHost)), csvText(deref(e.Tool)), csvText(e.Phase), csvText(strings.Join(mappings, ", ")),
			checkLabels[e.RulesCheck.Result], checkLabels[e.RulesCheck.Source], csvText(e.RulesCheck.SourceReason),
			timeLabel, csvText(e.RulesCheck.TimeReason), version,
		})
	}
	w.Flush()
	return out.Bytes(), w.Error()
}

// csvText stops a spreadsheet from running a free-text cell as a formula.
func csvText(value string) string {
	if formulaStart.MatchString(value) {
		return "'" + value
	}
	return value
}
