package reports

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The cleanup section lists what the test left in the client's systems and
// whether it has been removed. Only items released to the client are copied
// into a report, and the client's copy drops any that were withdrawn since.

const cleanupSection = "cleanup"

// noCleanupItems is printed instead of an empty table. It must neither claim
// that everything was removed nor hint at items staff have not released.
const noCleanupItems = "No cleanup items are listed in this report. This does not confirm that nothing was left behind."

// CleanupRegister is the snapshot in a report version. It is absent from
// reports without a cleanup section, whose stored content does not change.
type CleanupRegister struct {
	Items []CleanupRow `json:"items"`
}

type CleanupRow struct {
	ID          string  `json:"id"`
	Kind        string  `json:"kind"`
	Host        string  `json:"host"`
	Description string  `json:"description"`
	PlacedAt    string  `json:"placedAt"`
	Status      string  `json:"status"`
	RemovedBy   *string `json:"removedBy"`
	RemovedAt   *string `json:"removedAt"`
	VerifiedBy  *string `json:"verifiedBy"`
	VerifiedAt  *string `json:"verifiedAt"`
}

func hasCleanupSection(m *DocumentModel) bool {
	return slices.ContainsFunc(m.Sections, func(s ModelSection) bool { return s.Definition.Type == cleanupSection })
}

func (s *Service) releasedCleanup(ctx context.Context, organisationID, engagementID string) ([]CleanupRow, error) {
	stamp := func(column string) string {
		return `to_char(` + column + ` at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`
	}
	rows, err := s.q(ctx).Query(ctx, `select id::text, kind, host, description, `+stamp("placed_at")+`, status,
removed_by, `+stamp("removed_at")+`, verified_by, `+stamp("verified_at")+` from cleanup_items
where organisation_id = $1 and engagement_id = $2 and client_visible
order by array_position(array['left_in_place','removed','verified_removed'], status), host, placed_at, id`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[CleanupRow])
}

// attachCleanup gives a report with a cleanup section its items and removes
// them from one without. kept is the snapshot to carry over; nil reads the
// released items now, which is also what happens when the section is new.
func (s *Service) attachCleanup(ctx context.Context, organisationID, engagementID string, m *DocumentModel, kept *CleanupRegister, terms []string) error {
	m.Cleanup = nil
	if !hasCleanupSection(m) {
		return nil
	}
	var items []CleanupRow
	if kept != nil {
		items = kept.Items
	} else {
		var err error
		if items, err = s.releasedCleanup(ctx, organisationID, engagementID); err != nil {
			return err
		}
	}
	m.Cleanup = &CleanupRegister{Items: redactCleanup(items, terms)}
	return nil
}

func redactCleanup(items []CleanupRow, terms []string) []CleanupRow {
	out := slices.Clone(items)
	for i := range out {
		if len(terms) == 0 {
			break
		}
		out[i].Host = RedactReportText(out[i].Host, terms)
		out[i].Description = RedactReportText(out[i].Description, terms)
		for _, name := range []**string{&out[i].RemovedBy, &out[i].VerifiedBy} {
			if *name != nil {
				*name = ptr(RedactReportText(**name, terms))
			}
		}
	}
	return emptyList(out)
}

// clientCleanup keeps the items the client may still see. withheld are the
// names of findings that are not shared with them.
func clientCleanup(register *CleanupRegister, released map[string]bool, withheld []string) *CleanupRegister {
	if register == nil {
		return nil
	}
	items := []CleanupRow{}
	for _, item := range register.Items {
		if released[item.ID] {
			items = append(items, item)
		}
	}
	return &CleanupRegister{Items: redactCleanup(items, withheld)}
}

func cleanupTime(value *string) string {
	t, err := time.Parse(time.RFC3339, deref(value))
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// cleanupRecord words who did something and when, whichever is known.
func cleanupRecord(action string, by, at *string) string {
	out := action
	if when := cleanupTime(at); when != "" {
		out += " " + when
	}
	if name := strings.TrimSpace(deref(by)); name != "" {
		out += " by " + name
	}
	if out == action {
		return ""
	}
	return out
}

func cleanupRows(m *DocumentModel) [][]string {
	rows := [][]string{}
	if m.Cleanup == nil {
		return rows
	}
	for _, item := range m.Cleanup.Items {
		record := []string{}
		if item.Status != "left_in_place" {
			removal := cleanupRecord("Removed", item.RemovedBy, item.RemovedAt)
			if removal == "" {
				removal = "Who removed it and when is not recorded"
			}
			record = append(record, removal)
		}
		if item.Status == "verified_removed" {
			record = append(record, cleanupRecord("Verified", item.VerifiedBy, item.VerifiedAt))
		}
		rows = append(rows, []string{
			displayLabel(item.Kind), item.Host, item.Description, cleanupTime(&item.PlacedAt),
			displayLabel(item.Status), strings.Join(record, "\n"),
		})
	}
	return rows
}

var cleanupHeaders = []string{"Type", "Host", "What was left", "Put in place", "Status", "Removal record"}

func cleanupStructured(m *DocumentModel) *structured {
	rows := cleanupRows(m)
	if len(rows) == 0 {
		return &structured{kind: "list", items: []string{noCleanupItems}}
	}
	// Six columns are too narrow on a portrait page. Documents use four, and
	// Excel keeps them apart.
	table := make([][]string, len(rows))
	for i, row := range rows {
		table[i] = []string{row[0] + "\n" + row[1], row[2], row[3], strings.TrimSpace(row[4] + "\n" + row[5])}
	}
	return &structured{kind: "table", headers: []string{"Type and host", "What was left", "Put in place", "Status"}, rows: table}
}

// cleanupSlides lists the items on PowerPoint slides, open ones first.
func cleanupSlides(m *DocumentModel, index int) []string {
	if !hasCleanupSection(m) {
		return nil
	}
	rows := cleanupRows(m)
	if len(rows) == 0 {
		return []string{pptxSlide(index, "Cleanup", noCleanupItems)}
	}
	open := 0
	for _, item := range m.Cleanup.Items {
		if item.Status == "left_in_place" {
			open++
		}
	}
	var lines []string
	for _, row := range rows {
		description := []rune(strings.Join(strings.Fields(row[2]), " "))
		if len(description) > 160 {
			description = append(description[:159], '…')
		}
		lines = append(lines, row[4]+": "+row[0]+" on "+row[1]+". "+string(description))
	}
	return pptxListSlides(index, "Cleanup", fmt.Sprintf("%d of %d listed still in place\n", open, len(rows)), 2, lines)
}

// pptxListSlides puts lines under body, which already takes up used lines, and
// carries on with further slides instead of running off one.
func pptxListSlides(index int, title, body string, used int, lines []string) []string {
	var slides []string
	heading, listed := title, false
	for _, line := range lines {
		n := pptxLines(line, 18)
		if listed && used+n > pptxBodyLines {
			slides = append(slides, pptxSlide(index+len(slides), heading, body))
			heading, body, used, listed = title+" (continued)", "", 0, false
		}
		if body != "" {
			body += "\n"
		}
		body += line
		used += n
		listed = true
	}
	return append(slides, pptxSlide(index+len(slides), heading, body))
}

// cleanupCoverage tells staff how a report's cleanup section differs from the
// engagement. It is never part of the report.
type cleanupCoverage struct {
	Included int `json:"included"`
	// StaffOnly are on the engagement but not released, so no report lists them.
	StaffOnly        int `json:"staffOnly"`
	StaffOnlyInPlace int `json:"staffOnlyInPlace"`
	// Withdrawn are in this version but no longer released: the client's copy
	// leaves them out.
	Withdrawn int `json:"withdrawn"`
	// Outdated says Refresh findings would change the section.
	Outdated bool `json:"outdated"`
}

func (s *Service) cleanupCoverage(ctx context.Context, organisationID, engagementID string, m *DocumentModel, terms []string) (*cleanupCoverage, error) {
	if !hasCleanupSection(m) || m.Cleanup == nil {
		return nil, nil
	}
	released, err := s.releasedCleanup(ctx, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	out := &cleanupCoverage{Included: len(m.Cleanup.Items)}
	if err := s.q(ctx).QueryRow(ctx, `select count(*), count(*) filter (where status = 'left_in_place') from cleanup_items
where organisation_id = $1 and engagement_id = $2 and not client_visible`, organisationID, engagementID).Scan(&out.StaffOnly, &out.StaffOnlyInPlace); err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, item := range released {
		live[item.ID] = true
	}
	for _, item := range m.Cleanup.Items {
		if !live[item.ID] {
			out.Withdrawn++
		}
	}
	out.Outdated = !reflect.DeepEqual(redactCleanup(released, terms), emptyList(m.Cleanup.Items))
	return out, nil
}
