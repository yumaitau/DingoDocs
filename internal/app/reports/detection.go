package reports

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/detection"
)

// The detection section counts operation log entries by what the client's
// defenders noticed. Only entries released to the client count: the techniques
// of internal entries must not reach them, not even as a number.

const detectionSection = "detection"

// noDetectionEntries is printed instead of empty tables. It must neither read
// as a good result nor hint at entries staff have not released.
const noDetectionEntries = "No operation log entries are listed in this report. This says nothing about what was detected or missed."

// DetectionCounts is the snapshot in a report version. It is absent from
// reports without a detection section, whose stored content does not change.
// The entries are kept so that withdrawn ones can be taken out again.
type DetectionCounts struct {
	Entries []detection.Entry `json:"entries"`
	Summary detection.Summary `json:"summary"`
}

func newDetectionCounts(entries []detection.Entry, terms []string) *DetectionCounts {
	out := make([]detection.Entry, len(entries))
	for i, e := range entries {
		names := detection.Normalise(e.Techniques)
		for j := range names {
			names[j] = RedactReportText(names[j], terms)
		}
		e.Techniques = detection.Normalise(names)
		out[i] = e
	}
	return &DetectionCounts{Entries: out, Summary: detection.Summarise(out)}
}

func hasDetectionSection(m *DocumentModel) bool {
	return slices.ContainsFunc(m.Sections, func(s ModelSection) bool { return s.Definition.Type == detectionSection })
}

func (s *Service) releasedDetection(ctx context.Context, organisationID, engagementID string) ([]detection.Entry, error) {
	rows, err := s.q(ctx).Query(ctx, `select id::text, attack_mappings, coalesce(detection_status, ''), time_to_detect_seconds
from timeline_events where organisation_id = $1 and engagement_id = $2 and client_visible order by id`, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (detection.Entry, error) {
		var e detection.Entry
		var techniques []byte
		err := row.Scan(&e.ID, &techniques, &e.Outcome, &e.TimeToDetectSeconds)
		e.Techniques = detection.ParseTechniques(techniques)
		return e, err
	})
}

// attachRecords gives a report the engagement records its sections need and
// removes the others. kept is the model whose snapshots carry over; nil reads
// the released records now, which is also what happens when a section is new.
func (s *Service) attachRecords(ctx context.Context, organisationID, engagementID string, m, kept *DocumentModel, terms []string) error {
	var cleanup *CleanupRegister
	var found *DetectionCounts
	if kept != nil {
		cleanup, found = kept.Cleanup, kept.Detection
	}
	if err := s.attachCleanup(ctx, organisationID, engagementID, m, cleanup, terms); err != nil {
		return err
	}
	m.Detection = nil
	if !hasDetectionSection(m) {
		return nil
	}
	var entries []detection.Entry
	if found != nil {
		entries = found.Entries
	} else {
		var err error
		if entries, err = s.releasedDetection(ctx, organisationID, engagementID); err != nil {
			return err
		}
	}
	m.Detection = newDetectionCounts(entries, terms)
	return nil
}

// clientDetection counts again with only the entries the client may still see.
// withheld are the names of findings that are not shared with them.
func clientDetection(register *DetectionCounts, released map[string]bool, withheld []string) *DetectionCounts {
	if register == nil {
		return nil
	}
	entries := []detection.Entry{}
	for _, e := range register.Entries {
		if released[e.ID] {
			entries = append(entries, e)
		}
	}
	return newDetectionCounts(entries, withheld)
}

// detectionMedian words the median with the entries it rests on.
func detectionMedian(s detection.Summary) string {
	noticed := s.Outcomes.Noticed()
	if s.MedianSeconds == nil {
		if noticed == 0 {
			return "not available, because no entry is recorded as detected, alerted or blocked"
		}
		return "not available, because no entry recorded as detected, alerted or blocked has a time"
	}
	return fmt.Sprintf("%s, based on %d of %d entries recorded as detected, alerted or blocked", s.MedianTime, s.TimedEntries, noticed)
}

const (
	detectionOutcomeNote   = "Not tested means nobody checked whether the activity was noticed. Not recorded means no result was written down. Neither counts as missed."
	detectionTechniqueNote = "An entry with several ATT&CK techniques counts under each of them, so the rows can add up to more than the number of entries."
	noTechnique            = "No technique recorded"
)

// closeFence ends a code block that the author left open, by the rule of
// parseMarkdown. Otherwise the summary below it would print as code.
func closeFence(markdown string) string {
	open, indented := false, false
	for _, line := range strings.Split(markdown, "\n") {
		fence := strings.HasPrefix(line, "```")
		if open {
			if fence || indented && strings.HasPrefix(strings.TrimLeft(line, " \t"), "```") {
				open = false
			}
			continue
		}
		indented = !fence && mdFencePattern.MatchString(line)
		open = fence || indented
	}
	if open {
		return markdown + "\n```"
	}
	return markdown
}

// withDetectionSummary adds the summary to the text of the detection section,
// so every document format prints it above the coverage table.
func withDetectionSummary(m *DocumentModel) *DocumentModel {
	if m.Detection == nil || m.Detection.Summary.Entries == 0 || !hasDetectionSection(m) {
		return m
	}
	s := m.Detection.Summary
	lines := []string{fmt.Sprintf("Operation log entries in this report: %d", s.Entries), "", "| Outcome | Entries |", "| --- | --- |"}
	for _, outcome := range s.Outcomes.List() {
		lines = append(lines, fmt.Sprintf("| %s | %d |", outcome.Label, outcome.Count))
	}
	lines = append(lines, "", "Median time to detect: "+detectionMedian(s)+".", "", detectionOutcomeNote, "", detectionTechniqueNote)
	out := *m
	out.Sections = slices.Clone(m.Sections)
	for i, section := range out.Sections {
		if section.Definition.Type == detectionSection {
			out.Sections[i].Content = ptr(strings.TrimSpace(closeFence(deref(section.Content)) + "\n\n" + strings.Join(lines, "\n")))
		}
	}
	return &out
}

// detectionGroups lists the techniques, missed ones first, then the entries
// without one.
func detectionGroups(m *DocumentModel) []detection.Technique {
	if m.Detection == nil {
		return nil
	}
	groups := slices.Clone(m.Detection.Summary.Techniques)
	if none := m.Detection.Summary.WithoutTechnique; none.Entries > 0 {
		groups = append(groups, detection.Technique{ID: noTechnique, Group: none})
	}
	return groups
}

func detectionOutcomes(c detection.Counts) string {
	var parts []string
	for _, outcome := range c.List() {
		if outcome.Count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", outcome.Count, strings.ToLower(outcome.Label)))
		}
	}
	return strings.Join(parts, ", ")
}

func detectionStructured(m *DocumentModel) *structured {
	groups := detectionGroups(m)
	if len(groups) == 0 {
		return &structured{kind: "list", items: []string{noDetectionEntries}}
	}
	rows := make([][]string, len(groups))
	for i, g := range groups {
		rows[i] = []string{g.ID, strconv.Itoa(g.Entries), detectionOutcomes(g.Outcomes)}
	}
	return &structured{kind: "table", headers: []string{"ATT&CK technique", "Entries", "Outcomes"}, rows: rows}
}

type xlsxExtraSheet struct {
	name string
	rows [][]string
}

func detectionSheets(m *DocumentModel) []xlsxExtraSheet {
	if !hasDetectionSection(m) {
		return nil
	}
	groups := detectionGroups(m)
	if len(groups) == 0 {
		return []xlsxExtraSheet{{"Detection", [][]string{{"Figure", "Value"}, {noDetectionEntries, ""}}}}
	}
	s := m.Detection.Summary
	figures := [][]string{{"Figure", "Value"}, {"Operation log entries in this report", strconv.Itoa(s.Entries)}}
	headers := []string{"ATT&CK technique", "Entries"}
	for _, outcome := range s.Outcomes.List() {
		figures = append(figures, []string{outcome.Label, strconv.Itoa(outcome.Count)})
		headers = append(headers, outcome.Label)
	}
	figures = append(figures, []string{"Median time to detect", detectionMedian(s)}, []string{detectionOutcomeNote, ""}, []string{detectionTechniqueNote, ""})
	coverage := [][]string{headers}
	for _, g := range groups {
		row := []string{g.ID, strconv.Itoa(g.Entries)}
		for _, outcome := range g.Outcomes.List() {
			row = append(row, strconv.Itoa(outcome.Count))
		}
		coverage = append(coverage, row)
	}
	return []xlsxExtraSheet{{"Detection", figures}, {"Detection by technique", coverage}}
}

func detectionSlides(m *DocumentModel, index int) []string {
	if !hasDetectionSection(m) {
		return nil
	}
	groups := detectionGroups(m)
	if len(groups) == 0 {
		return []string{pptxSlide(index, "Detection", noDetectionEntries)}
	}
	s := m.Detection.Summary
	body := []string{fmt.Sprintf("Operation log entries in this report: %d", s.Entries)}
	for _, outcome := range s.Outcomes.List() {
		body = append(body, fmt.Sprintf("%s: %d", outcome.Label, outcome.Count))
	}
	body = append(body, "Median time to detect: "+detectionMedian(s), detectionOutcomeNote)
	slides := []string{pptxSlide(index, "Detection", strings.Join(body, "\n"))}
	lines := make([]string, len(groups))
	for i, g := range groups {
		lines[i] = g.ID + ": " + detectionOutcomes(g.Outcomes)
	}
	return append(slides, pptxListSlides(index+1, "Detection by technique", "", 0, lines)...)
}

// detectionCoverage tells staff how a report's detection section differs from
// the operation log. It is never part of the report.
type detectionCoverage struct {
	Included int `json:"included"`
	// StaffOnly entries are in the log but not released, so no report counts them.
	StaffOnly       int `json:"staffOnly"`
	StaffOnlyMissed int `json:"staffOnlyMissed"`
	// Withdrawn entries count in this version but are no longer released: the
	// client's copy leaves them out.
	Withdrawn int `json:"withdrawn"`
	// Outdated says Refresh findings would change the section.
	Outdated bool `json:"outdated"`
}

func (s *Service) detectionCoverage(ctx context.Context, organisationID, engagementID string, m *DocumentModel, terms []string) (*detectionCoverage, error) {
	if !hasDetectionSection(m) {
		return nil, nil
	}
	counted := []detection.Entry{} // an older binary may have dropped the snapshot
	if m.Detection != nil {
		counted = m.Detection.Entries
	}
	released, err := s.releasedDetection(ctx, organisationID, engagementID)
	if err != nil {
		return nil, err
	}
	out := &detectionCoverage{Included: len(counted)}
	if err := s.q(ctx).QueryRow(ctx, `select count(*), count(*) filter (where detection_status = 'missed') from timeline_events
where organisation_id = $1 and engagement_id = $2 and not client_visible`, organisationID, engagementID).Scan(&out.StaffOnly, &out.StaffOnlyMissed); err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, e := range released {
		live[e.ID] = true
	}
	for _, e := range counted {
		if !live[e.ID] {
			out.Withdrawn++
		}
	}
	out.Outdated = !reflect.DeepEqual(newDetectionCounts(released, terms).Entries, counted)
	return out, nil
}
