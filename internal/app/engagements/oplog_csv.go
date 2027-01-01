package engagements

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
)

const (
	maxOplogCSVBytes   = 5 << 20 // 5 MiB
	maxOplogImportRows = 2000
)

type oplogExportRow struct {
	occurredAt          time.Time
	endedAt             *time.Time
	phase               string
	operator            string
	sourceHost          string
	destinationHost     string
	tool                string
	description         string
	commands            string
	commandOutput       string
	attackMappings      []string
	detectionStatus     string
	timeToDetectSeconds *int
	detectionNotes      string
	clientVisible       bool
	evidence            string
}

// exportOplog downloads an engagement's attack timeline / red-team oplog as CSV.
// It uses the same access boundary as the Timeline workspace tab.
func (h *handlers) exportOplog(w http.ResponseWriter, r *http.Request) {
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
		rows, err := q.Query(ctx, `select
te.occurred_at, te.ended_at, te.phase,
coalesce(nullif(te.operator, ''), u.name, ''),
coalesce(te.source_host, ''), coalesce(te.destination_host, ''),
coalesce(te.tool, ''), te.description,
coalesce(te.commands, ''), coalesce(te.command_output, ''),
te.attack_mappings, coalesce(te.detection_status, ''),
te.time_to_detect_seconds, coalesce(te.detection_notes, ''), te.client_visible, te.id::text
from timeline_events te
left join users u on u.id = te.consultant_id
where te.organisation_id = $1 and te.engagement_id = $2
order by te.occurred_at asc, te.id asc`, actor.OrganisationID, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		var entries []oplogExportRow
		var events []TimelineEvent
		for rows.Next() {
			var e oplogExportRow
			var rawMappings []byte
			var event TimelineEvent
			if err := rows.Scan(
				&e.occurredAt, &e.endedAt, &e.phase, &e.operator,
				&e.sourceHost, &e.destinationHost, &e.tool, &e.description,
				&e.commands, &e.commandOutput, &rawMappings, &e.detectionStatus,
				&e.timeToDetectSeconds, &e.detectionNotes, &e.clientVisible, &event.ID,
			); err != nil {
				return err
			}
			if len(rawMappings) > 0 {
				_ = json.Unmarshal(rawMappings, &e.attackMappings)
			}
			entries = append(entries, e)
			events = append(events, event)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := h.s.completeTimeline(ctx, actorOf(actor), id, nil, events); err != nil {
			return err
		}
		for i, event := range events {
			var files []string
			for _, file := range event.Evidence {
				files = append(files, file.Filename+" (sha256 "+file.SHA256+")")
			}
			if event.UnavailableEvidence > 0 {
				files = append(files, fmt.Sprintf("%d linked but not available to this account", event.UnavailableEvidence))
			}
			entries[i].evidence = strings.Join(files, "; ")
		}
		if body, err = oplogCSV(entries, actor.TimeZone); err != nil {
			return err
		}
		return h.s.record(ctx, audit.Event{
			OrganisationID: actor.OrganisationID, ActorID: actor.UserID, Action: "timeline.oplog.exported",
			TargetType: "engagement", TargetID: id, Metadata: map[string]any{"entries": len(entries)},
		})
	})
	if err != nil {
		h.pageError(w, r, err)
		return
	}
	httpx.NoStore(w)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+oplogExportFilename(reference)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

func oplogExportFilename(reference string) string {
	name := strings.Trim(unsafeFilename.ReplaceAllString(reference, "-"), "-.")
	if name == "" {
		name = "engagement"
	}
	return "oplog-" + name + ".csv"
}

func oplogCSV(entries []oplogExportRow, timeZone string) ([]byte, error) {
	location, err := time.LoadLocation(timeZone)
	if err != nil {
		location = time.UTC
	}
	text := csvText
	var out bytes.Buffer
	out.WriteString("\ufeff")
	w := csv.NewWriter(&out)
	w.UseCRLF = true
	_ = w.Write([]string{
		"Occurred At", "Ended At", "Phase", "Operator",
		"Source Host", "Destination Host", "Tool", "Description",
		"Commands", "Command Output", "ATT&CK Mappings",
		"Detection Status", "Time To Detect (s)", "Detection Notes", "Client Visible", "Evidence",
	})
	for _, e := range entries {
		ended := ""
		if e.endedAt != nil {
			ended = e.endedAt.In(location).Format(time.RFC3339)
		}
		ttd := ""
		if e.timeToDetectSeconds != nil {
			ttd = strconv.Itoa(*e.timeToDetectSeconds)
		}
		visible := "No"
		if e.clientVisible {
			visible = "Yes"
		}
		_ = w.Write([]string{
			e.occurredAt.In(location).Format(time.RFC3339),
			ended,
			text(e.phase),
			text(e.operator),
			text(e.sourceHost),
			text(e.destinationHost),
			text(e.tool),
			text(e.description),
			text(e.commands),
			text(e.commandOutput),
			text(strings.Join(e.attackMappings, ", ")),
			text(e.detectionStatus),
			ttd,
			text(e.detectionNotes),
			visible,
			text(e.evidence),
		})
	}
	w.Flush()
	return out.Bytes(), w.Error()
}

// OplogImportResult reports the outcome of importing a DingoDocs or Ghostwriter
// oplog CSV into an engagement's timeline.
type OplogImportResult struct {
	Imported int    `json:"imported"`
	Skipped  int    `json:"skipped"`
	Format   string `json:"format"`
}

func (h *handlers) importOplog(w http.ResponseWriter, r *http.Request) {
	if _, err := h.d.Auth.InternalContext(w, r); err != nil {
		h.fail(w, r, err)
		return
	}
	id, err := boundEngagement(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	actor, _, err := h.d.Auth.RequirePermission(w, r, authz.ScopeManage, id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	rawCSV, err := readOplogCSVRequest(w, r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	entries, skipped, format, err := parseOplogCSV(rawCSV, id, actor.TimeZone)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if len(entries) == 0 {
		h.fail(w, r, apperr.ValidationField("csv", "CSV does not contain any oplog rows to import"))
		return
	}
	var result OplogImportResult
	if err := h.tenant(r, actor, func(ctx context.Context) error {
		var ierr error
		result, ierr = h.s.ImportOplogEntries(ctx, actorOf(actor), id, entries, skipped, format)
		return ierr
	}); err != nil {
		h.fail(w, r, err)
		return
	}
	httpx.NoStore(w)
	httpx.WriteJSON(w, 200, actionResult{OK: true, Data: result})
}

func readOplogCSVRequest(w http.ResponseWriter, r *http.Request) (string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOplogCSVBytes+64*1024)
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxOplogCSVBytes); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return "", apperr.PayloadTooLarge(maxOplogCSVBytes)
			}
			return "", apperr.ValidationField("csv", "Could not read uploaded CSV file")
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		if f, _, err := r.FormFile("file"); err == nil {
			defer f.Close()
			b, rerr := io.ReadAll(io.LimitReader(f, maxOplogCSVBytes+1))
			if rerr != nil {
				return "", apperr.ValidationField("csv", "Could not read uploaded CSV file")
			}
			if len(b) > maxOplogCSVBytes {
				return "", apperr.PayloadTooLarge(maxOplogCSVBytes)
			}
			return string(b), nil
		}
		csvText := r.FormValue("csv")
		if strings.TrimSpace(csvText) == "" {
			return "", apperr.ValidationField("csv", "Provide a CSV file or paste CSV content")
		}
		return csvText, nil
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", apperr.PayloadTooLarge(maxOplogCSVBytes)
		}
		return "", apperr.ValidationField("csv", "Could not read oplog CSV payload")
	}
	if len(b) > maxOplogCSVBytes+64*1024 {
		return "", apperr.PayloadTooLarge(maxOplogCSVBytes)
	}
	var payload struct {
		CSV string `json:"csv"`
	}
	if err := json.Unmarshal(b, &payload); err != nil {
		return "", apperr.InvalidJSON()
	}
	if strings.TrimSpace(payload.CSV) == "" {
		return "", apperr.ValidationField("csv", "Provide a CSV file or paste CSV content")
	}
	return payload.CSV, nil
}

// ImportOplogEntries inserts imported red-team oplog rows into a writable
// engagement inside a single tenant transaction. Imported entries are always
// created as internal (client_visible = false) so humans review before sharing.
func (s *Service) ImportOplogEntries(ctx context.Context, a Actor, engagementID string, entries []TimelineInput, skipped int, format string) (OplogImportResult, error) {
	if len(entries) == 0 {
		return OplogImportResult{}, errTransition("CSV does not contain any oplog rows to import")
	}
	if len(entries) > maxOplogImportRows {
		return OplogImportResult{}, errTransition(fmt.Sprintf("Oplog import is limited to %d rows per upload", maxOplogImportRows))
	}
	for i, entry := range entries {
		if err := validateOplogFields(entry); err != nil {
			return OplogImportResult{}, fmt.Errorf("row %d: %w", i+2, err)
		}
	}
	var out OplogImportResult
	err := s.d.DB.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.requireEngagement(ctx, a, engagementID, false); err != nil {
			return err
		}
		q := s.d.DB.Q(ctx)
		for _, in := range entries {
			mappings, _ := json.Marshal(ParseAttackMappings(in.AttackMappings))
			if _, err := q.Exec(ctx, `insert into timeline_events
(organisation_id, engagement_id, occurred_at, ended_at, phase, operator, source_host, destination_host, tool,
 description, commands, command_output, consultant_id, client_visible, attack_mappings,
 detection_status, detection_notes, time_to_detect_seconds)
values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, false, $14, $15, $16, $17)`,
				a.OrganisationID, engagementID, in.OccurredAt, in.EndedAt, in.Phase, emptyToNil(in.Operator),
				emptyToNil(in.SourceHost), emptyToNil(in.DestinationHost), emptyToNil(in.Tool), in.Description,
				emptyToNil(in.Commands), emptyToNil(in.CommandOutput), a.UserID, json.RawMessage(mappings),
				emptyToNil(in.DetectionStatus), emptyToNil(in.DetectionNotes), in.TimeToDetectSeconds); err != nil {
				return err
			}
		}
		out = OplogImportResult{Imported: len(entries), Skipped: skipped, Format: format}
		return s.record(ctx, audit.Event{
			OrganisationID: a.OrganisationID, ActorID: a.UserID, Action: "timeline.oplog.imported",
			TargetType: "engagement", TargetID: engagementID,
			Metadata: map[string]any{"imported": len(entries), "skipped": skipped, "format": format},
		})
	})
	return out, err
}

func normaliseCSVHeader(h string) string {
	h = strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")
	var b strings.Builder
	for _, r := range strings.ToLower(h) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var oplogColumnAliases = map[string]string{
	"occurredat":          "occurred_at",
	"startdate":           "occurred_at",
	"starttime":           "occurred_at",
	"timestamp":           "occurred_at",
	"occurred":            "occurred_at",
	"date":                "occurred_at",
	"endedat":             "ended_at",
	"enddate":             "ended_at",
	"endtime":             "ended_at",
	"ended":               "ended_at",
	"phase":               "phase",
	"tactic":              "phase",
	"stage":               "phase",
	"operator":            "operator",
	"operatorname":        "operator",
	"analyst":             "operator",
	"sourcehost":          "source_host",
	"sourceip":            "source_host",
	"source":              "source_host",
	"srcip":               "source_host",
	"srchost":             "source_host",
	"destinationhost":     "destination_host",
	"destip":              "destination_host",
	"destinationip":       "destination_host",
	"destination":         "destination_host",
	"dstip":               "destination_host",
	"dsthost":             "destination_host",
	"target":              "destination_host",
	"tool":                "tool",
	"toolname":            "tool",
	"usercontext":         "user_context",
	"description":         "description",
	"activity":            "description",
	"summary":             "description",
	"commands":            "commands",
	"command":             "commands",
	"cmd":                 "commands",
	"commandoutput":       "command_output",
	"output":              "command_output",
	"stdout":              "command_output",
	"attackmappings":      "attack_mappings",
	"attckmappings":       "attack_mappings",
	"attck":               "attack_mappings",
	"attack":              "attack_mappings",
	"mitre":               "attack_mappings",
	"techniques":          "attack_mappings",
	"tags":                "attack_mappings",
	"detectionstatus":     "detection_status",
	"detection":           "detection_status",
	"outcome":             "detection_status",
	"timetodetectseconds": "time_to_detect_seconds",
	"timetodetects":       "time_to_detect_seconds",
	"timetodetect":        "time_to_detect_seconds",
	"ttd":                 "time_to_detect_seconds",
	"ttdseconds":          "time_to_detect_seconds",
	"detectionnotes":      "detection_notes",
	"comments":            "detection_notes",
	"blueteamnotes":       "detection_notes",
}

var ghostwriterHeaderHints = map[string]bool{
	"startdate":       true,
	"sourceip":        true,
	"destip":          true,
	"operatorname":    true,
	"usercontext":     true,
	"entryidentifier": true,
	"oplogid":         true,
}

func parseOplogCSV(raw, engagementID, timeZone string) ([]TimelineInput, int, string, error) {
	cleaned := strings.TrimPrefix(raw, "\ufeff")
	reader := csv.NewReader(strings.NewReader(cleaned))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true

	headerRow, err := reader.Read()
	if err != nil {
		return nil, 0, "", apperr.ValidationField("csv", "CSV file is empty or could not be parsed")
	}
	colIndex := map[string]int{}
	ghostwriterScore := 0
	for i, h := range headerRow {
		norm := normaliseCSVHeader(h)
		if ghostwriterHeaderHints[norm] {
			ghostwriterScore++
		}
		if canonical, ok := oplogColumnAliases[norm]; ok {
			if _, exists := colIndex[canonical]; !exists {
				colIndex[canonical] = i
			}
		}
	}
	_, hasDesc := colIndex["description"]
	_, hasCmd := colIndex["commands"]
	_, hasTool := colIndex["tool"]
	_, hasPhase := colIndex["phase"]
	if !hasDesc && !hasCmd && !hasTool && !hasPhase {
		return nil, 0, "", apperr.ValidationField("csv", "CSV header must include recognised oplog columns (such as Description, Command, Phase, or start_date)")
	}

	format := "dingodocs"
	if ghostwriterScore >= 2 {
		format = "ghostwriter"
	}
	location, err := time.LoadLocation(timeZone)
	if err != nil {
		location = time.UTC
	}

	cell := func(row []string, key string) string {
		idx, ok := colIndex[key]
		if !ok || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	var entries []TimelineInput
	skipped := 0
	rowNum := 1
	for {
		rec, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("CSV parse error on row %d: %v", rowNum+1, err))
		}
		rowNum++
		allEmpty := true
		for _, v := range rec {
			if strings.TrimSpace(v) != "" {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			skipped++
			continue
		}
		if len(entries) >= maxOplogImportRows {
			return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Oplog import is limited to %d rows per upload", maxOplogImportRows))
		}

		// A missing time is refused: the time of the import would read as
		// the time of the activity.
		rawStart := cell(rec, "occurred_at")
		if rawStart == "" {
			return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: no start time. Add when the activity happened, then import the file again. Nothing was imported", rowNum))
		}
		occurred, perr := parseOplogTimestamp(rawStart, location)
		if perr != nil {
			return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: invalid start timestamp %q", rowNum, rawStart))
		}
		var ended *time.Time
		if rawEnd := cell(rec, "ended_at"); rawEnd != "" {
			parsed, perr := parseOplogTimestamp(rawEnd, location)
			if perr != nil {
				return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: invalid end timestamp %q", rowNum, rawEnd))
			}
			if parsed.Before(occurred) {
				return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: end time must not be earlier than occurred time", rowNum))
			}
			ended = &parsed
		}

		phase := truncateRunes(cell(rec, "phase"), 120, false)
		if phase == "" {
			phase = "Oplog"
		}
		operator := optRunes(cell(rec, "operator"), 120, false)
		sourceHost := optRunes(cell(rec, "source_host"), 240, false)
		destinationHost := optRunes(cell(rec, "destination_host"), 240, false)
		tool := optRunes(cell(rec, "tool"), 120, false)
		commands := optRunes(cell(rec, "commands"), 20_000, true)
		commandOutput := optRunes(cell(rec, "command_output"), 20_000, true)
		detectionNotes := optRunes(cell(rec, "detection_notes"), 20_000, true)
		userContext := cell(rec, "user_context")

		description := cell(rec, "description")
		if description == "" {
			switch {
			case commands != nil:
				description = "Executed command: " + truncateRunes(*commands, 200, true)
			case tool != nil:
				description = "Tool execution: " + *tool
			default:
				description = phase
			}
		}
		if userContext != "" {
			prefix := "[context: " + userContext + "] "
			if !strings.HasPrefix(description, prefix) {
				description = prefix + description
			}
		}
		description = truncateRunes(description, 20_000, true)

		var detectionStatus *string
		if rawStatus := strings.ToLower(strings.ReplaceAll(cell(rec, "detection_status"), " ", "_")); rawStatus != "" {
			if !slices.Contains(DetectionStatuses, rawStatus) {
				return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: invalid detection status %q", rowNum, rawStatus))
			}
			detectionStatus = &rawStatus
		}

		var ttd *int
		if rawTTD := cell(rec, "time_to_detect_seconds"); rawTTD != "" {
			n, perr := strconv.Atoi(rawTTD)
			if perr != nil || n < 0 || n > 315_360_000 {
				return nil, 0, "", apperr.ValidationField("csv", fmt.Sprintf("Row %d: invalid time to detect seconds %q", rowNum, rawTTD))
			}
			ttd = &n
		}

		attackMappings := strings.ToUpper(cell(rec, "attack_mappings"))
		entries = append(entries, TimelineInput{
			EngagementID:        engagementID,
			OccurredAt:          occurred,
			EndedAt:             ended,
			Phase:               phase,
			Operator:            operator,
			SourceHost:          sourceHost,
			DestinationHost:     destinationHost,
			Tool:                tool,
			Description:         description,
			Commands:            commands,
			CommandOutput:       commandOutput,
			ClientVisible:       false,
			AttackMappings:      attackMappings,
			DetectionStatus:     detectionStatus,
			DetectionNotes:      detectionNotes,
			TimeToDetectSeconds: ttd,
		})
	}
	return entries, skipped, format, nil
}

var oplogTimestampLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02 15:04:05.999999-07:00",
	"2006-01-02 15:04:05-07:00",
	"2006-01-02 15:04:05.999999Z07:00",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05.999999 -0700",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05 UTC",
}

var oplogLocalTimestampLayouts = []string{
	"2006-01-02 15:04:05.999999",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04",
	"2006-01-02T15:04:05",
	"2006-01-02T15:04",
	"01/02/2006 15:04:05",
	"01/02/2006 15:04",
	"2006-01-02",
}

func parseOplogTimestamp(raw string, location *time.Location) (time.Time, error) {
	s := strings.TrimSpace(raw)
	for _, layout := range oplogTimestampLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	for _, layout := range oplogLocalTimestampLayouts {
		if t, err := time.ParseInLocation(layout, s, location); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognised timestamp %q", raw)
}

func truncateRunes(s string, max int, ellipsis bool) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	suffix := ""
	if ellipsis && max > 16 {
		suffix = " ... (truncated)"
		max -= len(suffix)
	}
	runes := []rune(s)
	return string(runes[:max]) + suffix
}

func optRunes(s string, max int, ellipsis bool) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	out := truncateRunes(s, max, ellipsis)
	return &out
}
