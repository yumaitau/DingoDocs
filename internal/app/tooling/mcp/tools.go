package mcp

import (
	"context"
	"fmt"

	"dingodocs/internal/app/tooling/jsonv"
)

// Port of src/mcp/tools.ts, plus update_engagement and update_task: the
// 31-tool catalog shared by HTTP and stdio MCP.

// maxScannerImportBytes mirrors src/lib/imports/adapters.ts.
const maxScannerImportBytes = 2_000_000

// AgentFindingTransitionTargets / AgentReportTransitionTargets: workflow
// targets an agent may request. Everything else (review outcomes, approval,
// publication, closure, risk acceptance) is a human decision. Finding targets
// are those findingTransitionPermission maps to finding:create; report
// targets are those reportTransitionPermission maps to finding:create.
var (
	AgentFindingTransitionTargets = []string{"draft", "in_progress", "ready_for_review", "remediation_in_progress", "ready_for_retest"}
	AgentReportTransitionTargets  = []string{"draft", "internal_review"}
)

// HumanDecisionMessage mirrors humanDecisionMessage.
const HumanDecisionMessage = "Approval and publication are human decisions; use the DingoDocs UI"

// HumanDecisionRequiredError mirrors HumanDecisionRequiredError.
type HumanDecisionRequiredError struct{ Status string }

func (e *HumanDecisionRequiredError) Error() string {
	return fmt.Sprintf("%s (status %q is not available to agents)", HumanDecisionMessage, e.Status)
}

var agentTransitionTargets = map[string][]string{
	"transition_finding": AgentFindingTransitionTargets,
	"transition_report":  AgentReportTransitionTargets,
}

// AssertAgentTransitionTarget mirrors assertAgentTransitionTarget: errors
// when a transition tool is asked for a human-only target. Non-string
// statuses pass through (schema validation rejects them).
func AssertAgentTransitionTarget(toolName string, status any) error {
	allowed, ok := agentTransitionTargets[toolName]
	if !ok {
		return nil
	}
	s, isString := status.(string)
	if isString && !contains(allowed, s) {
		return &HumanDecisionRequiredError{Status: s}
	}
	return nil
}

// Annotations mirrors McpToolDefinition.annotations (key order kept).
type Annotations struct {
	ReadOnly    bool
	Destructive *bool
	OpenWorld   bool
}

func (a Annotations) object() *jsonv.Object {
	o := jsonv.NewObject("readOnlyHint", a.ReadOnly)
	if a.Destructive != nil {
		o.Set("destructiveHint", *a.Destructive)
	}
	o.Set("openWorldHint", a.OpenWorld)
	return o
}

// Tool is McpToolDefinition.
type Tool struct {
	Name           string
	Title          string
	Description    string
	RequiredScopes []string
	Annotations    Annotations
	InputSchema    *Schema
	Call           func(ctx context.Context, api API, input *jsonv.Object) (any, error)
}

var (
	falseVal = false
	readOnly = Annotations{ReadOnly: true, OpenWorld: false}
	writes   = Annotations{ReadOnly: false, Destructive: &falseVal, OpenWorld: false}
)

func severity() *Schema { return Enum("informational", "low", "medium", "high", "critical") }
func classification() *Schema {
	return Enum("internal", "restricted", "client_visible")
}
func optionalText() *Schema { return Str().Trim().Min(1).Max(20_000).Opt() }
func adapter() *Schema {
	return Enum("nmap", "nessus", "openvas", "zap", "burp", "nuclei", "sarif", "trivy", "grype", "nikto",
		"wpscan", "testssl", "prowler", "scoutsuite", "bloodhound", "plextrac", "dradis", "ghostwriter", "sysreptor", "csv", "json")
}
func uuid() *Schema { return Str().UUID() }
func mappings() *Schema {
	return Arr(Obj(
		F("framework", Str().Trim().Min(1).Max(160)),
		F("reference", Str().Trim().Min(1).Max(240)),
		F("title", Str().Trim().Min(1).Max(240).Opt()),
	)).Max(100).Opt()
}

func findingWriteUp() *Schema {
	return Obj(
		F("engagementId", uuid()),
		F("identifier", Str().Trim().Min(1).Max(80)),
		F("title", Str().Trim().Min(2).Max(240)),
		F("severity", severity()),
		F("likelihood", Str().Trim().Min(1).Max(120).Opt()),
		F("impact", Str().Trim().Min(1).Max(120).Opt()),
		F("cvssVector", Str().Trim().Min(1).Max(180).Opt()),
		F("cvssScore", Str().Regex(`^\d{1,2}(\.\d)?$`).Opt()),
		F("executiveSummary", optionalText()),
		F("technicalDetail", optionalText()),
		F("reproductionSteps", optionalText()),
		F("proofOfConcept", optionalText()),
		F("businessImpact", optionalText()),
		F("technicalImpact", optionalText()),
		F("remediation", optionalText()),
		F("verificationGuidance", optionalText()),
		F("references", Arr(Str().Trim().URL().Max(2_000)).Max(100).Opt()),
		F("mappings", mappings()),
		F("cwe", Str().Trim().Min(1).Max(120).Opt()),
		F("owasp", Str().Trim().Min(1).Max(120).Opt()),
		F("cve", Str().Trim().Min(1).Max(40).Opt()),
		F("clientOwner", Str().Trim().Min(1).Max(240).Opt()),
		F("dueAt", Str().Date().Opt()),
		F("assetIds", Arr(uuid()).Max(100).Opt()),
	)
}

func scannerInput(extra ...Field) *Schema {
	return Obj(append([]Field{
		F("engagementId", uuid()),
		F("adapter", adapter()),
		F("attemptId", uuid().Opt().Describe("Reuse this UUID when retrying the same import attempt")),
		F("filename", Str().Trim().Min(1).Max(240).Opt()),
		F("content", Str().Min(1).Max(maxScannerImportBytes).Opt()),
		F("filePath", Str().Min(1).Max(4_096).Opt()),
	}, extra...)...)
}

func pageField() Field { return F("page", Int().Min(1).Max(100_000).Opt()) }

func optionalPage(input *jsonv.Object) string {
	if v, ok := input.Get("page"); ok {
		return jsonv.JSString(v)
	}
	return ""
}

func engagementOnly() *Schema { return Obj(F("engagementId", uuid())) }

func optionalEngagement(input *jsonv.Object) string {
	v, _ := input.Get("engagementId")
	s, _ := v.(string)
	return s
}

func argString(input *jsonv.Object, key string) string {
	v, _ := input.Get(key)
	return jsonv.JSString(v)
}

// Tools is mcpTools, in catalog order.
var Tools = []*Tool{
	{
		Name: "list_engagements", Title: "List engagements",
		Description:    "List the engagements accessible to this scoped DingoDocs credential. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: Obj(pageField()),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListEngagements(ctx, optionalPage(in))
		},
	},
	{
		Name: "get_engagement", Title: "Get an engagement",
		Description:    "Read one engagement by id, including current status and dates.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: engagementOnly(),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.GetEngagement(ctx, argString(in, "engagementId"))
		},
	},
	{
		Name: "update_engagement", Title: "Update an engagement",
		Description:    "Apply a partial update to an engagement's details: name, reference, type, security classification, dates, reporting deadline, objectives, assumptions, constraints or dependencies. Omitted fields are unchanged; null clears a date or text field. Pass the current version to refuse stale edits. Requires a personal key whose owner holds engagement:edit; service-account keys are denied. Does not change engagement status or delete engagements.",
		RequiredScopes: []string{"engagements:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("name", Str().Trim().Min(2).Max(200).Opt()),
			F("reference", Str().Trim().Min(2).Max(80).Opt()),
			F("type", Str().Trim().Min(2).Max(120).Opt()),
			F("securityClassification", Str().Trim().Min(2).Max(80).Opt()),
			F("startDate", Str().Date().Nullable().Opt()),
			F("endDate", Str().Date().Nullable().Opt()),
			F("reportingDeadline", Str().Date().Nullable().Opt()),
			F("objectives", Str().Trim().Max(10_000).Nullable().Opt()),
			F("assumptions", Str().Trim().Max(10_000).Nullable().Opt()),
			F("constraints", Str().Trim().Max(10_000).Nullable().Opt()),
			F("dependencies", Str().Trim().Max(10_000).Nullable().Opt()),
			F("version", Int().Min(1).Max(1<<31-1).Opt().Describe("The version that was read; refuses the update if someone else edited the engagement first")),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.UpdateEngagement(ctx, argString(in, "engagementId"), withoutKey(in, "engagementId"))
		},
	},
	{
		Name: "list_findings", Title: "List findings",
		Description:    "List findings, optionally limited to one engagement. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"findings:read"}, Annotations: readOnly,
		InputSchema: Obj(F("engagementId", uuid().Opt()), pageField()),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListFindings(ctx, optionalEngagement(in), optionalPage(in))
		},
	},
	{
		Name: "get_finding", Title: "Get a finding",
		Description:    "Read one finding write-up by id.",
		RequiredScopes: []string{"findings:read"}, Annotations: readOnly,
		InputSchema: Obj(F("findingId", uuid())),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.GetFinding(ctx, argString(in, "findingId"))
		},
	},
	{
		Name: "create_finding_write_up", Title: "Create a finding write-up",
		Description:    "Create an auditable draft finding from the current testing work. It never publishes or approves a finding.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: findingWriteUp(),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CreateFinding(ctx, in)
		},
	},
	{
		Name: "update_finding_write_up", Title: "Update a finding write-up",
		Description:    "Apply a partial write-up update to a draft or in-progress finding and record a required change summary. Pass expectedVersion from get_finding to refuse stale edits when someone else updated the finding first.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: findingWriteUp().Omit("engagementId", "identifier", "assetIds").Partial().Extend(
			F("findingId", uuid()),
			F("changeSummary", Str().Trim().Min(3).Max(500)),
			F("expectedVersion", Int().Min(1).Max(1<<31-1).Opt().Describe("The version that was read; refuses the update if someone else edited the finding first")),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.UpdateFinding(ctx, argString(in, "findingId"), withoutKey(in, "findingId"))
		},
	},
	{
		Name: "add_testing_note", Title: "Add a testing note",
		Description:    "Record a live testing-journal note against an engagement. Notes are team-visible by default and never published to the client portal.",
		RequiredScopes: []string{"notes:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("title", Str().Trim().Min(1).Max(240)),
			F("body", Str().Trim().Min(1).Max(20_000)),
			F("kind", Enum("note", "testing_journal").Opt()),
			F("visibility", Enum("private", "team", "client").Opt()),
			F("assetIds", Arr(uuid()).Max(100).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.AddNote(ctx, in)
		},
	},
	{
		Name: "list_notes", Title: "List testing notes",
		Description:    "List notes and testing-journal entries for an engagement. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: Obj(F("engagementId", uuid()), pageField()),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListNotes(ctx, argString(in, "engagementId"), optionalPage(in))
		},
	},
	{
		Name: "add_timeline_entry", Title: "Add a timeline entry",
		Description:    "Record what happened during testing, as an operation log entry: when it started and ended, who did it, from which host to which host, with which tool, the command and its output, ATT&CK technique IDs, and whether the client's defenders noticed. Record only authorised work that has taken place. Entries default to internal and are not client-visible.",
		RequiredScopes: []string{"notes:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("phase", Str().Trim().Min(1).Max(120)),
			F("description", Str().Trim().Min(1).Max(20_000)),
			F("occurredAt", Str().DateTime().Opt()),
			F("commands", Str().Trim().Min(1).Max(20_000).Opt()),
			F("clientVisible", Bool().Opt()),
			F("attackMappings", Str().Trim().Max(2_000).Opt()),
			F("endedAt", Str().DateTime().Opt()),
			F("operator", Str().Trim().Max(120).Opt()),
			F("sourceHost", Str().Trim().Max(240).Opt()),
			F("destinationHost", Str().Trim().Max(240).Opt()),
			F("tool", Str().Trim().Max(120).Opt()),
			F("commandOutput", Str().Trim().Max(20_000).Opt()),
			F("detectionStatus", Enum("detected", "alerted", "blocked", "missed", "not_tested").Opt()),
			F("detectionNotes", Str().Trim().Max(20_000).Opt()),
			F("timeToDetectSeconds", Int().Min(0).Max(315_360_000).Opt()),
			F("evidenceIds", Arr(uuid()).Max(50).Opt().Describe("Evidence already captured on this engagement")),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.AddTimelineEntry(ctx, in)
		},
	},
	{
		Name: "list_timeline", Title: "List timeline entries",
		Description:    "List an engagement's operation log, newest first, with linked evidence and the comparison with the approved rules of engagement. Filter by operator, host or tool. pagination.total is the full number of matching entries; ask for the next page when it is larger than the page returned.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("operator", Str().Trim().Min(1).Max(120).Opt()),
			F("sourceHost", Str().Trim().Min(1).Max(240).Opt()),
			F("destinationHost", Str().Trim().Min(1).Max(240).Opt()),
			F("tool", Str().Trim().Min(1).Max(120).Opt()),
			F("page", Int().Min(1).Max(100_000).Opt()),
			F("pageSize", Int().Min(1).Max(100).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListTimeline(ctx, in)
		},
	},
	{
		Name: "list_assets", Title: "List assets",
		Description:    "List assets discovered or recorded on an engagement. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: Obj(F("engagementId", uuid()), pageField()),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListAssets(ctx, argString(in, "engagementId"), optionalPage(in))
		},
	},
	{
		Name: "create_asset", Title: "Create an asset",
		Description:    "Record a host, application, or other asset on an engagement.",
		RequiredScopes: []string{"engagements:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("name", Str().Trim().Min(1).Max(240)),
			F("type", Str().Trim().Min(1).Max(80)),
			F("identifier", Str().Trim().Min(1).Max(500)),
			F("environment", Str().Trim().Min(1).Max(80).Opt()),
			F("owner", Str().Trim().Min(1).Max(240).Opt()),
			F("criticality", Str().Trim().Min(1).Max(80).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CreateAsset(ctx, in)
		},
	},
	{
		Name: "list_scope", Title: "List approved scope",
		Description:    "Read the current scope version and items for an engagement.",
		RequiredScopes: []string{"engagements:read"}, Annotations: readOnly,
		InputSchema: engagementOnly(),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListScope(ctx, argString(in, "engagementId"))
		},
	},
	{
		Name: "ingest_scanner_results", Title: "Ingest scanner results",
		Description:    "Parse output from any supported scanner or platform (the adapter field lists them, including Nmap, Nessus, Burp, Nuclei, SARIF and Trivy), create draft findings and assets for new records, and write a testing-journal note plus timeline entry. Findings stay draft and are never auto-published. Provide exactly one of content or filePath.",
		RequiredScopes: []string{"imports:write"}, Annotations: writes,
		InputSchema: scannerInput(F("combine", Bool().Opt().Describe("Set to true to make one finding for records with the same title and severity, linked to every affected asset. Scanners repeat a weakness for each host, so this is usually what a write-up needs."))),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.IngestScannerResults(ctx, in, "ingest")
		},
	},
	{
		Name: "preview_scanner_import", Title: "Preview scanner import",
		Description:    "Parse scanner output and return the preview without creating findings. Provide exactly one of content or filePath.",
		RequiredScopes: []string{"imports:write"}, Annotations: writes,
		InputSchema: scannerInput(),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.IngestScannerResults(ctx, in, "preview")
		},
	},
	{
		Name: "capture_evidence", Title: "Capture CLI evidence",
		Description:    "Store terminal output or one local file as evidence through DingoDocs' validated evidence pipeline. Provide exactly one of content or filePath.",
		RequiredScopes: []string{"evidence:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("classification", classification().Opt()),
			F("content", Str().Min(1).Max(1_000_000).Opt()),
			F("filePath", Str().Min(1).Max(4_096).Opt()),
			F("filename", Str().Trim().Min(1).Max(240).Opt()),
			F("mediaType", Str().Trim().Min(1).Max(160).Opt()),
			F("restrictionReason", Str().Trim().Min(1).Max(500).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CaptureEvidence(ctx, in)
		},
	},
	{
		Name: "attach_evidence_to_finding", Title: "Attach evidence to a finding",
		Description:    "Link existing evidence to a finding in the same engagement.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("findingId", uuid()),
			F("evidenceIds", Arr(uuid()).Min(1).Max(100)),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			ids, _ := in.Get("evidenceIds")
			list, _ := ids.([]any)
			return api.LinkEvidence(ctx, argString(in, "findingId"), list)
		},
	},
	{
		Name: "list_templates", Title: "List finding templates",
		Description:    "List finding templates in the organisation library. Read-only; does not create or approve templates. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"findings:read"}, Annotations: readOnly,
		InputSchema: Obj(
			F("q", Str().Trim().Max(200).Opt()),
			F("approvedOnly", Bool().Opt()),
			pageField(),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			q, _ := in.Get("q")
			qs, _ := q.(string)
			approved, _ := in.Get("approvedOnly")
			return api.ListTemplates(ctx, qs, approved == true, optionalPage(in))
		},
	},
	{
		Name: "get_template", Title: "Get a finding template",
		Description:    "Read one finding template by id from the organisation library.",
		RequiredScopes: []string{"findings:read"}, Annotations: readOnly,
		InputSchema: Obj(F("templateId", uuid())),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.GetTemplate(ctx, argString(in, "templateId"))
		},
	},
	{
		Name: "create_finding_from_template", Title: "Create a finding from a template",
		Description:    "Create a draft finding from an approved template. Does not publish or approve the finding.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("templateId", uuid()),
			F("identifier", Str().Trim().Min(1).Max(80)),
			F("assetIds", Arr(uuid()).Max(100).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CreateFindingFromTemplate(ctx, in)
		},
	},
	{
		Name: "create_report", Title: "Create a report",
		Description:    "Create a draft report for an engagement from a report template. Does not publish or approve the report.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("title", Str().Trim().Min(2).Max(240)),
			F("templateId", uuid()),
			F("kind", Enum("assessment", "attestation", "remediation_letter", "retest", "zero_finding").Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CreateReport(ctx, in)
		},
	},
	{
		Name: "transition_report", Title: "Transition a report",
		Description:    "Move a report between authoring states: back to draft, or submit it for internal review. Review outcomes, approval and publication are human decisions made in the DingoDocs UI and are rejected here.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("reportId", uuid()),
			F("status", Enum(AgentReportTransitionTargets...)),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			status, _ := in.Get("status")
			if err := AssertAgentTransitionTarget("transition_report", status); err != nil {
				return nil, err
			}
			return api.TransitionReport(ctx, argString(in, "reportId"), jsonv.JSString(status))
		},
	},
	{
		Name: "export_report", Title: "Export a report",
		Description:    "Return export metadata for a report format (render status, media type, download path). Queues generation when the export is missing. Needs a personal key whose owner holds data:export; service-account keys are denied. Does not return file bytes.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("reportId", uuid()),
			F("format", Enum("pdf", "docx", "html", "markdown", "json")),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ExportReport(ctx, argString(in, "reportId"), argString(in, "format"))
		},
	},
	{
		Name: "list_tasks", Title: "List tasks",
		Description:    "List engagement tasks, optionally limited to one engagement. Returns data and pagination; when pagination.total is larger than the number of entries received, ask for the next page.",
		RequiredScopes: []string{"tasks:read"}, Annotations: readOnly,
		InputSchema: Obj(F("engagementId", uuid().Opt()), pageField()),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.ListTasks(ctx, optionalEngagement(in), optionalPage(in))
		},
	},
	{
		Name: "create_task", Title: "Create a task",
		Description:    "Create an engagement task for tracking work. Does not complete or cancel existing tasks.",
		RequiredScopes: []string{"tasks:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("title", Str().Trim().Min(2).Max(200)),
			F("description", Str().Trim().Max(10_000).Opt()),
			F("priority", Enum("low", "normal", "high", "urgent").Opt()),
			F("assigneeId", uuid().Opt()),
			F("dueAt", Str().DateTime().Opt()),
			F("assetIds", Arr(uuid()).Max(100).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CreateTask(ctx, in)
		},
	},
	{
		Name: "update_task", Title: "Update a task",
		Description:    "Apply a partial update to an engagement task: status, priority, title, description, due date or assignee. Omitted fields are unchanged; null clears the description, due date or assignee. Does not delete tasks or move them between engagements.",
		RequiredScopes: []string{"tasks:write"}, Annotations: writes,
		InputSchema: Obj(
			F("taskId", uuid()),
			F("status", Enum("backlog", "todo", "in_progress", "blocked", "done", "cancelled").Opt()),
			F("priority", Enum("low", "normal", "high", "urgent").Opt()),
			F("title", Str().Trim().Min(2).Max(200).Opt()),
			F("description", Str().Trim().Max(10_000).Nullable().Opt()),
			F("dueAt", Str().DateTime().Nullable().Opt()),
			F("assigneeId", uuid().Nullable().Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.UpdateTask(ctx, argString(in, "taskId"), withoutKey(in, "taskId"))
		},
	},
	{
		Name: "transition_finding", Title: "Transition a finding",
		Description:    "Move a finding between authoring states with an optional reason: draft, in progress, ready for review, remediation in progress or ready for retest. Review outcomes, approval, publication and closure are human decisions made in the DingoDocs UI and are rejected here. Does not delete findings.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("findingId", uuid()),
			F("status", Enum(AgentFindingTransitionTargets...)),
			F("reason", Str().Trim().Max(4_000).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			status, _ := in.Get("status")
			if err := AssertAgentTransitionTarget("transition_finding", status); err != nil {
				return nil, err
			}
			reason, has := in.Get("reason")
			if !has {
				reason = jsonv.Undefined
			}
			return api.TransitionFinding(ctx, argString(in, "findingId"), jsonv.JSString(status), reason)
		},
	},
	{
		Name: "request_retest", Title: "Request a retest",
		Description:    "Open a retest attempt against a finding with optional notes. Does not complete or schedule the retest.",
		RequiredScopes: []string{"findings:write"}, Annotations: writes,
		InputSchema: Obj(
			F("findingId", uuid()),
			F("notes", Str().Trim().Max(10_000).Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			notes, _ := in.Get("notes")
			ns, _ := notes.(string)
			return api.RequestRetest(ctx, argString(in, "findingId"), ns)
		},
	},
	{
		Name: "complete_runbook_step", Title: "Complete a runbook step",
		Description:    "Update an engagement runbook step status (defaults to completed) with optional notes and links. Notes and links that are left out stay as they were; pass null to remove a link. Does not delete runbooks.",
		RequiredScopes: []string{"engagements:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("stepId", uuid()),
			F("status", Enum("not_started", "in_progress", "completed", "blocked", "not_applicable").Opt()),
			F("notes", Str().Trim().Max(10_000).Opt()),
			F("findingId", uuid().Nullable().Opt()),
			F("evidenceId", uuid().Nullable().Opt()),
			F("taskId", uuid().Nullable().Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.CompleteRunbookStep(ctx, in)
		},
	},
	{
		Name: "log_time", Title: "Log time",
		Description:    "Record a billable or non-billable time entry against an engagement. Does not edit or delete prior entries.",
		RequiredScopes: []string{"engagements:write"}, Annotations: writes,
		InputSchema: Obj(
			F("engagementId", uuid()),
			F("category", Str().Trim().Min(2).Max(80)),
			F("hours", Str().Regex(`^\d{1,2}(\.\d{1,2})?$`)),
			F("description", Str().Trim().Max(10_000).Opt()),
			F("startedAt", Str().DateTime()),
			F("billable", Bool().Opt()),
		),
		Call: func(ctx context.Context, api API, in *jsonv.Object) (any, error) {
			return api.LogTime(ctx, in)
		},
	},
}

// GetTool mirrors getMcpTool.
func GetTool(name string) *Tool {
	for _, t := range Tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

func hasScopes(scopes, required []string) (missing []string) {
	for _, s := range required {
		if !contains(scopes, s) {
			missing = append(missing, s)
		}
	}
	return missing
}
