// Shared MCP fixture cases (see gen-fixtures.ts). Requests are JSON text so
// key order, duplicate keys and number spellings reach both parsers intact.
const E = "00000000-0000-4000-8000-000000000001";
const F = "00000000-0000-4000-8000-000000000002";
const R = "00000000-0000-4000-8000-000000000003";
const T = "00000000-0000-4000-8000-000000000004";
const S = "00000000-0000-4000-8000-000000000005";
const EV = "00000000-0000-4000-8000-000000000006";
const K = "00000000-0000-4000-8000-000000000007";
const all = [
  "engagements:read",
  "engagements:write",
  "findings:read",
  "findings:write",
  "notes:write",
  "imports:write",
  "evidence:write",
  "tasks:read",
  "tasks:write",
];
const rpc = (id, method, params) =>
  JSON.stringify({
    jsonrpc: "2.0",
    id,
    method,
    ...(params === undefined ? {} : { params }),
  });
const call = (name, args, id = 1) =>
  rpc(id, "tools/call", { name, arguments: args });

const raw = [
  ["initialize", rpc(1, "initialize", {}), []],
  ["ping", rpc("p", "ping"), []],
  ["list all", rpc(2, "tools/list"), all],
  ["list read only", rpc(3, "tools/list"), ["engagements:read"]],
  ["list none", rpc(3, "tools/list"), []],
  ["unknown method", rpc(4, "resources/list"), all],
  ["unknown tool", call("nope", {}), all],
  ["missing name", rpc(5, "tools/call", {}), all],
  ["no jsonrpc", JSON.stringify({ id: 1, method: "ping" }), []],
  ["no method", JSON.stringify({ jsonrpc: "2.0", id: 1 }), []],
  ["empty method", JSON.stringify({ jsonrpc: "2.0", id: 7, method: "" }), []],
  ["numeric method", JSON.stringify({ jsonrpc: "2.0", id: 7, method: 5 }), []],
  ["null id", JSON.stringify({ jsonrpc: "2.0", id: null, method: "ping" }), []],
  ["float id", '{"jsonrpc":"2.0","id":1.50,"method":"ping"}', []],
  ["big id", '{"jsonrpc":"2.0","id":1e21,"method":"ping"}', []],
  [
    "notification",
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    [],
  ],
  ["invalid notification", JSON.stringify({ jsonrpc: "1.0", method: "x" }), []],
  ["array payload", "[1,2]", all],
  ["string payload", '"x"', all],
  ["duplicate keys", '{"jsonrpc":"2.0","id":1,"method":"ping","id":9}', []],
  [
    "scope denied",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "nuclei",
      content: "{}",
    }),
    ["findings:write"],
  ],
  ["scope denied multi", call("list_engagements", {}), ["findings:read"]],
  [
    "filePath http",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "nuclei",
      filePath: "/etc/passwd",
    }),
    all,
  ],
  [
    "filePath non-string",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "nuclei",
      filePath: 5,
    }),
    all,
  ],
  [
    "filePath stdio-mode",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "json",
      filePath: "@SAMPLE@",
    }),
    all,
    true,
  ],
  [
    "filePath missing file",
    call("capture_evidence", {
      engagementId: E,
      filePath: "/nonexistent/zz.txt",
    }),
    all,
    true,
  ],
  [
    "human finding published",
    call("transition_finding", { findingId: F, status: "published" }),
    all,
  ],
  [
    "human finding closed",
    call("transition_finding", { findingId: F, status: "closed" }),
    all,
  ],
  [
    "human finding qa",
    call("transition_finding", { findingId: F, status: "qa_approved" }),
    all,
  ],
  [
    "human report published",
    call("transition_report", { reportId: R, status: "published" }),
    all,
  ],
  [
    "human report approved",
    call("transition_report", { reportId: R, status: "approved" }),
    all,
  ],
  [
    "human report qa",
    call("transition_report", { reportId: R, status: "qa_approved" }),
    all,
  ],
  [
    "finding status non-string",
    call("transition_finding", { findingId: F, status: 5 }),
    all,
  ],
  [
    "finding transition ok",
    call("transition_finding", { findingId: F, status: "ready_for_review" }),
    all,
  ],
  [
    "finding transition reason",
    call("transition_finding", {
      findingId: F,
      status: "draft",
      reason: "  because  ",
    }),
    all,
  ],
  [
    "report transition ok",
    call("transition_report", { reportId: R, status: "internal_review" }),
    all,
  ],
  ["list engagements", call("list_engagements", { ignored: true }), all],
  [
    "args array",
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "list_engagements", arguments: [1] },
    }),
    all,
  ],
  [
    "args null",
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "list_engagements", arguments: null },
    }),
    all,
  ],
  [
    "args string",
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "get_engagement", arguments: "x" },
    }),
    all,
  ],
  ["get engagement", call("get_engagement", { engagementId: E }), all],
  ["get engagement bad", call("get_engagement", { engagementId: "nope" }), all],
  ["get engagement missing", call("get_engagement", {}), all],
  [
    "get engagement nil uuid",
    call("get_engagement", {
      engagementId: "00000000-0000-0000-0000-000000000000",
    }),
    all,
  ],
  [
    "get engagement 404",
    call("get_engagement", {
      engagementId: "00000000-0000-4000-8000-0000000000e1",
    }),
    all,
  ],
  [
    "get engagement 500 html",
    call("get_engagement", {
      engagementId: "00000000-0000-4000-8000-0000000000e2",
    }),
    all,
  ],
  [
    "get engagement no data",
    call("get_engagement", {
      engagementId: "00000000-0000-4000-8000-0000000000e3",
    }),
    all,
  ],
  [
    "get engagement not json",
    call("get_engagement", {
      engagementId: "00000000-0000-4000-8000-0000000000e4",
    }),
    all,
  ],
  [
    "get engagement empty msg",
    call("get_engagement", {
      engagementId: "00000000-0000-4000-8000-0000000000e5",
    }),
    all,
  ],
  ["list findings", call("list_findings", {}), all],
  ["list findings engagement", call("list_findings", { engagementId: E }), all],
  ["get finding", call("get_finding", { findingId: F }), all],
  [
    "create finding full",
    call("create_finding_write_up", {
      engagementId: E,
      identifier: "  WEB-9 ",
      title: "SQL injection",
      severity: "high",
      likelihood: "likely",
      impact: "major",
      cvssVector: "CVSS:3.1/AV:N",
      cvssScore: "9.8",
      executiveSummary: "Sum",
      technicalDetail: "Tech",
      reproductionSteps: "Steps",
      proofOfConcept: "PoC",
      businessImpact: "Biz",
      technicalImpact: "TI",
      remediation: "Fix",
      verificationGuidance: "Verify",
      references: [" https://owasp.org/x ", "mailto:a@b.c"],
      mappings: [{ reference: "CWE-89", framework: " CWE ", extra: 1 }],
      clientOwner: "Owner",
      dueAt: "2026-02-28",
      assetIds: [EV],
      unknown: "dropped",
    }),
    all,
  ],
  [
    "create finding invalid",
    call("create_finding_write_up", {
      engagementId: "x",
      identifier: "",
      title: "a",
      severity: "severe",
      cvssScore: "10.55",
      references: ["not a url", "http://"],
      mappings: [{}],
      dueAt: "2026-02-30",
      assetIds: "x",
    }),
    all,
  ],
  [
    "create finding unicode",
    call("create_finding_write_up", {
      engagementId: E,
      identifier: "ü",
      title: "😀😀",
      severity: "low",
      technicalDetail: "line sep <b>&</b>",
    }),
    all,
  ],
  [
    "create finding too many refs",
    call("create_finding_write_up", {
      engagementId: E,
      identifier: "X",
      title: "Ok",
      severity: "low",
      references: Array.from({ length: 101 }, () => "bad"),
    }),
    all,
  ],
  [
    "update finding",
    call("update_finding_write_up", {
      findingId: F,
      changeSummary: " Updated ",
      title: "New",
      identifier: "IGNORED",
      engagementId: E,
    }),
    all,
  ],
  [
    "update finding invalid",
    call("update_finding_write_up", { findingId: F, changeSummary: "ab" }),
    all,
  ],
  [
    "add note defaults",
    call("add_testing_note", { engagementId: E, title: "T", body: "B" }),
    all,
  ],
  [
    "add note overrides",
    call("add_testing_note", {
      visibility: "private",
      engagementId: E,
      title: "T",
      body: "B",
      kind: "note",
      assetIds: [EV],
    }),
    all,
  ],
  [
    "add note invalid",
    call("add_testing_note", {
      engagementId: E,
      title: " ",
      body: "B",
      visibility: "public",
    }),
    all,
  ],
  ["list notes", call("list_notes", { engagementId: E }), all],
  [
    "timeline",
    call("add_timeline_entry", {
      engagementId: E,
      phase: "Recon",
      description: "D",
      occurredAt: "2026-01-02T03:04:05.123Z",
      commands: "nmap",
      clientVisible: false,
      attackMappings: "",
    }),
    all,
  ],
  [
    "timeline invalid",
    call("add_timeline_entry", {
      engagementId: E,
      phase: "Recon",
      description: "D",
      occurredAt: "2026-01-02T03:04:05+10:00",
      clientVisible: "no",
    }),
    all,
  ],
  ["list timeline", call("list_timeline", { engagementId: E }), all],
  ["list assets", call("list_assets", { engagementId: E }), all],
  [
    "create asset",
    call("create_asset", {
      engagementId: E,
      name: "Portal",
      type: "app",
      identifier: "portal.example",
      environment: "prod",
      owner: "o",
      criticality: "high",
    }),
    all,
  ],
  ["list scope", call("list_scope", { engagementId: E }), all],
  [
    "ingest content",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "nuclei",
      content: '{"info":{"name":"x","severity":"low"}}',
    }),
    all,
  ],
  [
    "ingest attempt filename",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "csv",
      attemptId: S,
      filename: " scan.csv ",
      content: "a,b",
    }),
    all,
  ],
  [
    "ingest neither",
    call("ingest_scanner_results", { engagementId: E, adapter: "json" }),
    all,
  ],
  [
    "ingest both",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "json",
      content: "x",
      filePath: "/tmp/x",
    }),
    all,
    true,
  ],
  [
    "ingest bad adapter",
    call("ingest_scanner_results", {
      engagementId: E,
      adapter: "unsupported",
      content: "x",
    }),
    all,
  ],
  [
    "preview",
    call("preview_scanner_import", {
      engagementId: E,
      adapter: "zap",
      content: "<xml/>",
    }),
    all,
  ],
  [
    "evidence content",
    call("capture_evidence", { engagementId: E, content: "$ id\nuid=0" }),
    all,
  ],
  [
    "evidence full",
    call("capture_evidence", {
      engagementId: E,
      content: "x",
      classification: "internal",
      filename: "out.log",
      mediaType: "text/x-log",
      restrictionReason: "Sensitive",
    }),
    all,
  ],
  [
    "evidence filePath",
    call("capture_evidence", { engagementId: E, filePath: "@SAMPLE@" }),
    all,
    true,
  ],
  [
    "evidence bad classification",
    call("capture_evidence", {
      engagementId: E,
      content: "x",
      classification: "secret",
    }),
    all,
  ],
  [
    "attach evidence",
    call("attach_evidence_to_finding", { findingId: F, evidenceIds: [EV] }),
    all,
  ],
  [
    "attach evidence empty",
    call("attach_evidence_to_finding", { findingId: F, evidenceIds: [] }),
    all,
  ],
  ["templates", call("list_templates", {}), all],
  [
    "templates query",
    call("list_templates", { q: " sql & xss ", approvedOnly: true }),
    all,
  ],
  [
    "templates approved false",
    call("list_templates", { approvedOnly: false, q: "" }),
    all,
  ],
  ["get template", call("get_template", { templateId: T }), all],
  [
    "finding from template",
    call("create_finding_from_template", {
      engagementId: E,
      templateId: T,
      identifier: "WEB-2",
      assetIds: [],
    }),
    all,
  ],
  [
    "create report",
    call("create_report", {
      engagementId: E,
      title: "Report",
      templateId: T,
      kind: "retest",
    }),
    all,
  ],
  ["export report", call("export_report", { reportId: R, format: "pdf" }), all],
  [
    "export report bad",
    call("export_report", { reportId: R, format: "xlsx" }),
    all,
  ],
  ["list tasks", call("list_tasks", { engagementId: E }), all],
  [
    "create task",
    call("create_task", {
      engagementId: E,
      title: "Do it",
      description: "",
      priority: "urgent",
      assigneeId: S,
      dueAt: "2026-07-16T07:00:00Z",
      assetIds: [EV],
    }),
    all,
  ],
  [
    "create task invalid",
    call("create_task", {
      engagementId: E,
      title: "x",
      dueAt: "nope",
      assetIds: ["a"],
    }),
    all,
  ],
  ["retest", call("request_retest", { findingId: F, notes: "please" }), all],
  ["retest no notes", call("request_retest", { findingId: F, notes: "" }), all],
  [
    "runbook",
    call("complete_runbook_step", {
      engagementId: E,
      stepId: S,
      status: "completed",
      notes: "n",
      findingId: null,
      evidenceId: EV,
    }),
    all,
  ],
  [
    "runbook invalid",
    call("complete_runbook_step", { engagementId: E, stepId: S, taskId: 5 }),
    all,
  ],
  [
    "log time",
    call("log_time", {
      engagementId: E,
      category: "Testing",
      hours: "7.25",
      startedAt: "2026-07-14T00:00:00Z",
      billable: true,
      description: "d",
    }),
    all,
  ],
  [
    "log time invalid",
    call("log_time", { engagementId: E, category: "a", hours: "x" }),
    all,
  ],
  [
    "update task",
    call("update_task", {
      taskId: K,
      status: "in_progress",
      priority: "urgent",
      title: "Do it",
      description: "",
      dueAt: "2026-07-16T07:00:00Z",
      assigneeId: S,
    }),
    all,
  ],
  [
    "update task clear",
    call("update_task", {
      taskId: K,
      description: null,
      dueAt: null,
      assigneeId: null,
    }),
    all,
  ],
  [
    "update task invalid",
    call("update_task", {
      taskId: K,
      status: "published",
      title: null,
      dueAt: "nope",
    }),
    all,
  ],
  [
    "update engagement",
    call("update_engagement", {
      engagementId: E,
      name: "  API Assessment Q3  ",
      reference: "ENG-2026-099",
      type: "API Assessment",
      securityClassification: "Confidential",
      startDate: "2026-07-01",
      endDate: "2026-07-15",
      reportingDeadline: "2026-07-22",
      objectives: "Test API endpoints",
      assumptions: "VPN access ready",
      constraints: "Business hours only",
      dependencies: "Staging credentials",
      version: 2,
    }),
    all,
  ],
  [
    "update engagement clear",
    call("update_engagement", {
      engagementId: E,
      startDate: null,
      endDate: null,
      reportingDeadline: null,
      objectives: null,
      assumptions: null,
      constraints: null,
      dependencies: null,
    }),
    all,
  ],
  [
    "update engagement invalid",
    call("update_engagement", {
      engagementId: E,
      name: "x",
      reference: null,
      endDate: "soon",
      version: 1.5,
    }),
    all,
  ],
];

export const cases = raw.map(([name, request, scopes, allowFilePath]) => ({
  name,
  request,
  scopes,
  ...(allowFilePath ? { allowFilePath: true } : {}),
}));

// Stdio transcript: every line is a request with a unique id (responses are
// matched by id, since tool calls complete concurrently).
let n = 1000;
const id = () => (n += 1);
export const stdioLines = [
  rpc(id(), "initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "fixture", version: "1" },
  }),
  rpc(id(), "initialize", {
    protocolVersion: "1999-01-01",
    capabilities: {},
    clientInfo: { name: "fixture", version: "1" },
  }),
  rpc(id(), "initialize", {}),
  rpc(id(), "initialize"),
  JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
  rpc(id(), "ping"),
  rpc(`s-${id()}`, "ping", { _meta: {} }),
  rpc(id(), "tools/list"),
  rpc(id(), "resources/list"),
  rpc(id(), "prompts/list"),
  rpc(id(), "tools/call"),
  rpc(id(), "tools/call", { name: 5 }),
  rpc(id(), "tools/call", { name: "get_engagement", arguments: [1] }),
  rpc(id(), "tools/call", { name: "get_engagement", arguments: null }),
  "not json",
  JSON.stringify({ jsonrpc: "1.0", id: 9, method: "ping" }),
  JSON.stringify({ jsonrpc: "2.0", id: 1.5, method: "ping" }),
  JSON.stringify({ jsonrpc: "2.0", id: null, method: "ping" }),
  JSON.stringify({ jsonrpc: "2.0", id: 77, method: "ping", extra: 1 }),
  JSON.stringify([{ jsonrpc: "2.0", id: 78, method: "ping" }]),
  ...cases
    .filter(
      (c) =>
        c.request.includes('"tools/call"') &&
        c.request.includes('"arguments":{'),
    )
    .map((c) => {
      const parsed = JSON.parse(c.request);
      parsed.id = id();
      return JSON.stringify(parsed);
    }),
  rpc(id(), "tools/call", { name: "get_engagement" }),
  rpc(id(), "tools/call", { name: "nope", arguments: {} }),
];
