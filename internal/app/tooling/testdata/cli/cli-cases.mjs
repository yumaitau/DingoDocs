// CLI parity cases shared by gen-cli-fixtures.mjs; cli_test.go implements
// the same fake API (fakeAPI routes below) in Go.
import { createServer } from "node:http";

const E = "00000000-0000-4000-8000-0000000000aa";

function finding(i) {
  return {
    id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
    engagementId: E,
    identifier: `WEB-${i}`,
    title: i % 3 === 0 ? `Title: with colon ${i}` : `Plain title ${i}`,
    severity: ["informational", "low", "medium", "high", "critical"][i % 5],
    status: "draft",
    likelihood: i % 2 ? "likely" : null,
    impact: "",
    cvssScore: i % 4 === 0 ? "9.8" : null,
    executiveSummary: i === 1 ? "Line one\nLine two" : undefined,
    technical_detail: i === 2 ? "snake case fallback" : undefined,
    remediation: i === 3 ? " leading space" : "Fix it",
    cwe: i === 4 ? "true" : null,
    owasp: i === 5 ? "-dash" : null,
    cve: i === 6 ? 'quote "x" and \\ backslash' : null,
  };
}

// Routes: GET findings (paged, 150 rows), GET templates, POST findings.
export function fakeApiResponse(method, path, body) {
  const u = new URL(path, "http://x");
  if (method === "GET" && u.pathname === "/api/v1/findings") {
    const engagement = u.searchParams.get("engagementId");
    if (engagement === "fail")
      return [
        403,
        JSON.stringify({
          error: { code: "permission_denied", message: "Nope" },
        }),
      ];
    if (engagement === "plain") return [502, "Bad gateway text"];
    if (engagement === "empty") return [500, ""];
    if (engagement === "msg")
      return [400, JSON.stringify({ message: "Top-level message" })];
    if (engagement === "nototal") {
      return [200, JSON.stringify({ data: [finding(1)] })];
    }
    const page = Number(u.searchParams.get("page"));
    const pageSize = Number(u.searchParams.get("pageSize"));
    const all = Array.from({ length: 150 }, (_, i) => finding(i + 1));
    const rows = all.slice((page - 1) * pageSize, page * pageSize);
    return [
      200,
      JSON.stringify({
        data: rows,
        pagination: { page, pageSize, total: all.length },
      }),
    ];
  }
  if (method === "GET" && u.pathname === "/api/v1/templates") {
    return [
      200,
      JSON.stringify({
        data: [
          {
            id: "t1",
            stable_key: "sql-injection",
            version: 1,
            title: "SQL injection",
            summary: "S",
            severity: "critical",
            technicalDescription: "T",
            remediation: "R",
            reviewStatus: "approved",
            extra: 1,
          },
          {
            id: "t2",
            stableKey: "xss",
            version: 2,
            title: "XSS",
            summary: null,
            severity: "high",
            reviewStatus: "draft",
          },
        ],
      }),
    ];
  }
  if (method === "POST" && u.pathname === "/api/v1/findings") {
    const parsed = JSON.parse(body);
    if (parsed.identifier === "REJECT")
      return [
        400,
        JSON.stringify({
          error: {
            code: "validation_error",
            message: "Request validation failed",
          },
        }),
      ];
    return [201, JSON.stringify({ data: { id: "new" } })];
  }
  return [
    404,
    JSON.stringify({ error: { code: "not_found", message: "Not found" } }),
  ];
}

export async function startFakeApi() {
  const requests = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      requests.push({
        method: req.method,
        path: req.url,
        auth: req.headers.authorization ?? null,
        accept: req.headers.accept ?? null,
        contentType: req.headers["content-type"] ?? null,
        body: body || null,
      });
      const [status, text] = fakeApiResponse(req.method, req.url, body);
      requests[requests.length - 1].status = status;
      requests[requests.length - 1].response = text;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(text);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, url: `http://127.0.0.1:${server.address().port}`, requests };
}

const http = {
  DINGODOCS_API_URL: "@API@/",
  DINGODOCS_API_KEY: "dd_pat_cli_cli_cli_cli_cli",
};
const gateFile = [
  "identifier: A-1",
  "title: Low thing",
  "severity: low",
  "---",
  "# comment line",
  'identifier: "A-2"',
  "title: 'It''s high'",
  "severity: HIGH",
  "  ---  ",
  "id: only-id",
  "severity: critical",
  'title: "Colon: \\"quoted\\""',
  "---",
  "---",
  "nocolon line",
  "title: no identifier",
  "severity: medium",
].join("\n");

export const cliCases = [
  { name: "no args", args: [] },
  { name: "help", args: ["--help"] },
  { name: "help with command", args: ["gate", "--help"] },
  { name: "unknown command", args: ["bogus"] },
  { name: "gate missing args", args: ["gate"] },
  {
    name: "gate unknown max",
    args: ["gate", "--file", "f.yaml", "--max-severity", "Severe"],
    files: { "f.yaml": "severity: low\n" },
  },
  {
    name: "gate pass",
    args: ["gate", "--file", "f.yaml", "--max-severity", "CRITICAL"],
    files: { "f.yaml": gateFile },
  },
  {
    name: "gate fail",
    args: ["gate", "--file", "f.yaml", "--max-severity", "low"],
    files: { "f.yaml": gateFile },
  },
  {
    name: "gate unknown severity",
    args: ["gate", "--file", "f.yaml", "--max-severity", "high"],
    files: { "f.yaml": "title: X\nseverity: urgent\n---\nidentifier: Y\n" },
  },
  {
    name: "gate missing severity",
    args: ["gate", "--file", "f.yaml", "--max-severity", "high"],
    files: { "f.yaml": "identifier: Z\n" },
  },
  {
    name: "gate empty file",
    args: ["gate", "--file", "f.yaml", "--max-severity", "high"],
    files: { "f.yaml": "" },
  },
  {
    name: "gate crlf",
    args: ["gate", "--file", "f.yaml", "--max-severity", "medium"],
    files: {
      "f.yaml":
        "identifier: C\r\nseverity: high\r\ntitle: CRLF\r\n---\r\nseverity: low\r\n",
    },
  },
  {
    name: "gate missing file",
    args: ["gate", "--file", "missing.yaml", "--max-severity", "high"],
  },
  {
    name: "gate flag without value",
    args: ["gate", "--file", "--max-severity", "high"],
  },
  {
    name: "export findings usage",
    args: ["export-findings", "--engagement", E],
  },
  {
    name: "export no transport",
    args: ["export-findings", "--engagement", E, "--out", "o.yaml"],
  },
  {
    name: "export findings http",
    args: ["export-findings", "--engagement", E, "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export findings no total",
    args: ["export-findings", "--engagement", "nototal", "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export findings 403",
    args: ["export-findings", "--engagement", "fail", "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export findings 502 text",
    args: ["export-findings", "--engagement", "plain", "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export findings 500 empty",
    args: ["export-findings", "--engagement", "empty", "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export findings 400 message",
    args: ["export-findings", "--engagement", "msg", "--out", "o.yaml"],
    env: http,
  },
  {
    name: "export templates http",
    args: ["export-templates", "--out", "t.yaml"],
    env: {
      DINGODOCS_URL: "@API@",
      DINGODOCS_API_KEY: "dd_pat_cli_cli_cli_cli_cli",
    },
  },
  { name: "export templates usage", args: ["export-templates"] },
  { name: "import usage", args: ["import-findings"] },
  {
    name: "import empty",
    args: ["import-findings", "--file", "i.yaml"],
    files: { "i.yaml": "# nothing\n" },
    env: http,
  },
  {
    name: "import db refused",
    args: ["import-findings", "--file", "i.yaml"],
    files: { "i.yaml": "identifier: X\n" },
    env: { DATABASE_URL: "postgres://invalid/x" },
  },
  {
    name: "import missing fields",
    args: ["import-findings", "--file", "i.yaml"],
    files: { "i.yaml": "identifier: X\ntitle: T\n" },
    env: http,
  },
  {
    name: "import http",
    args: ["import-findings", "--file", "i.yaml"],
    files: {
      "i.yaml": [
        "id: ignored",
        "status: published",
        "remediation: Fix",
        `engagementId: ${E}`,
        "identifier: WEB-1",
        'title: "A: b"',
        "severity: high",
        "cwe: CWE-79",
        "impact: ",
        "---",
        `engagementId: ${E}`,
        "identifier: REJECT",
        "title: Rejected",
        "severity: low",
      ].join("\n"),
    },
    env: http,
  },
];
