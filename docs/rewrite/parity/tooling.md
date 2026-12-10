# Parity inventory: tooling

GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating
overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/tooling`
- Web: `web/src/routes/tooling.tsx, web/src/domains/tooling/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/mcp` | `src/app/api/mcp/route.ts` |

## Services and libraries (exports)

- `src/db/seeds/index.ts`
- `src/mcp/client.ts`: `FindingWriteUp`, `FindingWriteUpPatch`, `ScannerAdapter`, `internalLoopbackOrigin`, `DingoDocsApiClient`
- `src/mcp/protocol.ts`: `MCP_PROTOCOL_VERSION`, `MCP_SERVER_INFO`, `McpJsonRpcRequest`, `McpJsonRpcResponse`, `McpPrincipal`, `isJsonRpcNotification`, `handleMcpJsonRpc`, `textResult`
- `src/mcp/server.ts`
- `src/mcp/tools.ts`: `agentFindingTransitionTargets`, `agentReportTransitionTargets`, `humanDecisionMessage`, `HumanDecisionRequiredError`, `assertAgentTransitionTarget`, `McpToolDefinition`, `mcpTools`, `getMcpTool`, `mcpToolJsonSchema`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/mcp/route.test.ts` (3 cases)
  - [ ] allows the largest scanner source after JSON escaping
  - [ ] accepts a 1.2 MB scanner envelope
  - [ ] returns 413 for an envelope over the cap
- `src/mcp/client.test.ts` (4 cases)
  - [ ] never forwards to an external or spoofed Host origin
  - [ ] preserves explicit loopback ports
  - [ ] ignores non-numeric PORT values
  - [ ] accepts either DINGODOCS_URL or DINGODOCS_API_URL
- `src/mcp/protocol.test.ts` (6 cases)
  - [ ] lists the live-testing tool catalog
  - [ ] initializes and enforces tool scopes without publishing findings
  - [ ] rejects server-side filePath on HTTP MCP
  - [ ] only offers agents authoring transition targets
  - [ ] passes authoring transitions through to the REST API
  - [ ] rejects human decisions in the tool handler used by the stdio server
- `src/test/e2e-origin.test.ts` (1 cases)
  - [ ] accepts secure deployed origins

## Other files

- `Dockerfile`
- `Dockerfile.dev`
- `docker-compose.yml`
- `docker-entrypoint.sh`
- `e2e.config.ts`
- `playwright.config.ts`
- `playwright.lightpanda.config.ts`
- `scripts/capture-readme-screenshot.ts`
- `scripts/capture-readme-screenshots.ts`
- `scripts/ci-change-scope.sh`
- `scripts/dingodocs.mjs`
- `scripts/render-report-fixture.ts`
- `scripts/run-lightpanda-tests.mjs`
- `scripts/run-testerarmy-tests.mjs`
- `src/test/e2e-origin.ts`
- `tests/e2e/lightpanda/fixture.ts`
- `tests/e2e/lightpanda/smoke.spec.ts`
- `tests/e2e/support/auth.ts`
- `tests/testerarmy/README.md`
- `tests/testerarmy/VERIFICATION.md`
- `tests/testerarmy/support/options.ts`
- `tests/testerarmy/support/scanners.ts`
- `tests/testerarmy/support/screens.ts`
- `tests/testerarmy/support/seed.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/tooling`
- Web: `web/src/routes/tooling.tsx, web/src/domains/tooling/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/mcp` | `src/app/api/mcp/route.ts` |

## Services and libraries (exports)

- `src/db/seeds/index.ts`
- `src/mcp/client.ts`: `FindingWriteUp`, `FindingWriteUpPatch`, `ScannerAdapter`, `internalLoopbackOrigin`, `DingoDocsApiClient`
- `src/mcp/protocol.ts`: `MCP_PROTOCOL_VERSION`, `MCP_SERVER_INFO`, `McpJsonRpcRequest`, `McpJsonRpcResponse`, `McpPrincipal`, `isJsonRpcNotification`, `handleMcpJsonRpc`, `textResult`
- `src/mcp/server.ts`
- `src/mcp/tools.ts`: `agentFindingTransitionTargets`, `agentReportTransitionTargets`, `humanDecisionMessage`, `HumanDecisionRequiredError`, `assertAgentTransitionTarget`, `McpToolDefinition`, `mcpTools`, `getMcpTool`, `mcpToolJsonSchema`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/mcp/route.test.ts` (3 cases)
  - [ ] allows the largest scanner source after JSON escaping
  - [ ] accepts a 1.2 MB scanner envelope
  - [ ] returns 413 for an envelope over the cap
- `src/mcp/client.test.ts` (4 cases)
  - [ ] never forwards to an external or spoofed Host origin
  - [ ] preserves explicit loopback ports
  - [ ] ignores non-numeric PORT values
  - [ ] accepts either DINGODOCS_URL or DINGODOCS_API_URL
- `src/mcp/protocol.test.ts` (6 cases)
  - [ ] lists the live-testing tool catalog
  - [ ] initializes and enforces tool scopes without publishing findings
  - [ ] rejects server-side filePath on HTTP MCP
  - [ ] only offers agents authoring transition targets
  - [ ] passes authoring transitions through to the REST API
  - [ ] rejects human decisions in the tool handler used by the stdio server
- `src/test/e2e-origin.test.ts` (1 cases)
  - [ ] accepts secure deployed origins

## Other files

- `Dockerfile`
- `Dockerfile.dev`
- `docker-compose.yml`
- `docker-entrypoint.sh`
- `e2e.config.ts`
- `playwright.config.ts`
- `playwright.lightpanda.config.ts`
- `scripts/capture-readme-screenshot.ts`
- `scripts/capture-readme-screenshots.ts`
- `scripts/ci-change-scope.sh`
- `scripts/dingodocs.mjs`
- `scripts/render-report-fixture.ts`
- `scripts/run-lightpanda-tests.mjs`
- `scripts/run-testerarmy-tests.mjs`
- `src/test/e2e-origin.ts`
- `tests/e2e/lightpanda/fixture.ts`
- `tests/e2e/lightpanda/smoke.spec.ts`
- `tests/e2e/support/auth.ts`
- `tests/testerarmy/README.md`
- `tests/testerarmy/VERIFICATION.md`
- `tests/testerarmy/support/options.ts`
- `tests/testerarmy/support/scanners.ts`
- `tests/testerarmy/support/screens.ts`
- `tests/testerarmy/support/seed.ts`

<!-- domain notes -->` marker; keep your
checklist progress and notes BELOW it.

- Go package: `internal/app/tooling`
- Web: `web/src/routes/tooling.tsx, web/src/domains/tooling/`
- Contract: `docs/rewrite/ARCHITECTURE.md`

## HTTP routes

| Methods | Path | Source |
| --- | --- | --- |
| GET, POST | `/api/mcp` | `src/app/api/mcp/route.ts` |

## Services and libraries (exports)

- `src/db/seeds/index.ts`
- `src/mcp/client.ts`: `FindingWriteUp`, `FindingWriteUpPatch`, `ScannerAdapter`, `internalLoopbackOrigin`, `DingoDocsApiClient`
- `src/mcp/protocol.ts`: `MCP_PROTOCOL_VERSION`, `MCP_SERVER_INFO`, `McpJsonRpcRequest`, `McpJsonRpcResponse`, `McpPrincipal`, `isJsonRpcNotification`, `handleMcpJsonRpc`, `textResult`
- `src/mcp/server.ts`
- `src/mcp/tools.ts`: `agentFindingTransitionTargets`, `agentReportTransitionTargets`, `humanDecisionMessage`, `HumanDecisionRequiredError`, `assertAgentTransitionTarget`, `McpToolDefinition`, `mcpTools`, `getMcpTool`, `mcpToolJsonSchema`

## Unit/integration tests to port (Go `_test.go` or web vitest)

- `src/app/api/mcp/route.test.ts` (3 cases)
  - [ ] allows the largest scanner source after JSON escaping
  - [ ] accepts a 1.2 MB scanner envelope
  - [ ] returns 413 for an envelope over the cap
- `src/mcp/client.test.ts` (4 cases)
  - [ ] never forwards to an external or spoofed Host origin
  - [ ] preserves explicit loopback ports
  - [ ] ignores non-numeric PORT values
  - [ ] accepts either DINGODOCS_URL or DINGODOCS_API_URL
- `src/mcp/protocol.test.ts` (6 cases)
  - [ ] lists the live-testing tool catalog
  - [ ] initializes and enforces tool scopes without publishing findings
  - [ ] rejects server-side filePath on HTTP MCP
  - [ ] only offers agents authoring transition targets
  - [ ] passes authoring transitions through to the REST API
  - [ ] rejects human decisions in the tool handler used by the stdio server
- `src/test/e2e-origin.test.ts` (1 cases)
  - [ ] accepts secure deployed origins

## Other files

- `Dockerfile`
- `Dockerfile.dev`
- `docker-compose.yml`
- `docker-entrypoint.sh`
- `e2e.config.ts`
- `playwright.config.ts`
- `playwright.lightpanda.config.ts`
- `scripts/capture-readme-screenshot.ts`
- `scripts/capture-readme-screenshots.ts`
- `scripts/ci-change-scope.sh`
- `scripts/dingodocs.mjs`
- `scripts/render-report-fixture.ts`
- `scripts/run-lightpanda-tests.mjs`
- `scripts/run-testerarmy-tests.mjs`
- `src/test/e2e-origin.ts`
- `tests/e2e/lightpanda/fixture.ts`
- `tests/e2e/lightpanda/smoke.spec.ts`
- `tests/e2e/support/auth.ts`
- `tests/testerarmy/README.md`
- `tests/testerarmy/VERIFICATION.md`
- `tests/testerarmy/support/options.ts`
- `tests/testerarmy/support/scanners.ts`
- `tests/testerarmy/support/screens.ts`
- `tests/testerarmy/support/seed.ts`

<!-- domain notes -->

## Notes and progress

Branch `rewrite/tooling`. Note: the generated skeleton above repeats its
header three times (a generator bug in `tools/rewrite/ownership.py`, not
touched here because it is foundation-owned).

Legend: `[x]` implemented **and** exercised by a test or a recorded manual
request; `[~]` implemented, only partly exercised; `[ ]` not done.

### How parity was checked

TS behaviour was recorded from the reference code and replayed against Go,
rather than re-derived by hand:

- `internal/app/tooling/mcp/testdata/tools.json` comes from
  `dump-tools.ts` (`z.toJSONSchema` of all 29 tools plus titles,
  descriptions, annotations and scopes).
- `http-cases.json` comes from `gen-fixtures.ts`: 97 JSON-RPC requests sent
  through `handleMcpJsonRpc` with the real `DingoDocsApiClient` against an
  echo `/api/v1` (`echo-server.mjs`; the Go twin is in `echo_test.go`).
- `stdio-cases.json` comes from the same generator: a 97-line transcript of
  `src/mcp/server.ts`, which uses `@modelcontextprotocol/sdk` 1.32.2 over
  stdio.
- `internal/app/tooling/testdata/cli/cli-cases.json` comes from
  `gen-cli-fixtures.mjs`: 30 runs of `scripts/dingodocs.mjs`, recording
  exit code, stdout, stderr, files written and outgoing requests.
- `internal/app/tooling/seed/data/*.json` comes from `dump-seed-data.ts`
  (`FINDING_LIBRARY`, `RUNBOOK_LIBRARY`, and `professionalPentestTemplate`
  with the seed's branding).
- `scripts/rewrite/compare-seed.mjs` diffs two seeded databases row by row.
  Random uuids are normalised, timestamps masked, and password hashes
  verified against the demo password.

### HTTP: `/api/mcp` (src/app/api/mcp/route.ts)

- [x] `GET /api/mcp` returns 200
      `{"name","version","transport","protocolVersion","endpoint","authentication"}`
      in TS key order. Tests: `TestMCPInfoAndOptions`; live curl against
      `bin/dingodocs serve`.
- [x] `HEAD` uses the GET handler, and `OPTIONS` returns 204 with
      `Allow: GET, HEAD, OPTIONS, POST` (Next auto-implemented methods).
      Tests: `TestMCPInfoAndOptions`; live curl.
- [x] `PUT`, `PATCH` and `DELETE` return 405 with an empty body and no
      `Allow` header (Next `handleMethodNotAllowedResponse`); `TRACE` and
      `CONNECT` return 400 with an empty body (Next `resolveHandler`
      rejects methods outside `HTTP_METHODS`). Previously these fell
      through to the `/api/*` JSON 404. Test:
      `TestMCPUnsupportedMethodsMatchNext`, through the real
      `server.New` assembly. Non-standard method names (e.g. `FOO`) still get
      the foundation's JSON 405 because chi does not route unknown methods;
      Next sent 400.
- [ ] `/api/mcp/` with a trailing slash: Next (`trailingSlash: false`)
      sent `308` to `/api/mcp` with `Refresh: 0;url=/api/mcp` and the path
      as the body, for every method and every path. Go returns the JSON 404.
      The redirect is server-wide, and `/api/mcp/` has no owner in
      `internal/server/ownership.go`, so this needs a
      **`TODO(foundation)`** middleware in `internal/server`.
      `TestMCPTrailingSlashRedirect` skips while the 404 remains and enforces
      the Next shape once the redirect exists.
- [x] `POST` authenticates through `Auth.RequireBearer` before the body is
      read. A missing bearer gets 401 `invalid_api_key`
      "Bearer API key is required" with `WWW-Authenticate`. An unknown key
      gets 401 "API key is invalid or expired". `last_used_at` is updated.
      Tests: `TestMCPPostEnvelopes`, `TestMCPEndToEndAgainstDatabase` (real
      key in the DB); live curl.
- [x] The body cap is `scannerImportEnvelopeBytes` (4,065,536). A 1.2 MB
      envelope is accepted; anything over the cap is 413
      `payload_too_large` and never reaches the handler. Tests: the three
      ported `route.test.ts` cases.
- [x] Invalid JSON, an empty body or invalid UTF-8 return 400
      `invalid_json`, and the envelope echoes the incoming `x-request-id`. A
      leading BOM is stripped like `TextDecoder`. A JSON `null` body returns
      500 `internal_error` (TS threw a TypeError). Test:
      `TestMCPPostEnvelopes`.
- [x] A notification (no `id`, including an invalid envelope without an
      `id`) returns 202 with an empty body. Tests: `TestMCPPostEnvelopes`,
      e2e test.
- [x] No tenant transaction wraps the call. Tools call `/api/v1` over
      loopback at `http://127.0.0.1:<port>`. `Host` / `X-Forwarded-Host`
      are never trusted for the host. Tests: `TestInternalLoopbackOrigin`,
      `TestLoopbackAPIIgnoresHostHeader`, e2e test (real forwarding to the
      listener).
- [x] **Deliberate deviation (hardening):** behind a real listener the
      port is the one the request arrived on
      (`http.LocalAddrContextKey`), not the port in the client's `Host`.
      TS copied an explicit loopback port from `Host`, so a key holder
      could send `Host: localhost:<any>` and make the server send their
      bearer and `X-DingoDocs-Source: mcp` to any local port. The differing
      errors (`fetch failed` vs `... failed with N`) also made it a port
      probe. It also broke behind port mapping (`-p 8080:3000`). Without a
      listener (direct handler calls in tests) the TS rule still applies.
      Test: `TestLoopbackAPIUsesListenerPortNotHost`.
- [x] `X-DingoDocs-Source: mcp` and `Authorization: Bearer <same key>` are
      sent on forwarded requests: checked through the echo fixtures, and
      against the real server by `TestMCPEndToEndAgainstDatabase`, which
      records the request the route forwards to `/api/v1/engagements`
      (method, path with `?pageSize=100`, bearer, source header).
      `internal/app/findings/api.go` reads the header for
      `sourceProvenance`.

### JSON-RPC protocol (src/mcp/protocol.ts), all byte-identical in http-cases.json

- [x] `initialize` returns protocolVersion `2024-11-05`,
      `capabilities.tools.listChanged=false`, serverInfo
      `dingodocs/0.1.0` and the instructions text.
- [x] `ping` returns `{}`. An unknown method returns -32601
      `Method not found: <method>`, using JS `String()` for non-string
      methods.
- [x] `Invalid Request` (-32600) covers a bad or missing `jsonrpc`, or a
      missing or falsy `method`. Arrays and strings are handled.
- [x] Ids round-trip exactly, including strings, null, `1.50` becoming
      `1.5`, `1e21` becoming `1e+21`, and duplicate keys (last wins).
- [x] `tools/list` filters by key scopes and keeps the 29-tool order; its
      `inputSchema` is identical to `z.toJSONSchema` (`$schema` removed).
- [x] `tools/call` behaviour:
  - an unknown tool returns -32601 `Unknown tool: <name>`;
  - a missing scope returns a tool error `API key does not grant a, b`;
  - `filePath` is rejected on HTTP;
  - a human-decision status is rejected before validation;
  - zod issue messages are joined with `; `;
  - API errors become tool errors (`error.message`,
    `DingoDocs API request failed with <status>`,
    `DingoDocs API returned an invalid response`, `fetch failed`);
  - results are `JSON.stringify(data, null, 2)`.
- [x] The vitest cases are ported to Go: lists the catalog, initialises
      and enforces scopes, rejects `filePath`, offers only authoring
      transition targets (permission-map invariant), rejects human
      decisions for every key type, passes authoring transitions through,
      and rejects human decisions in the tool handler (stdio path). See
      `protocol_test.go`.

### The 29 tools (src/mcp/tools.ts, src/mcp/client.ts)

- [x] Every tool's name, title, description, scopes, annotations (key
      order) and JSON Schema match TS. Test: `TestCatalogMatchesTypeScriptDump`.
- [x] Every tool's REST call (method, path, query string, JSON body text and
      key order, multipart parts for `capture_evidence`) was exercised
      through the echo fixtures:
  - engagements and findings: `list_engagements`, `get_engagement`,
    `list_findings`, `get_finding`, `create_finding_write_up`,
    `update_finding_write_up`;
  - notes, timeline, assets and scope: `add_testing_note` (defaults
    `testing_journal`/`team`), `list_notes`, `add_timeline_entry`,
    `list_timeline`, `list_assets`, `create_asset`, `list_scope`;
  - imports and evidence: `ingest_scanner_results`,
    `preview_scanner_import`, `capture_evidence` (`filePath` on stdio),
    `attach_evidence_to_finding`;
  - templates and reports: `list_templates`, `get_template`,
    `create_finding_from_template`, `create_report`, `transition_report`,
    `export_report`;
  - tasks, retests, runbooks and time: `list_tasks`, `create_task`,
    `transition_finding`, `request_retest` (empty notes send `{}`),
    `complete_runbook_step`, `log_time`.
- [x] The zod subset is ported: trim, min/max (code points), uuid (zod
      regex, nil uuid allowed), `url` (WHATWG `canParse` approximation),
      date, datetime (`Z` only), regex, enum, boolean, array min/max (an
      oversized array fails before element checks), nullable, `.default()`,
      unknown keys stripped, and shape-ordered output.
- [~] `z.string().url()` approximates WHATWG `URL.canParse`. The fixtures
      and the probes in this session agree, but IDNA and other exotic host
      forms are not modelled.

### stdio MCP: `dingodocs mcp` (src/mcp/server.ts, `pnpm mcp`)

- [x] `DINGODOCS_URL` (preferred) or `DINGODOCS_API_URL`, plus
      `DINGODOCS_API_KEY`. Trailing slashes are trimmed. Missing values give
      the TS error text. Test: `TestFromEnvironmentAcceptsEitherURLVariable`.
- [x] Wire behaviour matches the TS transcript (`TestStdioServerMatchesTypeScript`):
  - SDK message shapes (`result,jsonrpc,id` key order);
  - protocol negotiation (requested version if supported, otherwise
    `2025-11-25`) and `listChanged: true`;
  - all tools listed with draft-07 `$schema`, no `additionalProperties`,
    defaults optional, and `execution.taskSupport: "forbidden"`;
  - `MCP error -32602` tool-error texts with `at <dotpath>`;
  - -32603 zod-issue JSON for malformed params;
  - -32601 `Method not found`;
  - invalid lines and notifications are ignored;
  - `filePath` is allowed and Node `ENOENT` text is reproduced.
- [x] Live run against `bin/dingodocs serve` with a real key: initialize,
      notification, tool error, and forwarded call.
- [x] `filePath` scanner files decode like Node's `readFile(path, "utf8")`
      (WHATWG decoder: one U+FFFD per maximal invalid subsequence, so
      `FF FF` gives two). `strings.ToValidUTF8` had collapsed runs into one
      U+FFFD, which changed the import content and hash. Test:
      `TestDecodeUTF8MatchesNode` (25 inputs recorded from Node 26 by
      `testdata/gen-nodecompat-fixtures.mjs`), and
      `TestStdioClientFileEncodingMatchesNode`.
- [x] `capture_evidence` multipart matches undici's FormData encoding:
      - in `filename`, only `"`, CR and LF are percent-encoded; backslashes
        and other bytes are sent raw (Go's `%q` had backslash-escaped
        them);
      - the File `type` is lower-cased, and a type with characters outside
        U+0020..U+007E becomes `application/octet-stream`;
      - string fields are CRLF-normalised.
      Test: `TestUndiciMultipartMatchesNode`, with byte-identical bodies
      (boundary masked) for 6 recorded filename/type pairs.
- [x] Every tool failure that reached `withErrors` is written to stderr
      (`console.error(error)` in `src/mcp/server.ts`) as
      `<ErrorName>: <message>`. Node also printed a JS stack, which Go
      cannot reproduce. Schema rejections never reached `withErrors`, so
      they are not logged. Test: `TestStdioServerLogsToolFailures`.

### CLI (scripts/dingodocs.mjs), now Go subcommands

- [x] `export-findings`, `import-findings`, `export-templates` and `gate`
      give the same stdout, stderr, exit codes, YAML text, HTTP requests
      (paging, `Accept`, JSON bodies) and error texts (`HTTP <status>
      <path>: <detail>` and its fallbacks, Node fs errors, a boolean-flag
      path error). Test: `TestCLIMatchesNodeScript`, 30 recorded cases.
- [x] The `DATABASE_URL` transport works for `export-findings` and
      `export-templates`. Go and Node exports from the same seeded database
      are **byte-identical** (manual `cmp` this session). `import-findings`
      over the database is refused with the TS text.
- [x] Transport preference matches the Node script: `DINGODOCS_API_URL`
      first, then `DINGODOCS_URL`. The MCP client prefers `DINGODOCS_URL`,
      as in TS.
- [~] Top-level `dingodocs` with no command or `--help` prints the Go usage
      list (owned by `cmd/dingodocs`, a foundation file), not the Node
      usage text. The Node top-level behaviour is kept in `cliMain`, which is
      used in tests. Per-command `--help` prints the Node usage and exits 1,
      as before.
- [ ] `package.json` `"dingodocs": "node scripts/dingodocs.mjs"` and
      `"mcp": "tsx src/mcp/server.ts"` still point at the TS versions.
      `package.json` is not tooling-owned, so the integrator should switch
      them to `go run ./cmd/dingodocs` (or `bin/dingodocs`) and
      `... mcp`, then delete `scripts/dingodocs.mjs`.

### Seeds

- [x] `dingodocs seed` ports `src/db/seeds/index.ts`, the finding library
      (130) and the runbook library (12 templates, 126 steps):
  - same fixed ids, rows and JSON (`template_snapshot`, `report_versions.content`
    with `generatedAt`, and the report template definition);
  - `ON CONFLICT DO NOTHING` re-runs, a `seed.completed` audit row on every
    run, and a refusal in production;
  - the admin password is the Better Auth scrypt format and verifies with
    `session.VerifyPassword`.
  - Evidence: `compare-seed.mjs` shows every table identical between a
    TS-seeded and a Go-seeded database (22 tables), and
    `TestSeedIsIdempotentAgainstDatabase` passes.
  - `.env` loading (`import "dotenv/config"` was the seed's first line):
    `dingodocs seed` reads `./.env` and sets only keys missing from the
    environment, quietly ignoring a missing file. The parser is a port of
    dotenv 18's default parser (`internal/app/tooling/dotenv`), checked
    against 16 inputs recorded from `dotenv.parse`
    (`TestParseMatchesDotenvPackage`, `TestLoadNeverOverridesTheEnvironment`).
    Manual check: with only `.env` holding `DATABASE_URL`, `env -u
    DATABASE_URL bin/dingodocs seed` seeded. Without it, the error was
    "DATABASE_URL is not set". `serve` and `migrate` do not load `.env`;
    neither did `next start` or `dist/migrate.cjs` in the container.
- [x] The database tests (`TestSeedIsIdempotentAgainstDatabase`,
      `TestMCPEndToEndAgainstDatabase`) migrate `TEST_DATABASE_URL` first
      (`internal/app/tooling/testdb`, the same `migrate.Run` with its
      advisory lock). They pass on a fresh, unmigrated `_e2e` database,
      verified on `dingodocs_toolingfix_e2e`.
- [x] `dingodocs seed-testerarmy` ports `tests/testerarmy/support/seed.ts`
      (disposable `_e2e` loopback guard, `TESTERARMY_PASSWORD`). It gives
      identical rows to the TS seed (compare-seed). Tester Army sign-in
      hashes verify.
- [x] `tests/testerarmy/support/seed.ts` was rewritten to raw SQL through
      `postgres` with a local Better Auth-format scrypt. It no longer
      imports `src/` or `better-auth`, and gives identical rows
      (compare-seed on a fresh database). It is kept as a no-Go fallback;
      the runner uses the Go subcommand.

### E2E harness, scripts and container

- [x] `tests/e2e/support/auth.ts` imports its own copies,
      `tests/e2e/support/e2e-origin.ts` and `rate-limit.ts`, instead of
      `src/test/*`. `src/test/e2e-origin.test.ts` is ported to
      `tests/e2e/support/harness.vitest.ts` (11 cases, passing; named
      `*.vitest.ts` so Playwright doesn't load it). `pnpm test` (root
      `vitest.config.ts`, which includes only `src/**`) does not run it,
      and that config is not tooling-owned. It now runs as the first step
      of `scripts/ci-e2e-go.sh`. **TODO(integrator):** add
      `tests/e2e/support/*.vitest.ts` to the root vitest `include` (or call
      the script from CI).
- [x] `.env` for local Playwright runs: `pnpm dev` (Next) loaded
      `.env.development.local`, `.env.local`, `.env.development` and
      `.env` itself. The Go binary does not, so `goWebServer()` now parses
      those files (`node:util` `parseEnv`, @next/env order: first file
      wins, exported variables always win) into the webServer `env`.
      `${VAR}` expansion is not applied. Tests: `dotenvForGoServer` cases
      in `harness.vitest.ts`. Manual check: with `DATABASE_URL` and
      `BETTER_AUTH_SECRET` only in `.env` (unset in the shell), Playwright
      started the Go server, `migrate` applied 18 migrations to the `.env`
      database, and the spec reached the page. It then failed on the
      placeholder landing page, as expected.
- [x] `playwright.config.ts` and `playwright.lightpanda.config.ts` use
      `goWebServer()`: build the web app, `go build`, `bin/dingodocs
      migrate && serve` on `HOSTNAME=127.0.0.1 PORT=$PLAYWRIGHT_PORT`, with
      readiness at `/api/health` (`DINGODOCS_E2E_REUSE_BUILD=1` skips the
      build). `playwright test --list` still lists 46 tests in 6 files.
- [x] `e2e.config.ts` and `scripts/run-testerarmy-tests.mjs`: the Tester
      Army runner builds the SPA and the binary (unless `--reuse-build`),
      runs `bin/dingodocs migrate`, `seed` and `seed-testerarmy`, then
      `e2e run`, which starts `bin/dingodocs serve` with readiness at
      `/api/ready`. Verified this session: `routes.e2e.ts` **passed**
      against the Go server on a fresh `_e2e` database.
- [x] `scripts/render-report-fixture.ts` no longer imports `src/`. It
      signs in and drives `POST /api/v1/reports/{id}/export` and
      `/exports/{format}` over HTTP. **Not run** (depends on the reports
      and auth domains).
- [x] `scripts/capture-readme-screenshot(s).ts` already use only HTTP and
      Playwright, so no change was needed.
- [x] Dockerfile: Node stage for `pnpm --filter web build`, Go stage
      (`CGO_ENABLED=0`, cross-compiled through `TARGETOS/ARCH`), Alpine
      runtime with `/app/dingodocs`, `public/fonts`, uid 1001,
      `ENTRYPOINT ["dingodocs-entrypoint"]`, `CMD ["serve"]` and
      `HEALTHCHECK dingodocs healthcheck` with `--start-period=180s` (as
      in the Node image; 60s risked marking migrate-on-serve or
      licence-retry starts unhealthy). **Built this session** with
      `docker --context colima build .`, and these steps succeeded:
      `pnpm install --frozen-lockfile --filter web...` (root
      `patchedDependencies` are fine), the SPA build and the Go build. The
      image was smoke-tested on a disposable database (see below).
- [x] **AWS Marketplace licensing (blocker fixed).** The Dockerfile takes
      `DINGODOCS_DISTRIBUTION` and the four `AWS_MARKETPLACE_*` build
      arguments again. `internal/app/tooling/cmd/marketplace-ldflags`
      replaces `embed-marketplace-identity.mjs`:
      - it gives the same validation and errors: unsupported distribution;
        "Marketplace image builds require product code, SKU, dimension,
        and fingerprint" when a value is blank or unset;
      - it prints the `-X dingodocs/internal/app/integrationsops/marketplace.{distribution,productCode,productSKU,contractDimension,keyFingerprint}=...`
        flags for `go build`;
      - its `verify` step fails the build unless the binary links
        `marketplace.Enforce` and contains every identity value. `go
        build` silently ignores `-X` for missing symbols, so this is the
        fail-closed check.
      Tests: `TestFromEnvMatchesEmbedScript`, `TestVerifyFailsClosed`,
      `TestDockerBuildFlagsAgainstRealBinary` (builds `cmd/dingodocs` with
      the flags). Verified this session:
      - on this branch, where the marketplace package is not merged yet, a
        Marketplace `docker build` **fails** with "...marketplace is not
        linked into the binary, so the AWS licence check would not run";
        a blank value fails with the embed-script error;
      - against a checkout of `rewrite/integrations-ops`, the flags embed,
        `verify` passes, and `serve` runs "Validating AWS Marketplace
        entitlement" with retries.
      Development and community builds are unchanged (`distribution=development`
      or `community`, so the check is skipped by design).
- [x] `.dockerignore` excludes `internal/webui/static/*` (except
      `.gitkeep`), `bin`, `.e2e` and `.claude`. The build stage also clears
      `internal/webui/static` before copying the fresh SPA build, so stale
      local hashed assets can never be embedded. Verified: the image serves
      `assets/index-DnD7WHxz.js`, the same hash as this build.
- [x] `dingodocs healthcheck [--print] [/path]` (no Node in the image)
      replaces the `node -e fetch(...)` probes. A path without a leading
      slash or any unknown argument is now a usage error (exit 1) and is
      never silently treated as `/api/health`. `--print` writes the
      response body; `verify-tanzu.sh` uses it, so the real `/api/ready`
      JSON (database, storage and jobs) is shown again instead of a
      synthetic echo. Tests: `TestHealthcheck`, `TestHealthcheckArguments`.
- [x] `docker-compose.yml`, the Helm chart, Azure bicep, podman quadlets
      and Tanzu verify: migrate runs `dingodocs migrate`, probes use
      `dingodocs healthcheck /api/ready`, and `.next/cache` mounts and
      `NEXT_*` env are removed. `helm template` renders with every values
      file; the remaining failures are existing required-value guards.
- [x] **Backward compatibility for Node-era templates (major fixed).**
      `docker-entrypoint.sh` is installed again as
      `/usr/local/bin/dingodocs-entrypoint` (the image `ENTRYPOINT`) and
      linked as `/usr/local/bin/node`. It maps `node server.js` to
      `serve`, `node dist/migrate.cjs` to `migrate`, and `node -e
      "...fetch(.../api/ready|health...)"` to `healthcheck <path>`. Any
      other `node` call fails with "this image has no Node.js runtime"
      (exit 127). Verified by `docker run` on the built image, covering
      every form:
      - old CMD/args (`node server.js`, `node dist/migrate.cjs`);
      - the explicit old `--entrypoint dingodocs-entrypoint`;
      - an entrypoint override `--entrypoint node dist/migrate.cjs`;
      - the old `node -e fetch` probe via `docker exec`;
      - new-style `migrate status` and `dingodocs migrate`.
      Against `dingodocs_toolingimg_e2e`: `node dist/migrate.cjs` applied the
      migrations, `node server.js` served, `/api/ready` returned the full
      JSON, and the embedded SPA was served. The marketplace licence check
      runs inside `serve` (integrations-ops), not in the entrypoint.
- [x] Docs that told operators or buyers to run `node dist/migrate.cjs` /
      `node server.js` now say `dingodocs migrate` / `dingodocs serve`,
      noting that the legacy forms are still accepted:
      `marketplace/aws/catalog/add-version-1.0.0.json` UsageInstructions,
      `docs/aws-marketplace.md`, and `docs/admin/{azure-deployment-guide,on-prem-deployment-guide,deployment-prerequisites,admin-sops}.md`.
      The `.drawio` and `.svg` diagrams under `docs/diagrams/` still show
      the Node commands (generated artwork, not regenerated).
- [x] `Dockerfile.dev`: built this session (`docker --context colima build
      -f Dockerfile.dev .`). Its default CMD now runs
      `scripts/build-web.sh` before `go run ./cmd/dingodocs serve`, so it
      no longer serves whatever SPA build sat in the host's
      `internal/webui/static`. Uses `--frozen-lockfile`. Container start
      was not exercised.
- [x] `e2e.config.ts` / `scripts/run-testerarmy-tests.mjs` no longer pass
      `NEXT_PUBLIC_BETTER_AUTH_URL` (the SPA is same-origin).
- [~] **CI (major, `.github` not tooling-owned):** `.github/workflows/ci.yml`
      still migrates with drizzle, seeds with tsx, builds and starts Next,
      and runs Playwright against `next start`. The Go-server replacement
      is the new `scripts/ci-e2e-go.sh`:
      1. harness vitest;
      2. `build-web.sh`, `go build`, `migrate`, `seed`;
      3. `serve` with readiness by `dingodocs healthcheck`;
      4. Playwright, then Lightpanda against the same server (no dev server
         needed: Go marks cookies Secure only for `NODE_ENV=production` or
         an https `BETTER_AUTH_URL`).
      It was **run locally this session** on a fresh `_e2e` database. The
      pipeline worked end to end, but results were chromium 1 passed / 22
      failed and lightpanda 0 / 5. Every failure is a page or endpoint owned
      by another domain and not on this branch: the placeholder sign-in has
      no `Email` field, `/api/auth/sign-in/email`, `/api/v1/*` and
      `/api/openapi` return 404, and the landing heading is missing.
      **TODO(integrator):** in `ci.yml`, replace the `pnpm db:migrate` ...
      `pnpm test:e2e:lightpanda` steps with `go build`, then
      `sh scripts/ci-e2e-go.sh`, and drop `NEXT_PUBLIC_BETTER_AUTH_URL`.
      The `container` job builds the new Dockerfile unchanged (verified
      locally).

### Acceptance suites run against the Go server (this branch)

- Tester Army `routes.e2e.ts` **passes**. With `auth.setup.e2e.ts` and
  `shell.e2e.ts`, sign-in fails because `/api/auth/sign-in/email` returns
  404: auth-core has not landed on this branch.
- Full Playwright chromium suite via `scripts/ci-e2e-go.sh` (this round):
  **1 passed, 22 failed**; lightpanda `smoke.spec.ts` **0/5**. Earlier:
  `landing.spec.ts` and `auth.spec.ts` (11 tests) **fail**. The harness itself works:
  security headers, the `/clients` redirect to `/sign-in?next=%2Fclients`
  and the SPA shell all come from Go. The pages are still foundation
  placeholders ("Not yet ported (platform)") and `/api/auth/*` is missing.
  Full-suite green is the integrator's gate.

### Gaps and integrator notes

- `TODO(integrator)`: in `package.json`, point the `dingodocs`, `mcp`,
  `db:seed`, `db:migrate`, `dev`, `build`, `start`, `test:e2e:army` and
  `docker:*` scripts at the Go binary. Drop `build:runtime`. Remove the
  `@modelcontextprotocol/sdk`, `tsx` and `drizzle-*` deps when `src/`
  goes. AGENTS.md step 5 (`pnpm dingodocs export-findings`) still runs
  `scripts/dingodocs.mjs` until then. The `README.md`,
  `docs/agent-workflows.md` and `docs/integrations.md` mentions of
  `pnpm mcp` and `pnpm dingodocs`, and the Integrations page text "pnpm
  mcp" (`src/app/(app)/integrations/page.tsx`, ported by
  integrations-ops), need the same treatment. None of these are
  tooling-owned. `.env.example` still lists `NEXT_PUBLIC_BETTER_AUTH_URL`
  (not tooling-owned).
- Leftover TS scripts that import `src/` and break once `src/` is deleted:
  - `scripts/run-migrations.ts` (foundation-owned) is replaced by
    `dingodocs migrate`;
  - `scripts/enforce-marketplace-license.ts` and
    `scripts/embed-marketplace-identity.mjs` (integrations-ops-owned) are
    replaced by `serve`'s `marketplace.Enforce` and by tooling's
    `cmd/marketplace-ldflags`;
  - `scripts/esbuild-import-meta-url.js` (integrations-ops) is used only
    by `build:runtime`.
  The new image uses none of them. **TODO(integrator):** delete all four,
  plus `scripts/dingodocs.mjs` (tooling; kept because `package.json`
  still points at it and `gen-cli-fixtures.mjs` records from it), when
  `package.json` is switched.
- Note on `TODO(integrator)` for the Marketplace pipeline: the old
  migrator (`dist/migrate.cjs`) also checked out a licence before
  migrating. `dingodocs migrate` (foundation `cmd/dingodocs`) does not.
  `docs/aws-marketplace.md` still describes the migrator check. The fix
  is in foundation's `runMigrate` (call `marketplace.Enforce`), not
  tooling. Entrypoint mapping keeps `node dist/migrate.cjs` working, but
  without that check.
- `tests/testerarmy/routes.e2e.ts` discovers pages under `src/app`. Once
  `src/` is deleted it will fail on `readdir`. It must read the SPA route
  tables instead. It is an acceptance file, so the change is left to the
  integrator.
- `tests/testerarmy/VERIFICATION.md` records historic Next.js runs and was
  left unchanged.
- No `/api/app/tooling/*` endpoints and no pages: the domain has no server
  actions or UI. `web/src/routes/tooling.tsx` stays empty.
