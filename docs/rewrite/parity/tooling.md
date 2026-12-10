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
      loopback at `http://127.0.0.1:$PORT`; an explicit loopback port in the
      request URL is kept, and `Host` / `X-Forwarded-Host` are never
      trusted. Tests: `TestInternalLoopbackOrigin`,
      `TestLoopbackAPIIgnoresHostHeader`, e2e test (real forwarding to the
      listener).
- [x] `X-DingoDocs-Source: mcp` and `Authorization: Bearer <same key>` are
      sent on forwarded requests (checked through the echo fixtures).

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
      `tests/e2e/support/harness.vitest.ts` (8 cases, passing; named
      `*.vitest.ts` so Playwright doesn't load it; run
      `pnpm exec vitest run --config tests/e2e/support/vitest.config.ts`).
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
      `ENTRYPOINT ["dingodocs"]`, `CMD ["serve"]` and `HEALTHCHECK
      dingodocs healthcheck`. **The image build was not run in this session.**
- [x] New subcommand `dingodocs healthcheck [path]` (no Node in the image).
      It replaces the `node -e fetch(...)` probes. Test:
      `TestHealthcheck`; live run against the served binary.
- [x] `docker-compose.yml`, the Helm chart, Azure bicep, podman quadlets
      and Tanzu verify: migrate runs `dingodocs migrate`, probes use
      `dingodocs healthcheck /api/ready`, and `.next/cache` mounts and
      `NEXT_*` env are removed. `helm template` renders with every values
      file; the remaining failures are existing required-value guards.
- [x] `docker-entrypoint.sh` is now a pass-through to `/app/dingodocs` for
      old entrypoint overrides. The marketplace licence check moved into
      `serve` (integrations-ops).
- [~] `Dockerfile.dev` (Go plus Node dev image) was not built.

### Acceptance suites run against the Go server (this branch)

- Tester Army `routes.e2e.ts` **passes**. With `auth.setup.e2e.ts` and
  `shell.e2e.ts`, sign-in fails because `/api/auth/sign-in/email` returns
  404: auth-core has not landed on this branch.
- Playwright `landing.spec.ts` and `auth.spec.ts` (11 tests) **fail**, and
  lightpanda `smoke.spec.ts` (5) **fails**. The harness itself works:
  security headers, the `/clients` redirect to `/sign-in?next=%2Fclients`
  and the SPA shell all come from Go. The pages are still foundation
  placeholders ("Not yet ported (platform)") and `/api/auth/*` is missing.
  Full-suite green is the integrator's gate.

### Gaps and integrator notes

- `TODO(integrator)`: in `package.json`, point the `dingodocs`, `mcp`,
  `db:seed`, `test:e2e:army` and `docker:*` scripts at the Go binary, and
  remove the `@modelcontextprotocol/sdk`, `tsx` and `drizzle-*` deps when
  `src/` goes. The `README.md`, `docs/agent-workflows.md` and
  `docs/integrations.md` mentions of `pnpm mcp` and `pnpm dingodocs` need
  the same treatment (not tooling-owned).
- `tests/testerarmy/routes.e2e.ts` discovers pages under `src/app`. Once
  `src/` is deleted it will fail on `readdir`. It must read the SPA route
  tables instead. It is an acceptance file, so the change is left to the
  integrator.
- `tests/testerarmy/VERIFICATION.md` records historic Next.js runs and was
  left unchanged.
- No `/api/app/tooling/*` endpoints and no pages: the domain has no server
  actions or UI. `web/src/routes/tooling.tsx` stays empty.
