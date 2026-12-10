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

_Domain agent: record decisions, deviations and verification here._
