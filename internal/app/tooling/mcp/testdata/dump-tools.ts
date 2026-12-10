// Regenerates tools.json, the TS MCP tool catalog the Go port is checked
// against (internal/app/tooling/mcp/tools_test.go). Run from the repo root
// while src/ still exists:
//
//   node_modules/.bin/tsx internal/app/tooling/mcp/testdata/dump-tools.ts \
//     > internal/app/tooling/mcp/testdata/tools.json
import { mcpToolJsonSchema, mcpTools } from "../../../../../src/mcp/tools";

const out = mcpTools.map((tool) => ({
  name: tool.name,
  title: tool.title,
  description: tool.description,
  inputSchema: mcpToolJsonSchema(tool.inputSchema),
  annotations: tool.annotations,
  requiredScopes: tool.requiredScopes,
}));
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
