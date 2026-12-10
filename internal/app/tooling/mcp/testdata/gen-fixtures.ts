// Records the TypeScript MCP behaviour the Go port must reproduce byte for
// byte. Run from the repo root while src/ still exists:
//
//   node_modules/.bin/tsx internal/app/tooling/mcp/testdata/gen-fixtures.ts
//
// It writes testdata/http-cases.json (handleMcpJsonRpc with the real
// DingoDocsApiClient against echo-server.mjs) and testdata/stdio-cases.json
// (src/mcp/server.ts over stdio against the same echo server).
// `@SAMPLE@` in a request is replaced with the absolute path of
// sample-scan.txt by both runners.
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DingoDocsApiClient } from "../../../../../src/mcp/client";
import { handleMcpJsonRpc } from "../../../../../src/mcp/protocol";
import { startEcho } from "./echo-server.mjs";
import { cases, stdioLines } from "./cases.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const sample = resolve(here, "sample-scan.txt");
const key = "dd_pat_fixturefixturefixturefixture";

function substitute(text: string) {
  return text.replaceAll("@SAMPLE@", sample.replaceAll("\\", "\\\\"));
}
function unsubstitute(text: string) {
  return text.replaceAll(sample, "@SAMPLE@");
}

async function main() {
  const { server, url } = await startEcho();
  try {
    const api = new DingoDocsApiClient(url, key);
    const http: unknown[] = [];
    for (const c of cases) {
      let output: string;
      try {
        const response = await handleMcpJsonRpc(
          JSON.parse(substitute(c.request)),
          api,
          { scopes: c.scopes },
          { allowFilePath: c.allowFilePath ?? false },
        );
        output = JSON.stringify(response);
      } catch (error) {
        output = `THROW ${(error as Error).message}`;
      }
      http.push({ ...c, response: unsubstitute(output) });
    }
    writeFileSync(join(here, "http-cases.json"), `${JSON.stringify(http, null, 2)}\n`);

    const child = spawn("node_modules/.bin/tsx", ["src/mcp/server.ts"], {
      env: { ...process.env, DINGODOCS_URL: `${url}/`, DINGODOCS_API_KEY: key },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    let last = Date.now();
    child.stdout.on("data", (d) => {
      out += d;
      last = Date.now();
    });
    child.stderr.on("data", () => undefined);
    // Wait for the server to start before writing (tsx compile).
    await new Promise((r) => setTimeout(r, 3000));
    for (const line of stdioLines) child.stdin.write(`${substitute(line)}\n`);
    last = Date.now();
    while (Date.now() - last < 3000) await new Promise((r) => setTimeout(r, 200));
    child.kill();
    const responses = out
      .split("\n")
      .filter(Boolean)
      .map(unsubstitute)
      .sort();
    writeFileSync(
      join(here, "stdio-cases.json"),
      `${JSON.stringify({ input: stdioLines, responses }, null, 2)}\n`,
    );
  } finally {
    server.close();
  }
}

void main();
