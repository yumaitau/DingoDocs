// Records scripts/dingodocs.mjs behaviour for cli_test.go. Run from the
// repo root while the script still exists:
//
//   node internal/app/tooling/testdata/cli/gen-cli-fixtures.mjs
//
// Each case runs the Node CLI in a fresh temp directory containing the
// case's input files, against a fake /api/v1 server that serves fixed pages
// and records request bodies. The output (exit code, stdout, stderr, files
// written, recorded requests) is saved to cli-cases.json.
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { cliCases, startFakeApi } from "./cli-cases.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const script = resolve("scripts/dingodocs.mjs");

const { server, url, requests } = await startFakeApi();
const out = [];
try {
  for (const c of cliCases) {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "dd-cli-")));
    for (const [name, content] of Object.entries(c.files ?? {}))
      writeFileSync(join(dir, name), content);
    requests.length = 0;
    const env = { PATH: process.env.PATH };
    for (const [k, v] of Object.entries(c.env ?? {}))
      env[k] = v.replace("@API@", url);
    const result = await new Promise((resolvePromise) => {
      // spawnSync would block the in-process fake API; use async spawn.
      import("node:child_process").then(({ spawn }) => {
        const child = spawn(process.execPath, [script, ...c.args], {
          cwd: dir,
          env,
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d));
        child.stderr.on("data", (d) => (stderr += d));
        child.on("exit", (code) => resolvePromise({ code, stdout, stderr }));
      });
    });
    const written = {};
    for (const name of readdirSync(dir))
      if (!(name in (c.files ?? {})))
        written[name] = readFileSync(join(dir, name), "utf8");
    rmSync(dir, { recursive: true, force: true });
    out.push({
      ...c,
      exitCode: result.code,
      stdout: result.stdout,
      stderr: result.stderr.replaceAll(url, "@API@").replaceAll(dir, "@DIR@"),
      written,
      requests: requests.map((r) => ({ ...r })),
    });
  }
} finally {
  server.close();
}
void spawnSync;
writeFileSync(
  join(here, "cli-cases.json"),
  `${JSON.stringify(out, null, 2)}\n`,
);
