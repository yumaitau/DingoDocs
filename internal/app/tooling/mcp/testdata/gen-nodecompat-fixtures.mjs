// Records Node behaviour that the stdio MCP client must reproduce
// (nodecompat_test.go). Run from the repo root with Node 26:
//   node internal/app/tooling/mcp/testdata/gen-nodecompat-fixtures.mjs
//
// - utf8: Buffer#toString("utf8") (what readFile(path, "utf8") returns in
//   src/mcp/client.ts ingestScannerResults) for invalid UTF-8 inputs.
// - multipart: the part headers and field bodies undici writes for
//   captureEvidence's FormData (new File([bytes], filename, {type})).
import { writeFileSync } from "node:fs";

const utf8 = [
  "41",
  "ff",
  "ffff",
  "e282",
  "e28241",
  "f09f98",
  "f09f9841",
  "c0af",
  "eda080",
  "f4908080",
  "80bf",
  "e2828241",
  "efbbbf41",
  "f8888080",
  "c3",
  "41c3",
  "edbfbf",
  "f0908080",
  "e0a0",
  "e080",
  "f08f",
  "c2c2",
  "ffe282ac",
  "6f6bfffe0a",
  "e2ff82",
].map((hex) => ({ hex, text: Buffer.from(hex, "hex").toString("utf8") }));

const files = [
  ["out.log", "text/plain"],
  ['a"b\\c\r\ndé.log', "Text/PLAIN; Charset=UTF-8"],
  ["tab\there", "text/pléin"],
  ["x", "a\tb"],
  ["y", "image/PNG"],
  ["z", "x\u007fy"],
];
const multipart = [];
for (const [filename, type] of files) {
  const form = new FormData();
  form.append("files", new File([Buffer.from("body")], filename, { type }));
  form.set("classification", "restricted");
  form.set("restrictionReason", 'line1\nline2\rline3\r\nline4 "q"');
  const response = new Response(form);
  const contentType = response.headers.get("content-type");
  const boundary = /boundary=(.+)$/.exec(contentType)[1];
  const text = await response.text();
  multipart.push({
    filename,
    type,
    body: text.replaceAll(boundary, "BOUNDARY"),
  });
}

writeFileSync(
  new URL("./nodecompat-cases.json", import.meta.url),
  `${JSON.stringify({ node: process.version, utf8, multipart }, null, 2)}\n`,
);
