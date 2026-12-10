// Echo /api/v1 server shared by the fixture generator (gen-fixtures.ts).
// echo_test.go implements the identical canonical response in Go.
//
// Every request answers 200 {"data": {method, path, auth, source,
// contentType, body}} where body is the raw JSON text or, for multipart, the
// parts as [{name, filename, type, value}]. Paths under /api/v1/fail/<code>
// (reached via engagement ids that encode a status) are not used; failures
// are triggered by ids listed in failures below.
import { createServer } from "node:http";

const failures = {
  // engagementId -> [status, body text]
  "00000000-0000-4000-8000-0000000000e1": [
    404,
    '{"error":{"code":"not_found","message":"The requested engagement was not found"},"requestId":"r"}',
  ],
  "00000000-0000-4000-8000-0000000000e2": [500, "<html>oops</html>"],
  "00000000-0000-4000-8000-0000000000e3": [200, '{"items":[]}'],
  "00000000-0000-4000-8000-0000000000e4": [200, "not json"],
  "00000000-0000-4000-8000-0000000000e5": [
    403,
    '{"error":{"code":"insufficient_scope","message":""}}',
  ],
};

function parseMultipart(buffer, contentType) {
  const boundary = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType);
  const marker = `--${boundary[1] ?? boundary[2]}`;
  const text = buffer.toString("latin1");
  const parts = [];
  for (const chunk of text.split(marker).slice(1)) {
    if (chunk.startsWith("--")) break;
    const body = chunk.replace(/^\r\n/, "").replace(/\r\n$/, "");
    const split = body.indexOf("\r\n\r\n");
    const head = body.slice(0, split);
    const value = Buffer.from(body.slice(split + 4), "latin1").toString("utf8");
    const disposition = /content-disposition:([^\r\n]*)/i.exec(head)?.[1] ?? "";
    const name = /\bname="([^"]*)"/.exec(disposition)?.[1] ?? null;
    const filename = /filename="([^"]*)"/.exec(disposition)?.[1] ?? null;
    const type = /content-type:\s*([^\r\n]*)/i.exec(head)?.[1]?.trim() ?? null;
    parts.push({ name, filename, type, value });
  }
  return parts;
}

export function startEcho() {
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      const contentType = req.headers["content-type"] ?? null;
      for (const [id, [status, text]] of Object.entries(failures)) {
        if (req.url.includes(id)) {
          res.writeHead(status, { "content-type": "application/json" });
          res.end(text);
          return;
        }
      }
      const body = contentType?.startsWith("multipart/form-data")
        ? parseMultipart(raw, contentType)
        : raw.length
          ? raw.toString("utf8")
          : null;
      const data = {
        method: req.method,
        path: req.url,
        auth: req.headers.authorization ?? null,
        source: req.headers["x-dingodocs-source"] ?? null,
        contentType: contentType?.split(";")[0] ?? null,
        body,
      };
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}
