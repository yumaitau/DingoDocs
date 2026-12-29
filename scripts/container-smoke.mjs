// Smoke checks against a running DingoDocs container (or any loopback
// server): PDF/DOCX export, evidence upload/download, HTTP MCP tools/list
// with an API key, SCIM create/list/get/patch/delete, and a magic-link
// email delivered to Mailpit. Used by docs/rewrite/container-verification.md.
//
//   SMOKE_BASE_URL=http://127.0.0.1:3000 MAILPIT_URL=http://127.0.0.1:58026 \
//   SMOKE_SCIM_DOMAIN_SQL='docker --context colima exec -i <pg> psql -U postgres -d <db>' \
//     node scripts/container-smoke.mjs
//
// SCIM user creation needs a DNS-verified domain; there is no DNS here, so
// SMOKE_SCIM_DOMAIN_SQL (a command reading SQL on stdin, pointed at the same
// disposable _e2e database) marks scim-smoke.invalid verified directly.
// Prints one JSON line per check and exits 1 when any check failed.
import { execSync } from "node:child_process";
import { randomBytes } from "node:crypto";

const base = (process.env.SMOKE_BASE_URL ?? "http://127.0.0.1:3000").replace(
  /\/$/,
  "",
);
const origin = new URL(base).origin;
// Loopback http (a local container) or https (a deployed test instance such
// as the homelab E2E deployment). The checks create records (an API key, a
// SCIM token, a report, evidence), so never point this at real tenant data.
const target = new URL(base);
if (
  target.protocol !== "https:" &&
  !["127.0.0.1", "localhost"].includes(target.hostname)
)
  throw new Error("SMOKE_BASE_URL must be https or a loopback URL");
const admin = {
  email: process.env.E2E_ADMIN_EMAIL ?? "admin@dingodocs.local",
  password: process.env.E2E_ADMIN_PASSWORD ?? "DingoDocs-Demo-2026!",
};

const results = [];
function record(name, ok, detail = {}) {
  results.push({ name, ok });
  console.log(JSON.stringify({ check: name, ok, ...detail }));
}

let cookie = "";
async function call(
  path,
  {
    method = "GET",
    json,
    body,
    headers = {},
    bearer,
    app = false,
    raw = false,
  } = {},
) {
  const h = { ...headers };
  if (cookie && !bearer) h.cookie = cookie;
  if (bearer) h.authorization = `Bearer ${bearer}`;
  if (app || method !== "GET") h.origin = origin;
  if (app) h["x-dingodocs-action"] = "1";
  if (json !== undefined) {
    h["content-type"] = h["content-type"] ?? "application/json";
    body = JSON.stringify(json);
  }
  const res = await fetch(base + path, {
    method,
    headers: h,
    body,
    redirect: "manual",
  });
  const set = res.headers.getSetCookie?.() ?? [];
  for (const c of set) {
    const pair = c.split(";")[0];
    const name = pair.split("=")[0];
    cookie = [
      ...cookie.split("; ").filter((p) => p && !p.startsWith(name + "=")),
      pair,
    ].join("; ");
  }
  if (raw) return res;
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, headers: res.headers, data };
}

async function step(name, fn) {
  try {
    const detail = await fn();
    record(name, true, detail ?? {});
    return detail;
  } catch (error) {
    record(name, false, { error: String(error?.message ?? error) });
    return undefined;
  }
}
function must(cond, message) {
  if (!cond) throw new Error(message);
}

// --- sign in ---------------------------------------------------------------
await step("health+ready", async () => {
  const health = await call("/api/health");
  const ready = await call("/api/ready");
  must(
    health.status === 200 && ready.status === 200,
    `health ${health.status} ready ${ready.status}`,
  );
  return { health: health.data, ready: ready.data };
});
await step("sign-in", async () => {
  const r = await call("/api/auth/sign-in/email", {
    method: "POST",
    json: admin,
  });
  must(r.status === 200, `status ${r.status} ${JSON.stringify(r.data)}`);
  // __Secure- prefixed on https deployments.
  must(/better-auth\.session_token=/.test(cookie), "no session cookie");
  return {
    status: r.status,
    cookie: cookie.split("; ").map((c) => c.split("=")[0]),
  };
});

// --- API key -----------------------------------------------------------------
// The secret is kept in `key` and never printed.
let key;
await step("create-api-key", async () => {
  const r = await call("/api/app/integrationsops/create-api-key", {
    method: "POST",
    app: true,
    json: {
      kind: "personal",
      name: `container smoke ${randomBytes(3).toString("hex")}`,
      // Every scope, so tools/list (filtered by the key's scopes) lists all 31.
      scopes: [
        "engagements:read",
        "engagements:write",
        "clients:read",
        "findings:read",
        "findings:write",
        "reports:read",
        "tasks:read",
        "tasks:write",
        "evidence:write",
        "notes:write",
        "imports:write",
        "webhooks:manage",
        "notifications:manage",
      ],
    },
  });
  key = r.data?.secret ?? r.data?.data?.secret;
  must(
    r.status === 200 && typeof key === "string",
    `status ${r.status} keys ${Object.keys(r.data ?? {})}`,
  );
  return { status: r.status };
});

// --- MCP ---------------------------------------------------------------------
const EXPECTED_MCP_TOOL_COUNT = 31;
await step("mcp-tools-list", async () => {
  const r = await call("/api/mcp", {
    method: "POST",
    bearer: key,
    json: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
    headers: { accept: "application/json, text/event-stream" },
  });
  must(
    r.status === 200,
    `status ${r.status} ${JSON.stringify(r.data).slice(0, 200)}`,
  );
  const tools = r.data?.result?.tools ?? [];
  const names = tools.map((t) => t?.name).filter((n) => typeof n === "string");
  must(
    tools.length === EXPECTED_MCP_TOOL_COUNT,
    `expected ${EXPECTED_MCP_TOOL_COUNT} tools, got ${tools.length}`,
  );
  must(
    new Set(names).size === EXPECTED_MCP_TOOL_COUNT,
    `expected ${EXPECTED_MCP_TOOL_COUNT} unique tool names, got ${new Set(names).size}`,
  );
  for (const required of ["update_engagement", "update_task"]) {
    must(names.includes(required), `missing expected MCP tool ${required}`);
  }
  return { status: r.status, tools: tools.length };
});
await step("mcp-unauthenticated-401", async () => {
  const r = await call("/api/mcp", {
    method: "POST",
    json: { jsonrpc: "2.0", id: 1, method: "tools/list" },
  });
  must(r.status === 401, `status ${r.status}`);
  return { status: r.status };
});

// --- engagement ----------------------------------------------------------------
const engagementId = await step("list-engagements", async () => {
  const r = await call("/api/v1/engagements", { bearer: key });
  must(
    r.status === 200 && Array.isArray(r.data?.data) && r.data.data.length > 0,
    `status ${r.status}`,
  );
  return { status: r.status, count: r.data.data.length, id: r.data.data[0].id };
}).then((d) => d?.id);

// --- evidence upload/download --------------------------------------------------
const payload = `container smoke evidence ${randomBytes(8).toString("hex")}\n`;
const evidenceId = await step("evidence-upload", async () => {
  const fd = new FormData();
  fd.append("classification", "internal");
  fd.append(
    "files",
    new Blob([payload], { type: "text/plain" }),
    "container-smoke.txt",
  );
  const res = await fetch(
    `${base}/api/v1/engagements/${engagementId}/evidence`,
    {
      method: "POST",
      headers: { authorization: `Bearer ${key}` },
      body: fd,
    },
  );
  const data = await res.json();
  must(
    res.status === 201,
    `status ${res.status} ${JSON.stringify(data).slice(0, 300)}`,
  );
  const id = data?.results?.[0]?.id;
  must(
    data.results[0].ok && id,
    `no evidence id in ${JSON.stringify(data).slice(0, 300)}`,
  );
  return { status: res.status, id, sha256: data.results[0].sha256 };
}).then((d) => d?.id);
await step("evidence-download", async () => {
  const res = await call(`/api/v1/evidence/${evidenceId}/download`, {
    method: "POST",
    app: true,
    raw: true,
  });
  const text = await res.text();
  must(res.status === 200, `status ${res.status} ${text.slice(0, 200)}`);
  must(text === payload, "downloaded bytes differ from upload");
  return {
    status: res.status,
    bytes: text.length,
    contentType: res.headers.get("content-type"),
    disposition: res.headers.get("content-disposition"),
  };
});

// --- report PDF / DOCX ------------------------------------------------------------
const templateId = await step("report-template", async () => {
  const r = await call("/api/v1/templates", { bearer: key });
  const reportTemplates = await call("/api/app/reports/templates");
  const list =
    reportTemplates.data?.data?.templates ??
    reportTemplates.data?.templates ??
    reportTemplates.data?.data ??
    [];
  must(
    reportTemplates.status === 200 && Array.isArray(list) && list.length > 0,
    `status ${reportTemplates.status} ${JSON.stringify(reportTemplates.data).slice(0, 300)}`,
  );
  return {
    status: reportTemplates.status,
    findingTemplates: r.data?.data?.length,
    id: list[0].id,
  };
}).then((d) => d?.id);
const reportId = await step("report-create", async () => {
  const r = await call("/api/v1/reports", {
    method: "POST",
    bearer: key,
    json: {
      engagementId,
      templateId,
      title: `Container smoke report ${randomBytes(3).toString("hex")}`,
    },
  });
  must(
    r.status === 201 || r.status === 200,
    `status ${r.status} ${JSON.stringify(r.data).slice(0, 300)}`,
  );
  const id = r.data?.data?.report?.id;
  must(id, `no report id in ${JSON.stringify(r.data).slice(0, 300)}`);
  return { status: r.status, id };
}).then((d) => d?.id);
for (const [format, magic] of [
  ["pdf", "%PDF"],
  ["docx", "PK\u0003\u0004"],
]) {
  await step(`report-export-${format}`, async () => {
    const queue = await call(`/api/v1/reports/${reportId}/export`, {
      method: "POST",
      bearer: key,
      json: { format },
    });
    must(
      [200, 201, 202].includes(queue.status),
      `queue status ${queue.status} ${JSON.stringify(queue.data).slice(0, 300)}`,
    );
    const deadline = Date.now() + 120_000;
    let res;
    let body;
    while (Date.now() < deadline) {
      res = await call(`/api/v1/reports/${reportId}/exports/${format}`, {
        method: "POST",
        app: true,
        raw: true,
      });
      body = Buffer.from(await res.arrayBuffer());
      if (res.status === 200) break;
      await new Promise((r) => setTimeout(r, 2000));
    }
    must(
      res.status === 200,
      `download status ${res.status} ${body.toString().slice(0, 200)}`,
    );
    must(
      body.subarray(0, magic.length).toString("latin1") === magic,
      `bad magic ${JSON.stringify(body.subarray(0, 8).toString("latin1"))}`,
    );
    return {
      queueStatus: queue.status,
      queued: queue.data?.data?.queued,
      status: res.status,
      bytes: body.length,
      contentType: res.headers.get("content-type"),
      disposition: res.headers.get("content-disposition"),
    };
  });
}

// --- SCIM ------------------------------------------------------------------------
let scimToken;
await step("scim-token", async () => {
  const r = await call("/api/app/platform/create-scim-token", {
    method: "POST",
    app: true,
    json: {},
  });
  scimToken = r.data?.data?.secret;
  must(
    r.status === 200 && scimToken,
    `status ${r.status} ${JSON.stringify(r.data).slice(0, 200)}`,
  );
  return { status: r.status };
});
await step("scim-unauthenticated-401", async () => {
  const r = await call("/api/scim/v2/Users");
  must(
    r.status === 401 &&
      r.headers.get("content-type")?.startsWith("application/scim+json"),
    `status ${r.status}`,
  );
  return { status: r.status, body: r.data };
});
const domain = "scim-smoke.invalid";
await step("scim-domain-unverified-403", async () => {
  await call("/api/app/platform/add-scim-domain", {
    method: "POST",
    app: true,
    json: { domain },
  });
  const r = await call("/api/scim/v2/Users", {
    method: "POST",
    bearer: scimToken,
    headers: { "content-type": "application/scim+json" },
    json: { userName: `u1@${domain}` },
  });
  must(r.status === 403, `status ${r.status} ${JSON.stringify(r.data)}`);
  return { status: r.status, detail: r.data?.detail };
});
let scimUserId;
if (process.env.SMOKE_SCIM_DOMAIN_SQL) {
  execSync(process.env.SMOKE_SCIM_DOMAIN_SQL, {
    input: `update organisations set security_policy = jsonb_set(security_policy, '{scimDomains}', (select jsonb_agg(case when d->>'domain' = '${domain}' then d || jsonb_build_object('verifiedAt', now()) else d end) from jsonb_array_elements(security_policy->'scimDomains') d)) where security_policy->'scimDomains' @> '[{"domain":"${domain}"}]';\n`,
    stdio: ["pipe", "ignore", "inherit"],
  });
  const userName = `scim-${randomBytes(3).toString("hex")}@${domain}`;
  await step("scim-create-user", async () => {
    const r = await call("/api/scim/v2/Users", {
      method: "POST",
      bearer: scimToken,
      headers: { "content-type": "application/scim+json" },
      json: {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName,
        name: { formatted: "Scim Smoke" },
        active: true,
      },
    });
    must(r.status === 201, `status ${r.status} ${JSON.stringify(r.data)}`);
    scimUserId = r.data.id;
    return {
      status: r.status,
      userName: r.data.userName,
      active: r.data.active,
    };
  });
  await step("scim-list-filter", async () => {
    const r = await call(
      `/api/scim/v2/Users?filter=${encodeURIComponent(`userName eq "${userName}"`)}`,
      { bearer: scimToken },
    );
    must(
      r.status === 200 && r.data.totalResults === 1,
      `status ${r.status} ${JSON.stringify(r.data).slice(0, 300)}`,
    );
    return { status: r.status, totalResults: r.data.totalResults };
  });
  await step("scim-patch-deactivate", async () => {
    const r = await call(`/api/scim/v2/Users/${scimUserId}`, {
      method: "PATCH",
      bearer: scimToken,
      headers: { "content-type": "application/scim+json" },
      json: {
        schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        Operations: [{ op: "replace", path: "active", value: false }],
      },
    });
    must(
      r.status === 200 && r.data.active === false,
      `status ${r.status} ${JSON.stringify(r.data)}`,
    );
    return { status: r.status, active: r.data.active };
  });
  await step("scim-delete", async () => {
    const r = await call(`/api/scim/v2/Users/${scimUserId}`, {
      method: "DELETE",
      bearer: scimToken,
    });
    must(r.status === 204, `status ${r.status} ${JSON.stringify(r.data)}`);
    const get = await call(`/api/scim/v2/Users/${scimUserId}`, {
      bearer: scimToken,
    });
    return {
      status: r.status,
      getAfterDelete: get.status,
      activeAfterDelete: get.data?.active,
    };
  });
}

// --- email via Mailpit -------------------------------------------------------------
if (process.env.MAILPIT_URL) {
  await step("magic-link-email-mailpit", async () => {
    const mp = process.env.MAILPIT_URL.replace(/\/$/, "");
    await fetch(`${mp}/api/v1/messages`, { method: "DELETE" });
    const r = await call("/api/auth/sign-in/magic-link", {
      method: "POST",
      json: { email: admin.email, callbackURL: "/dashboard" },
    });
    must(r.status === 200, `status ${r.status} ${JSON.stringify(r.data)}`);
    const deadline = Date.now() + 20_000;
    let messages = [];
    while (Date.now() < deadline) {
      messages =
        (await (await fetch(`${mp}/api/v1/messages`)).json()).messages ?? [];
      if (messages.length) break;
      await new Promise((res) => setTimeout(res, 500));
    }
    must(messages.length > 0, "no message reached Mailpit");
    return {
      status: r.status,
      subject: messages[0].Subject,
      to: messages[0].To?.[0]?.Address,
    };
  });
}

const failed = results.filter((r) => !r.ok).length;
console.log(
  JSON.stringify({
    summary: true,
    passed: results.length - failed,
    failed,
    total: results.length,
  }),
);
process.exit(failed ? 1 : 0);
