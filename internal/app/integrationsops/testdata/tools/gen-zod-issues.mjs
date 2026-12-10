// Generates zod 4 reference issues for the Go validation tests.
// Usage (repo root): node internal/app/integrationsops/testdata/tools/gen-zod-issues.mjs "$PWD" > internal/app/integrationsops/testdata/zod-issues.json
import { createRequire } from "node:module";
const root = process.argv[2];
const require = createRequire(root + "/package.json");
const { z } = require("zod");

const providers = ["in_app", "smtp", "teams", "slack", "discord", "webhook"];
const webhook = z.object({
  name: z.string().trim().min(2).max(100),
  url: z.string().url(),
  events: z.array(z.string().trim().min(1).max(80)).min(1).max(50),
});
const channel = z
  .object({
    name: z.string().trim().min(2).max(100),
    provider: z.enum(providers),
    userId: z.string().uuid().optional(),
    to: z.string().email().optional(),
    url: z.string().url().optional(),
  })
  .superRefine((input, context) => {
    if (input.provider === "in_app" && !input.userId)
      context.addIssue({ code: "custom", path: ["userId"], message: "in_app channels require userId" });
    if (input.provider === "smtp" && !input.to)
      context.addIssue({ code: "custom", path: ["to"], message: "smtp channels require to" });
    if (input.provider !== "in_app" && input.provider !== "smtp" && !input.url)
      context.addIssue({ code: "custom", path: ["url"], message: "this provider requires url" });
  });

const webhookCases = [
  { name: "a", url: "x", events: [] },
  { name: "ok name", url: "https://example.com/hook", events: ["", "x".repeat(81)] },
  {},
  { name: 5, url: null, events: "x" },
  { name: "ok name", url: " https://a.b", events: ["finding.published"] },
  { name: "ok name", url: "http:/example.com", events: ["finding.published"] },
  { name: "ok name", url: "https://example.com", events: Array.from({ length: 51 }, () => "e") },
  "string body",
  [],
];
const channelCases = [
  { name: "a", provider: "teams" },
  { name: "ok name", provider: "teams" },
  { name: "ok name", provider: "smtp", to: "a..b@x.com" },
  { name: "ok name", provider: "smtp", to: ".a@x.com" },
  { name: "ok name", provider: "smtp", to: "a.b@x.com" },
  { name: "ok name", provider: "in_app", userId: "not-a-uuid" },
  { name: "ok name", provider: "nope" },
  { name: "a", provider: "nope", url: "bad" },
  { name: "ok name", provider: "slack", url: null },
  {},
];
const emails = ["a..b@x.com", ".a@x.com", "a.@x.com", "a.b@x.com", "o'neil@x.co", "a+b@sub.example.org", "a@x", "a@-x.com", "user.name+tag@example.com", "a@x.c"];
const urls = [" https://a.b", "http:/example.com", "https://example.com", "http:example.com", "mailto:a@b.c", "https://", "not a url", "https://exa mple.com", "ftp://x", "https://a.b/ path", "\thttps://a.b\n", "javascript:alert(1)", "https://[::1]/", "https://a:b@c.d", "//example.com", "https://example.com:99999", "https:\\\\a.b\\x", "HTTPS://A.B", "https://a b.com", "https://a%20b.com", "https://exa_mple.com", "https://a.b:0", "https://a.b:65535", "https://a.b:65536", "https://a.b:", "https://a.b:x", "https://[::1", "https://[zz]/", "https://a<b.com", "https://a.b#frag", "ftp:x", "ws:/x", "file:", "file:///x", "mailto:", "a:", "1a:b", "a+b-c.d:x", "a_b:x", "https://@a.b", "https://a@", "https://a..b", "https://.a.b", "https://1.2.3", "https://999.1.1.1", "https://0x7f.1", "https://\u00fc.com", "x://a b", "https://a|b.com", "https://a^b.com", "https://a%41.com", "https://%zz.com", "https://1.2.3.4.5", "https://0x100000000", "https://4294967295", "https://4294967296", "https://a.b.0x", "https://a.09", "https://a.0x1g", "http://[::ffff:1.2.3.4]/", "http://[1::1%25eth0]/", "foo://[::1]:80/x", "foo://a:b@/", "foo://@x", "foo://h:99999", "foo://h:", "foo:///x", "C:\\x", "file://C:/x", "file://a b/", "https://xn--zz.com", "https://a\u200db.com", "https://\u0000a.com", " https://a.b ", "https://a.b/\tx"];

function issues(schema, value) {
  const r = schema.safeParse(value);
  return r.success ? null : JSON.parse(JSON.stringify(r.error.issues));
}
const out = {
  webhook: webhookCases.map((input) => ({ input, issues: issues(webhook, input) })),
  channel: channelCases.map((input) => ({ input, issues: issues(channel, input) })),
  email: emails.map((input) => ({ input, ok: z.string().email().safeParse(input).success })),
  url: urls.map((input) => {
    const r = z.string().url().safeParse(input);
    return { input, ok: r.success, value: r.success ? r.data : null };
  }),
};
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
