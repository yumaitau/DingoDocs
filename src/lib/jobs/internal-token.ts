import { createHmac, timingSafeEqual } from "node:crypto";
import { resolveAuthSecret } from "@/lib/auth/secret";

// Domain-separated from Better Auth and the proxy pathname signature, which
// share the same secret. Must match InternalJobToken in internal/jobs.
const CONTEXT = "dingodocs:internal-jobs:v1";

/** Shared bearer token between the Node server and the Go job worker. */
export function internalJobToken(secret = resolveAuthSecret()) {
  if (!secret) return null;
  return createHmac("sha256", secret).update(CONTEXT).digest("hex");
}

export function verifyInternalJobRequest(
  authorization: string | null,
  secret = resolveAuthSecret(),
) {
  const expected = internalJobToken(secret);
  const match = /^Bearer ([0-9a-f]{64})$/.exec(authorization ?? "");
  if (!expected || !match) return false;
  return timingSafeEqual(Buffer.from(match[1]!), Buffer.from(expected));
}
