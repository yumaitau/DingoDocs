import { NextResponse } from "next/server";
import { z } from "zod";
import { runNodeJob } from "@/lib/jobs/service";
import { verifyInternalJobRequest } from "@/lib/jobs/internal-token";
import { jsonWithLimit } from "@/lib/security/request-body";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Report rendering can be slow; the Go dispatcher owns the lease and retries.
export const maxDuration = 900;

const bodySchema = z
  .object({
    id: z.string().uuid(),
    type: z.string().min(1).max(80),
    payload: z.record(z.string(), z.unknown()),
    attempt: z.number().int().nonnegative(),
  })
  .strict();

/**
 * Runs one job the Go dispatcher (src/app/api/internal/jobs/start/route.go)
 * claimed but cannot run natively, because its handler needs JavaScript
 * libraries (report rendering, evidence scanning, retention purges). The Go
 * side owns claiming, leases, retries and fencing; this only executes.
 */
export async function POST(request: Request) {
  if (!verifyInternalJobRequest(request.headers.get("authorization")))
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const parsed = bodySchema.safeParse(await jsonWithLimit(request));
  if (!parsed.success)
    return NextResponse.json({ error: "Invalid job" }, { status: 400 });
  try {
    await runNodeJob(parsed.data);
    return new NextResponse(null, { status: 204 });
  } catch (error) {
    // The message is stored in background_jobs.last_error, as before.
    const message =
      error instanceof Error
        ? error.message.slice(0, 2000)
        : "Unknown job failure";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
