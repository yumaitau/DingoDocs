import { structuredLog } from "@/lib/observability/logger";
import { internalJobToken } from "./internal-token";

const globalJobs = globalThis as unknown as {
  dingoJobsStarted?: boolean;
};

/** How often Node re-asserts the Go worker (it is idempotent). */
const SUPERVISE_MS = 60_000;

/**
 * Background jobs run in the Go dispatcher (internal/jobs), on goroutines in
 * the Go route process rather than on Node's event loop. Go route processes
 * only start on their first request, so Node pings the start route at boot
 * and then every minute; a ping is a no-op once the dispatcher runs, and it
 * restarts the dispatcher if the Go process was replaced.
 *
 * Set JOB_RUNTIME=node to fall back to the in-process Node poller.
 */
export function startJobRunner() {
  if (globalJobs.dingoJobsStarted) return;
  globalJobs.dingoJobsStarted = true;
  if (process.env.JOB_RUNTIME === "node") {
    startNodePoller();
    return;
  }
  const origin = callbackOrigin();
  const token = internalJobToken();
  if (!token) {
    structuredLog("error", "job.worker_unconfigured", {
      reason: "auth secret is unavailable; background jobs will not run",
    });
    return;
  }
  let lastHealthy = true;
  const ensure = async () => {
    try {
      const response = await fetch(`${origin}/api/internal/jobs/start`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ callbackOrigin: origin }),
        signal: AbortSignal.timeout(15_000),
        redirect: "error",
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      if (!lastHealthy) structuredLog("info", "job.worker_recovered", {});
      lastHealthy = true;
    } catch (error) {
      // The server may still be binding its port on the first attempt.
      if (lastHealthy)
        structuredLog("warn", "job.worker_start_pending", {
          errorMessage: error instanceof Error ? error.message : String(error),
        });
      lastHealthy = false;
    }
  };
  setTimeout(ensure, 1_000).unref();
  setInterval(ensure, SUPERVISE_MS).unref();
}

/** The server's own loopback origin, used for Go → Node job callbacks. */
function callbackOrigin() {
  if (process.env.INTERNAL_APP_ORIGIN)
    return process.env.INTERNAL_APP_ORIGIN.replace(/\/$/, "");
  return `http://127.0.0.1:${process.env.PORT || 3000}`;
}

function startNodePoller() {
  structuredLog("warn", "job.worker_node_fallback", {
    reason: "JOB_RUNTIME=node",
  });
  let busy = false;
  setInterval(async () => {
    if (busy) return;
    busy = true;
    try {
      const { processNextJobs } = await import("./service");
      await processNextJobs(5);
    } finally {
      busy = false;
    }
  }, 30_000).unref();
  // Daily retention enqueue; the idempotency key makes repeats harmless.
  setInterval(
    async () => {
      const { enqueueScheduledRetention } =
        await import("@/server/services/retention");
      await enqueueScheduledRetention();
    },
    6 * 60 * 60 * 1000,
  ).unref();
}
