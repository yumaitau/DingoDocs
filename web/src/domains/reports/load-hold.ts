/**
 * Server-rendered parity for the document `load` event on /reports/:id.
 *
 * Next rendered the report workspace (including the export download
 * buttons) into the HTML, so it existed when `load` fired. The acceptance
 * suites poll generation with `page.reload()` (which resolves on `load`)
 * immediately followed by counting the "PDF" button. In the SPA the page
 * renders after `load`, so that count was always 0.
 *
 * This keeps `load` pending until the report page has rendered its data
 * (or failed) by keeping an unclosed `document.open()` in a hidden
 * about:blank iframe, which the HTML spec makes delay the parent's load
 * event. No network request is involved. The hold always ends: on release,
 * when the URL leaves /reports/:id (e.g. a sign-in redirect), or after
 * `timeoutMs`.
 *
 * Kept dependency-free: web/src/routes/reports.tsx imports it eagerly so
 * the hold starts before `load` can fire.
 */

const REPORT_PAGE = /^\/reports\/[^/]+\/?$/;

let active: { release: () => void } | null = null;

export function isReportPagePath(pathname: string) {
  return REPORT_PAGE.test(pathname);
}

export function startReportLoadHold(timeoutMs = 10_000) {
  if (typeof document === "undefined" || active) return;
  if (document.readyState === "complete") return;
  if (!isReportPagePath(window.location.pathname)) return;
  const parent = document.body ?? document.documentElement;
  const frame = document.createElement("iframe");
  frame.hidden = true;
  frame.tabIndex = -1;
  frame.title = "";
  frame.setAttribute("aria-hidden", "true");
  parent.append(frame);
  const frameDocument = frame.contentDocument;
  if (!frameDocument) {
    frame.remove();
    return;
  }
  frameDocument.open();
  const watch = window.setInterval(() => {
    if (!isReportPagePath(window.location.pathname)) release();
  }, 100);
  const timer = window.setTimeout(release, timeoutMs);
  function release() {
    if (active?.release !== release) return;
    active = null;
    window.clearInterval(watch);
    window.clearTimeout(timer);
    try {
      frameDocument?.close();
    } finally {
      frame.remove();
    }
  }
  active = { release };
}

/** Ends the hold (idempotent; a no-op when none is active). */
export function releaseReportLoadHold() {
  active?.release();
}
