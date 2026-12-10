/**
 * Server-rendered parity for the document `load` event on a cold page load.
 *
 * Next rendered every page (forms, selects, buttons) into the HTML, so it
 * existed when `load` fired. The acceptance suites rely on that: they open
 * or reload a page (which resolves on `load`) and immediately read the DOM,
 * e.g. `isVisible()` on a form field or `option` values of a select. The
 * SPA renders after its data queries, i.e. after `load`.
 *
 * This keeps `load` pending until the first route has settled: the router
 * is idle, no TanStack query or mutation is in flight and no loading
 * placeholder (`role="status"` reading "Loading", also used as the Suspense
 * fallback of lazily loaded sections) is on screen, for `quietMs`. It works by keeping an unclosed `document.open()` in a hidden
 * about:blank iframe, which the HTML spec makes delay the parent's load
 * event; no network request is involved. The hold always ends, at the
 * latest after `timeoutMs`. Later client-side navigations are unaffected.
 */
import type { QueryClient } from "@tanstack/react-query";

type RouterLike = {
  state: { initialized: boolean; navigation: { state: string } };
  subscribe: (fn: () => void) => () => void;
};

let active: { release: () => void } | null = null;

export function startLoadHold(
  queryClient: QueryClient,
  router: RouterLike,
  { quietMs = 150, timeoutMs = 10_000 } = {},
) {
  if (typeof document === "undefined" || active) return;
  if (document.readyState === "complete") return;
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

  let quietTimer: number | undefined;
  const busy = () =>
    !router.state.initialized ||
    router.state.navigation.state !== "idle" ||
    queryClient.isFetching() > 0 ||
    queryClient.isMutating() > 0 ||
    hasLoadingPlaceholder();
  const check = () => {
    window.clearTimeout(quietTimer);
    if (!busy()) quietTimer = window.setTimeout(settle, quietMs);
  };
  // Re-check at the end of the quiet window: a query that started in an
  // effect after the last event still counts.
  const settle = () => (busy() ? check() : release());
  const unsubscribeQueries = queryClient.getQueryCache().subscribe(check);
  const unsubscribeMutations = queryClient.getMutationCache().subscribe(check);
  const unsubscribeRouter = router.subscribe(check);
  // Lazy chunks resolve outside the router and the query cache: watch the
  // DOM for their placeholders appearing and disappearing.
  const observer =
    typeof MutationObserver === "undefined"
      ? null
      : new MutationObserver(check);
  observer?.observe(document.documentElement, {
    childList: true,
    subtree: true,
  });
  const timeout = window.setTimeout(release, timeoutMs);

  function release() {
    if (active?.release !== release) return;
    active = null;
    window.clearTimeout(quietTimer);
    window.clearTimeout(timeout);
    unsubscribeQueries();
    unsubscribeMutations();
    unsubscribeRouter();
    observer?.disconnect();
    try {
      frameDocument?.close();
    } finally {
      frame.remove();
    }
  }
  active = { release };
  check();
}

function hasLoadingPlaceholder() {
  for (const node of document.querySelectorAll('[role="status"]'))
    if (/^\s*Loading(…|\.\.\.)?\s*$/.test(node.textContent ?? "")) return true;
  return false;
}

/** Ends the hold (idempotent; a no-op when none is active). */
export function releaseLoadHold() {
  active?.release();
}
