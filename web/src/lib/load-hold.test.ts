import { QueryClient } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { releaseLoadHold, startLoadHold } from "./load-hold";

function setReadyState(value: DocumentReadyState) {
  Object.defineProperty(document, "readyState", {
    configurable: true,
    get: () => value,
  });
}

function fakeRouter() {
  const listeners = new Set<() => void>();
  const router = {
    state: { initialized: false, navigation: { state: "idle" } },
    subscribe(fn: () => void) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    emit() {
      for (const fn of listeners) fn();
    },
  };
  return router;
}

describe("first-page load hold", () => {
  afterEach(() => {
    releaseLoadHold();
    vi.useRealTimers();
    setReadyState("complete");
  });

  it("holds load until the router is ready and queries are quiet", async () => {
    vi.useFakeTimers();
    setReadyState("loading");
    const client = new QueryClient();
    const router = fakeRouter();
    startLoadHold(client, router, { quietMs: 50, timeoutMs: 10_000 });
    expect(document.querySelectorAll("iframe")).toHaveLength(1);
    expect(document.querySelector("iframe")!.hidden).toBe(true);

    vi.advanceTimersByTime(500);
    expect(document.querySelector("iframe")).not.toBeNull(); // not initialized

    router.state.initialized = true;
    let resolve!: (v: string) => void;
    void client.fetchQuery({
      queryKey: ["page"],
      queryFn: () => new Promise<string>((r) => (resolve = r)),
    });
    router.emit();
    vi.advanceTimersByTime(500);
    expect(document.querySelector("iframe")).not.toBeNull(); // query in flight

    resolve("data");
    await vi.advanceTimersByTimeAsync(10);
    expect(document.querySelector("iframe")).not.toBeNull(); // quiet window
    await vi.advanceTimersByTimeAsync(60);
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("waits while a loading placeholder (lazy section fallback) is shown", async () => {
    vi.useFakeTimers();
    setReadyState("loading");
    const client = new QueryClient();
    const router = fakeRouter();
    router.state.initialized = true;
    const placeholder = document.createElement("div");
    placeholder.setAttribute("role", "status");
    placeholder.textContent = "Loading";
    document.body.append(placeholder);
    startLoadHold(client, router, { quietMs: 50 });
    await vi.advanceTimersByTimeAsync(500);
    expect(document.querySelector("iframe")).not.toBeNull();
    placeholder.remove();
    await vi.advanceTimersByTimeAsync(10); // MutationObserver -> check
    await vi.advanceTimersByTimeAsync(60);
    expect(document.querySelector("iframe")).toBeNull();
  });

  it("never holds after load and always times out", () => {
    vi.useFakeTimers();
    const client = new QueryClient();
    setReadyState("complete");
    startLoadHold(client, fakeRouter());
    expect(document.querySelector("iframe")).toBeNull();

    setReadyState("loading");
    startLoadHold(client, fakeRouter(), { timeoutMs: 1_000 });
    expect(document.querySelector("iframe")).not.toBeNull();
    vi.advanceTimersByTime(1_000);
    expect(document.querySelector("iframe")).toBeNull();
  });
});
