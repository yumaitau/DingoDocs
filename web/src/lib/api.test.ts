import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ACTION_HEADER,
  action,
  api,
  ApiError,
  buildUrl,
  KEEPALIVE_BODY_LIMIT,
} from "./api";

afterEach(() => vi.restoreAllMocks());

describe("api client", () => {
  it("adds the action header to mutations only", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => new Response("{}", { status: 200 }));
    await api("/api/app/x", { method: "POST", body: { a: 1 } });
    await api("/api/app/y");
    const [, post] = fetchMock.mock.calls[0];
    const [, get] = fetchMock.mock.calls[1];
    expect(new Headers(post?.headers).get(ACTION_HEADER)).toBe("1");
    expect(new Headers(get?.headers).get(ACTION_HEADER)).toBeNull();
  });

  it("parses the error envelope", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          error: { code: "permission_denied", message: "Nope" },
          requestId: "r1",
        }),
        { status: 403 },
      ),
    );
    const error = await api("/api/v1/x").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({
      status: 403,
      code: "permission_denied",
      message: "Nope",
      requestId: "r1",
    });
  });

  it("posts small action bodies with keepalive so a reload cannot cancel them", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(
        async () => new Response('{"ok":true}', { status: 200 }),
      );
    await action("/api/app/engagements/update-task-status", {
      taskId: "t",
      status: "blocked",
    });
    await action("/api/app/x", { big: "x".repeat(KEEPALIVE_BODY_LIMIT) });
    const form = new FormData();
    form.set("a", "b");
    await action("/api/app/upload", form);
    expect(fetchMock.mock.calls[0][1]?.keepalive).toBe(true);
    expect(fetchMock.mock.calls[1][1]?.keepalive).toBe(false);
    expect(fetchMock.mock.calls[2][1]?.keepalive).toBe(false);
  });

  it("builds query strings without empty values", () => {
    expect(
      buildUrl("/a", { q: "x", page: 2, empty: "", none: undefined }),
    ).toBe("/a?q=x&page=2");
  });
});
