import { afterEach, describe, expect, it, vi } from "vitest";
import { ACTION_HEADER, api, ApiError, buildUrl } from "./api";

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

  it("builds query strings without empty values", () => {
    expect(
      buildUrl("/a", { q: "x", page: 2, empty: "", none: undefined }),
    ).toBe("/a?q=x&page=2");
  });
});
