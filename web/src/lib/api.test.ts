import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ACTION_HEADER,
  action,
  api,
  ApiError,
  authRedirectForError,
  browserNavigation,
  buildUrl,
  formObject,
  identityHeaders,
  KEEPALIVE_BODY_LIMIT,
  pinPageIdentity,
  redirectOnAuthError,
  resetPageIdentity,
} from "./api";
import { authFetch } from "@/domains/authcore/auth-client";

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
    expect(buildUrl("/a?existing=1", { page: 2 })).toBe("/a?existing=1&page=2");
  });

  it("normalises Better Auth errors, Retry-After headers, and non-JSON failures", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ code: "TOO_MANY_REQUESTS", message: "Slow down" }),
          { status: 429, headers: { "Retry-After": "15" } },
        ),
      )
      .mockResolvedValueOnce(new Response("Bad gateway", { status: 502 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    const rateErr = await api("/api/auth/sign-in/email").catch((e) => e);
    expect(rateErr).toMatchObject({
      status: 429,
      code: "TOO_MANY_REQUESTS",
      message: "Slow down",
      retryAfter: 15,
    });

    const gatewayErr = await api("/api/v1/clients").catch((e) => e);
    expect(gatewayErr).toMatchObject({
      status: 502,
      code: "http_error",
      message: "Request failed (502)",
    });

    expect(await api("/api/app/noop")).toBeNull();
  });

  it("collects repeated FormData keys as arrays without prototype collisions", () => {
    const fd = new FormData();
    fd.append("scope", "engagements:read");
    fd.append("scope", "findings:read");
    fd.append("name", "Scanner key");
    fd.append("toString", "custom");
    fd.append("__proto__", "safe");
    const obj = formObject(fd);
    expect(obj.scope).toEqual(["engagements:read", "findings:read"]);
    expect(obj.name).toBe("Scanner key");
    expect(obj.toString).toBe("custom");
    expect(Object.prototype.hasOwnProperty.call(obj, "__proto__")).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("computes auth and MFA redirect targets only for 401 and mfa_required errors", () => {
    const loc = { pathname: "/engagements/1", search: "?view=findings" };
    expect(
      authRedirectForError(
        new ApiError(401, { error: { code: "authentication_required" } }),
        loc,
      ),
    ).toBe("/sign-in?next=%2Fengagements%2F1%3Fview%3Dfindings");
    expect(
      authRedirectForError(
        new ApiError(403, { error: { code: "mfa_required" } }),
        loc,
      ),
    ).toBe("/account/security");
    expect(
      authRedirectForError(
        new ApiError(403, { error: { code: "permission_denied" } }),
        loc,
      ),
    ).toBeNull();
    expect(authRedirectForError(new Error("boom"), loc)).toBeNull();
    // Avoid self-redirect loops when already on sign-in or account security.
    expect(
      authRedirectForError(
        new ApiError(401, { error: { code: "authentication_required" } }),
        { pathname: "/sign-in", search: "" },
      ),
    ).toBeNull();
    expect(
      authRedirectForError(
        new ApiError(403, { error: { code: "mfa_required" } }),
        { pathname: "/account/security", search: "" },
      ),
    ).toBeNull();

    const assignSpy = vi
      .spyOn(browserNavigation, "assign")
      .mockImplementation(() => {});
    expect(
      redirectOnAuthError(
        new ApiError(403, { error: { code: "mfa_required" } }),
      ),
    ).toBe(true);
    expect(assignSpy).toHaveBeenCalledWith("/account/security");
    expect(
      redirectOnAuthError(
        new ApiError(403, { error: { code: "permission_denied" } }),
      ),
    ).toBe(false);
  });
});

describe("page identity", () => {
  afterEach(() => {
    resetPageIdentity();
    vi.unstubAllGlobals();
  });

  it("sends who the page was opened as with changes only, and keeps it", async () => {
    const sent: Array<[string, Headers]> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        sent.push([String(url), new Headers(init?.headers)]);
        return Response.json({ ok: true });
      }),
    );
    pinPageIdentity({ userId: "u1", organisationId: "o1" });
    pinPageIdentity({ userId: "u2", organisationId: "o2" });
    await api("/api/app/engagements/x");
    await action("/api/app/engagements/x/create", { note: "kept" });
    expect(sent[0][1].get("X-DingoDocs-User")).toBeNull();
    expect(sent[1][1].get("X-DingoDocs-User")).toBe("u1");
    expect(sent[1][1].get("X-DingoDocs-Organisation")).toBe("o1");
    // Other account-page calls leave it in place.
    await action("/api/app/authcore/revoke-own-session", { sessionId: "s" });
    await authFetch("/change-password", { body: {} });
    expect(sent.at(-1)![1].get("X-DingoDocs-User")).toBe("u1");
    expect(identityHeaders()["X-DingoDocs-User"]).toBe("u1");
    await authFetch("/sign-out", { body: {} });
    expect(identityHeaders()).toEqual({});
    pinPageIdentity({ userId: "u1", organisationId: null });
    // Joining an organisation is this page's own change of identity.
    await action("/api/app/authcore/create-organisation", { name: "New" });
    expect(identityHeaders()).toEqual({});
  });
});
