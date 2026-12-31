import { afterEach, describe, expect, it, vi } from "vitest";
import { reportPollInterval, submitFormAction } from "./reports-pages";

describe("report page form actions", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("posts with keepalive so a reload right after the click cannot cancel it", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const form = document.createElement("form");
    for (const format of ["pdf", "docx"]) {
      const input = document.createElement("input");
      input.type = "checkbox";
      input.name = "formats";
      input.value = format;
      input.checked = true;
      form.append(input);
    }
    const result = await submitFormAction(
      "/api/app/reports/reports/r1/queue-generation",
      form,
    );
    expect(result).toEqual({ ok: true });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(url).toBe("/api/app/reports/reports/r1/queue-generation");
    expect(init.method).toBe("POST");
    expect(init.keepalive).toBe(true);
    expect(new Headers(init.headers).get("X-DingoDocs-Action")).toBe("1");
    expect(JSON.parse(String(init.body))).toEqual({ formats: ["pdf", "docx"] });
  });

  it("drops keepalive when the serialised form payload exceeds the browser headroom", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const form = document.createElement("form");
    const textarea = document.createElement("textarea");
    textarea.name = "notes";
    textarea.value = "x".repeat(60_000);
    form.append(textarea);
    await submitFormAction("/api/app/reports/reports/r1/save", form);
    const [, init] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    expect(init.keepalive).toBe(false);
  });

  it("polls report status only while exports are queued, running or retrying", () => {
    expect(reportPollInterval("queued")).toBe(2000);
    expect(reportPollInterval("running")).toBe(2000);
    expect(reportPollInterval("retrying")).toBe(2000);
    expect(reportPollInterval("completed")).toBe(false);
    expect(reportPollInterval("failed")).toBe(false);
    expect(reportPollInterval("not_requested")).toBe(false);
    expect(reportPollInterval(undefined)).toBe(false);
  });
});
