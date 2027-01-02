/**
 * The single fetch wrapper for the SPA. Every request goes to the same
 * origin with cookies. Mutations carry `X-DingoDocs-Action: 1` (the Go
 * SameOrigin middleware requires it on /api/app/* and /api/auth/* writes),
 * and errors are surfaced as ApiError with the server's envelope:
 *   {"error":{"code","message","details?"},"requestId"}
 * Better Auth endpoints (/api/auth/*) return {"code","message"} or
 * {"message"} bodies instead; ApiError normalises both.
 */

import { holdSession, keepPageAfterSessionEnd } from "./session-activity";

export const ACTION_HEADER = "X-DingoDocs-Action";

// Who this page was opened as. Cookies are shared between tabs, so without it
// text typed here could be saved as whoever signed in elsewhere since. The
// server refuses the change instead.
type PageIdentity = { userId: string; organisationId: string | null };
let pageIdentity: PageIdentity | null = null;

/** Remembers the first identity this page sees; later ones do not replace it. */
export function pinPageIdentity(identity: PageIdentity) {
  pageIdentity ??= identity;
}

/** Call when this page itself signs in or out, or joins an organisation. */
export function resetPageIdentity() {
  pageIdentity = null;
}

export function identityHeaders(): Record<string, string> {
  if (!pageIdentity) return {};
  const headers: Record<string, string> = {
    "X-DingoDocs-User": pageIdentity.userId,
  };
  if (pageIdentity.organisationId)
    headers["X-DingoDocs-Organisation"] = pageIdentity.organisationId;
  return headers;
}

export type ApiErrorBody = {
  error?: { code?: string; message?: string; details?: unknown };
  code?: string;
  message?: string;
  requestId?: string;
};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;
  readonly requestId?: string;
  readonly retryAfter?: number;

  constructor(status: number, body: ApiErrorBody | null, retryAfter?: number) {
    const message =
      body?.error?.message ?? body?.message ?? `Request failed (${status})`;
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = body?.error?.code ?? body?.code ?? "http_error";
    this.details = body?.error?.details;
    this.requestId = body?.requestId;
    this.retryAfter = retryAfter;
  }
}

type Json = Record<string, unknown> | unknown[];

export type RequestOptions = Omit<RequestInit, "body"> & {
  /** JSON body (serialised) or FormData (sent as multipart). */
  body?: Json | FormData;
  /** Query string parameters; undefined/null/"" values are dropped. */
  query?: Record<string, string | number | boolean | null | undefined>;
};

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const JOINS =
  /^\/api\/app\/authcore\/(create-organisation|invite\/[^/]+\/accept)$/;

export function buildUrl(path: string, query?: RequestOptions["query"]) {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query))
    if (value !== undefined && value !== null && value !== "")
      params.set(key, String(value));
  const qs = params.toString();
  return qs ? `${path}${path.includes("?") ? "&" : "?"}${qs}` : path;
}

export async function apiFetch(path: string, options: RequestOptions = {}) {
  const { body, query, headers, ...rest } = options;
  const method = (rest.method ?? (body ? "POST" : "GET")).toUpperCase();
  const finalHeaders = new Headers(headers);
  finalHeaders.set("Accept", "application/json");
  if (!SAFE.has(method)) {
    finalHeaders.set(ACTION_HEADER, "1");
    for (const [name, value] of Object.entries(identityHeaders()))
      finalHeaders.set(name, value);
  }
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    finalHeaders.set("Content-Type", "application/json");
    payload = JSON.stringify(body);
  }
  // A save or an upload counts as activity for as long as it runs.
  const release = SAFE.has(method) ? undefined : holdSession();
  let response: Response;
  try {
    response = await fetch(buildUrl(path, query), {
      ...rest,
      method,
      headers: finalHeaders,
      body: payload,
      credentials: "same-origin",
    });
  } finally {
    release?.();
  }
  if (!response.ok) {
    let parsed: ApiErrorBody | null = null;
    try {
      parsed = (await response.json()) as ApiErrorBody;
    } catch {
      parsed = null;
    }
    const retry = Number(response.headers.get("retry-after"));
    throw new ApiError(
      response.status,
      parsed,
      Number.isFinite(retry) && retry > 0 ? retry : undefined,
    );
  }
  // Creating or joining an organisation changes who this page acts as.
  if (!SAFE.has(method) && JOINS.test(path)) resetPageIdentity();
  return response;
}

/** JSON request helper; resolves to the parsed body (null for 204). */
export async function api<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const response = await apiFetch(path, options);
  if (response.status === 204) return null as T;
  const text = await response.text();
  return (text ? JSON.parse(text) : null) as T;
}

/**
 * Server-action replacement: POST a JSON/FormData payload to
 * /api/app/<domain>/<action>. The response contract is
 *   { ok: true, redirect?: string, data?: T }
 * and the caller navigates to `redirect` when present (what `redirect()`
 * did inside a server action).
 */
export type ActionResult<T = unknown> = {
  ok: true;
  redirect?: string;
  data?: T;
};

export function action<T = unknown>(
  path: string,
  body?: Json | FormData,
): Promise<ActionResult<T>> {
  const payload = body ?? {};
  return api<ActionResult<T>>(path, {
    method: "POST",
    body: payload,
    keepalive: fitsKeepalive(payload),
  });
}

/**
 * Browsers cap the bodies of in-flight keepalive requests at 64 KiB in
 * total; leave headroom for other keepalive requests and send larger JSON
 * (and multipart uploads) as normal requests.
 */
export const KEEPALIVE_BODY_LIMIT = 48 * 1024;

/**
 * Whether an action body can be posted with `keepalive`. A Next server
 * action posted by a native <form> kept uploading when the user reloaded or
 * navigated straight after submitting; a plain fetch is aborted with the
 * page, so the server got a truncated body and the action never ran.
 * keepalive requests outlive the document that started them.
 */
export function fitsKeepalive(body: Json | FormData) {
  if (body instanceof FormData) return false;
  return (
    new TextEncoder().encode(JSON.stringify(body)).length <=
    KEEPALIVE_BODY_LIMIT
  );
}

/** FormData -> plain object (Object.fromEntries(formData) in the TS actions). */
export function formObject(form: HTMLFormElement | FormData) {
  const data = form instanceof FormData ? form : new FormData(form);
  const out: Record<string, FormDataEntryValue | FormDataEntryValue[]> = {};
  for (const [key, value] of data.entries()) {
    const hasOwn = Object.prototype.hasOwnProperty.call(out, key);
    const next = hasOwn
      ? Array.isArray(out[key])
        ? [...out[key], value]
        : [out[key], value]
      : value;
    Object.defineProperty(out, key, {
      value: next,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

/**
 * Returns the sign-in or MFA enrolment path when an API call fails due to an
 * expired session (401) or org MFA policy (403 mfa_required), or null for
 * ordinary application errors.
 */
export function authRedirectForError(
  error: unknown,
  location: { pathname: string; search: string } = window.location,
): string | null {
  if (!(error instanceof ApiError)) return null;
  if (error.status === 401) {
    if (location.pathname === "/sign-in") return null;
    return `/sign-in?next=${encodeURIComponent(location.pathname + location.search)}`;
  }
  if (error.code === "mfa_required") {
    if (location.pathname === "/account/security") return null;
    return "/account/security";
  }
  return null;
}

export const browserNavigation = {
  assign(url: string) {
    window.location.assign(url);
  },
};

/**
 * Redirects the browser when an action fails auth or MFA; returns true if
 * handled. When the session ended and the page holds unsaved input, the page
 * stays open and says so instead.
 */
export function redirectOnAuthError(error: unknown): boolean {
  const target = authRedirectForError(error);
  if (!target) return false;
  if (
    error instanceof ApiError &&
    error.status === 401 &&
    keepPageAfterSessionEnd()
  )
    return true;
  browserNavigation.assign(target);
  return true;
}
