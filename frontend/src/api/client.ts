/** Typed fetch wrapper. Same-origin by default (dev proxy / reverse proxy).
 *
 * Sessions live in an httpOnly cookie the browser sends automatically. For
 * state-changing requests the CSRF token (readable cookie) is echoed in the
 * X-CSRF-Token header. A 401 anywhere broadcasts `vulnex:unauthorized` so the
 * auth layer can send the user back to the sign-in page.
 */

const BASE = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");
const CSRF_COOKIE = "vulnex_csrf";
export const UNAUTHORIZED_EVENT = "vulnex:unauthorized";
/** A 403 that means "this account must do something first" (choose its own
 * password, set up two-step sign-in). The auth layer re-reads the account and
 * shows that screen, e.g. when an administrator starts requiring two-step
 * sign-in while people are signed in. */
export const ACCOUNT_GATE_EVENT = "vulnex:account-gate";
const ACCOUNT_GATE_CODES = new Set(["password_change_required", "mfa_setup_required"]);

/** A readable message for errors that arrive without the API's JSON body. */
function fallbackMessage(status: number, verb = "Request"): string {
  if (status === 413) return "The file or request is too large.";
  if (status === 429) return "Too many requests. Slow down and try again shortly.";
  if (status === 502 || status === 503 || status === 504)
    return "VULNEX is starting or briefly unavailable. Try again in a moment.";
  return `${verb} failed (${status}).`;
}

export interface FieldError {
  loc: string[];
  msg: string;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly requestId?: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** Field-level validation messages keyed by the last path segment. */
  get fieldErrors(): Record<string, string> {
    if (!Array.isArray(this.details)) return {};
    const out: Record<string, string> = {};
    for (const d of this.details as FieldError[]) {
      const key = d.loc?.[d.loc.length - 1];
      if (key && !out[key]) out[key] = d.msg.replace(/^Value error, /, "");
    }
    return out;
  }
}

export type QueryValue = string | number | boolean | null | undefined | (string | number)[];

export function buildQuery(params: Record<string, QueryValue>): string {
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((v) => sp.append(key, String(v)));
    else sp.append(key, String(value));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  for (const part of document.cookie.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k !== name) continue;
    try {
      return decodeURIComponent(v.join("="));
    } catch {
      return undefined; // malformed cookie: treat as missing; the server re-issues it
    }
  }
  return undefined;
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

interface RequestOptions {
  params?: Record<string, QueryValue>;
  body?: unknown;
  signal?: AbortSignal;
  /** Internal: set on the single automatic retry after CSRF recovery. */
  retried?: boolean;
}

async function request<T>(method: Method, path: string, opts: RequestOptions = {}): Promise<T> {
  const { params = {}, body, signal } = opts;
  const headers: Record<string, string> = { Accept: "application/json" };
  const isForm = body instanceof FormData; // the browser sets the multipart boundary
  if (body !== undefined && !isForm) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    const csrf = readCookie(CSRF_COOKIE);
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  let res: Response;
  try {
    res = await fetch(`${BASE}/api/v1${path}${buildQuery(params)}`, {
      method,
      headers,
      body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
      credentials: BASE ? "include" : "same-origin",
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "network_error", "Cannot reach the VULNEX API. Is the backend running?");
  }
  if (!res.ok) {
    let code = "http_error";
    let message = fallbackMessage(res.status);
    let requestId: string | undefined;
    let details: unknown;
    try {
      const b = (await res.json()) as {
        error?: { code?: string; message?: string; request_id?: string; details?: unknown };
      };
      code = b.error?.code ?? code;
      message = b.error?.message ?? message;
      requestId = b.error?.request_id;
      details = b.error?.details;
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401 && !path.startsWith("/auth/login")) {
      window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
    }
    if (res.status === 403 && ACCOUNT_GATE_CODES.has(code)) {
      window.dispatchEvent(new CustomEvent(ACCOUNT_GATE_EVENT, { detail: code }));
    }
    // Lost/stale CSRF cookie: GET /auth/me re-issues it; retry the write once.
    if (res.status === 403 && code === "csrf_failed" && !opts.retried && method !== "GET") {
      try {
        await request("GET", "/auth/me");
        return await request<T>(method, path, { ...opts, retried: true });
      } catch {
        /* fall through to the original error */
      }
    }
    throw new ApiError(res.status, code, message, requestId, details);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const apiGet = <T>(path: string, params: Record<string, QueryValue> = {}, signal?: AbortSignal) =>
  request<T>("GET", path, { params, signal });
export const apiPost = <T>(path: string, body?: unknown) => request<T>("POST", path, { body });
export const apiPatch = <T>(path: string, body: unknown) => request<T>("PATCH", path, { body });
export const apiPut = <T>(path: string, body: unknown) => request<T>("PUT", path, { body });
export const apiDelete = <T>(path: string) => request<T>("DELETE", path);
/** multipart/form-data POST (file uploads); CSRF header and retry as for JSON. */
export const apiUpload = <T>(path: string, form: FormData) => request<T>("POST", path, { body: form });
/** A GET that returns a file: the blob and the server's file name. Errors are
 * ApiErrors as for JSON calls, so a refusal (403, 429) shows as a message
 * instead of an error page in a new tab. */
export async function apiDownload(path: string, params: Record<string, QueryValue> = {}): Promise<{ blob: Blob; filename: string }> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/api/v1${path}${buildQuery(params)}`, {
      credentials: BASE ? "include" : "same-origin",
    });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the VULNEX API. Is the backend running?");
  }
  if (!res.ok) {
    let code = "http_error";
    let message = fallbackMessage(res.status, "Download");
    let requestId: string | undefined;
    try {
      const b = (await res.json()) as { error?: { code?: string; message?: string; request_id?: string } };
      code = b.error?.code ?? code;
      message = b.error?.message ?? message;
      requestId = b.error?.request_id;
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401) window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
    if (res.status === 403 && ACCOUNT_GATE_CODES.has(code)) {
      window.dispatchEvent(new CustomEvent(ACCOUNT_GATE_EVENT, { detail: code }));
    }
    throw new ApiError(res.status, code, message, requestId);
  }
  return { blob: await res.blob(), filename: filenameFrom(res.headers.get("Content-Disposition")) ?? "download" };
}

/** The file name from a Content-Disposition header (RFC 6266 / 5987). */
export function filenameFrom(header: string | null): string | undefined {
  if (!header) return undefined;
  const star = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (star?.[1]) {
    try {
      return decodeURIComponent(star[1].trim());
    } catch {
      /* fall back to the plain name */
    }
  }
  const plain = /filename="([^"]*)"/i.exec(header);
  return plain?.[1] || undefined;
}

/** Hands a downloaded blob to the browser as a file. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Absolute URL of an API path, for plain links such as file downloads. */
export const apiUrl = (path: string) => `${BASE}/api/v1${path}`;
