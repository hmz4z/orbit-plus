import { t } from "./i18n";

const tokenKey = "orbit.pairing.v1";
let token = (() => {
  try {
    return localStorage.getItem(tokenKey) || "";
  } catch {
    return "";
  }
})();
export function setToken(value: string) {
  token = value;
  try {
    localStorage.setItem(tokenKey, value);
  } catch {
    /* Session-only pairing remains usable. */
  }
}
export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public retryAfter?: number,
  ) {
    super(message);
  }
}
export async function api<T>(path: string, body?: unknown, timeoutMs = 12000): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`/api/v1${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    const data = await response.json();
    if (!response.ok)
      // Orbit's fixed messages are catalogue keys, so they arrive translated.
      throw new ApiError(
        t(data.error || "Orbit could not complete this request."),
        response.status,
        typeof data.retryAfter === "number" ? data.retryAfter : undefined,
      );
    return data as T;
  } finally {
    clearTimeout(timeout);
  }
}

export async function apiUpload<T>(path: string, data: ArrayBuffer | Uint8Array | Blob): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 45000);
  try {
    const response = await fetch(`/api/v1${path}`, {
      method: "POST",
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        "Content-Type": "application/octet-stream",
      },
      body: data as BodyInit,
      signal: controller.signal,
    });
    const parsed = await response.json();
    if (!response.ok)
      throw new ApiError(
        t(parsed.error || "Orbit could not complete this request."),
        response.status,
        typeof parsed.retryAfter === "number" ? parsed.retryAfter : undefined,
      );
    return parsed as T;
  } finally {
    clearTimeout(timeout);
  }
}
