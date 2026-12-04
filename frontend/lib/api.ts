// Thin client for the AndroidSec backend. The browser never sees provider keys; only the
// access token (kept in sessionStorage for this MVP) is stored client-side.

import type { ScanMode } from "@/lib/types";

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:8001/api/v1";
const TOKEN_KEY = "androidsec.token";

export class ApiError extends Error {
  status: number;
  code: string;
  retryAfter: number | null;

  constructor(status: number, code: string, message: string, retryAfter: number | null = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export interface PageMeta {
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
}

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  window.sessionStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  window.sessionStorage.removeItem(TOKEN_KEY);
}

async function parseError(response: Response): Promise<ApiError> {
  const retry = response.headers.get("Retry-After");
  let code = "http_error";
  let message = `Request failed (${response.status}).`;
  try {
    const body = await response.json();
    if (body?.error) {
      code = body.error.code ?? code;
      message = body.error.message ?? message;
    }
  } catch {
    // non-JSON error body: keep the generic message
  }
  return new ApiError(response.status, code, message, retry ? Number(retry) : null);
}

function headers(extra?: HeadersInit): Headers {
  const h = new Headers(extra);
  const token = getToken();
  if (token) h.set("Authorization", `Bearer ${token}`);
  return h;
}

export async function apiRequest<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<{ data: T; meta: Record<string, unknown> }> {
  const { json, ...rest } = init;
  const h = headers(rest.headers);
  let body = rest.body;
  if (json !== undefined) {
    h.set("Content-Type", "application/json");
    body = JSON.stringify(json);
  }
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { ...rest, headers: h, body });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the AndroidSec API. Check that the backend is running.");
  }
  if (!response.ok) throw await parseError(response);
  const payload = (await response.json()) as { data: T; meta?: Record<string, unknown> };
  return { data: payload.data, meta: payload.meta ?? {} };
}

export async function api<T>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  return (await apiRequest<T>(path, init)).data;
}

export function query(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const text = search.toString();
  return text ? `?${text}` : "";
}

/** Upload an APK with real progress reporting (fetch cannot report upload progress). */
export function uploadApk(file: File, scanMode: ScanMode, onProgress: (percent: number) => void): Promise<{ id: string; status: string }> {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append("file", file);
    form.append("scan_mode", scanMode);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/scans`);
    const token = getToken();
    if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(Math.round((event.loaded / event.total) * 100));
    };
    xhr.onload = () => {
      try {
        const body = JSON.parse(xhr.responseText);
        if (xhr.status >= 200 && xhr.status < 300) resolve(body.data);
        else reject(new ApiError(xhr.status, body.error?.code ?? "http_error", body.error?.message ?? "Upload failed."));
      } catch {
        reject(new ApiError(xhr.status, "http_error", "Upload failed."));
      }
    };
    xhr.onerror = () => reject(new ApiError(
      0,
      "network",
      "The upload could not be completed. Re-select the APK from a local folder and check that the AndroidSec API is running.",
    ));
    xhr.send(form);
  });
}

/** Download an authenticated binary (PDF) and open it in a new tab via an object URL. */
export async function downloadAuthenticated(path: string, filename: string): Promise<void> {
  const response = await fetch(`${API_BASE}${path}`, { headers: headers() });
  if (!response.ok) throw await parseError(response);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
