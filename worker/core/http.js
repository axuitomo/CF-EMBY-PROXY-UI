import { readResponseTextWithLimit } from "./http-body.js";

export const REMOTE_JSON_RESPONSE_MAX_BYTES = 4 * 1024 * 1024;
export const REMOTE_ERROR_RESPONSE_MAX_BYTES = 64 * 1024;

const SECURITY_RESPONSE_HEADERS = Object.freeze({
  "Referrer-Policy": "origin-when-cross-origin",
  "Strict-Transport-Security": "max-age=15552000; preload",
  "X-Frame-Options": "SAMEORIGIN",
  "X-Content-Type-Options": "nosniff",
  "X-XSS-Protection": "1; mode=block",
});

export const corsHeaders = Object.freeze({
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS, HEAD",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-Emby-Authorization, X-Emby-Token, X-Emby-Client, X-Emby-Device-Id, X-Emby-Device-Name, X-Emby-Client-Version, X-MediaBrowser-Authorization, X-MediaBrowser-Token",
});

export function mergeVaryHeader(headers, value) {
  const current = headers.get("Vary");
  if (!current) {
    headers.set("Vary", value);
    return;
  }
  const parts = current
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  if (!parts.includes(value)) parts.push(value);
  headers.set("Vary", parts.join(", "));
}

export function applySecurityHeaders(headers) {
  for (const [key, value] of Object.entries(SECURITY_RESPONSE_HEADERS)) headers.set(key, value);
  return headers;
}

export function jsonHeaders(extra = {}) {
  return {
    ...SECURITY_RESPONSE_HEADERS,
    ...corsHeaders,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, max-age=0",
    ...extra,
  };
}

export function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: jsonHeaders(extraHeaders),
  });
}

export function jsonError(code, message, status = 400, details = null, extraHeaders = {}) {
  const body = {
    ok: false,
    error: {
      code,
      message,
    },
  };
  if (details !== null && details !== undefined) body.error.details = details;
  return jsonResponse(body, status, extraHeaders);
}

export async function normalizeJsonApiResponse(response) {
  const headers = new Headers(response.headers || {});
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store, max-age=0");
  for (const [key, value] of Object.entries(corsHeaders)) headers.set(key, value);
  applySecurityHeaders(headers);
  if (response.ok)
    return new Response(response.body, {
      status: response.status,
      headers,
    });
  const bodyResult = await readResponseTextWithLimit(response, REMOTE_ERROR_RESPONSE_MAX_BYTES);
  let payload = null;
  const fallbackText = bodyResult.text;
  try {
    payload = JSON.parse(fallbackText);
  } catch {}
  const code =
    payload?.error?.code ||
    (typeof payload?.error === "string" ? payload.error.toUpperCase() : `HTTP_${response.status}`);
  const message =
    payload?.error?.message ||
    payload?.message ||
    (typeof payload?.error === "string"
      ? payload.error
      : fallbackText || response.statusText || "request_failed");
  const details = payload?.error?.details ?? payload?.details ?? null;
  return jsonError(code, message, response.status || 500, details);
}
