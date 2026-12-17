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

export const ADMIN_CORS_ALLOWED_METHODS = "GET, POST, OPTIONS, HEAD";
export const ADMIN_CORS_ALLOWED_HEADERS = "Content-Type, Authorization, X-Admin-Confirm";

const PROXY_CORS_HEADER_NAMES = Object.freeze([
  "Access-Control-Allow-Origin",
  "Access-Control-Allow-Methods",
  "Access-Control-Allow-Headers",
  "Access-Control-Expose-Headers",
  "Access-Control-Max-Age",
  "Access-Control-Allow-Credentials",
]);

function normalizeOriginValue(value = "") {
  const raw = String(value || "").trim();
  if (!raw || raw === "null") return "";
  try {
    const parsed = new URL(raw);
    if (!["http:", "https:"].includes(parsed.protocol)) return "";
    return parsed.origin;
  } catch {
    return "";
  }
}

export function resolveAdminAllowedOrigin(request, env = null, runtimeConfig = null) {
  const requestOrigin = normalizeOriginValue(request?.headers?.get("Origin") || "");
  if (!requestOrigin) return "";
  if (request?.url) {
    const sameOrigin = normalizeOriginValue(request.url);
    if (sameOrigin && sameOrigin === requestOrigin) return requestOrigin;
  }
  const whitelistRaw = [
    env?.ADMIN_CORS_ORIGINS,
    env?.ADMIN_ALLOWED_ORIGINS,
    runtimeConfig?.adminCorsOrigins,
  ]
    .filter((item) => typeof item === "string" && item.trim())
    .join(",");
  if (!whitelistRaw) return "";
  for (const token of whitelistRaw.split(/[\s,]+/)) {
    const candidateOrigin = normalizeOriginValue(token);
    if (candidateOrigin && candidateOrigin === requestOrigin) return requestOrigin;
  }
  return "";
}

export function buildAdminCorsHeaders(request, env = null, options = {}) {
  const headers = new Headers();
  applySecurityHeaders(headers);
  mergeVaryHeader(headers, "Origin");
  const allowedOrigin = resolveAdminAllowedOrigin(request, env, options?.runtimeConfig || null);
  if (allowedOrigin) {
    headers.set("Access-Control-Allow-Origin", allowedOrigin);
    headers.set("Access-Control-Allow-Credentials", "true");
    if (options?.includePreflight === true) {
      headers.set("Access-Control-Allow-Methods", ADMIN_CORS_ALLOWED_METHODS);
      headers.set("Access-Control-Allow-Headers", ADMIN_CORS_ALLOWED_HEADERS);
      headers.set("Access-Control-Max-Age", "86400");
    }
  }
  return headers;
}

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

export async function normalizeJsonApiResponse(response, options = {}) {
  const headers = new Headers(response.headers || {});
  for (const name of PROXY_CORS_HEADER_NAMES) headers.delete(name);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store, max-age=0");
  mergeVaryHeader(headers, "Origin");
  if (options?.request) {
    const allowedOrigin = resolveAdminAllowedOrigin(
      options.request,
      options.env || null,
      options.runtimeConfig || null,
    );
    if (allowedOrigin) {
      headers.set("Access-Control-Allow-Origin", allowedOrigin);
      headers.set("Access-Control-Allow-Credentials", "true");
    }
  }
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
  const errorResponse = jsonError(code, message, response.status || 500, details);
  const errorHeaders = new Headers(errorResponse.headers);
  mergeVaryHeader(errorHeaders, "Origin");
  const allowedOrigin = options?.request
    ? resolveAdminAllowedOrigin(options.request, options.env || null, options.runtimeConfig || null)
    : "";
  if (allowedOrigin) {
    errorHeaders.set("Access-Control-Allow-Origin", allowedOrigin);
    errorHeaders.set("Access-Control-Allow-Credentials", "true");
  }
  return new Response(errorResponse.body, {
    status: errorResponse.status,
    headers: errorHeaders,
  });
}
