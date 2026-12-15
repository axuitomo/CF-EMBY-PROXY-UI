import { applySecurityHeaders, mergeVaryHeader } from "../../../core/http.js";
import {
  LEGACY_PROXY_CONTEXT_COOKIE_MAX_AGE_SEC,
  LEGACY_PROXY_CONTEXT_COOKIE_NAME,
  LEGACY_PROXY_CONTEXT_FALLBACK_ROOTS,
} from "../constants.js";
import { safeDecodeSegment, sanitizeProxyPath } from "../routing/path-model.js";

const LEGACY_PROXY_CONTEXT_COOKIE_ATTRS = "Path=/; HttpOnly; Secure; SameSite=Lax";

export function parseCookieHeader(cookieHeader) {
  const map = new Map();
  if (!cookieHeader || typeof cookieHeader !== "string") return map;
  for (const rawPart of cookieHeader.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const eqIndex = part.indexOf("=");
    const key = (eqIndex === -1 ? part : part.slice(0, eqIndex)).trim();
    const value = eqIndex === -1 ? "" : part.slice(eqIndex + 1).trim();
    if (!key) continue;
    map.set(key, value);
  }
  return map;
}

function serializeCookieMap(cookieMap) {
  const parts = [];
  for (const [key, value] of cookieMap.entries())
    parts.push(value === "" ? key : `${key}=${value}`);
  return parts.join("; ");
}

function buildBlockedCookieSet(blockedCookieNames = []) {
  return new Set(
    (Array.isArray(blockedCookieNames) ? blockedCookieNames : [blockedCookieNames])
      .map((name) =>
        String(name || "")
          .trim()
          .toLowerCase(),
      )
      .filter(Boolean),
  );
}

function deleteBlockedCookies(cookieMap, blockedSet) {
  if (blockedSet.size <= 0) return;
  for (const key of cookieMap.keys())
    if (blockedSet.has(String(key).trim().toLowerCase())) cookieMap.delete(key);
}

export function stripCookieHeaderNames(cookieHeader, blockedCookieNames = []) {
  const blocked = buildBlockedCookieSet(blockedCookieNames);
  const cookieMap = parseCookieHeader(cookieHeader);
  deleteBlockedCookies(cookieMap, blocked);
  return serializeCookieMap(cookieMap) || null;
}

export function mergeAndSanitizeCookieHeaders(
  baseCookieHeader,
  extraCookieHeader,
  blockedCookieNames = ["auth_token"],
) {
  const blocked = buildBlockedCookieSet(blockedCookieNames);
  const merged = parseCookieHeader(baseCookieHeader);
  deleteBlockedCookies(merged, blocked);
  const extra = parseCookieHeader(extraCookieHeader);
  for (const [key, value] of extra.entries()) {
    if (blocked.has(String(key).trim().toLowerCase())) continue;
    merged.set(key, value);
  }
  return serializeCookieMap(merged) || null;
}

export function isLegacyProxyContextFallbackPath(pathname = "") {
  const segments = sanitizeProxyPath(pathname).split("/").filter(Boolean);
  if (segments.length === 0) return false;
  const topLevel = safeDecodeSegment(segments[0]).toLowerCase();
  return LEGACY_PROXY_CONTEXT_FALLBACK_ROOTS.has(topLevel);
}

export function buildLegacyProxyContextSetCookie(cookieValue = "") {
  const normalizedCookieValue = String(cookieValue || "").trim();
  if (!normalizedCookieValue) return buildLegacyProxyContextClearCookie();
  return `${LEGACY_PROXY_CONTEXT_COOKIE_NAME}=${normalizedCookieValue}; ${LEGACY_PROXY_CONTEXT_COOKIE_ATTRS}; Max-Age=${LEGACY_PROXY_CONTEXT_COOKIE_MAX_AGE_SEC}`;
}

export function buildLegacyProxyContextClearCookie() {
  return `${LEGACY_PROXY_CONTEXT_COOKIE_NAME}=; ${LEGACY_PROXY_CONTEXT_COOKIE_ATTRS}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

export function buildEmbyWebProxyDisabledResponse(requestMethod = "GET", dynamicCors = null) {
  const headers = dynamicCors ? new Headers(dynamicCors) : new Headers();
  headers.set("Content-Type", "text/plain; charset=utf-8");
  headers.set("Cache-Control", "no-store, max-age=0");
  applySecurityHeaders(headers);
  if (headers.get("Access-Control-Allow-Origin") !== "*") mergeVaryHeader(headers, "Origin");
  return new Response(requestMethod === "HEAD" ? null : "Not Found", {
    status: 404,
    headers,
  });
}
