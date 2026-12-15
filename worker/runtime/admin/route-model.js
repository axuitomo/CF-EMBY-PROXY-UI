import {
  getHostPrefixCnameTargetValidationError,
  getLegacyHostPrefixReservation,
  isValidDnsLabelForHostPrefix,
} from "../dns/hostname-model.js";
import { extractColoCodeFromCfRay, resolveCountryNameFromCode } from "../dns/pool-model.js";
import { isHostPrefixEntryMode } from "../nodes/policy-model.js";
import { safeDecodeSegment, sanitizeProxyPath } from "../proxy/routing/path-model.js";

function normalizeAdminPath(value) {
  const fallback = "/admin";
  const raw = String(value || "").trim();
  if (!raw) return fallback;
  let normalized = sanitizeProxyPath(raw);
  normalized = normalized.replace(/\/{2,}/g, "/");
  if (normalized.length > 1) normalized = normalized.replace(/\/+$/, "");
  if (!normalized || normalized === "/" || normalized.toLowerCase().startsWith("/api"))
    return fallback;
  return normalized;
}

export function pathnameMatchesPrefix(pathname, prefix) {
  const safePath = sanitizeProxyPath(pathname || "/");
  const safePrefix = sanitizeProxyPath(prefix || "/");
  return safePath === safePrefix || safePath.startsWith(safePrefix + "/");
}

export function pathnameMatchesExactOrTrailingSlash(pathname, targetPath) {
  const safePath = sanitizeProxyPath(pathname || "/");
  const safeTargetPath = sanitizeProxyPath(targetPath || "/");
  if (!safeTargetPath || safeTargetPath === "/") return safePath === safeTargetPath;
  return safePath === safeTargetPath || safePath === `${safeTargetPath}/`;
}

export function getAdminPath(env) {
  return normalizeAdminPath(env?.ADMIN_PATH);
}

export function buildAdminLoginPath(adminPath = "/admin") {
  const normalizedAdminPath = normalizeAdminPath(adminPath);
  return normalizedAdminPath === "/" ? "/login" : `${normalizedAdminPath}/login`;
}

export function getAdminLoginPath(env) {
  return buildAdminLoginPath(getAdminPath(env));
}

function getReservedNodeNameEntries(env) {
  const adminPath = getAdminPath(env);
  const normalizedAdminPath = sanitizeProxyPath(adminPath).toLowerCase();
  const entries = [];
  const segments = normalizedAdminPath
    .split("/")
    .filter(Boolean)
    .map((segment) => safeDecodeSegment(segment).toLowerCase());
  if (segments.length === 1 && segments[0])
    entries.push({
      name: segments[0],
      reservedBy: adminPath,
      reason: "admin_path",
    });
  if (normalizedAdminPath === "/admin")
    entries.push({
      name: "api",
      reservedBy: "/api/auth/login",
      reason: "legacy_admin_login",
    });
  return entries;
}

function getReservedNodeNameConflict(name, env) {
  const normalizedName = String(name || "")
    .trim()
    .toLowerCase();
  if (!normalizedName) return null;
  return getReservedNodeNameEntries(env).find((entry) => entry.name === normalizedName) || null;
}

function isPersistableNodeInput(node = {}) {
  if (!String(node?.name || "").trim()) return false;
  if (String(node?.target || "").trim()) return true;
  return Array.isArray(node?.lines) && node.lines.length > 0;
}

export function findReservedNodeNameConflict(nodes, env) {
  const list = Array.isArray(nodes) ? nodes : [nodes];
  for (const node of list) {
    if (!isPersistableNodeInput(node)) continue;
    if (isHostPrefixEntryMode(node?.entryMode)) continue;
    const conflict = getReservedNodeNameConflict(node?.name, env);
    if (!conflict) continue;
    return {
      ...conflict,
      name: String(node?.name || "")
        .trim()
        .toLowerCase(),
    };
  }
  return null;
}

function getHostPrefixNodeValidationError(node = {}, env = null) {
  if (!isHostPrefixEntryMode(node?.entryMode)) return null;
  const name = String(node?.name || "")
    .trim()
    .toLowerCase();
  if (!name)
    return {
      code: "HOST_PREFIX_REQUIRED",
      message: "域名前缀不能为空",
      name,
    };
  if (!isValidDnsLabelForHostPrefix(name))
    return {
      code: "HOST_PREFIX_INVALID",
      message: "域名前缀仅支持小写字母、数字、连字符，且不能以下划线、点或连字符结尾",
      name,
    };
  const legacyHostReservation = getLegacyHostPrefixReservation(env);
  if (legacyHostReservation && legacyHostReservation.name === name)
    return {
      code: "HOST_PREFIX_RESERVED_BY_LEGACY_HOST",
      message: "该域名前缀已被旧部署子域兼容入口保留，请更换后重试",
      name,
      reservedBy: legacyHostReservation.reservedBy,
      reason: legacyHostReservation.reason,
      legacyHost: legacyHostReservation.legacyHost,
      host: legacyHostReservation.host,
    };
  const cnameTargetError = getHostPrefixCnameTargetValidationError(node?.hostPrefixCnameTarget);
  if (cnameTargetError)
    return {
      code: "HOST_PREFIX_CNAME_TARGET_INVALID",
      message: cnameTargetError,
      field: "hostPrefixCnameTarget",
      value: String(node?.hostPrefixCnameTarget || "").trim(),
      name,
    };
  return null;
}

export function findHostPrefixNodeValidationError(nodes, env = null) {
  const list = Array.isArray(nodes) ? nodes : [nodes];
  for (const node of list) {
    if (!isPersistableNodeInput(node)) continue;
    const error = getHostPrefixNodeValidationError(node, env);
    if (error) return error;
  }
  return null;
}

export function getAdminCookiePath(env) {
  const adminPath = getAdminPath(env);
  return adminPath === "/" ? "/" : adminPath;
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function serializeInlineJson(value) {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

export function buildInitHealth(env, resolvedPaths = null) {
  const missing = [];
  if (!env?.JWT_SECRET) missing.push("JWT_SECRET");
  if (!env?.ADMIN_PASS) missing.push("ADMIN_PASS");
  const adminPath =
    typeof resolvedPaths?.adminPath === "string" ? resolvedPaths.adminPath : getAdminPath(env);
  const loginPath =
    typeof resolvedPaths?.loginPath === "string"
      ? resolvedPaths.loginPath
      : buildAdminLoginPath(adminPath);
  return {
    ok: missing.length === 0,
    missing,
    adminPath,
    loginPath,
    message: missing.length ? `系统未初始化：缺少 ${missing.join("、")}。` : "系统初始化检查通过。",
  };
}

export function buildInitHealthBannerHtml(initHealth) {
  if (!initHealth || initHealth.ok) return "";
  const missingText =
    Array.isArray(initHealth.missing) && initHealth.missing.length
      ? initHealth.missing
          .map(
            (item) =>
              `<code class="rounded bg-amber-100/80 px-1.5 py-0.5 text-[11px] font-semibold text-amber-700">${escapeHtml(item)}</code>`,
          )
          .join(" ")
      : `<code class="rounded bg-amber-100/80 px-1.5 py-0.5 text-[11px] font-semibold text-amber-700">UNKNOWN</code>`;
  return `<div id="init-health-banner" class="mx-4 mt-4 rounded-2xl border border-amber-200 bg-amber-50/95 px-4 py-3 text-sm text-amber-900 shadow-sm"><div class="flex flex-col gap-1 md:flex-row md:items-center md:justify-between"><div class="font-semibold">系统未初始化</div><div class="text-xs text-amber-700">管理入口：${escapeHtml(initHealth.adminPath || "/admin")}</div></div><p class="mt-2 leading-6">检测到关键环境变量缺失：${missingText}</p><p class="mt-1 text-xs leading-5 text-amber-700">请先在 Cloudflare Worker 环境变量中补齐后再使用管理台登录与敏感操作。</p></div>`;
}

export function resolveRequestColoCode(request) {
  return (
    String(request?.cf?.colo || "")
      .trim()
      .toUpperCase() || "UNKNOWN"
  );
}

export function resolveResponseColoCode(response) {
  return extractColoCodeFromCfRay(
    String(response?.headers?.get?.("CF-RAY") || response?.headers?.get?.("cf-ray") || "").trim(),
  );
}

function resolveRequestCountryCode(request) {
  return (
    String(request?.cf?.country || "")
      .trim()
      .toUpperCase() || "UNKNOWN"
  );
}

export function resolveRequestCountryMeta(request) {
  const countryCode = resolveRequestCountryCode(request);
  return {
    countryCode,
    countryName: resolveCountryNameFromCode(countryCode),
  };
}
