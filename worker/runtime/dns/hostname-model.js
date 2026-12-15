import { createStructuredConfigError } from "../../core/errors.js";
import { normalizeHostnameText, parseHostnameCandidate } from "../../core/primitives.js";
import { isValidIpv4Address, isValidIpv6Address } from "./pool-model.js";

function normalizeHostPrefixDnsHostname(value = "") {
  const rawText = String(value || "")
    .trim()
    .toLowerCase();
  if (!rawText) return "";
  const text = rawText.endsWith(".") ? rawText.slice(0, -1) : rawText;
  if (!text || text.length > 253 || text.endsWith(".")) return "";
  if (/\s|[:/@*?#\\]/.test(text) || isValidIpv4Address(text) || isValidIpv6Address(text)) return "";
  if (text.split(".").some((label) => !isValidDnsLabelForHostPrefix(label))) return "";
  return text;
}

export function resolveConfiguredHost(env) {
  return normalizeHostPrefixDnsHostname(env?.HOST);
}

export function resolveConfiguredLegacyHost(env) {
  return normalizeHostnameText(env?.LEGACY_HOST);
}

export function getLegacyHostPrefixReservation(env) {
  const configuredHost = resolveConfiguredHost(env);
  const legacyHost = resolveConfiguredLegacyHost(env);
  const match = resolveHostPrefixMatch(legacyHost, configuredHost);
  if (!match?.prefix) return null;
  return {
    name: match.prefix.trim().toLowerCase(),
    reservedBy: legacyHost,
    reason: "legacy_host",
    legacyHost,
    host: configuredHost,
  };
}

export function isHostnameInsideZone(rawHostname, rawZoneName) {
  const hostname = normalizeHostnameText(rawHostname);
  const zoneName = normalizeHostnameText(rawZoneName);
  if (!hostname || !zoneName) return false;
  return hostname === zoneName || hostname.endsWith(`.${zoneName}`);
}

export function isValidDnsLabelForHostPrefix(value = "") {
  const text = String(value || "")
    .trim()
    .toLowerCase();
  if (!text || text.length > 63) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(text);
}

export function normalizeHostPrefixCnameTarget(value = "") {
  const text = String(value || "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "");
  if (!text || text.length > 253) return "";
  if (/\s|[:/@*]/.test(text) || isValidIpv4Address(text) || isValidIpv6Address(text)) return "";
  if (text.split(".").some((label) => !isValidDnsLabelForHostPrefix(label))) return "";
  return text;
}

export function getHostPrefixCnameTargetValidationError(value = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  if (normalizeHostPrefixCnameTarget(text)) return "";
  return "CNAME 指向必须是合法主机名，不能包含协议、端口、路径、通配符、空格或 IP 地址";
}

export function assertHostPrefixCnameTargetValid(
  value = "",
  field = "defaultHostPrefixCnameTarget",
) {
  const message = getHostPrefixCnameTargetValidationError(value);
  if (!message) return;
  throw createStructuredConfigError("HOST_PREFIX_CNAME_TARGET_INVALID", message, 400, {
    field,
    value: String(value || "").trim(),
  });
}

export function resolveHostPrefixCnameTarget(node = null, config = {}, hostRoot = "") {
  return (
    normalizeHostPrefixCnameTarget(node?.hostPrefixCnameTarget) ||
    normalizeHostPrefixCnameTarget(config?.defaultHostPrefixCnameTarget) ||
    normalizeHostnameText(hostRoot)
  );
}

export function resolveHostPrefixMatch(rawHostname = "", rawHost = "") {
  const hostname = normalizeHostnameText(rawHostname);
  const host = normalizeHostnameText(rawHost);
  if (!hostname || !host || hostname === host) return null;
  const suffix = `.${host}`;
  if (!hostname.endsWith(suffix)) return null;
  const prefix = hostname.slice(0, -suffix.length);
  if (!prefix || prefix.includes(".") || !isValidDnsLabelForHostPrefix(prefix)) return null;
  return {
    hostname,
    host,
    prefix,
  };
}

export function extractRouteHostnameInfo(pattern) {
  const rawPattern = String(pattern || "").trim();
  if (!rawPattern) return null;
  const slashIndex = rawPattern.indexOf("/");
  const rawHost = slashIndex === -1 ? rawPattern : rawPattern.slice(0, slashIndex);
  const path = slashIndex === -1 ? "" : rawPattern.slice(slashIndex);
  const parsed = parseHostnameCandidate(rawHost);
  if (!parsed) return null;
  return {
    ...parsed,
    path,
    pattern: rawPattern,
  };
}

export function scoreHostnameCandidate(hostname, options = {}) {
  const path = String(options.path || "");
  let score = 0;
  if (!options.wildcard) score += 100;
  if (hostname.includes(".workers.dev")) score -= 20;
  if (path === "/" || path === "/*") score += 20;
  else if (path.endsWith("*")) score += 10;
  else if (path) score += 4;
  score += hostname.split(".").length * 4;
  score -= Math.min(path.length, 30);
  return score;
}
