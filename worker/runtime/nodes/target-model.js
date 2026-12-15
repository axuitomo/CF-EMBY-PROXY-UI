import { hashStableText } from "../../core/hashing.js";
import { serializeConfigValue } from "../../core/primitives.js";
import { Config } from "../config/defaults.js";
import { sanitizeProxyPath } from "../proxy/routing/path-model.js";

export function normalizeTargetBasePath(pathname = "/") {
  const safePath = sanitizeProxyPath(pathname || "/");
  if (safePath === "/") return "";
  return safePath.replace(/\/+$/, "");
}

export function createTargetRecord(targetInput) {
  try {
    const targetUrl = targetInput instanceof URL ? targetInput : new URL(String(targetInput || ""));
    if (!["http:", "https:"].includes(targetUrl.protocol)) return null;
    const originText = String(targetUrl.origin || "").trim();
    if (!originText) return null;
    const normalizedBasePath = normalizeTargetBasePath(targetUrl.pathname);
    return {
      targetUrl,
      originText,
      normalizedBasePath,
      absoluteBasePrefix: `${originText}${normalizedBasePath}`,
    };
  } catch {
    return null;
  }
}

export function buildTargetRecordKey(targetRecord) {
  if (!isTargetRecord(targetRecord)) return "";
  return String(targetRecord.absoluteBasePrefix || targetRecord.originText || "").trim();
}

export function buildOrderedTargetSignatureFromRecords(targetRecords = []) {
  return hashStableText(
    serializeConfigValue(
      (Array.isArray(targetRecords) ? targetRecords : [])
        .map((record) => buildTargetRecordKey(record))
        .filter(Boolean),
    ),
  );
}

export function countDistinctTargetRecordKeys(targetRecords = []) {
  return new Set(
    (Array.isArray(targetRecords) ? targetRecords : [])
      .map((record) => buildTargetRecordKey(record))
      .filter(Boolean),
  ).size;
}

export function normalizeHedgeProbePath(value = "", fallback = Config.Defaults.HedgeProbePath) {
  const rawValue =
    String(value || fallback || "").trim() ||
    String(fallback || "/emby/system/ping").trim() ||
    "/emby/system/ping";
  try {
    return sanitizeProxyPath(new URL(rawValue, "https://hedge-probe.invalid").pathname || "/");
  } catch {
    return sanitizeProxyPath(rawValue);
  }
}

export function normalizeNodeHedgeProbePath(value = "") {
  const rawValue = String(value || "").trim();
  if (!rawValue) return "";
  return normalizeHedgeProbePath(rawValue, Config.Defaults.HedgeProbePath);
}

export function isTargetRecord(candidate) {
  return (
    !!candidate &&
    typeof candidate === "object" &&
    candidate.targetUrl instanceof URL &&
    typeof candidate.originText === "string" &&
    typeof candidate.normalizedBasePath === "string" &&
    typeof candidate.absoluteBasePrefix === "string"
  );
}

export function normalizeSearchText(search = "") {
  const text = String(search || "");
  if (!text) return "";
  return text.startsWith("?") ? text : `?${text}`;
}

export function shouldUseSegmentFastUpstreamBuilder(
  method = "GET",
  requestTraits = {},
  options = {},
) {
  const normalizedMethod = String(method || "GET").toUpperCase();
  if (normalizedMethod !== "GET" && normalizedMethod !== "HEAD") return false;
  if (requestTraits?.isSegment !== true) return false;
  if (requestTraits?.isWsUpgrade === true) return false;
  if (options.playbackRelayTargetUrl instanceof URL) return false;
  if (options.protocolFallbackRetry === true) return false;
  if (options.isExternalRedirect === true) return false;
  return true;
}
