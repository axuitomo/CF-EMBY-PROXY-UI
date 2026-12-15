import { hasOwnConfigKey, normalizeNodeNameList } from "../../../core/primitives.js";
import {
  normalizeProtocolStrategy,
  resolveProtocolStrategyFromLegacyConfig,
} from "../../config/routing-model.js";
import { normalizeNodeTags, readNodeMainVideoStreamMode } from "../../nodes/policy-model.js";

export function reconcileNamedNodeSelection(currentSelection = [], options = {}) {
  const renameMapInput =
    options.renameMap instanceof Map
      ? options.renameMap
      : new Map(
          Object.entries(
            options.renameMap && typeof options.renameMap === "object" ? options.renameMap : {},
          ),
        );
  const renameMap = new Map();
  for (const [fromName, toName] of renameMapInput.entries()) {
    const fromKey = String(fromName || "")
      .trim()
      .toLowerCase();
    const nextName = String(toName || "").trim();
    if (!fromKey || !nextName) continue;
    renameMap.set(fromKey, nextName);
  }
  const removedKeys = new Set(
    normalizeNodeNameList(options.removedNames || []).map((name) => name.toLowerCase()),
  );
  const allowedNameMap =
    options.allowedNames === void 0
      ? null
      : new Map(
          normalizeNodeNameList(options.allowedNames || []).map((name) => [
            name.toLowerCase(),
            name,
          ]),
        );
  const nextSelection = [];
  const seen = new Set();
  for (const rawName of normalizeNodeNameList(currentSelection)) {
    const currentKey = rawName.toLowerCase();
    if (removedKeys.has(currentKey)) continue;
    const renamedName = renameMap.get(currentKey) || rawName;
    const nextKey = renamedName.toLowerCase();
    if (!nextKey || removedKeys.has(nextKey)) continue;
    if (allowedNameMap && !allowedNameMap.has(nextKey)) continue;
    if (seen.has(nextKey)) continue;
    seen.add(nextKey);
    nextSelection.push(allowedNameMap?.get(nextKey) || renamedName);
  }
  return nextSelection;
}

function isNodeDirectSourceEnabled(node) {
  const proxyMode = String(node?.proxyMode || node?.mode || "")
    .trim()
    .toLowerCase();
  if (["direct", "source-direct", "origin-direct", "node-direct"].includes(proxyMode)) return true;
  if (
    node?.direct === true ||
    node?.sourceDirect === true ||
    node?.directSource === true ||
    node?.direct2xx === true
  )
    return true;
  const explicitText = `${normalizeNodeTags(node?.tags, node?.tag).join(" ")} ${node?.remark || ""}`;
  return /(?:^|[\s[(【])(?:直连|source-direct|origin-direct|node-direct)(?:$|[\s\])】])/i.test(
    explicitText,
  );
}

export function isNodeVideoStreamDirectEnabled(node) {
  const mode = readNodeMainVideoStreamMode(node);
  if (mode === "direct") return true;
  if (mode === "proxy") return false;
  return isNodeDirectSourceEnabled(node);
}

export function resolveRedirectTarget(location, baseUrl) {
  if (!location) return null;
  try {
    const resolved = new URL(location, baseUrl instanceof URL ? baseUrl : String(baseUrl || ""));
    // 只放行 http/https：上游 Location 里的 javascript:/data: 等 scheme 不能下发给客户端。
    return ["http:", "https:"].includes(resolved.protocol) ? resolved : null;
  } catch {
    return null;
  }
}

export function isClientFollowableRedirectStatus(status) {
  // 304 没有 Location 语义；300/305/306 不作为可跟随重定向处理。
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

export function isExternalClientRedirectLocation(location, workerOrigin) {
  if (!location || !/^https?:\/\//i.test(location)) return false;
  try {
    const url = new URL(location);
    return !workerOrigin || url.origin !== workerOrigin;
  } catch {
    return false;
  }
}

export function stripClientRedirectCredentials(location, trustedBase = null) {
  // 上游 Location 里的 userinfo 会随客户端跳转暴露给浏览器与 Referer，下发前清掉；
  // 节点基址里配置的凭据属于运营方自己的信任边界，只有与基址完全一致时才保留。
  if (!/^https?:\/\//i.test(location)) return location;
  const base = trustedBase instanceof URL ? trustedBase : null;
  try {
    const url = new URL(location);
    if (!url.username && !url.password) return location;
    if (
      base &&
      url.origin === base.origin &&
      url.username === base.username &&
      url.password === base.password
    )
      return location;
    url.username = "";
    url.password = "";
    return url.toString();
  } catch {
    return location;
  }
}

export function normalizeRedirectMethod(status, method = "GET") {
  const upperMethod = String(method || "GET").toUpperCase();
  if (status === 303 && upperMethod !== "GET" && upperMethod !== "HEAD") return "GET";
  if ((status === 301 || status === 302) && upperMethod === "POST") return "GET";
  return upperMethod;
}

export function resolveProtocolRuntimeProfile(config = {}, options = {}) {
  const strategy = normalizeProtocolStrategy(
    hasOwnConfigKey(config, "protocolStrategy")
      ? config?.protocolStrategy
      : resolveProtocolStrategyFromLegacyConfig(config),
  );
  const hourUtc8 = Number.isFinite(Number(options.hourUtc8))
    ? Number(options.hourUtc8)
    : (new Date().getUTCHours() + 8) % 24;
  const isPeakHour = hourUtc8 >= 20 && hourUtc8 < 24;
  if (strategy === "aggressive")
    return {
      strategy,
      enableH2: true,
      enableH3: true,
      peakDowngrade: false,
      forceH1: false,
      isPeakHour,
    };
  if (strategy === "balanced")
    return {
      strategy,
      enableH2: true,
      enableH3: true,
      peakDowngrade: true,
      forceH1: isPeakHour,
      isPeakHour,
    };
  return {
    strategy: "compat",
    enableH2: false,
    enableH3: false,
    peakDowngrade: true,
    forceH1: true,
    isPeakHour,
  };
}
