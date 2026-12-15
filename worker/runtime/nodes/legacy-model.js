import { hasOwnConfigKey, normalizeDistinctConfigKeyList } from "../../core/primitives.js";
import { Config } from "../config/defaults.js";
import { safeDecodeSegment, sanitizeProxyPath } from "../proxy/routing/path-model.js";
import {
  normalizePortText,
  targetNeedsDefaultPortCanonicalization,
} from "../proxy/transport/url-model.js";
import {
  normalizeDefaultMediaAuthMode,
  normalizeDefaultPlaybackInfoMode,
  normalizeDefaultRealClientIpMode,
  normalizeNodeMediaAuthMode,
  normalizeNodePlaybackInfoMode,
  normalizeNodeRealClientIpMode,
  readNodeMainVideoStreamMode,
} from "./policy-model.js";
import { normalizeHedgeProbePath, normalizeNodeHedgeProbePath } from "./target-model.js";

export const NODE_LEGACY_DIRECT_MODE_KEYS = ["proxyMode", "mode"];
export const NODE_LEGACY_DIRECT_BOOLEAN_KEYS = [
  "direct",
  "sourceDirect",
  "directSource",
  "direct2xx",
];
const NODE_LEGACY_METADATA_KEYS = ["wangpanMode", "videoThrottling", "interceptMs"];

export const PLAYBACK_RELAY_SEGMENT = "__playback-relay";
export const PLAYBACK_RELAY_QUERY_PARAM = "__pb_target";
export const PLAYBACK_ABSOLUTE_FALLBACK_QUERY_PARAM = "__pb_abs";

const PROXY_LINK_VARIANT_SEGMENTS = Object.freeze({
  main: "",
  proxy_a: "__proxy-a",
  proxy_b: "__proxy-b",
});

/** @param {Record<string, any>} [node] */
export function collectLegacyNodeState(node = {}) {
  /** @type {Record<string, any>} */
  const rawNode = node && typeof node === "object" && !Array.isArray(node) ? node : {};
  const legacyKeysPresent = [];
  let shouldAddToSourceDirectNodes = false;
  const topLevelPort = normalizePortText(rawNode.port);
  const linePortCount = Array.isArray(rawNode.lines)
    ? rawNode.lines.reduce((count, line) => count + (normalizePortText(line?.port) ? 1 : 0), 0)
    : 0;
  const defaultPortLineCount =
    Array.isArray(rawNode.lines) && rawNode.lines.length
      ? rawNode.lines.reduce((count, line) => {
          if (normalizePortText(line?.port) || topLevelPort) return count;
          return count + (targetNeedsDefaultPortCanonicalization(line?.target) ? 1 : 0);
        }, 0)
      : topLevelPort
        ? 0
        : String(rawNode.target || "")
            .split(",")
            .map((item) => item.trim())
            .filter(Boolean)
            .reduce(
              (count, target) => count + (targetNeedsDefaultPortCanonicalization(target) ? 1 : 0),
              0,
            );
  for (const key of NODE_LEGACY_DIRECT_MODE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawNode, key)) continue;
    legacyKeysPresent.push(key);
    const normalizedMode = String(rawNode[key] || "")
      .trim()
      .toLowerCase();
    if (["direct", "source-direct", "origin-direct", "node-direct"].includes(normalizedMode))
      shouldAddToSourceDirectNodes = true;
  }
  for (const key of NODE_LEGACY_DIRECT_BOOLEAN_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawNode, key)) continue;
    legacyKeysPresent.push(key);
    if (rawNode[key] === true) shouldAddToSourceDirectNodes = true;
  }
  for (const key of NODE_LEGACY_METADATA_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(rawNode, key)) continue;
    legacyKeysPresent.push(key);
  }
  return {
    legacyKeysPresent: normalizeDistinctConfigKeyList(legacyKeysPresent),
    shouldAddToSourceDirectNodes,
    topLevelPortPresent: topLevelPort !== null && topLevelPort !== "",
    linePortCount,
    defaultPortNodePresent: defaultPortLineCount > 0,
    defaultPortLineCount,
  };
}

export function resolveNodeVideoStreamPolicy(node) {
  const mode = readNodeMainVideoStreamMode(node);
  return {
    mode,
    forceVideoDirect: mode === "direct",
    forceVideoProxy: mode === "proxy",
  };
}

export function resolveDefaultPlaybackInfoModeFromLegacyConfig(config = {}) {
  if (hasOwnConfigKey(config, "defaultPlaybackInfoMode"))
    return normalizeDefaultPlaybackInfoMode(config?.defaultPlaybackInfoMode);
  if (Reflect.get(config, "playbackInfoAutoProxy") !== void 0)
    return Reflect.get(config, "playbackInfoAutoProxy") !== false ? "rewrite" : "passthrough";
  if (Reflect.get(config, "playbackInfoBlockWangpanProxy") !== void 0) return "rewrite";
  return Config.Defaults.DefaultPlaybackInfoMode;
}

export function resolveEffectiveNodeMediaAuthMode(node = {}, currentConfig = {}) {
  const nodeMode = hasOwnConfigKey(node, "mediaAuthMode")
    ? normalizeNodeMediaAuthMode(node.mediaAuthMode)
    : "auto";
  return nodeMode === "inherit"
    ? normalizeDefaultMediaAuthMode(currentConfig?.defaultMediaAuthMode)
    : nodeMode;
}

export function resolveEffectiveNodePlaybackInfoMode(node = {}, currentConfig = {}) {
  const nodeMode = hasOwnConfigKey(node, "playbackInfoMode")
    ? normalizeNodePlaybackInfoMode(node.playbackInfoMode)
    : "inherit";
  return nodeMode === "inherit"
    ? resolveDefaultPlaybackInfoModeFromLegacyConfig(currentConfig)
    : nodeMode;
}

export function resolveEffectiveNodeRealClientIpMode(node = {}, currentConfig = {}) {
  const nodeMode = hasOwnConfigKey(node, "realClientIpMode")
    ? normalizeNodeRealClientIpMode(node.realClientIpMode)
    : "inherit";
  return nodeMode === "inherit"
    ? normalizeDefaultRealClientIpMode(currentConfig?.defaultRealClientIpMode)
    : nodeMode;
}

export function resolveEffectiveNodeHedgeProbePath(node = {}, currentConfig = {}) {
  return (
    (hasOwnConfigKey(node, "hedgeProbePath")
      ? normalizeNodeHedgeProbePath(node.hedgeProbePath)
      : "") ||
    normalizeHedgeProbePath(currentConfig?.hedgeProbePath, Config.Defaults.HedgeProbePath)
  );
}

export function getRealClientIpHeaderMode(modeOrNode) {
  const nodeMode = normalizeDefaultRealClientIpMode(
    typeof modeOrNode === "string" ? modeOrNode : modeOrNode?.realClientIpMode,
  );
  if (nodeMode === "forward") return "full";
  if (nodeMode === "strip") return "real-ip-only";
  if (nodeMode === "disable") return "none";
  return "full";
}

export function normalizeProxyLinkVariant(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "proxy_a" || normalized === "__proxy-a") return "proxy_a";
  if (normalized === "proxy_b" || normalized === "__proxy-b") return "proxy_b";
  return "main";
}

export function getProxyLinkVariantSegment(linkVariant = "main") {
  return PROXY_LINK_VARIANT_SEGMENTS[normalizeProxyLinkVariant(linkVariant)] || "";
}

export function parseProxyLinkVariantSegment(segment = "") {
  const normalized = String(segment || "")
    .trim()
    .toLowerCase();
  if (!normalized) return "main";
  if (normalized === PROXY_LINK_VARIANT_SEGMENTS.proxy_a) return "proxy_a";
  if (normalized === PROXY_LINK_VARIANT_SEGMENTS.proxy_b) return "proxy_b";
  return "main";
}

export function consumeProxyLinkVariantPrefix(rawPath = "") {
  const text = String(rawPath || "");
  if (!text)
    return {
      linkVariant: "main",
      remaining: "",
      needsTrailingSlashRedirect: false,
    };
  const withLeadingSlash = text.startsWith("/") ? text : "/" + text;
  const pathParts = withLeadingSlash.split("/");
  const linkVariant = parseProxyLinkVariantSegment(safeDecodeSegment(pathParts[1] || ""));
  if (linkVariant === "main")
    return {
      linkVariant,
      remaining: sanitizeProxyPath(withLeadingSlash),
      needsTrailingSlashRedirect: false,
    };
  return {
    linkVariant,
    remaining: sanitizeProxyPath("/" + pathParts.slice(2).join("/")),
    needsTrailingSlashRedirect: pathParts.length === 2 && !withLeadingSlash.endsWith("/"),
  };
}
