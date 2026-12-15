import { clampIntegerConfig } from "../../core/primitives.js";
import { Config } from "../config/defaults.js";

export function normalizeNodeMediaAuthMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "inherit") return "inherit";
  if (normalized === "emby") return "emby";
  if (normalized === "jellyfin") return "jellyfin";
  if (normalized === "passthrough") return "passthrough";
  return "auto";
}

export function normalizeNodeRealClientIpMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "inherit") return "inherit";
  if (normalized === "forward") return "forward";
  if (normalized === "strip") return "strip";
  if (normalized === "disable" || normalized === "none") return "disable";
  return "inherit";
}

export function normalizeNodePlaybackInfoMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "inherit") return "inherit";
  if (normalized === "rewrite") return "rewrite";
  if (normalized === "passthrough") return "passthrough";
  return "inherit";
}

export function normalizeNodeEntryMode(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "host_prefix"
    ? "host_prefix"
    : "kv_route";
}

export function isHostPrefixEntryMode(value = "") {
  return normalizeNodeEntryMode(value) === "host_prefix";
}

export function normalizeDefaultMediaAuthMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "emby") return "emby";
  if (normalized === "jellyfin") return "jellyfin";
  if (normalized === "passthrough") return "passthrough";
  return "auto";
}

export function normalizeDefaultPlaybackInfoMode(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "rewrite"
    ? "rewrite"
    : Config.Defaults.DefaultPlaybackInfoMode;
}

export function normalizeDefaultRealClientIpMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "strip") return "strip";
  if (normalized === "disable" || normalized === "none") return "disable";
  return "forward";
}

export function normalizeDnsIpSourceIpLimit(value) {
  return clampIntegerConfig(value, Config.Defaults.DnsIpSourceIpLimit, 1, 1e3);
}

export function normalizeNodeMainVideoStreamMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "direct") return "direct";
  if (normalized === "proxy") return "proxy";
  return "inherit";
}

export function readNodeMainVideoStreamMode(node = {}) {
  return normalizeNodeMainVideoStreamMode(
    node?.mainVideoStreamMode ?? node?.wangpanDirectMode ?? node?.wangpanMode,
  );
}

export function normalizeNodeTags(tags = [], legacyTag = "") {
  const source = Array.isArray(tags) ? tags : String(tags || "").split(/[,，\r\n]+/);
  const normalized = [];
  const seen = new Set();
  for (const value of [...source, legacyTag]) {
    const tag = String(value || "")
      .trim()
      .slice(0, 24);
    const key = tag.toLowerCase();
    if (!tag || seen.has(key)) continue;
    seen.add(key);
    normalized.push(tag);
    if (normalized.length >= 20) break;
  }
  return normalized;
}
