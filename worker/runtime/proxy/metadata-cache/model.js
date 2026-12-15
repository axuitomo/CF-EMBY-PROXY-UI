import { hashStableText } from "../../../core/hashing.js";
import { serializeConfigValue } from "../../../core/primitives.js";
import { getCryptoSubtle } from "../../../core/runtime-globals.js";
import { normalizeNodeEntryMode, normalizeNodeTags } from "../../nodes/policy-model.js";
import {
  EMBY_IMAGE_PATH_REGEX,
  IMAGE_FILE_EXTENSION_REGEX,
  INTERNAL_PROXY_COOKIE_NAMES,
  STREAM_MANIFEST_EXTENSION_REGEX,
  SUBTITLE_EXTENSION_REGEX,
} from "../constants.js";
import { safeDecodeSegment, sanitizeProxyPath } from "../routing/path-model.js";
import { buildProxyPrefix } from "../routing/url-model.js";
import { stripCookieHeaderNames } from "../transport/cookies.js";
import {
  MEDIA_REDIRECT_SAFE_HEADER_NAMES,
  matchPrivateMediaAuthHeaderName,
  normalizeLooseHeaderEntries,
  normalizeWorkerCacheParamName,
} from "../transport/header-model.js";

const WORKER_CACHE_DROP_QUERY_PARAMS = new Set([
  "apikey",
  "accesstoken",
  "token",
  "authorization",
  "xembytoken",
  "xembyauthorization",
  "xmediabrowsertoken",
  "xmediabrowserauthorization",
  "deviceid",
  "xembydeviceid",
  "xembydevicename",
  "xembyclient",
  "xembyclientversion",
  "xmediabrowserdeviceid",
  "xmediabrowserdevicename",
  "xmediabrowserclient",
  "xmediabrowserclientversion",
  "client",
  "clientid",
  "devicename",
  "userid",
  "playsessionid",
  "sessionid",
]);

const WORKER_METADATA_CACHE_REVISION = "identity-http-v2";
const WORKER_METADATA_CONDITIONAL_HEADER_NAMES = Object.freeze([
  "Range",
  "If-None-Match",
  "If-Modified-Since",
]);
const WORKER_METADATA_MANIFEST_ALLOWED_PATHS = [
  /^\/Videos\/[^/]+\/(?:main|master|stream)\.m3u8$/i,
  /^\/Videos\/[^/]+\/(?:manifest|main|master|stream)\.mpd$/i,
  /^\/Audio\/[^/]+\/(?:main|master|stream)\.m3u8$/i,
];
const WORKER_METADATA_MANIFEST_ALLOWED_PARAMS = new Set([
  "mediasourceid",
  "static",
  "tag",
  "audiostreamindex",
  "subtitlestreamindex",
  "subtitlemethod",
  "starttimeticks",
]);

function shouldStripWorkerCacheQueryParam(name = "") {
  return WORKER_CACHE_DROP_QUERY_PARAMS.has(normalizeWorkerCacheParamName(name));
}

function normalizeWorkerCacheUrl(url) {
  const normalizedUrl = url instanceof URL ? new URL(url.toString()) : new URL(String(url || ""));
  normalizedUrl.hash = "";
  const keptParams = [];
  for (const [key, value] of normalizedUrl.searchParams.entries()) {
    if (shouldStripWorkerCacheQueryParam(key)) continue;
    keptParams.push([key, value]);
  }
  keptParams.sort((a, b) => {
    const keyDiff = a[0].localeCompare(b[0]);
    if (keyDiff !== 0) return keyDiff;
    return String(a[1]).localeCompare(String(b[1]));
  });
  normalizedUrl.search = "";
  for (const [key, value] of keptParams) normalizedUrl.searchParams.append(key, value);
  return normalizedUrl;
}

const workerMetadataCacheIdentityMemo = new WeakMap();

function collectWorkerMetadataCacheIdentity(request) {
  const cacheable = request !== null && typeof request === "object";
  if (cacheable) {
    const cached = workerMetadataCacheIdentityMemo.get(request);
    if (cached) return cached;
  }
  const identity = computeWorkerMetadataCacheIdentity(request);
  if (cacheable) workerMetadataCacheIdentityMemo.set(request, identity);
  return identity;
}

function computeWorkerMetadataCacheIdentity(request) {
  const requestUrl =
    request instanceof Request ? new URL(request.url) : new URL(String(request || ""));
  const queryEntries = [];
  for (const [rawName, rawValue] of requestUrl.searchParams.entries()) {
    const name = normalizeWorkerCacheParamName(rawName);
    if (!WORKER_CACHE_DROP_QUERY_PARAMS.has(name)) continue;
    queryEntries.push([name, String(rawValue)]);
  }
  queryEntries.sort((left, right) => {
    const nameDiff = left[0].localeCompare(right[0]);
    return nameDiff !== 0 ? nameDiff : left[1].localeCompare(right[1]);
  });
  const headers = request instanceof Request ? request.headers : new Headers();
  const headerEntries = [];
  for (const [rawName, rawValue] of headers.entries()) {
    const name = String(rawName || "")
      .trim()
      .toLowerCase();
    // SAFE 集合里的标准鉴权头要留下（isPotential... 对它们返回 false），
    // 非 SAFE 的名字才按关键字兜底识别。
    if (
      !name ||
      (!MEDIA_REDIRECT_SAFE_HEADER_NAMES.has(name) && !matchPrivateMediaAuthHeaderName(name))
    )
      continue;
    headerEntries.push([name, String(rawValue)]);
  }
  const cookie = stripCookieHeaderNames(headers.get("Cookie") || "", [
    "auth_token",
    ...INTERNAL_PROXY_COOKIE_NAMES,
  ]);
  if (cookie) headerEntries.push(["cookie", cookie]);
  headerEntries.sort((left, right) => {
    const nameDiff = left[0].localeCompare(right[0]);
    return nameDiff !== 0 ? nameDiff : left[1].localeCompare(right[1]);
  });
  return {
    queryEntries,
    headerEntries,
  };
}

export function hasWorkerMetadataPrivateIdentity(request) {
  const identity = collectWorkerMetadataCacheIdentity(request);
  return identity.queryEntries.length > 0 || identity.headerEntries.length > 0;
}

export async function buildWorkerMetadataCacheIdentityPartition(request) {
  const identity = collectWorkerMetadataCacheIdentity(request);
  const digest = await getCryptoSubtle().digest(
    "SHA-256",
    new TextEncoder().encode(serializeConfigValue(identity)),
  );
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function buildWorkerMetadataPrewarmIdentityPartition(request, targetUrl) {
  return await buildWorkerMetadataCacheIdentityPartition(
    new Request(targetUrl instanceof URL ? targetUrl.toString() : String(targetUrl || ""), {
      headers: request.headers,
    }),
  );
}

export function buildWorkerMetadataCachePolicyRevision(proxyPath = "", options = {}) {
  const isManifest = STREAM_MANIFEST_EXTENSION_REGEX.test(String(proxyPath || ""));
  return hashStableText(
    `${WORKER_METADATA_CACHE_REVISION}:${isManifest ? "manifest" : "asset"}:${isManifest ? Math.max(0, Number(options.prewarmCacheTtl) || 0) : Math.max(0, Number(options.imageCacheMaxAge) || 0)}`,
  );
}

export function buildWorkerMetadataCacheLookupRequest(cacheKey, sourceRequest) {
  if (!(cacheKey instanceof Request) || !(sourceRequest instanceof Request)) return null;
  if (sourceRequest.headers.has("If-Range")) return null;
  const headers = new Headers();
  for (const headerName of WORKER_METADATA_CONDITIONAL_HEADER_NAMES) {
    const value = sourceRequest.headers.get(headerName);
    if (value) headers.set(headerName, value);
  }
  return new Request(cacheKey.url, {
    method: "GET",
    headers,
  });
}

function normalizeMetadataCachePath(pathname = "") {
  const rawPath = String(pathname || "");
  const match = /\/(?:Videos|Audio)\/.+$/i.exec(rawPath);
  return match ? match[0] : rawPath;
}

function buildWorkerCacheKey(url) {
  try {
    return new Request(normalizeWorkerCacheUrl(url).toString(), { method: "GET" });
  } catch {
    return null;
  }
}

function buildOrderedNodeTargetList(nodeData = {}) {
  const lines = Array.isArray(nodeData?.lines) ? nodeData.lines.slice() : [];
  if (lines.length > 1) {
    const activeLineId = String(nodeData?.activeLineId || "").trim();
    if (activeLineId) {
      const activeIndex = lines.findIndex((line) => String(line?.id || "").trim() === activeLineId);
      if (activeIndex > 0) {
        const [activeLine] = lines.splice(activeIndex, 1);
        lines.unshift(activeLine);
      }
    }
  }
  if (lines.length > 0)
    return lines.map((line) => String(line?.target || "").trim()).filter(Boolean);
  return String(nodeData?.target || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export function buildNodeDerivedCacheRevision(nodeName = "", nodeData = {}) {
  const normalizedName = String(nodeName || "")
    .trim()
    .toLowerCase();
  const normalizedEntryMode = normalizeNodeEntryMode(nodeData?.entryMode);
  const headerEntries = normalizeLooseHeaderEntries(nodeData?.headers)
    .map(([rawName, rawValue]) => [
      String(rawName || "")
        .trim()
        .toLowerCase(),
      String(rawValue ?? "").trim(),
    ])
    .filter(([headerName]) => !!headerName)
    .sort((left, right) => {
      const nameDiff = left[0].localeCompare(right[0]);
      if (nameDiff !== 0) return nameDiff;
      return left[1].localeCompare(right[1]);
    });
  return hashStableText(
    serializeConfigValue({
      nodeName: normalizedName,
      entryMode: normalizedEntryMode,
      secret: normalizedEntryMode === "host_prefix" ? "" : String(nodeData?.secret || "").trim(),
      tags: normalizeNodeTags(nodeData?.tags, nodeData?.tag),
      remark: String(nodeData?.remark || "").trim(),
      activeLineId: String(nodeData?.activeLineId || "").trim(),
      orderedTargets: buildOrderedNodeTargetList(nodeData),
      headers: headerEntries,
      playbackInfoMode: String(nodeData?.playbackInfoMode || "")
        .trim()
        .toLowerCase(),
      mediaAuthMode: String(nodeData?.mediaAuthMode || "")
        .trim()
        .toLowerCase(),
      realClientIpMode: String(nodeData?.realClientIpMode || "")
        .trim()
        .toLowerCase(),
      routingDecisionMode: String(nodeData?.routingDecisionMode || "")
        .trim()
        .toLowerCase(),
      mainVideoStreamMode: String(
        nodeData?.mainVideoStreamMode || nodeData?.wangpanDirectMode || nodeData?.wangpanMode || "",
      )
        .trim()
        .toLowerCase(),
    }),
  );
}

export function buildCanonicalWorkerMetadataCacheKey(
  requestUrl,
  name,
  key,
  proxyPath = "/",
  options = {},
) {
  try {
    const identityPartition = String(options.identityPartition || "").trim();
    const cachePolicyRevision = String(options.cachePolicyRevision || "").trim();
    if (!identityPartition || !cachePolicyRevision) return null;
    const baseUrl =
      requestUrl instanceof URL
        ? new URL(requestUrl.toString())
        : new URL(String(requestUrl || ""));
    const safeProxyPath = sanitizeProxyPath(proxyPath);
    const canonicalUrl = new URL(baseUrl.origin);
    canonicalUrl.pathname = `${buildProxyPrefix(name, key, {
      linkVariant: "main",
      entryMode: options.entryMode,
    })}${safeProxyPath === "/" ? "/" : safeProxyPath}`;
    canonicalUrl.search = String(options.search || "");
    const nodeCacheRevision = String(options.nodeCacheRevision || "").trim();
    if (nodeCacheRevision) canonicalUrl.searchParams.set("__proxyrev", nodeCacheRevision);
    canonicalUrl.searchParams.set("__metadatarev", WORKER_METADATA_CACHE_REVISION);
    canonicalUrl.searchParams.set("__identity", identityPartition);
    canonicalUrl.searchParams.set("__policy", cachePolicyRevision);
    canonicalUrl.hash = "";
    return buildWorkerCacheKey(canonicalUrl);
  } catch {
    return null;
  }
}

function isTranscodingManifestUrl(url) {
  try {
    const normalizedUrl = url instanceof URL ? new URL(url.toString()) : new URL(String(url || ""));
    for (const [key, value] of normalizedUrl.searchParams.entries()) {
      const lowerKey = String(key || "").toLowerCase();
      const lowerValue = String(value || "").toLowerCase();
      if (lowerKey.includes("transcod") || lowerValue.includes("transcod")) return true;
    }
    return false;
  } catch {
    return true;
  }
}

function isWhitelistedMetadataManifestUrl(url) {
  try {
    const normalizedUrl = url instanceof URL ? new URL(url.toString()) : new URL(String(url || ""));
    const normalizedPath = normalizeMetadataCachePath(normalizedUrl.pathname || "");
    if (!STREAM_MANIFEST_EXTENSION_REGEX.test(normalizedPath)) return false;
    if (isTranscodingManifestUrl(normalizedUrl)) return false;
    if (!WORKER_METADATA_MANIFEST_ALLOWED_PATHS.some((rule) => rule.test(normalizedPath)))
      return false;
    for (const [key] of normalizedUrl.searchParams.entries()) {
      if (shouldStripWorkerCacheQueryParam(key)) continue;
      if (!WORKER_METADATA_MANIFEST_ALLOWED_PARAMS.has(normalizeWorkerCacheParamName(key)))
        return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function shouldWorkerCacheMetadataUrl(url) {
  try {
    const normalizedUrl = url instanceof URL ? new URL(url.toString()) : new URL(String(url || ""));
    const pathname = normalizedUrl.pathname || "";
    if (EMBY_IMAGE_PATH_REGEX.test(pathname) || IMAGE_FILE_EXTENSION_REGEX.test(pathname))
      return true;
    if (SUBTITLE_EXTENSION_REGEX.test(pathname)) return true;
    if (STREAM_MANIFEST_EXTENSION_REGEX.test(pathname))
      return isWhitelistedMetadataManifestUrl(normalizedUrl);
    return false;
  } catch {
    return false;
  }
}

export function isHeavyVideoBytePath(pathname = "") {
  const lowerPath = String(pathname || "").toLowerCase();
  if (!lowerPath) return false;
  if (/\.(?:mp4|m4v|mkv|mov|avi|wmv|flv|ts|m4s)(?:$|[?#])/.test(lowerPath)) return true;
  if (STREAM_MANIFEST_EXTENSION_REGEX.test(lowerPath) || SUBTITLE_EXTENSION_REGEX.test(lowerPath))
    return false;
  return (
    /\/videos\/[^/]+\/(?:stream|original|download|file)\b/.test(lowerPath) ||
    /\/items\/[^/]+\/download\b/.test(lowerPath)
  );
}

export function collectMetadataUrlStrings(input, collector = new Set(), depth = 0) {
  if (input === null || input === void 0 || depth > 5) return collector;
  if (typeof input === "string") {
    const value = input.trim();
    if (value && /^(?:https?:\/\/|\/)/i.test(value)) {
      const lowerValue = value.toLowerCase();
      const matchTarget = lowerValue.split(/[?#]/, 1)[0] || lowerValue;
      if (
        STREAM_MANIFEST_EXTENSION_REGEX.test(matchTarget) ||
        SUBTITLE_EXTENSION_REGEX.test(matchTarget) ||
        EMBY_IMAGE_PATH_REGEX.test(lowerValue) ||
        IMAGE_FILE_EXTENSION_REGEX.test(matchTarget)
      )
        collector.add(value);
    }
    return collector;
  }
  if (Array.isArray(input)) {
    input.slice(0, 24).forEach((item) => collectMetadataUrlStrings(item, collector, depth + 1));
    return collector;
  }
  if (typeof input === "object")
    Object.values(input)
      .slice(0, 32)
      .forEach((value) => collectMetadataUrlStrings(value, collector, depth + 1));
  return collector;
}

export function extractProxyItemId(proxyPath = "") {
  const match = /^\/Items\/([^/]+)(?:\/|$)/i.exec(String(proxyPath || ""));
  return match ? safeDecodeSegment(match[1]) : "";
}

export function rankMetadataWarmPath(pathname = "") {
  const lowerPath = String(pathname || "").toLowerCase();
  if (EMBY_IMAGE_PATH_REGEX.test(lowerPath) || IMAGE_FILE_EXTENSION_REGEX.test(lowerPath)) return 0;
  if (STREAM_MANIFEST_EXTENSION_REGEX.test(lowerPath)) return 1;
  if (SUBTITLE_EXTENSION_REGEX.test(lowerPath)) return 2;
  return 3;
}
