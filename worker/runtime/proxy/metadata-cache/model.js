import { hashStableText, hashStableText64 } from "../../../core/hashing.js";
import { serializeConfigValue } from "../../../core/primitives.js";
import { normalizeNodeEntryMode } from "../../nodes/policy-model.js";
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
import { parseMediaAuthHeaderForCacheIdentity } from "../transport/media-auth.js";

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
// .m3u8 一律不入 Worker 缓存、不预热（动态/会话相关参数易串用，且改写开销大于收益）；仅保留白名单 .mpd。
const WORKER_METADATA_MANIFEST_ALLOWED_PATHS = [
  /^\/Videos\/[^/]+\/(?:manifest|main|master|stream)\.mpd$/i,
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

export function normalizeWorkerCacheUrl(url) {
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

export function collectWorkerMetadataCacheIdentity(request) {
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

// 无鉴权身份的公开资源共用一个分区，省掉对每个图片/字幕请求的哈希开销。
export const PUBLIC_METADATA_IDENTITY_PARTITION = "public";

const IMAGE_CACHE_DIRECT_TOKEN_QUERY_KEYS = new Set([
  "apikey",
  "accesstoken",
  "token",
  "xembytoken",
  "xmediabrowsertoken",
]);
const IMAGE_CACHE_AUTH_HEADER_QUERY_KEYS = new Set([
  "authorization",
  "xembyauthorization",
  "xmediabrowserauthorization",
]);
const IMAGE_CACHE_DIRECT_TOKEN_HEADERS = new Set(["x-emby-token", "x-mediabrowser-token"]);
const IMAGE_CACHE_AUTH_HEADERS = new Set([
  "authorization",
  "x-emby-authorization",
  "x-mediabrowser-authorization",
]);

function normalizeImageMetadataIdentity(identity) {
  const tokenSet = new Set();
  const extra = [];
  for (const [name, rawValue] of identity.queryEntries) {
    if (IMAGE_CACHE_DIRECT_TOKEN_QUERY_KEYS.has(name)) {
      const value = String(rawValue || "").trim();
      if (value) tokenSet.add(value);
      continue;
    }
    if (IMAGE_CACHE_AUTH_HEADER_QUERY_KEYS.has(name)) {
      const parsed = parseMediaAuthHeaderForCacheIdentity(rawValue);
      if (parsed.isSafeMetadata) {
        if (parsed.token) tokenSet.add(parsed.token);
        continue;
      }
      extra.push(["q:" + name, String(rawValue)]);
    }
  }
  for (const [name, rawValue] of identity.headerEntries) {
    if (IMAGE_CACHE_DIRECT_TOKEN_HEADERS.has(name)) {
      const value = String(rawValue || "").trim();
      if (value) tokenSet.add(value);
      continue;
    }
    if (IMAGE_CACHE_AUTH_HEADERS.has(name)) {
      const parsed = parseMediaAuthHeaderForCacheIdentity(rawValue);
      if (parsed.isSafeMetadata) {
        if (parsed.token) tokenSet.add(parsed.token);
        continue;
      }
    }
    extra.push([name, String(rawValue)]);
  }
  if (tokenSet.size === 0 && extra.length === 0) return null;
  return {
    v: "img-tok-v1",
    tokens: [...tokenSet].sort(),
    extra: extra.sort((left, right) =>
      left[0] !== right[0] ? left[0].localeCompare(right[0]) : left[1].localeCompare(right[1]),
    ),
  };
}

// shortcut: 身份分区用同步 64 位 FNV-1a 而不是 SHA-256，换取热路径上每次请求约 20µs 的
// crypto.subtle 往返；碰撞只会让两个身份共用同一份元数据缓存条目（内容仍是同源同路径的
// 响应），不是鉴权判定本身。分区仍是"凭证不进缓存键"的唯一载体：入参经 normalizeWorkerCacheUrl
// 剥离后，只有这里保留按身份的区分，所以要么保持 ≥64 位，要么换回 SHA-256。
export function buildWorkerMetadataCacheIdentityPartition(request, options = {}) {
  const identity = collectWorkerMetadataCacheIdentity(request);
  if (identity.queryEntries.length === 0 && identity.headerEntries.length === 0)
    return PUBLIC_METADATA_IDENTITY_PARTITION;
  const payload =
    options?.isImage === true ? normalizeImageMetadataIdentity(identity) || identity : identity;
  return hashStableText64(serializeConfigValue(payload));
}

export function buildWorkerMetadataPrewarmIdentityPartition(request, targetUrl) {
  const resolvedUrl = targetUrl instanceof URL ? targetUrl.toString() : String(targetUrl || "");
  let isImage = false;
  try {
    const pathname = targetUrl instanceof URL ? targetUrl.pathname : new URL(resolvedUrl).pathname;
    isImage = EMBY_IMAGE_PATH_REGEX.test(pathname) || IMAGE_FILE_EXTENSION_REGEX.test(pathname);
  } catch {}
  return buildWorkerMetadataCacheIdentityPartition(
    new Request(resolvedUrl, {
      headers: request.headers,
    }),
    { isImage },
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
    if (/\.m3u8$/i.test(normalizedPath)) return false;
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
  if (
    /\.(?:mp4|m4v|mkv|mov|avi|wmv|flv|ts|m4s|fmp4|cmfv|cmfa)(?:$|[?#])/.test(lowerPath) ||
    /\/(?:hls\d*|dash)\/[^?#]*\.(?:aac|ac3|ec3)(?:$|[?#])/.test(lowerPath)
  )
    return true;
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
