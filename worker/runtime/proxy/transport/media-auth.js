import { normalizeNodeMediaAuthMode } from "../../nodes/policy-model.js";
import { INTERNAL_PROXY_COOKIE_NAMES } from "../constants.js";
import { parseCookieHeader, stripCookieHeaderNames } from "./cookies.js";
import {
  MEDIA_REDIRECT_STANDARD_AUTH_HEADER_NAMES,
  isPotentialPrivateMediaAuthCookieName,
  matchPrivateMediaAuthHeaderName,
  normalizeLooseHeaderEntries,
  normalizeWorkerCacheParamName,
} from "./header-model.js";

function getMediaAuthorizationScheme(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized.startsWith("emby ")) return "emby";
  if (normalized.startsWith("mediabrowser ")) return "mediabrowser";
  return "";
}

function rewriteMediaAuthorizationScheme(value = "", scheme = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  const suffix = text.replace(/^[^\s]+\s+/i, "").trim();
  if (!suffix) return text;
  if (scheme === "emby") return `Emby ${suffix}`;
  if (scheme === "mediabrowser") return `MediaBrowser ${suffix}`;
  return text;
}

function parseMediaAuthorizationAttributes(value = "") {
  const text = String(value || "").trim();
  if (!text) return {};
  const suffix = text.replace(/^[^\s]+\s+/i, "").trim();
  if (!suffix || !suffix.includes("=")) return {};
  const attributes = {};
  const pattern = /([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^,]+))/g;
  let match;
  while ((match = pattern.exec(suffix)) !== null) {
    const rawKey = String(match[1] || "")
      .trim()
      .toLowerCase();
    const rawValue = String(match[2] !== void 0 ? match[2] : match[3] || "").trim();
    if (!rawKey || !rawValue || Object.prototype.hasOwnProperty.call(attributes, rawKey)) continue;
    attributes[rawKey] = rawValue;
  }
  return attributes;
}

const SAFE_MEDIA_AUTH_METADATA_ATTRS = new Set([
  "client",
  "device",
  "deviceid",
  "version",
  "token",
]);

export function parseMediaAuthHeaderForCacheIdentity(value = "") {
  const text = String(value || "").trim();
  if (!text) return { isSafeMetadata: false, token: "" };
  const scheme = getMediaAuthorizationScheme(text);
  if (scheme) {
    const attributes = parseMediaAuthorizationAttributes(text);
    const allKeysSafe = Object.keys(attributes).every((key) =>
      SAFE_MEDIA_AUTH_METADATA_ATTRS.has(key),
    );
    if (!allKeysSafe) return { isSafeMetadata: false, token: "" };
    return { isSafeMetadata: true, token: String(attributes.token || "").trim() };
  }
  const bearerMatch = /^Bearer\s+(.+)$/i.exec(text);
  if (bearerMatch?.[1]) return { isSafeMetadata: true, token: bearerMatch[1].trim() };
  return { isSafeMetadata: false, token: "" };
}

export const MEDIA_REDIRECT_AUTH_QUERY_KEYS = new Set([
  "apikey",
  "accesstoken",
  "token",
  "authorization",
  "xembytoken",
  "xembyauthorization",
  "xmediabrowsertoken",
  "xmediabrowserauthorization",
]);

export const MEDIA_REDIRECT_DEVICE_QUERY_KEYS = new Set([
  "deviceid",
  "xembydeviceid",
  "xmediabrowserdeviceid",
]);

function hasRedirectQueryAlias(url, aliases) {
  const targetUrl = url instanceof URL ? url : null;
  if (!targetUrl || !(aliases instanceof Set)) return false;
  for (const key of targetUrl.searchParams.keys())
    if (aliases.has(normalizeWorkerCacheParamName(key))) return true;
  return false;
}

export function getLooseHeaderValue(headersLike, headerName = "") {
  if (headersLike instanceof Headers) return headersLike.get(headerName) || "";
  const normalizedTarget = String(headerName || "")
    .trim()
    .toLowerCase();
  for (const [rawName, rawValue] of normalizeLooseHeaderEntries(headersLike)) {
    if (
      String(rawName || "")
        .trim()
        .toLowerCase() !== normalizedTarget
    )
      continue;
    return String(rawValue ?? "");
  }
  return "";
}

function normalizeTransportHeaderValue(value = "") {
  const text = String(value ?? "")
    .replace(/[\r\n]+/g, " ")
    .trim();
  if (!text) return "";
  let safeValue = "";
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code === 9 || (code >= 32 && code <= 126) || (code >= 160 && code <= 255)) {
      safeValue += char;
      continue;
    }
    safeValue += encodeURIComponent(char);
  }
  return safeValue;
}

export function buildMutableHeadersFromLoose(headersLike) {
  const headers = new Headers();
  for (const [rawName, rawValue] of normalizeLooseHeaderEntries(headersLike)) {
    const headerName = String(rawName || "").trim();
    if (!headerName) continue;
    const headerValue = String(rawValue ?? "");
    try {
      headers.set(headerName, headerValue);
    } catch {
      const safeValue = normalizeTransportHeaderValue(headerValue);
      if (!safeValue) continue;
      try {
        headers.set(headerName, safeValue);
      } catch {}
    }
  }
  return headers;
}

const PRESIGNED_QUERY_PARAM_NAMES = new Set([
  "x-amz-signature",
  "x-amz-credential",
  "x-goog-signature",
  "x-oss-signature",
  "ossaccesskeyid",
  "x-obs-signature",
  "q-signature",
  "x-tos-signature",
  "x-tos-credential",
]);

const EXPIRING_URL_PARAM_NAMES = new Set(["expires", "expire", "exp", "deadline"]);
const EXPIRING_SIGNATURE_PARAM_NAMES = new Set([
  "token",
  "sign",
  "sig",
  "signature",
  "auth_key",
  "md5",
  "st",
]);

function collectNormalizedQueryKeySet(targetUrl) {
  try {
    const url = targetUrl instanceof URL ? targetUrl : new URL(String(targetUrl || ""));
    const keys = new Set();
    for (const rawKey of url.searchParams.keys()) {
      const key = String(rawKey || "")
        .trim()
        .toLowerCase();
      if (key) keys.add(key);
    }
    return keys;
  } catch {
    return null;
  }
}

export function isPresignedStorageUrl(targetUrl) {
  const keys = collectNormalizedQueryKeySet(targetUrl);
  if (!keys) return false;
  for (const key of PRESIGNED_QUERY_PARAM_NAMES) if (keys.has(key)) return true;
  if ((keys.has("awsaccesskeyid") || keys.has("googleaccessid")) && keys.has("signature"))
    return true;
  return keys.has("sig") && (keys.has("se") || keys.has("sv"));
}

export function isExpiringSignedUrl(targetUrl) {
  const keys = collectNormalizedQueryKeySet(targetUrl);
  if (!keys) return false;
  if (keys.has("auth_key") || keys.has("_upt")) return true;
  if (keys.has("wssecret") && keys.has("wstime")) return true;
  let hasExpiryParam = false;
  let hasSignatureParam = false;
  for (const key of keys) {
    if (EXPIRING_URL_PARAM_NAMES.has(key)) hasExpiryParam = true;
    if (EXPIRING_SIGNATURE_PARAM_NAMES.has(key)) hasSignatureParam = true;
    if (hasExpiryParam && hasSignatureParam) return true;
  }
  return false;
}

export function extractMediaRedirectAuth(headers, requestUrl = null) {
  const details = {
    token: "",
    deviceId: "",
  };
  for (const headerName of ["X-Emby-Token", "X-MediaBrowser-Token"]) {
    const value = getLooseHeaderValue(headers, headerName).trim();
    if (!value) continue;
    details.token = value;
    break;
  }
  for (const headerName of [
    "Authorization",
    "X-Emby-Authorization",
    "X-MediaBrowser-Authorization",
  ]) {
    const value = getLooseHeaderValue(headers, headerName).trim();
    if (!value) continue;
    const attributes = parseMediaAuthorizationAttributes(value);
    if (!details.token && attributes.token) details.token = attributes.token;
    if (!details.deviceId && attributes.deviceid) details.deviceId = attributes.deviceid;
    if (!details.token) {
      const bearerMatch = /^Bearer\s+(.+)$/i.exec(value);
      if (bearerMatch?.[1]) details.token = bearerMatch[1].trim();
    }
  }
  if (!details.deviceId)
    for (const headerName of ["X-Emby-Device-Id", "X-MediaBrowser-Device-Id"]) {
      const value = getLooseHeaderValue(headers, headerName).trim();
      if (!value) continue;
      details.deviceId = value;
      break;
    }
  // passthrough 模式不把查询 token 合成到 Authorization，需要从原始 URL 兜底读取。
  if (requestUrl instanceof URL) {
    if (!details.token) details.token = extractQueryMediaAuthToken(requestUrl);
    if (!details.deviceId)
      for (const [key, value] of requestUrl.searchParams.entries()) {
        if (!MEDIA_REDIRECT_DEVICE_QUERY_KEYS.has(normalizeWorkerCacheParamName(key))) continue;
        const trimmed = String(value || "").trim();
        if (!trimmed) continue;
        details.deviceId = trimmed;
        break;
      }
  }
  return details;
}

function hasNonMediaNonBearerAuthScheme(value = "") {
  const text = String(value || "").trim();
  if (!text) return false;
  return !getMediaAuthorizationScheme(text) && !/^Bearer\s+.+$/i.test(text);
}

function isRedirectableStandardMediaAuthorization(value = "") {
  const text = String(value || "").trim();
  if (!text) return true;
  if (/^Bearer\s+.+$/i.test(text)) return true;
  const attributes = parseMediaAuthorizationAttributes(text);
  return !!String(attributes.token || "").trim();
}

export function evaluateMediaClientRedirectAuthPolicy(headers, requestUrl = null) {
  const auth = extractMediaRedirectAuth(headers, requestUrl);
  const headerAuthHeaders = [];
  const cookieAuthHeaders = [];
  const remainingCookieHeader = stripCookieHeaderNames(
    getLooseHeaderValue(headers, "Cookie"),
    INTERNAL_PROXY_COOKIE_NAMES,
  );
  if (remainingCookieHeader) {
    for (const cookieName of parseCookieHeader(remainingCookieHeader).keys()) {
      if (!isPotentialPrivateMediaAuthCookieName(cookieName)) continue;
      cookieAuthHeaders.push("cookie");
      break;
    }
  }
  for (const headerName of MEDIA_REDIRECT_STANDARD_AUTH_HEADER_NAMES) {
    const value = getLooseHeaderValue(headers, headerName).trim();
    if (!value) continue;
    if (!isRedirectableStandardMediaAuthorization(value)) headerAuthHeaders.push(headerName);
  }
  for (const [headerName, value] of normalizeLooseHeaderEntries(headers)) {
    const normalizedName = String(headerName || "")
      .trim()
      .toLowerCase();
    const normalizedValue = String(value || "").trim();
    if (!normalizedName || !normalizedValue) continue;
    if (matchPrivateMediaAuthHeaderName(normalizedName)) headerAuthHeaders.push(normalizedName);
  }
  const uniqueHeaderAuthHeaders = [...new Set(headerAuthHeaders)];
  const uniqueCookieAuthHeaders = [...new Set(cookieAuthHeaders)];
  const hasToken = !!String(auth.token || "").trim();
  const hasQueryAuth = hasToken || !!String(auth.deviceId || "").trim();
  const hasHeaderAuth = uniqueHeaderAuthHeaders.length > 0;
  const hasCookieAuth = uniqueCookieAuthHeaders.length > 0;
  const hasNonRedirectableAuthScheme = hasNonMediaNonBearerAuthScheme(
    getLooseHeaderValue(headers, "Authorization"),
  );
  // 允许通过查询参数暴露 APIKEY/token：只要存在可用 token 且 Authorization 不是 Basic/自定义 scheme，
  // 即便同时携带私密头或 Cookie 也放行直连跳转；Basic/自定义 scheme 无法靠查询参数替代，回退 Worker 代理。
  const canDirect =
    !hasNonRedirectableAuthScheme && (hasToken || (!hasHeaderAuth && !hasCookieAuth));
  return {
    canDirect,
    reason: canDirect ? "" : "direct_transport_incompatible",
    headerAuthHeaders: uniqueHeaderAuthHeaders,
    cookieAuthHeaders: uniqueCookieAuthHeaders,
    hasQueryAuth,
    hasHeaderAuth,
    hasCookieAuth,
    auth,
  };
}

export function appendMediaRedirectAuthToUrl(targetUrl, headersOrPolicy, mediaAuthMode = "") {
  const safeUrl =
    targetUrl instanceof URL ? new URL(targetUrl.toString()) : new URL(String(targetUrl || ""));
  // 预签名对象存储或通用限时签名 URL 篡改查询参数会破坏签名或触发 403。
  if (isPresignedStorageUrl(safeUrl) || isExpiringSignedUrl(safeUrl)) return safeUrl;
  const auth =
    (headersOrPolicy && typeof headersOrPolicy === "object" && "auth" in headersOrPolicy
      ? headersOrPolicy
      : { auth: extractMediaRedirectAuth(headersOrPolicy) }
    ).auth || {};
  const effectiveMediaAuthMode = normalizeNodeMediaAuthMode(mediaAuthMode);
  // 依据 Jellyfin 12.2 的 AuthorizationContext：ApiKey 查询名不受 EnableLegacyAuthorization 限制
  // （2026-05-31 的迁移例程已把它默认关闭），而 api_key 查询名与 X-Emby-Token 头只在 legacy 开启时生效；
  // Emby 官方 API-Key 文档则只认 api_key 查询与 X-Emby-Token 头。
  // auto 无法确定上游版本，同时携带两种名字；上游忽略它不读的那个。
  const tokenQueryKeys =
    effectiveMediaAuthMode === "jellyfin"
      ? ["ApiKey"]
      : effectiveMediaAuthMode === "emby"
        ? ["api_key"]
        : ["api_key", "ApiKey"];
  // 逐名补全：Jellyfin 12 关闭 legacy 后只认 ApiKey，Emby 只认 api_key；
  // auto 模式即使已存在其中一个名字，也必须补上另一个，否则上游会忽略现存的名字。
  if (auth.token)
    for (const tokenQueryKey of tokenQueryKeys)
      if (!safeUrl.searchParams.has(tokenQueryKey))
        safeUrl.searchParams.set(tokenQueryKey, auth.token);
  // shortcut: DeviceId 查询参数不在 Emby 官方文档与 Jellyfin 源码的鉴权路径内（两家都只从
  // Authorization 头里取），这里只是为了老客户端仍能带上设备身份；若上游开始校验跳转 URL 的
  // 未知参数或收紧查询鉴权，就删掉这段。
  if (auth.deviceId && !hasRedirectQueryAlias(safeUrl, MEDIA_REDIRECT_DEVICE_QUERY_KEYS))
    safeUrl.searchParams.set("DeviceId", auth.deviceId);
  return safeUrl;
}

function formatMediaAuthorizationToken(token = "", encodeToken = false) {
  const safeToken = String(token || "")
    .trim()
    .replace(/["\\]/g, "");
  if (!safeToken) return "";
  return encodeToken ? encodeURIComponent(safeToken) : safeToken;
}

function buildMediaAuthorizationFromToken(scheme, token = "", options = {}) {
  const safeToken = formatMediaAuthorizationToken(token, options.encodeToken === true);
  if (!safeToken) return "";
  return `${scheme === "emby" ? "Emby" : "MediaBrowser"} Token="${safeToken}"`;
}

const QUERY_MEDIA_AUTH_TOKEN_KEYS = ["api_key", "ApiKey"];

// 查询参数可携带 CR/LF 或非 Latin-1 字符，直接写进请求头会抛异常；这类值不是合法 token，忽略。
function isSafeMediaAuthTokenValue(value = "") {
  for (const char of value) {
    const code = char.codePointAt(0);
    // 只接受可安全写进请求头的区间（拒绝控制字符与非 Latin-1）。
    if (code < 0x20 || code > 0xff) return false;
  }
  return true;
}

export function extractQueryMediaAuthToken(requestUrl) {
  if (!(requestUrl instanceof URL)) return "";
  for (const key of QUERY_MEDIA_AUTH_TOKEN_KEYS) {
    const value = String(requestUrl.searchParams.get(key) || "").trim();
    if (value && isSafeMediaAuthTokenValue(value)) return value;
  }
  return "";
}

export function normalizeMediaAuthHeaders(headers, nodeMediaAuthMode = "auto", queryToken = "") {
  const mediaAuthMode = normalizeNodeMediaAuthMode(nodeMediaAuthMode);
  if (mediaAuthMode === "passthrough") return headers;
  const standardAuthorization = headers.get("Authorization")?.trim() || "";
  if (hasNonMediaNonBearerAuthScheme(standardAuthorization)) return headers;
  const legacyEmbyAuthorization = headers.get("X-Emby-Authorization")?.trim() || "";
  const mediaBrowserAuthorization = headers.get("X-MediaBrowser-Authorization")?.trim() || "";
  const standardScheme = getMediaAuthorizationScheme(standardAuthorization);
  const mediaBrowserScheme = getMediaAuthorizationScheme(mediaBrowserAuthorization);
  const legacyEmbyScheme = getMediaAuthorizationScheme(legacyEmbyAuthorization);
  const fixedScheme =
    mediaAuthMode === "emby" ? "emby" : mediaAuthMode === "jellyfin" ? "mediabrowser" : "";
  // Jellyfin 12（EnableLegacyAuthorization 默认关闭）只认 Authorization 头；Emby 与旧版 Jellyfin
  // 仍可从 X-Emby-Token / api_key 取 token。auto 模式也无法确定上游，因此同样补一个 MediaBrowser
  // scheme，原 token 载体保留，让两种上游都能鉴权。
  const synthesisScheme = fixedScheme || "mediabrowser";
  let canonicalAuthorization = standardScheme
    ? standardAuthorization
    : mediaBrowserScheme
      ? mediaBrowserAuthorization
      : legacyEmbyScheme
        ? legacyEmbyAuthorization
        : "";
  const availableToken =
    getLooseHeaderValue(headers, "X-Emby-Token").trim() ||
    getLooseHeaderValue(headers, "X-MediaBrowser-Token").trim();
  const encodeToken = mediaAuthMode === "jellyfin";
  if (!canonicalAuthorization) {
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(standardAuthorization);
    canonicalAuthorization = buildMediaAuthorizationFromToken(
      synthesisScheme,
      availableToken || (bearerMatch ? bearerMatch[1] : "") || String(queryToken || "").trim(),
      { encodeToken },
    );
  } else if (!parseMediaAuthorizationAttributes(canonicalAuthorization).token) {
    // 旧版客户端把 token 放在 X-Emby-Token / X-MediaBrowser-Token / 查询参数，Authorization 只带设备信息；
    // Jellyfin 12 只认 Authorization 里的 Token 属性，这里把 token 合并进去完成迁移。
    const missingToken =
      availableToken ||
      parseMediaAuthorizationAttributes(legacyEmbyAuthorization).token ||
      String(queryToken || "").trim();
    const safeToken = formatMediaAuthorizationToken(missingToken, encodeToken);
    if (safeToken) {
      canonicalAuthorization = `${canonicalAuthorization.replace(/,\s*$/, "")}, Token="${safeToken}"`;
    }
  }
  if (!canonicalAuthorization) return headers;
  const recognizedScheme = standardScheme || mediaBrowserScheme || legacyEmbyScheme || "";
  // auto 无法确定上游版本：Emby scheme 被 Jellyfin 12 拒绝，MediaBrowser scheme 两者都接受。
  const targetScheme =
    fixedScheme || (recognizedScheme === "emby" ? "mediabrowser" : recognizedScheme);
  canonicalAuthorization = rewriteMediaAuthorizationScheme(canonicalAuthorization, targetScheme);
  headers.set("Authorization", canonicalAuthorization);
  // X-Emby-Authorization 是 Emby 与 Jellyfin ≤11 的旧别名；显式 jellyfin 模式会删除
  // X-Emby-Authorization 与 X-MediaBrowser-Authorization，但保留 X-Emby-Token / X-MediaBrowser-Token
  // （Jellyfin 12 关闭 legacy 时会自动忽略）。其余非 passthrough 模式保留 X-Emby-Authorization。
  if (mediaAuthMode === "jellyfin") headers.delete("X-Emby-Authorization");
  else headers.set("X-Emby-Authorization", canonicalAuthorization);
  headers.delete("X-MediaBrowser-Authorization");
  return headers;
}

export function stripSensitiveProxyAuthHeaders(headers, options = {}) {
  if (!(headers instanceof Headers)) return headers;
  const dropTokenHeaders = options.dropTokenHeaders !== false;
  ["Authorization", "X-Emby-Authorization", "X-MediaBrowser-Authorization"].forEach((name) =>
    headers.delete(name),
  );
  if (dropTokenHeaders)
    ["X-Emby-Token", "X-MediaBrowser-Token"].forEach((name) => headers.delete(name));
  return headers;
}

function buildMediaRoutingCapabilityMatrix() {
  const matrix = {};
  for (const deliveryMode of ["direct", "proxy"]) {
    matrix[deliveryMode] = {};
    for (const authCarrier of ["none", "query", "header", "cookie"]) {
      matrix[deliveryMode][authCarrier] = {};
      for (const redirectScope of ["none", "same_origin", "external"])
        matrix[deliveryMode][authCarrier][redirectScope] = {
          deliveryMode,
          authCarrier,
          redirectScope,
          clientVisibleRedirect: deliveryMode === "direct" && redirectScope !== "none",
          workerFollowRedirect: deliveryMode === "proxy",
          reasonCode:
            deliveryMode === "direct"
              ? redirectScope === "none"
                ? "entry_direct"
                : "client_redirect"
              : "worker_follow_redirect",
        };
    }
  }
  return Object.freeze(matrix);
}

export const MEDIA_ROUTING_CAPABILITY_MATRIX = buildMediaRoutingCapabilityMatrix();

export function resolveExternalRedirectAuth(execution, transport) {
  const policy =
    transport?.clientRedirectAuthPolicy ||
    evaluateMediaClientRedirectAuthPolicy(
      transport?.newHeaders || execution.request.headers,
      execution?.requestUrl,
    );
  if (transport && typeof transport === "object") transport.clientRedirectAuthPolicy = policy;
  return {
    policy,
    mode: execution.effectiveMediaAuthMode,
    canDirect: policy.canDirect === true,
  };
}
