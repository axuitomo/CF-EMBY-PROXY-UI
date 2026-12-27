export function normalizeWorkerCacheParamName(name = "") {
  return String(name || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "");
}

export const MEDIA_REDIRECT_STANDARD_AUTH_HEADER_NAMES = new Set([
  "authorization",
  "x-emby-authorization",
]);

const MEDIA_REDIRECT_TOKEN_HEADER_NAMES = new Set(["x-emby-token", "x-mediabrowser-token"]);
const MEDIA_REDIRECT_DEVICE_HEADER_NAMES = new Set([
  "x-emby-device-id",
  "x-mediabrowser-device-id",
]);

export const MEDIA_REDIRECT_SAFE_HEADER_NAMES = new Set([
  ...MEDIA_REDIRECT_STANDARD_AUTH_HEADER_NAMES,
  ...MEDIA_REDIRECT_TOKEN_HEADER_NAMES,
  ...MEDIA_REDIRECT_DEVICE_HEADER_NAMES,
]);

function normalizeHeaderEntryIterable(iterable) {
  const entries = [];
  for (const item of iterable) {
    if (!Array.isArray(item) || item.length < 2) continue;
    entries.push([String(item[0] || ""), String(item[1] ?? "")]);
  }
  return entries;
}

export function normalizeLooseHeaderEntries(headersLike) {
  if (headersLike instanceof Headers) return [...headersLike.entries()];
  if (headersLike && typeof headersLike === "object" && typeof headersLike.entries === "function")
    try {
      return normalizeHeaderEntryIterable(headersLike.entries());
    } catch {}
  if (
    headersLike &&
    typeof headersLike === "object" &&
    typeof headersLike[Symbol.iterator] === "function"
  )
    try {
      return normalizeHeaderEntryIterable(headersLike);
    } catch {}
  if (Array.isArray(headersLike)) return normalizeHeaderEntryIterable(headersLike);
  if (headersLike && typeof headersLike === "object")
    return Object.entries(headersLike).map(([key, value]) => [
      String(key || ""),
      String(value ?? ""),
    ]);
  return [];
}

const PRIVATE_MEDIA_AUTH_NAME_KEYWORDS = [
  "authorization",
  "api-key",
  "apikey",
  "access-key",
  "accesskey",
  "access-token",
  "accesstoken",
  "session",
  "credential",
  "signature",
  "secret",
  "auth",
  "token",
];

const PRIVATE_MEDIA_AUTH_COOKIE_KEYWORDS = [
  "emby",
  "jellyfin",
  "mediabrowser",
  "api_key",
  ...PRIVATE_MEDIA_AUTH_NAME_KEYWORDS,
];

// Emby/Jellyfin 服务端只从 Authorization/X-Emby-Token 头或 api_key/ApiKey 查询取 token，不使用 Cookie；
// 这里按名字特征兜底识别客户端把凭据放进 Cookie 的情况。
// 关键字全是小写、无正则元字符；一条预编译正则比逐个 includes 便宜，
// 并且在未命中时是一次线性扫描而不是 13 次。
const PRIVATE_MEDIA_AUTH_NAME_PATTERN = new RegExp(PRIVATE_MEDIA_AUTH_NAME_KEYWORDS.join("|"));
// 精确无歧义的自定义私有鉴权头：避免把 sign/sig/jwt/hmac 等短词放进子串正则误伤 x-signal 等头，
// 也避免把 x-nonce/x-timestamp 等每请求随机头塞进缓存身份分区导致命中率归零。
const EXACT_PRIVATE_MEDIA_AUTH_HEADER_NAMES = new Set([
  "cf-access-jwt-assertion",
  "x-jwt",
  "x-hmac",
  "x-sign",
  "x-auth-sign",
]);

// normalized 必须是已 trim + 小写的头名：热点循环自己归一化过一次，别在这里再来一遍
export function matchPrivateMediaAuthHeaderName(normalized = "") {
  if (!normalized || MEDIA_REDIRECT_SAFE_HEADER_NAMES.has(normalized) || normalized === "cookie")
    return false;
  return (
    EXACT_PRIVATE_MEDIA_AUTH_HEADER_NAMES.has(normalized) ||
    PRIVATE_MEDIA_AUTH_NAME_PATTERN.test(normalized)
  );
}

export function isPotentialPrivateMediaAuthCookieName(name = "") {
  const normalized = String(name || "")
    .trim()
    .toLowerCase();
  if (!normalized) return false;
  return PRIVATE_MEDIA_AUTH_COOKIE_KEYWORDS.some((keyword) => normalized.includes(keyword));
}

const HTTP_HEADER_TOKEN_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// RFC 9110 §7.6.1: 中介在转发前必须解析 Connection 头并删除其中点名的所有逐跳字段。
export function stripConnectionHopByHopHeaders(headers, options = {}) {
  if (!(headers instanceof Headers)) return headers;
  const preserveUpgrade = options.preserveUpgrade === true;
  const connectionHeader = headers.get("Connection");
  if (!connectionHeader) return headers;
  for (const rawToken of connectionHeader.split(",")) {
    const headerName = rawToken.trim().toLowerCase();
    if (!headerName || !HTTP_HEADER_TOKEN_PATTERN.test(headerName)) continue;
    if (
      preserveUpgrade &&
      (headerName === "connection" ||
        headerName === "upgrade" ||
        headerName.startsWith("sec-websocket-"))
    )
      continue;
    try {
      headers.delete(headerName);
    } catch {}
  }
  if (!preserveUpgrade) headers.delete("Connection");
  return headers;
}
