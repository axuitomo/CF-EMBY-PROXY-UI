import { corsHeaders } from "../../../core/http.js";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

export function getCorsHeadersForResponse(_env, request, originOverride = null, options = {}) {
  const reqOrigin = request.headers.get("Origin");
  const reqHeaders =
    request.headers.get("Access-Control-Request-Headers") ||
    corsHeaders["Access-Control-Allow-Headers"];
  const allowedOrigin =
    originOverride === ""
      ? ""
      : originOverride || reqOrigin || corsHeaders["Access-Control-Allow-Origin"];
  const headers = {
    "Access-Control-Allow-Methods": corsHeaders["Access-Control-Allow-Methods"],
    "Access-Control-Allow-Headers": reqHeaders,
    "Access-Control-Expose-Headers":
      "Content-Length, Content-Range, Accept-Ranges, ETag, Content-Disposition, Last-Modified, Retry-After, X-Emby-Error, X-Application-Error-Code, X-MediaBrowser-Error",
    "Access-Control-Max-Age": "86400",
  };
  if (allowedOrigin) headers["Access-Control-Allow-Origin"] = allowedOrigin;
  if (options?.allowCredentials === true && allowedOrigin && allowedOrigin !== "*")
    headers["Access-Control-Allow-Credentials"] = "true";
  return headers;
}

export function safeDecodeSegment(segment = "") {
  if (!segment) return "";
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

export function sanitizeProxyPath(path) {
  let raw = typeof path === "string" ? path : "/";
  if (!raw) return "/";
  if (!raw.startsWith("/")) raw = "/" + raw;
  raw = raw.replace(/^\/+/, "/");
  return raw;
}

function hasControlChar(text = "") {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

export function decodePathForClassification(path = "") {
  const safePath = sanitizeProxyPath(path);
  if (!safePath.includes("%")) return safePath;
  return safePath
    .split("/")
    .map((segment) => {
      if (!segment.includes("%")) return segment;
      const decoded = safeDecodeSegment(segment);
      if (decoded.includes("/") || decoded.includes("\\") || hasControlChar(decoded)) {
        return segment;
      }
      return decoded;
    })
    .join("/");
}

export function isEmbyWebProxyPath(proxyPath = "") {
  let decodedPath = sanitizeProxyPath(proxyPath);
  // 政策边界（不是实现细节）：/web 子树最多还原 4 层百分号编码。
  // 设上界的原因：无界逐层剥离 %25 是 O(n²)，深层编码的 URL 可在鉴权前放大 CPU。
  // 1-4 层编码仍识别为 web 子树并拒绝代理；≥5 层按普通代理路径处理。这与源站一致：
  // Emby 自身也只做有限次 URL 解码，≥5 层编码在上游同样不会路由到 /web。
  // 改动此上界需同步安全评审与 tests 中标注 "policy:" 的边界用例，不要顺手改小或去掉。
  for (let pass = 0; pass < 4 && decodedPath.includes("%"); pass += 1) {
    const nextPath = decodedPath.replace(/%([0-9a-f]{2})/gi, (encodedByte, hex) => {
      const byteValue = Number.parseInt(hex, 16);
      return byteValue <= 127 ? String.fromCharCode(byteValue) : encodedByte;
    });
    if (nextPath === decodedPath) break;
    decodedPath = nextPath;
  }
  const canonicalSegments = [];
  for (const segment of decodedPath.replace(/\\/g, "/").toLowerCase().split("/")) {
    if (!segment || segment === ".") continue;
    if (segment === "..") canonicalSegments.pop();
    else canonicalSegments.push(segment);
  }
  const canonicalPath = `/${canonicalSegments.join("/")}`;
  return canonicalPath === "/web" || canonicalPath.startsWith("/web/");
}

export function encodeBase64UrlUtf8(value = "") {
  const text = String(value || "");
  const bytes = utf8Encoder.encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64UrlUtf8(value = "") {
  const normalized = String(value || "")
    .trim()
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  if (!normalized) return "";
  const padding = normalized.length % 4;
  const padded = normalized + (padding ? "=".repeat(4 - padding) : "");
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return utf8Decoder.decode(bytes);
}
