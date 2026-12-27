import { parseContentLengthHeader, readResponseTextWithLimit } from "../../../core/http-body.js";
import { isM3u8HttpMediaType } from "../http/media-types.js";

export const M3U8_REWRITE_MAX_BYTES = 2 * 1024 * 1024;

const M3U8_HEADER_PATTERN = /^\s*#EXTM3U(?:\s|$)/;
const M3U8_TAG_URI_ATTR_PATTERN = /(^|[:,]\s*)(URI=")([^"]+)(")/g;
const STALE_REWRITTEN_M3U8_HEADERS = Object.freeze([
  "Content-Digest",
  "Content-Encoding",
  "Content-Length",
  "Content-MD5",
  "Digest",
  "ETag",
  "Repr-Digest",
  "Transfer-Encoding",
]);

export function isM3u8PlaylistText(text = "") {
  const source = String(text || "");
  if (!source) return false;
  const withoutBom = source.startsWith("\uFEFF") ? source.slice(1) : source;
  return M3U8_HEADER_PATTERN.test(withoutBom);
}

function shouldSkipM3u8Uri(uri = "") {
  if (!uri) return true;
  if (uri.startsWith("#")) return true;
  // RFC 8216bis #EXT-X-DEFINE 变量替换模板交给播放器展开，避免 new URL() 编码花括号。
  if (uri.includes("{$")) return true;
  if (/^[a-z][a-z0-9+.-]*:/i.test(uri) && !/^https?:/i.test(uri)) return true;
  return false;
}

function toUrlInstance(value) {
  if (value instanceof URL) return value;
  const text = String(value || "").trim();
  if (!text) return null;
  try {
    return new URL(text);
  } catch {
    return null;
  }
}

function createM3u8UriRewriter(options = {}) {
  const responseBaseUrl = toUrlInstance(options.responseBaseUrl);
  const rawRequestUrl = toUrlInstance(options.rawRequestUrl);
  if (!responseBaseUrl) return null;

  const isPlaybackRelay = options.isPlaybackRelay === true;
  const relayExternalAbsoluteUrls = isPlaybackRelay || options.relayExternalAbsoluteUrls === true;
  const rawPrefix = String(options.proxyPrefix || "");
  const normalizedPrefix = rawPrefix === "/" ? "" : rawPrefix;
  const lowerPrefix = normalizedPrefix.toLowerCase();
  const expectedRelayPrefix = String(options.expectedRelayPrefix || "");
  const buildRelayUrl =
    typeof options.buildRelayUrl === "function" ? options.buildRelayUrl : () => "";
  const buildRelayPathTargetUri =
    typeof options.buildRelayPathTargetUri === "function"
      ? options.buildRelayPathTargetUri
      : () => "";
  const resolveProxyPath =
    typeof options.resolveProxyPath === "function" ? options.resolveProxyPath : () => null;

  return (rawUri = "") => {
    const uri = String(rawUri || "").trim();
    if (shouldSkipM3u8Uri(uri)) return rawUri;

    const isAbsolute = /^https?:\/\//i.test(uri) || uri.startsWith("//");
    const isRootRelative = !isAbsolute && uri.startsWith("/");

    let resolvedUrl;
    try {
      resolvedUrl = new URL(uri, responseBaseUrl);
    } catch {
      return rawUri;
    }
    if (!["http:", "https:"].includes(String(resolvedUrl.protocol || "").toLowerCase())) {
      return rawUri;
    }

    if (isPlaybackRelay) {
      if (isAbsolute) return buildRelayUrl(resolvedUrl) || rawUri;
      if (isRootRelative) return buildRelayPathTargetUri(resolvedUrl) || rawUri;
      if (!expectedRelayPrefix) return buildRelayPathTargetUri(resolvedUrl) || rawUri;
      if (rawRequestUrl) {
        try {
          const workerResolved = new URL(uri, rawRequestUrl);
          if (!workerResolved.pathname.startsWith(expectedRelayPrefix)) {
            return buildRelayPathTargetUri(resolvedUrl) || rawUri;
          }
        } catch {
          return rawUri;
        }
      }
      return rawUri;
    }

    if (isRootRelative && normalizedPrefix) {
      const lowerUri = uri.toLowerCase();
      if (lowerUri === lowerPrefix || lowerUri.startsWith(`${lowerPrefix}/`)) return rawUri;
    }

    if (isAbsolute || isRootRelative) {
      const matchedProxyPath = resolveProxyPath(resolvedUrl);
      if (matchedProxyPath) {
        const nextPath = `${normalizedPrefix}${matchedProxyPath === "/" ? "/" : matchedProxyPath}`;
        const nextUri = `${nextPath}${resolvedUrl.search}${resolvedUrl.hash}`;
        return nextUri === uri ? rawUri : nextUri;
      }
      if (isAbsolute && relayExternalAbsoluteUrls) return buildRelayUrl(resolvedUrl) || rawUri;
      return rawUri;
    }

    if (normalizedPrefix && rawRequestUrl) {
      try {
        const workerResolved = new URL(uri, rawRequestUrl);
        const lowerResolvedPath = workerResolved.pathname.toLowerCase();
        if (lowerResolvedPath !== lowerPrefix && !lowerResolvedPath.startsWith(`${lowerPrefix}/`)) {
          const matchedProxyPath = resolveProxyPath(resolvedUrl);
          if (matchedProxyPath) {
            return `${normalizedPrefix}${matchedProxyPath === "/" ? "/" : matchedProxyPath}${resolvedUrl.search}${resolvedUrl.hash}`;
          }
        }
      } catch {
        return rawUri;
      }
    }
    return rawUri;
  };
}

export function rewriteM3u8PlaylistText(text = "", options = {}) {
  const source = String(text || "");
  if (!isM3u8PlaylistText(source)) return { text: source, changed: false };
  const rewriteUri = createM3u8UriRewriter(options);
  if (!rewriteUri) return { text: source, changed: false };

  const hasBom = source.startsWith("\uFEFF");
  const body = hasBom ? source.slice(1) : source;
  const parts = body.split(/(\r?\n)/);
  let changed = false;

  for (let index = 0; index < parts.length; index += 2) {
    const line = parts[index];
    if (!line) continue;
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("#")) {
      if (!trimmed.toUpperCase().startsWith("#EXT-X-") || !line.includes('URI="')) continue;
      const nextLine = line.replace(
        M3U8_TAG_URI_ATTR_PATTERN,
        (match, lead, open, uriValue, close) => {
          const rewritten = rewriteUri(uriValue);
          if (rewritten === uriValue) return match;
          changed = true;
          return `${lead}${open}${rewritten}${close}`;
        },
      );
      if (nextLine !== line) parts[index] = nextLine;
      continue;
    }
    const leadingWhitespaceLength = line.length - line.trimStart().length;
    const trailingWhitespaceLength = line.length - line.trimEnd().length;
    const leading = line.slice(0, leadingWhitespaceLength);
    const trailing = trailingWhitespaceLength > 0 ? line.slice(-trailingWhitespaceLength) : "";
    const rewritten = rewriteUri(trimmed);
    if (rewritten === trimmed) continue;
    changed = true;
    parts[index] = `${leading}${rewritten}${trailing}`;
  }

  if (!changed) return { text: source, changed: false };
  return {
    text: `${hasBom ? "\uFEFF" : ""}${parts.join("")}`,
    changed: true,
  };
}

export function sanitizeRewrittenM3u8Headers(headers) {
  if (!(headers instanceof Headers)) return headers;
  for (const headerName of STALE_REWRITTEN_M3U8_HEADERS) headers.delete(headerName);
  return headers;
}

export function shouldAttemptM3u8Rewrite(execution, response) {
  if (!execution || !response) return false;
  if (execution.requestMethod !== "GET") return false;
  if (response.status !== 200 || !response.body) return false;
  const traits = execution.requestTraits || {};
  if (
    traits.isImage ||
    traits.isSubtitle ||
    traits.isStaticFile ||
    traits.isSegment ||
    traits.isBigStream ||
    traits.isWsUpgrade ||
    traits.isPlaybackInfoRequest
  ) {
    return false;
  }
  if (traits.isManifest !== true && !isM3u8HttpMediaType(response.headers.get("Content-Type"))) {
    return false;
  }
  const contentEncoding = String(response.headers.get("Content-Encoding") || "")
    .trim()
    .toLowerCase();
  if (contentEncoding && contentEncoding !== "identity") return false;
  const declaredBytes = parseContentLengthHeader(response.headers.get("Content-Length"));
  if (Number.isFinite(declaredBytes) && declaredBytes > M3U8_REWRITE_MAX_BYTES) return false;
  return true;
}

export async function maybeRewriteM3u8Response(execution, response, modifiedHeaders, options = {}) {
  if (!shouldAttemptM3u8Rewrite(execution, response)) {
    return { rewritten: false, responseBody: null };
  }
  let responseClone;
  try {
    responseClone = response.clone();
  } catch {
    return { rewritten: false, responseBody: null };
  }
  const bodyResult = await readResponseTextWithLimit(responseClone, M3U8_REWRITE_MAX_BYTES);
  if (bodyResult.exceeded) return { rewritten: false, responseBody: null };
  const rewriteResult = rewriteM3u8PlaylistText(bodyResult.text, options);
  if (!rewriteResult.changed) return { rewritten: false, responseBody: null };
  sanitizeRewrittenM3u8Headers(modifiedHeaders);
  try {
    Promise.resolve(response.body?.cancel?.()).catch(() => {});
  } catch {}
  return { rewritten: true, responseBody: rewriteResult.text };
}
