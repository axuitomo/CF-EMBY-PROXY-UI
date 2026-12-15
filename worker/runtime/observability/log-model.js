import { Config } from "../config/defaults.js";

export const LOGS_FTS_TABLE = "proxy_logs_fts";

function classifyLogResourceScope(requestPath = "", category = "") {
  const path = String(requestPath || "")
    .trim()
    .toLowerCase();
  const normalizedCategory = String(category || "")
    .trim()
    .toLowerCase();
  if (
    normalizedCategory === "image" ||
    path.includes("/images/") ||
    path.includes("/emby/covers/") ||
    /\.(jpe?g|png|webp|gif)(?:$|[?#])/.test(path)
  )
    return "image_poster";
  if (path.includes("/sessions/playing") || path.includes("/playbackinfo")) return "playback_info";
  if (path.includes("/users/authenticate")) return "auth";
  if (
    path.includes("/items/") ||
    path.includes("/shows/") ||
    path.includes("/movies/") ||
    path.includes("/users/")
  )
    return "media_metadata";
  return normalizedCategory || "api";
}

// 访问日志是否会被真正写入。Logger.record 与调用方前置判定共用这一处条件，
// 避免调用方先构造 detailJson 再被 record 丢弃。logEnabled 的队列清理副作用留在 record 里。
// statusFinal=false 用于响应体托管（流式）的调用点：那里状态码可能在流结束后才变成错误，
// 只按与状态无关的资源类别过滤，避免漏掉流中途变错误的日志。
export function shouldWriteAccessLog(runtimeConfig = {}, logMeta = {}, options = {}) {
  if (logMeta.requestMethod === "OPTIONS") return false;
  const resourceScope = classifyLogResourceScope(logMeta.requestPath, logMeta.category);
  if (resourceScope === "image_poster" && runtimeConfig?.logWriteImagePoster !== true) return false;
  if (resourceScope === "media_metadata" && runtimeConfig?.logWriteMediaMetadata !== true)
    return false;
  if (options.statusFinal === false) return true;
  const statusCode = Number(logMeta.statusCode) || 0;
  if (normalizeLogWriteMode(runtimeConfig?.logWriteMode) === "error")
    if (statusCode < 400 || statusCode >= 600) return false;
  return true;
}

export function isPlaybackInfoLogRequest(requestPath = "", category = "") {
  return classifyLogResourceScope(requestPath, category) === "playback_info";
}

export function isVideoStreamLogRequest(requestPath = "", category = "") {
  const path = String(requestPath || "")
    .trim()
    .toLowerCase();
  const normalizedCategory = String(category || "")
    .trim()
    .toLowerCase();
  if (
    normalizedCategory === "stream" ||
    normalizedCategory === "segment" ||
    normalizedCategory === "manifest"
  )
    return true;
  return (
    /\/stream(?:$|[/?])/.test(path) ||
    path.includes("/master.m3u8") ||
    /\/videos\/[^/]+\/(?:original|download|file)(?:$|[/?])/.test(path) ||
    /\/items\/[^/]+\/download(?:$|[/?])/.test(path) ||
    path.includes("static=true") ||
    path.includes("download=true")
  );
}

export function normalizePrewarmDepth(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_") === "poster_manifest"
    ? "poster_manifest"
    : "poster";
}

export function normalizeLogSearchMode(value) {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "fts") return "fts";
  if (normalized === "like") return "like";
  return Config.Defaults.LogSearchMode;
}

export function normalizeLogWriteMode(value) {
  return String(value || "")
    .trim()
    .toLowerCase() === "error"
    ? "error"
    : Config.Defaults.LogWriteMode;
}

function normalizeLogTokenKey(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_");
}

const LOG_REQUEST_GROUP_FILTERS = Object.freeze({
  playback: "playback_info",
  playback_info: "playback_info",
  image: "image",
  api: "api",
  auth: "auth",
});

export function normalizeLogRequestGroupFilter(value) {
  return LOG_REQUEST_GROUP_FILTERS[normalizeLogTokenKey(value)] || "";
}

const LOG_STATUS_GROUP_FILTERS = Object.freeze({
  "4xx": "4xx",
  status_4xx: "4xx",
  "5xx": "5xx",
  status_5xx: "5xx",
});

export function normalizeLogStatusGroupFilter(value) {
  return LOG_STATUS_GROUP_FILTERS[normalizeLogTokenKey(value)] || "";
}

const LOG_DELIVERY_MODE_FILTERS = Object.freeze({
  direct: "direct",
  proxy: "proxy",
  proxied: "proxy",
});

export function normalizeLogDeliveryModeFilter(value) {
  return LOG_DELIVERY_MODE_FILTERS[normalizeLogTokenKey(value)] || "";
}

const PROTOCOL_FAILURE_REASONS = new Set([
  "connect_timeout",
  "idle_timeout",
  "tls_handshake_failed",
  "http_version_fallback",
  "redirect_loop",
  "redirect_limit_exceeded",
  "range_unsatisfied",
  "upstream_4xx",
  "upstream_5xx",
  "unknown_fetch_error",
]);

export function normalizeProtocolFailureReason(value = "") {
  const normalized = normalizeLogTokenKey(value);
  return PROTOCOL_FAILURE_REASONS.has(normalized) ? normalized : "";
}

const HTTP_STATUS_REASON_META = Object.freeze({
  400: Object.freeze({
    code: "bad_request",
    text: "请求格式无效或参数不符合上游要求",
  }),
  401: Object.freeze({
    code: "unauthorized",
    text: "请求缺少有效身份凭证，或当前登录态已失效",
  }),
  403: Object.freeze({
    code: "forbidden",
    text: "请求已被识别，但当前账号、策略或源站规则拒绝访问",
  }),
  404: Object.freeze({
    code: "not_found",
    text: "请求路径或目标资源不存在",
  }),
  405: Object.freeze({
    code: "method_not_allowed",
    text: "当前请求方法不被目标接口允许",
  }),
  429: Object.freeze({
    code: "too_many_requests",
    text: "请求频率超过当前限流阈值，服务暂时拒绝继续处理",
  }),
  500: Object.freeze({
    code: "internal_server_error",
    text: "源站或代理在处理请求时发生内部错误",
  }),
  501: Object.freeze({
    code: "not_implemented",
    text: "源站或上游链路尚未实现当前请求所需能力",
  }),
  502: Object.freeze({
    code: "bad_gateway",
    text: "网关无法从上游获得有效响应，或源站当前不可达",
  }),
  503: Object.freeze({
    code: "service_unavailable",
    text: "源站暂时不可用，可能处于维护、重启或过载状态",
  }),
  504: Object.freeze({
    code: "gateway_timeout",
    text: "网关等待上游响应超时",
  }),
  505: Object.freeze({
    code: "http_version_not_supported",
    text: "目标链路不支持当前请求所使用的 HTTP 版本",
  }),
  520: Object.freeze({
    code: "cf_unknown_origin_error",
    text: "Cloudflare 已到达源站，但源站返回了无法归类的异常响应",
  }),
  521: Object.freeze({
    code: "cf_web_server_down",
    text: "Cloudflare 已到达源站网络，但源站拒绝连接或未监听目标端口",
  }),
  522: Object.freeze({
    code: "cf_connection_timed_out",
    text: "Cloudflare 与源站建立连接超时",
  }),
  523: Object.freeze({
    code: "cf_origin_unreachable",
    text: "Cloudflare 无法路由到源站网络，或源站 DNS/网络不可达",
  }),
  524: Object.freeze({
    code: "cf_origin_timeout",
    text: "Cloudflare 已与源站建立连接，但源站在超时窗口内未返回完整响应",
  }),
  525: Object.freeze({
    code: "cf_ssl_handshake_failed",
    text: "Cloudflare 与源站的 TLS 握手失败",
  }),
  526: Object.freeze({
    code: "cf_invalid_ssl_certificate",
    text: "Cloudflare 校验源站证书时判定该证书无效",
  }),
  530: Object.freeze({
    code: "cf_origin_dns_error",
    text: "源站 DNS 解析或 Cloudflare 到源站的访问链路存在致命错误",
  }),
});

export function resolveHttpStatusReasonMeta(statusCode) {
  const normalizedStatus = Math.trunc(Number(statusCode) || 0);
  const meta =
    Number.isFinite(normalizedStatus) && normalizedStatus > 0
      ? HTTP_STATUS_REASON_META[normalizedStatus]
      : null;
  return meta ? { code: meta.code, text: meta.text } : { code: null, text: null };
}

function looksLikeFtsExpression(value) {
  const text = String(value || "").trim();
  if (!text) return false;
  if (/\b(?:AND|OR|NOT|NEAR)\b/i.test(text)) return true;
  if (/(?:^|\s)(?:node_name|request_path|user_agent|error_detail)\s*:/i.test(text)) return true;
  if (/(?:^|\s)[^\s"]+\*/.test(text)) return true;
  return /^"(?:[^"]|"")+"$/.test(text);
}

function quoteFtsTerm(term) {
  return `"${String(term || "").replace(/"/g, '""')}"`;
}

function normalizeFtsExpression(text) {
  return String(text || "").replace(
    /(^|\s)((?:node_name|request_path|user_agent|error_detail)\s*:\s*)([^"\s()]+)(?=\s|$)/gi,
    (_match, lead, prefix, value) => `${lead}${prefix}${quoteFtsTerm(value)}`,
  );
}

export function buildFtsMatchQuery(value) {
  const text = String(value || "").trim();
  if (!text) return "";
  if (looksLikeFtsExpression(text)) return normalizeFtsExpression(text);
  return text
    .split(/\s+/)
    .filter(Boolean)
    .map((token) => `${quoteFtsTerm(token)}*`)
    .join(" AND ");
}

export function normalizeLogPageCursor(value = null) {
  if (!value || typeof value !== "object") return null;
  const timestamp = Math.floor(Number(value.timestamp));
  const id = Math.floor(Number(value.id));
  if (!Number.isFinite(timestamp) || !Number.isFinite(id) || timestamp < 0 || id < 0) return null;
  return { timestamp, id };
}

export function buildLogPageCursorFromRow(row = null) {
  return normalizeLogPageCursor({
    timestamp: Number(row?.timestamp),
    id: Number(row?.id),
  });
}

export function quoteSqlIdentifier(name) {
  return `"${String(name || "").replace(/"/g, '""')}"`;
}

export function normalizeSqlIdentifierSearchText(sql) {
  return String(sql || "")
    .toLowerCase()
    .replace(/["`[\]]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}
