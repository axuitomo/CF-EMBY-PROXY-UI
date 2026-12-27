import { CACHE_DEFAULTS, PROXY_DEFAULTS } from "../config/defaults.js";

export const DEFAULT_PING_TIMEOUT_MS = PROXY_DEFAULTS.PingTimeoutMs;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = PROXY_DEFAULTS.UpstreamTimeoutMs;
export const DEFAULT_UPSTREAM_RETRY_ATTEMPTS = PROXY_DEFAULTS.UpstreamRetryAttempts;
export const DEFAULT_HEDGE_PROBE_PATH = PROXY_DEFAULTS.HedgeProbePath;
export const DEFAULT_NODE_LINE_HEAD_PROBE_PATH = "/emby/system/info/public";
export const FALLBACK_NODE_LINE_HEAD_PROBE_PATH = "/emby/system/ping";

const PROBE_ACCEPT_LANGUAGE = "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7";
export const PROBE_USER_AGENT = "Hills/1.10.0 (android; 16)";

function resolveProbeUserAgent(userAgent = "") {
  return String(userAgent || "").trim() || PROBE_USER_AGENT;
}

export function buildProbeRequestHeaders(userAgent = "") {
  // 探测只带 UA 时容易被源站安全策略直接拦掉，这里补成常规客户端请求头。
  return {
    Accept: "*/*",
    "Accept-Language": PROBE_ACCEPT_LANGUAGE,
    "Cache-Control": "no-store",
    "User-Agent": resolveProbeUserAgent(userAgent),
  };
}

export const SOURCE_FETCH_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export const DEFAULT_HEDGE_PROBE_TIMEOUT_MS = PROXY_DEFAULTS.HedgeProbeTimeoutMs;
export const DEFAULT_HEDGE_PROBE_PARALLELISM = PROXY_DEFAULTS.HedgeProbeParallelism;
export const DEFAULT_HEDGE_WAIT_TIMEOUT_MS = PROXY_DEFAULTS.HedgeWaitTimeoutMs;
export const DEFAULT_HEDGE_LOCK_TTL_MS = PROXY_DEFAULTS.HedgeLockTtlMs;
export const DEFAULT_HEDGE_PREFERRED_TTL_SEC = PROXY_DEFAULTS.HedgePreferredTtlSec;
export const DEFAULT_HEDGE_FAILURE_COOLDOWN_SEC = PROXY_DEFAULTS.HedgeFailureCooldownSec;
export const DEFAULT_HEDGE_WAKE_JITTER_MS = PROXY_DEFAULTS.HedgeWakeJitterMs;
export const DEFAULT_BUFFERED_RETRY_BODY_MAX_BYTES = PROXY_DEFAULTS.BufferedRetryBodyMaxBytes;
export const DEFAULT_METADATA_PREWARM_TIMEOUT_MS = PROXY_DEFAULTS.MetadataPrewarmTimeoutMs;
export const DEFAULT_PREWARM_CACHE_TTL_SEC = PROXY_DEFAULTS.PrewarmCacheTtl;
export const DEFAULT_PLAYBACK_INFO_CACHE_TTL_SEC = CACHE_DEFAULTS.PlaybackInfoCacheTtlSec;
export const DEFAULT_PLAYBACK_INFO_CACHE_ENTRY_MAX_BYTES =
  CACHE_DEFAULTS.PlaybackInfoCacheEntryMaxBytes;
export const DEFAULT_PLAYBACK_INFO_CACHE_TOTAL_MAX_BYTES =
  CACHE_DEFAULTS.PlaybackInfoCacheTotalMaxBytes;
export const DEFAULT_VIDEO_PROGRESS_FORWARD_INTERVAL_SEC =
  CACHE_DEFAULTS.VideoProgressForwardIntervalSec;
export const DEFAULT_VIDEO_PROGRESS_SNAPSHOT_MAX_BYTES =
  CACHE_DEFAULTS.VideoProgressSnapshotMaxBytes;
export const DEFAULT_IMAGE_CACHE_TTL_DAYS = CACHE_DEFAULTS.CacheTtlImagesDays;
// 图片 404/410 表示“这张图确实不存在”，60 秒太短：客户端会反复回源探测。负缓存统一取 10 分钟。
export const IMAGE_MISS_CACHE_TTL_SEC = 600;
export const DEFAULT_PLAYBACK_ROUTE_HOT_CACHE_TTL_MS = CACHE_DEFAULTS.PlaybackRouteHotCacheTtlMs;
export const DEFAULT_PLAYBACK_ROUTE_HOT_CACHE_MAX = CACHE_DEFAULTS.PlaybackRouteHotCacheMax;

// 直连 Range 的 HEAD 探测只在同一会话连续分段请求之间复用：TTL 短到签名地址不会过期，
// 又长到覆盖一次播放里的数百个 Range 请求。
export const ENTRY_DIRECT_RANGE_PROBE_CACHE_TTL_MS = 3e4;
export const ENTRY_DIRECT_RANGE_PROBE_CACHE_MAX = 256;
export const ADMIN_JSON_REQUEST_MAX_BYTES = 12 * 1024 * 1024;
export const ADMIN_FULL_BACKUP_MAX_REQUEST_BYTES = ADMIN_JSON_REQUEST_MAX_BYTES - 64 * 1024;
export const D1_TEXT_VALUE_MAX_BYTES = 2e6;
export const D1_SAFE_SERIALIZED_VALUE_MAX_BYTES = 19e5;
export const D1_LIKE_PATTERN_MAX_BYTES = 50;
export const METADATA_PREWARM_RESPONSE_MAX_BYTES = 512 * 1024;
export const METADATA_PREWARM_MAX_IN_FLIGHT = 4;
export const METADATA_PREWARM_MAX_PREFETCH_BYTES = 8 * 1024 * 1024;
export const NODE_RECORD_MAX_BYTES = 256 * 1024;
export const NODE_LINE_MAX = 32;
export const NODE_HEADER_MAX = 64;
export const NODE_HEADER_TOTAL_MAX_BYTES = 64 * 1024;
export const NODE_HEADER_KEY_MAX_BYTES = 128;
export const NODE_HEADER_VALUE_MAX_BYTES = 8 * 1024;
export const NODE_TEXT_FIELD_MAX_BYTES = 4 * 1024;
export const NODE_BOUNDED_TEXT_FIELDS = Object.freeze([
  "displayName",
  "remark",
  "tag",
  "tagColor",
  "remarkColor",
  "secret",
  "hostPrefixCnameTarget",
  "hedgeProbePath",
]);
export const D1_TIDY_BATCH_SIZE = 500;
export const D1_TIDY_ROW_LIMIT = 1e4;
export const D1_TIDY_TIME_LIMIT_MS = 25e3;
export const D1_TIDY_PREVIEW_COUNT_LIMIT = 1e4;
export const D1_TIDY_FTS_REBUILD_LOG_LIMIT = 1e4;
export const D1_SCHEMA_REPAIR_ROW_LIMIT = 1e4;
export const D1_SCHEMA_REPAIR_TOKEN_TTL_MS = 10 * 60 * 1e3;
export const D1_SCHEMA_REPAIR_LEASE_MS = 2 * 60 * 1e3;
export const D1_SCHEMA_CONTRACT_VERSION = 2;
export const D1_SCHEMA_REPAIR_PLAN_VERSION = 2;

export function normalizeSqliteTypeAffinity(type = "") {
  const normalized = String(type || "")
    .trim()
    .toUpperCase();
  if (normalized.includes("INT")) return "INTEGER";
  if (normalized.includes("CHAR") || normalized.includes("CLOB") || normalized.includes("TEXT"))
    return "TEXT";
  if (normalized.includes("REAL") || normalized.includes("FLOA") || normalized.includes("DOUB"))
    return "REAL";
  if (!normalized || normalized.includes("BLOB")) return "BLOB";
  return "NUMERIC";
}

export const IMAGE_FILE_EXTENSION_REGEX = /\.(?:jpg|jpeg|gif|png|svg|ico|webp)$/i;
export const STATIC_ASSET_EXTENSION_REGEX = /\.(?:js|css|woff2?|ttf|otf|map|webmanifest)$/i;
export const SUBTITLE_EXTENSION_REGEX = /\.(?:srt|ass|vtt|sub)$/i;
export const EMBY_IMAGE_PATH_REGEX =
  /(?:\/Images\/|\/Icons\/|\/Branding\/(?!configuration\b|css(?:\.css)?\b)|\/emby\/covers\/)/i;
export const STREAM_MANIFEST_EXTENSION_REGEX = /\.(?:m3u8|mpd)$/i;
export const STREAM_SEGMENT_EXTENSION_REGEX = /\.(?:ts|m4s)$/i;
export const STREAMING_MEDIA_EXTENSION_REGEX =
  /\.(?:mp4|m4v|mp3|m4a|m4b|flac|aac|ogg|oga|opus|wav|wma|ogv|webm|mkv|mov|avi|wmv|flv)$/i;
// 音频和视频的主字节流走同一个判定：Audio 没有扩展名时只能靠路由段识别，否则会落进 isApiRequest。
export const VIDEO_STREAM_ROUTE_REGEX =
  /\/videos\/[^/]+\/(?:stream|original|download|file)\b|\/api\/stream\/[^/]+|\/emya\/video\/?$/i;
export const AUDIO_STREAM_ROUTE_REGEX =
  /\/audio\/[^/]+\/(?:stream|original|download|file|universal)\b/i;

export const DROP_REQUEST_HEADER_SET = /* @__PURE__ */ new Set([
  "host",
  "x-real-ip",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "forwarded",
  // RFC 9110 §7.6.1 逐跳头与 §11.7.2 请求侧代理认证头；
  // keep-alive / proxy-connection 为遗留非标逐跳头，expect（§10.1.1）剔除以避免 100-continue 卡顿或 417。
  "connection",
  "upgrade",
  "transfer-encoding",
  "te",
  "keep-alive",
  "proxy-connection",
  "proxy-authorization",
  "trailer",
  "expect",
]);

export const DROP_REAL_CLIENT_IP_DISABLE_HEADER_SET = /* @__PURE__ */ new Set([
  "cf-connecting-ip",
  "cf-connecting-ipv6",
  "cf-connecting-o2o",
  "cf-ipcountry",
  "cf-ipcontinent",
  "cf-ipcity",
  "cf-iplatitude",
  "cf-iplongitude",
  "cf-region",
  "cf-region-code",
  "cf-city",
  "cf-latitude",
  "cf-longitude",
  "cf-postal-code",
  "cf-subdivision",
  "cf-metro-code",
  "cf-timezone",
  "cf-ew-via",
  "cf-worker",
  "true-client-ip",
  "client-ip",
  "x-client-ip",
  "x-real-client-ip",
  "x-original-forwarded-for",
  "x-forwarded",
  "x-forwarded-client-ip",
  "x-original-ip",
  "x-originating-ip",
  "x-remote-ip",
  "x-remote-addr",
  "x-cluster-client-ip",
  "x-proxyuser-ip",
  "proxy-client-ip",
  "wl-proxy-client-ip",
  "fastly-client-ip",
  "fly-client-ip",
  "do-connecting-ip",
  "eo-connecting-ip",
  "ali-cdn-real-ip",
  "cdn-src-ip",
  "incap-client-ip",
  "via",
  "cdn-loop",
  "cf-visitor",
  "cf-ray",
  "cf-pseudo-ipv4",
]);

export const DROP_RESPONSE_HEADER_SET = /* @__PURE__ */ new Set([
  "access-control-allow-origin",
  "access-control-allow-methods",
  "access-control-allow-headers",
  "access-control-allow-credentials",
  "x-frame-options",
  "strict-transport-security",
  "x-content-type-options",
  "x-xss-protection",
  "referrer-policy",
  "x-powered-by",
  "server",
  // 逐跳头只对单条连接成立，透传等于让下游把上游的连接语义当成自己的。
  // proxy-authenticate 为 RFC 9110 §11.7.1 响应侧代理质询头，keep-alive / proxy-connection 为遗留逐跳头。
  // alt-svc 声明的是源站直连端点，反代不能透传给客户端（RFC 7838 / RFC 9114）。
  // upgrade 不在这里：101 握手响应必须把 Upgrade 还给客户端。
  "alt-svc",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
]);

export const LEGACY_PROXY_CONTEXT_COOKIE_NAME = "legacy_proxy_ctx";
export const LEGACY_PROXY_CONTEXT_COOKIE_MAX_AGE_SEC = 86400;
export const INTERNAL_PROXY_COOKIE_NAMES = [LEGACY_PROXY_CONTEXT_COOKIE_NAME, "emby_web_bypass"];
export const LEGACY_PROXY_CONTEXT_FALLBACK_ROOTS = /* @__PURE__ */ new Set([
  "users",
  "items",
  "videos",
  "audio",
  "livetv",
  "sessions",
  "system",
]);
