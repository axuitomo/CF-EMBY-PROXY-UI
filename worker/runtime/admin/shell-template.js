import { hashStableText } from "../../core/hashing.js";
import { applySecurityHeaders } from "../../core/http.js";
import {
  getUtf8ByteLength,
  isPlainObject,
  normalizeHostnameText,
  serializeConfigValue,
} from "../../core/primitives.js";
import { normalizeAdminUiSkin } from "../config/model.js";
import { resolveConfiguredHost } from "../dns/hostname-model.js";
import { buildResolvedAdminIndexState } from "./index-source.js";
import {
  buildInitHealth,
  getAdminLoginPath,
  getAdminPath,
  serializeInlineJson,
} from "./route-model.js";
import {
  ADMIN_FALLBACK_HTML_TEMPLATE,
  buildAdminIndexSetupHtml,
  buildAdminRemoteShellErrorHtml,
} from "./templates/fallback-shell.js";
import { SITE_FAVICON_SVG } from "./templates/favicon-svg.js";
export { LANDING_PAGE_STYLE_HTML } from "./templates/landing-page.js";

export function renderFaviconResponse(method = "GET") {
  const headers = new Headers({
    "Content-Type": "image/svg+xml;charset=UTF-8",
    "Cache-Control": "public, max-age=86400, s-maxage=604800, immutable",
  });
  applySecurityHeaders(headers);
  return new Response(method === "HEAD" ? null : SITE_FAVICON_SVG, { headers });
}

const ADMIN_HTML_DYNAMIC_PLACEHOLDERS = Object.freeze([
  "__ADMIN_BOOTSTRAP_JSON__",
  "__INIT_HEALTH_BANNER__",
  "__ADMIN_APP_ROOT__",
]);
const ADMIN_HTML_VARIANT_ETAG = "embedded-fallback-v1";

function splitAdminHtmlTemplate(template = "") {
  const source = String(template || "");
  const parts = [];
  let cursor = 0;
  for (const placeholder of ADMIN_HTML_DYNAMIC_PLACEHOLDERS) {
    const index = source.indexOf(placeholder, cursor);
    if (index < 0) throw new Error(`missing admin html placeholder: ${placeholder}`);
    parts.push(source.slice(cursor, index));
    cursor = index + placeholder.length;
  }
  parts.push(source.slice(cursor));
  return parts;
}

const ADMIN_HTML_PARTS_PLAIN = splitAdminHtmlTemplate(ADMIN_FALLBACK_HTML_TEMPLATE);

function renderAdminHtmlTemplate(parts = [], replacements = {}) {
  let html = String(parts[0] || "");
  for (let index = 0; index < ADMIN_HTML_DYNAMIC_PLACEHOLDERS.length; index += 1) {
    const placeholder = ADMIN_HTML_DYNAMIC_PLACEHOLDERS[index];
    html += String(replacements[placeholder] || "");
    html += String(parts[index + 1] || "");
  }
  return html;
}

const ADMIN_BOOTSTRAP_PLACEHOLDER = "__ADMIN_BOOTSTRAP_JSON__";
const ADMIN_INIT_HEALTH_BANNER_PLACEHOLDER = "__INIT_HEALTH_BANNER__";
const ADMIN_APP_ROOT_PLACEHOLDER = "__ADMIN_APP_ROOT__";
const ADMIN_APP_ROOT_HTML = "";
const ADMIN_EMBEDDED_TEMPLATE_BYTES = ADMIN_HTML_PARTS_PLAIN.reduce(
  (total, part, index) =>
    total +
    getUtf8ByteLength(String(part || "")) +
    (index < ADMIN_HTML_DYNAMIC_PLACEHOLDERS.length
      ? getUtf8ByteLength(ADMIN_HTML_DYNAMIC_PLACEHOLDERS[index])
      : 0),
  0,
);

const ADMIN_HTML_CACHE_KEY_ORIGIN = "https://admin-shell-cache.invalid";
// no-cache 而不是 no-store：浏览器仍可留存壳，但每次使用前必须带 If-None-Match 回源，
// 命中时 Worker 只回 304（几十字节）而不是 900 KB。壳本身需要登录态，所以保持 private。
export const ADMIN_REMOTE_SHELL_BROWSER_CACHE_CONTROL = "private, no-cache, max-age=0";
export const ADMIN_REMOTE_SHELL_EDGE_CACHE_CONTROL = "public, max-age=31536000, immutable";
export const ADMIN_REMOTE_SHELL_REVALIDATE_MS = 300 * 1e3;
export const ADMIN_REMOTE_SHELL_MAX_BYTES = 2 * 1024 * 1024;
const ADMIN_REMOTE_SHELL_TRANSFORM_REVISION = "bootstrap-tailwind-assets-v3-active-index";
export const ADMIN_REMOTE_SHELL_CACHED_AT_HEADER = "X-Admin-Shell-Cached-At";
export const ADMIN_REMOTE_SHELL_SOURCE_ETAG_HEADER = "X-Admin-Shell-Source-Etag";
export const ADMIN_REMOTE_SHELL_SOURCE_LAST_MODIFIED_HEADER = "X-Admin-Shell-Source-Last-Modified";
export const ADMIN_REMOTE_SHELL_SOURCE_HASH_HEADER = "X-Admin-Shell-Source-Hash";
export const ADMIN_RELEASE_PROXY_PATH_SEGMENT = "__release";
export const ADMIN_RELEASE_VENDOR_PATH_SEGMENT = "vendor";
export const ADMIN_WARM_PATH_SEGMENT = "__warm";

export const ADMIN_RELEASE_VENDOR_CACHE_KEY_ORIGIN = "https://admin-release-vendor-cache.invalid";
export const ADMIN_RELEASE_VENDOR_MANIFEST_CACHE_KEY_ORIGIN =
  "https://admin-release-vendor-manifest.invalid";
export const ADMIN_RELEASE_VENDOR_CACHE_CONTROL = "public, max-age=31536000, immutable";
export const ADMIN_RELEASE_VENDOR_MUTABLE_CACHE_CONTROL = "no-store, max-age=0";
export const ADMIN_RELEASE_VENDOR_MAX_BYTES = 8 * 1024 * 1024;
export const ADMIN_WARM_VENDOR_CONCURRENCY = 3;
export const ADMIN_RELEASE_VENDOR_CACHED_AT_HEADER = "X-Admin-Release-Vendor-Cached-At";
export const ADMIN_RELEASE_VENDOR_SOURCE_HASH_HEADER = "X-Admin-Release-Vendor-Source-Hash";

const ADMIN_PRIMARY_VIEWS = Object.freeze(["dashboard", "nodes", "logs", "dns", "settings"]);
const ADMIN_SETTINGS_VISUAL_SECTIONS = Object.freeze([
  "系统 UI",
  "代理与网络",
  "静态资源策略",
  "安全防护",
  "日志设置",
  "监控告警",
  "账号设置",
  "备份与恢复",
]);
const ADMIN_SETTINGS_SAVE_GROUPS = Object.freeze(["ui", "proxy", "security", "logs", "account"]);

export function buildAdminUiContract() {
  return {
    truthSources: {
      primaryUi: "frontend/",
      templateHtml: "frontend/index.html",
      contractDoc: "worker.md",
    },
    bootstrapActions: {
      default: "getAdminBootstrap",
      settings: "getSettingsBootstrap",
    },
    primaryViews: [...ADMIN_PRIMARY_VIEWS],
    settings: {
      visualSections: [...ADMIN_SETTINGS_VISUAL_SECTIONS],
      saveGroups: [...ADMIN_SETTINGS_SAVE_GROUPS],
    },
  };
}

export function buildAdminBootstrapPayload(env, initHealth = buildInitHealth(env), config = {}) {
  return {
    adminPath: getAdminPath(env),
    loginPath: getAdminLoginPath(env),
    initHealth,
    adminUiSkin: normalizeAdminUiSkin(config?.adminUiSkin),
    hostDomain: resolveConfiguredHost(env),
    contract: buildAdminUiContract(),
    shell: buildAdminShellState(env, initHealth, config),
  };
}

export function buildAdminShellState(env, initHealth = buildInitHealth(env), config = {}) {
  const adminIndexState = buildResolvedAdminIndexState(env, config);
  const remoteShellIndexUrl = adminIndexState.indexUrl;
  const embeddedTemplateBytes = ADMIN_EMBEDDED_TEMPLATE_BYTES;
  const remoteShellConfigured = Boolean(remoteShellIndexUrl);
  const bundledShellAvailable = Boolean(env?.ASSETS && typeof env.ASSETS.fetch === "function");
  const gateState =
    !remoteShellConfigured && bundledShellAvailable ? "shell_ready" : adminIndexState.gateState;
  const embeddedFallbackAvailable = embeddedTemplateBytes > 0;
  let remoteShellOrigin = "";
  if (remoteShellIndexUrl)
    try {
      remoteShellOrigin = new URL(remoteShellIndexUrl).origin;
    } catch {
      remoteShellOrigin = "";
    }
  return {
    mode: remoteShellConfigured
      ? "remote-preferred"
      : bundledShellAvailable
        ? "embedded"
        : "setup_required",
    gateState,
    indexUrl: adminIndexState.indexUrl,
    indexUrlSource: adminIndexState.indexUrlSource,
    effectiveRef: adminIndexState.effectiveRef,
    remoteShellConfigured,
    remoteShellIndexUrl,
    remoteShellOrigin,
    bundledShellAvailable,
    bundledShellSource: bundledShellAvailable ? "frontend/dist/index.html" : "",
    initHealthOk: initHealth?.ok === true,
    embeddedFallbackAvailable,
    embeddedTemplateBytes,
  };
}

export function resolveAdminShellIndexUrl(env, config = {}) {
  return buildResolvedAdminIndexState(env, config).indexUrl;
}

export function normalizeAdminShellRuntimeStatus(options = {}) {
  const shellState = isPlainObject(options.shellState) ? options.shellState : {};
  const initHealth = isPlainObject(options.initHealth) ? options.initHealth : {};
  const indexState = isPlainObject(options.indexState) ? options.indexState : {};
  const configuredRemoteIndexUrl = String(
    options.remoteShellIndexUrl || shellState.remoteShellIndexUrl || indexState.indexUrl || "",
  ).trim();
  const normalizedMode = String(options.mode || "")
    .trim()
    .toLowerCase();
  const mode =
    normalizedMode === "remote" ? "remote" : normalizedMode === "gate" ? "gate" : "embedded";
  const routeState =
    String(options.routeState || "").trim() ||
    (mode === "remote" ? "remote_active" : mode === "gate" ? "setup_gate" : "embedded_active");
  const gateState =
    String(
      options.gateState ||
        shellState.gateState ||
        indexState.gateState ||
        (configuredRemoteIndexUrl ? "shell_ready" : "setup_required"),
    ).trim() || "setup_required";
  return {
    ...shellState,
    mode,
    gateState,
    sourceType:
      String(options.sourceType || "")
        .trim()
        .toLowerCase() ||
      (mode === "remote" ? "remote_fetch" : mode === "gate" ? "setup_gate" : "embedded_local"),
    routeState,
    indexUrl: String(
      options.indexUrl || shellState.indexUrl || indexState.indexUrl || configuredRemoteIndexUrl,
    ).trim(),
    indexUrlSource: String(
      options.indexUrlSource || shellState.indexUrlSource || indexState.indexUrlSource || "",
    ).trim(),
    effectiveRef: String(
      options.effectiveRef || shellState.effectiveRef || indexState.effectiveRef || "",
    ).trim(),
    effectiveRefType: String(
      options.effectiveRefType || shellState.effectiveRefType || indexState.effectiveRefType || "",
    ).trim(),
    remoteShellIndexUrl: configuredRemoteIndexUrl,
    remoteShellOrigin: String(shellState.remoteShellOrigin || "").trim(),
    remoteCacheState: String(options.remoteCacheState || "")
      .trim()
      .toLowerCase(),
    revalidateDue: options.revalidateDue === true,
    lastFetchStatus: String(options.lastFetchStatus || "")
      .trim()
      .toLowerCase(),
    reason: String(options.reason || "").trim(),
    requestPath: String(options.requestPath || "").trim(),
    initHealthOk: initHealth.ok === true,
    initHealthMissing: [
      ...new Set(
        (Array.isArray(initHealth.missing) ? initHealth.missing : [])
          .map((item) => String(item || "").trim())
          .filter(Boolean),
      ),
    ],
    updatedAt: String(options.updatedAt || "").trim() || new Date().toISOString(),
  };
}

export function withAdminShellRuntimeStatus(
  runtimeStatus = {},
  env,
  config = {},
  initHealth = buildInitHealth(env),
) {
  const safeRuntimeStatus = isPlainObject(runtimeStatus) ? runtimeStatus : {};
  const adminIndexState = buildResolvedAdminIndexState(env, config);
  const shellState = buildAdminShellState(env, initHealth, config);
  return {
    ...safeRuntimeStatus,
    adminShell: normalizeAdminShellRuntimeStatus({
      ...(isPlainObject(safeRuntimeStatus.adminShell) ? safeRuntimeStatus.adminShell : {}),
      shellState,
      initHealth,
      indexState: adminIndexState,
      remoteShellIndexUrl: adminIndexState.indexUrl,
      gateState: adminIndexState.gateState,
      indexUrl: adminIndexState.indexUrl,
      indexUrlSource: adminIndexState.indexUrlSource,
      effectiveRef: adminIndexState.effectiveRef,
      effectiveRefType: adminIndexState.effectiveRefType,
      mode:
        isPlainObject(safeRuntimeStatus.adminShell) &&
        String(safeRuntimeStatus.adminShell.mode || "").trim()
          ? safeRuntimeStatus.adminShell.mode
          : adminIndexState.indexUrl
            ? "remote"
            : "gate",
      routeState:
        isPlainObject(safeRuntimeStatus.adminShell) &&
        String(safeRuntimeStatus.adminShell.routeState || "").trim()
          ? safeRuntimeStatus.adminShell.routeState
          : adminIndexState.indexUrl
            ? "remote_ready_idle"
            : "setup_gate",
      sourceType:
        isPlainObject(safeRuntimeStatus.adminShell) &&
        String(safeRuntimeStatus.adminShell.sourceType || "").trim()
          ? safeRuntimeStatus.adminShell.sourceType
          : adminIndexState.indexUrl
            ? "runtime_status"
            : "setup_gate",
    }),
  };
}

function describeAdminRemoteShellFailureReason(reason = "") {
  const normalizedReason = String(reason || "").trim();
  if (!normalizedReason) return "已上传的管理台 HTML 暂时不可用，请重新上传。";
  if (normalizedReason.startsWith("remote_shell_render_failed")) {
    const detail = normalizedReason.replace(/^remote_shell_render_failed:\s*/i, "").trim();
    return detail ? `Worker 读取 index.html 失败：${detail}` : "Worker 读取 index.html 失败。";
  }
  return normalizedReason;
}

export function buildAdminRemoteShellErrorContent(
  bootstrap = {},
  shellState = {},
  initHealth = {},
  statusOptions = {},
) {
  const adminPath = String(bootstrap.adminPath || "/admin").trim() || "/admin";
  const remoteShellIndexUrl = String(
    statusOptions.remoteShellIndexUrl || shellState.remoteShellIndexUrl || "",
  ).trim();
  const reasonSummary = describeAdminRemoteShellFailureReason(statusOptions.reason || "");
  const setupPath = `${adminPath}?setup=1`;
  return buildAdminRemoteShellErrorHtml({
    adminPath,
    setupPath,
    remoteShellIndexUrl,
    reasonSummary,
  });
}

export function buildAdminIndexSetupContent(
  bootstrap = {},
  shellState = {},
  initHealth = {},
  config = {},
  indexState = {},
) {
  const adminPath = String(bootstrap.adminPath || "/admin").trim() || "/admin";
  const hasLocalUpload = indexState?.isLocalUpload === true;
  const runtimePayload = serializeInlineJson({ adminPath });
  return buildAdminIndexSetupHtml({
    hasLocalUpload,
    runtimePayload,
  });
}

export function renderAdminHtmlShell(
  bootstrapJson = "{}",
  initHealthBannerHtml = "",
  appRootHtml = ADMIN_APP_ROOT_HTML,
) {
  if (
    !Array.isArray(ADMIN_HTML_PARTS_PLAIN) ||
    ADMIN_HTML_PARTS_PLAIN.length !== ADMIN_HTML_DYNAMIC_PLACEHOLDERS.length + 1
  )
    return "";
  return renderAdminHtmlTemplate(ADMIN_HTML_PARTS_PLAIN, {
    [ADMIN_BOOTSTRAP_PLACEHOLDER]: String(bootstrapJson || "{}"),
    [ADMIN_INIT_HEALTH_BANNER_PLACEHOLDER]: String(initHealthBannerHtml || ""),
    [ADMIN_APP_ROOT_PLACEHOLDER]: String(appRootHtml || ADMIN_APP_ROOT_HTML),
  });
}

export function buildAdminHtmlVariantEtag(
  bootstrap = {},
  initHealth = null,
  appRootHtml = ADMIN_APP_ROOT_HTML,
) {
  const normalizedBootstrap = isPlainObject(bootstrap) ? bootstrap : {};
  const normalizedInitHealth = isPlainObject(initHealth)
    ? initHealth
    : isPlainObject(normalizedBootstrap.initHealth)
      ? normalizedBootstrap.initHealth
      : {};
  const variantSignature = {
    templateRevision: String(ADMIN_HTML_VARIANT_ETAG).trim() || "admin-shell",
    adminPath: String(normalizedBootstrap.adminPath || "").trim(),
    loginPath: String(normalizedBootstrap.loginPath || "").trim(),
    hostDomain: normalizeHostnameText(normalizedBootstrap.hostDomain),
    contractHash: hashStableText(
      serializeConfigValue(normalizedBootstrap.contract || buildAdminUiContract()),
    ),
    initHealthOk: normalizedInitHealth.ok === true,
    initHealthMissing: [
      ...new Set(
        (Array.isArray(normalizedInitHealth.missing) ? normalizedInitHealth.missing : [])
          .map((item) => String(item || "").trim())
          .filter(Boolean),
      ),
    ],
    appRootHash: hashStableText(String(appRootHtml || ADMIN_APP_ROOT_HTML)),
  };
  return `${variantSignature.templateRevision}-${hashStableText(serializeConfigValue(variantSignature))}`;
}

export function formatAdminHtmlEtag(etag = "") {
  return `"${String(etag || "").trim()}"`;
}

export function normalizeEtagToken(value = "") {
  return String(value || "")
    .trim()
    .replace(/^W\//i, "")
    .replace(/^"(.*)"$/, "$1");
}

function requestHasMatchingEtag(request, currentEtag = "") {
  const ifNoneMatch = String(request?.headers?.get?.("If-None-Match") || "").trim();
  const normalizedCurrentEtag = normalizeEtagToken(currentEtag);
  if (!ifNoneMatch || !normalizedCurrentEtag) return false;
  return ifNoneMatch.split(",").some((token) => {
    const normalizedToken = normalizeEtagToken(token);
    return normalizedToken === "*" || normalizedToken === normalizedCurrentEtag;
  });
}

export function buildAdminRemoteShellLegacyCacheKeyRequest(request, remoteShellIndexUrl = "") {
  const requestUrl =
    request instanceof Request
      ? new URL(request.url)
      : new URL(String(request || ""), ADMIN_HTML_CACHE_KEY_ORIGIN);
  const cacheUrl = new URL(requestUrl.pathname, ADMIN_HTML_CACHE_KEY_ORIGIN);
  cacheUrl.searchParams.set("remote", hashStableText(String(remoteShellIndexUrl || "").trim()));
  return new Request(cacheUrl.toString(), { method: "GET" });
}

export function buildAdminRemoteShellCacheKeyRequest(
  request,
  remoteShellIndexUrl = "",
  bootstrap = {},
) {
  const legacyCacheKey = buildAdminRemoteShellLegacyCacheKeyRequest(request, remoteShellIndexUrl);
  const cacheUrl = new URL(legacyCacheKey.url);
  cacheUrl.searchParams.set("transform", ADMIN_REMOTE_SHELL_TRANSFORM_REVISION);
  cacheUrl.searchParams.set(
    "bootstrap",
    hashStableText(serializeConfigValue(isPlainObject(bootstrap) ? bootstrap : {})),
  );
  return new Request(cacheUrl.toString(), { method: "GET" });
}

export function buildAdminHtmlResponseHeaders(etag = "", cacheControl = "no-store, max-age=0") {
  const headers = new Headers({
    "Content-Type": "text/html;charset=UTF-8",
    "Cache-Control": String(cacheControl || "no-store, max-age=0"),
  });
  applySecurityHeaders(headers);
  if (etag) headers.set("ETag", formatAdminHtmlEtag(etag));
  return headers;
}

export function normalizeAdminHttpDateHeader(value = "") {
  const rawValue = String(value || "").trim();
  if (!rawValue) return "";
  const timestamp = Date.parse(rawValue);
  return Number.isFinite(timestamp) ? new Date(timestamp).toUTCString() : "";
}

function requestHasMatchingLastModified(request, currentLastModified = "") {
  const ifModifiedSince = String(request?.headers?.get?.("If-Modified-Since") || "").trim();
  const normalizedCurrentLastModified = normalizeAdminHttpDateHeader(currentLastModified);
  if (!ifModifiedSince || !normalizedCurrentLastModified) return false;
  const requestTimestamp = Date.parse(ifModifiedSince);
  const currentTimestamp = Date.parse(normalizedCurrentLastModified);
  if (!Number.isFinite(requestTimestamp) || !Number.isFinite(currentTimestamp)) return false;
  return requestTimestamp >= currentTimestamp;
}

export function requestMatchesAdminHtmlResponse(request, response) {
  if (String(request?.headers?.get?.("If-None-Match") || "").trim())
    return requestHasMatchingEtag(request, response?.headers?.get?.("ETag") || "");
  return requestHasMatchingLastModified(request, response?.headers?.get?.("Last-Modified") || "");
}

export function buildConditionalNotModifiedResponseFromStoredResponse(
  response,
  cacheControl = "no-store, max-age=0",
) {
  const headers = new Headers({ "Cache-Control": String(cacheControl || "no-store, max-age=0") });
  const etag = normalizeEtagToken(response?.headers?.get?.("ETag") || "");
  const lastModified = normalizeAdminHttpDateHeader(
    response?.headers?.get?.("Last-Modified") || "",
  );
  if (etag) headers.set("ETag", formatAdminHtmlEtag(etag));
  if (lastModified) headers.set("Last-Modified", lastModified);
  const shellRevision = String(response?.headers?.get?.("X-Admin-Shell-Revision") || "").trim();
  if (shellRevision) headers.set("X-Admin-Shell-Revision", shellRevision);
  applySecurityHeaders(headers);
  return new Response(null, {
    status: 304,
    headers,
  });
}
