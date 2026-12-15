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
  escapeHtml,
  getAdminLoginPath,
  getAdminPath,
  serializeInlineJson,
} from "./route-model.js";

const ADMIN_FALLBACK_HTML_TEMPLATE =
  '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover"><link rel="icon" href="/favicon.ico" sizes="any"><title>Emby Proxy Admin Shell</title><script id="admin-bootstrap" type="application/json">__ADMIN_BOOTSTRAP_JSON__</script><style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at top,#0f172a 0,#020617 44%,#020617 100%);color:#e2e8f0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:inherit;text-decoration:none}.admin-fallback-shell{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 18px}.admin-fallback-card{width:min(100%,980px);border:1px solid rgba(51,65,85,.92);border-radius:30px;background:rgba(15,23,42,.94);box-shadow:0 32px 96px rgba(2,6,23,.52);padding:28px;backdrop-filter:blur(20px)}.admin-fallback-pill{display:inline-flex;align-items:center;gap:8px;border-radius:999px;padding:8px 14px;background:rgba(59,130,246,.12);border:1px solid rgba(96,165,250,.32);color:#bfdbfe;font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase}.admin-fallback-title{margin:20px 0 0;font-size:clamp(1.9rem,4vw,3rem);line-height:1.08;color:#fff}.admin-fallback-copy{margin:14px 0 0;max-width:54rem;color:#cbd5e1;font-size:15px;line-height:1.8}.admin-fallback-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-top:24px}.admin-fallback-stat{border:1px solid rgba(51,65,85,.9);border-radius:22px;background:rgba(2,6,23,.48);padding:16px}.admin-fallback-k{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#64748b}.admin-fallback-v{margin-top:10px;font-size:15px;line-height:1.7;color:#f8fafc;word-break:break-word}.admin-fallback-actions{display:flex;flex-wrap:wrap;gap:12px;margin-top:24px}.admin-fallback-btn{display:inline-flex;align-items:center;justify-content:center;border-radius:16px;padding:12px 18px;font-size:14px;font-weight:700;transition:transform .18s ease,background-color .18s ease,border-color .18s ease}.admin-fallback-btn:hover{transform:translateY(-1px)}.admin-fallback-btn-primary{background:#2563eb;color:#fff;border:1px solid rgba(147,197,253,.7);box-shadow:0 12px 28px rgba(37,99,235,.24)}.admin-fallback-btn-primary:hover{background:#1d4ed8;border-color:#93c5fd}.admin-fallback-btn-secondary{background:rgba(15,23,42,.5);color:#e2e8f0;border:1px solid rgba(51,65,85,.95)}.admin-fallback-btn-secondary:hover{background:rgba(30,41,59,.85)}.admin-fallback-panel{margin-top:24px;border:1px solid rgba(51,65,85,.9);border-radius:24px;background:rgba(2,6,23,.4);padding:20px}.admin-fallback-panel h2{margin:0;font-size:15px;color:#fff}.admin-fallback-panel p{margin:10px 0 0;font-size:14px;line-height:1.7;color:#cbd5e1}.admin-fallback-panel details{margin-top:16px}.admin-fallback-panel summary{cursor:pointer;color:#93c5fd;font-weight:700}.admin-fallback-panel pre{overflow:auto;margin:12px 0 0;padding:14px;border-radius:18px;background:#020617;color:#cbd5e1;font-size:12px;line-height:1.6}.admin-fallback-note{margin-top:16px;color:#94a3b8;font-size:13px;line-height:1.7}@media (max-width:640px){.admin-fallback-shell{padding:18px 12px}.admin-fallback-card,.admin-fallback-stat,.admin-fallback-panel{border-radius:22px}.admin-fallback-card{padding:22px}.admin-fallback-actions{flex-direction:column}.admin-fallback-btn{width:100%}}</style></head><body><main class="admin-fallback-shell"><section class="admin-fallback-card"><div class="admin-fallback-pill">Admin Shell</div><h1 class="admin-fallback-title">管理台壳层正在处理中</h1><p class="admin-fallback-copy">Worker 继续负责管理台壳、登录与统一后台 API；页面主体会根据当前状态注入设置页、远端壳或错误态内容。</p>__INIT_HEALTH_BANNER____ADMIN_APP_ROOT__</section></main></body></html>';

const SITE_FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
      <defs>
        <linearGradient id="media-favicon-bg" x1="18%" y1="12%" x2="84%" y2="88%">
          <stop offset="0%" stop-color="#3b82f6"/>
          <stop offset="100%" stop-color="#4f46e5"/>
        </linearGradient>
        <radialGradient id="media-favicon-highlight" cx="28%" cy="20%" r="72%">
          <stop offset="0%" stop-color="#ffffff" stop-opacity="0.34"/>
          <stop offset="55%" stop-color="#ffffff" stop-opacity="0.08"/>
          <stop offset="100%" stop-color="#ffffff" stop-opacity="0"/>
        </radialGradient>
      </defs>
      <rect x="4" y="4" width="56" height="56" rx="15" fill="url(#media-favicon-bg)"/>
      <rect x="4" y="4" width="56" height="56" rx="15" fill="url(#media-favicon-highlight)"/>
      <rect x="4.75" y="4.75" width="54.5" height="54.5" rx="14.25" fill="none" stroke="#ffffff" stroke-opacity="0.12" stroke-width="1.5"/>
      <path d="M24 18h8v28h-8zM24 18h18v6H24zM24 29h14v6H24zM24 40h18v6H24z" fill="#ffffff"/>
    </svg>`;

export const LANDING_PAGE_STYLE_HTML = `<style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at top,#0f172a 0,#020617 48%,#020617 100%);color:#e2e8f0;font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:inherit;text-decoration:none}.landing-shell{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:48px 24px}.landing-card{width:min(100%,1100px);border:1px solid rgba(51,65,85,.9);border-radius:32px;background:rgba(15,23,42,.94);box-shadow:0 28px 90px rgba(2,6,23,.48);overflow:hidden}.landing-grid{display:grid;gap:0}.landing-primary,.landing-side{padding:32px}.landing-primary{text-align:left}.landing-side{border-top:1px solid rgba(51,65,85,.9);background:rgba(2,6,23,.55)}.landing-pill{display:inline-flex;align-items:center;border:1px solid rgba(59,130,246,.3);border-radius:999px;background:rgba(59,130,246,.1);padding:6px 12px;color:#93c5fd;font-size:12px;font-weight:700;letter-spacing:.16em;text-transform:uppercase}.landing-title{margin:20px 0 0;font-size:clamp(2rem,4vw,3.25rem);line-height:1.1;color:#fff}.landing-text{margin:16px 0 0;font-size:15px;line-height:1.8;color:#cbd5e1}.landing-text-muted{color:#94a3b8}.landing-highlight{font-weight:700;color:#fff}.landing-actions{display:flex;flex-direction:column;gap:12px;margin-top:32px}.landing-btn{display:inline-flex;align-items:center;justify-content:center;border-radius:18px;padding:14px 20px;font-size:14px;font-weight:700;transition:background-color .18s ease,border-color .18s ease,transform .18s ease}.landing-btn:hover{transform:translateY(-1px)}.landing-btn-primary{border:1px solid rgba(147,197,253,.7);background:#2563eb;color:#fff;box-shadow:0 12px 28px rgba(37,99,235,.25)}.landing-btn-primary:hover{border-color:#93c5fd;background:#1d4ed8}.landing-btn-secondary{border:1px solid rgba(51,65,85,.95);background:rgba(15,23,42,.45);color:#e2e8f0}.landing-btn-secondary:hover{background:rgba(30,41,59,.8)}.landing-notes{border:1px solid rgba(51,65,85,.9);border-radius:24px;background:rgba(15,23,42,.72);padding:24px}.landing-notes-title{font-size:12px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:#64748b}.landing-note-list{margin:16px 0 0;padding-left:18px;color:#cbd5e1;font-size:14px;line-height:1.75}.landing-note-list li+li{margin-top:12px}.landing-banner{margin-bottom:16px;border:1px solid rgba(252,211,77,.32);border-radius:18px;background:rgba(245,158,11,.12);padding:14px 16px;color:#fef3c7}.landing-banner-title{font-size:14px;font-weight:700;color:#fef3c7}.landing-banner-text{margin-top:6px;font-size:12px;line-height:1.6;color:rgba(254,243,199,.92)}@media (min-width:900px){.landing-grid{grid-template-columns:minmax(0,1.1fr) minmax(320px,.9fr)}.landing-primary,.landing-side{padding:40px}.landing-side{border-top:0;border-left:1px solid rgba(51,65,85,.9)}}@media (min-width:640px){.landing-actions{flex-direction:row}}@media (max-width:639px){.landing-shell{padding:24px 16px}.landing-card,.landing-notes{border-radius:24px}.landing-primary,.landing-side{padding:24px}.landing-btn{width:100%}}</style>`;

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
  return `<style>
        .admin-remote-error-shell{max-width:920px;margin:0 auto;padding:44px 20px 56px;color:#0f172a}
        .admin-remote-error-card{background:rgba(255,255,255,.96);border:1px solid rgba(248,113,113,.22);border-radius:28px;box-shadow:0 24px 80px rgba(15,23,42,.12);overflow:hidden}
        .dark .admin-remote-error-card{background:rgba(15,23,42,.94);border-color:rgba(248,113,113,.32);color:#e2e8f0}
        .admin-remote-error-head{padding:30px 30px 22px;border-bottom:1px solid rgba(248,113,113,.14)}
        .admin-remote-error-kicker{display:inline-flex;align-items:center;padding:7px 12px;border-radius:999px;background:rgba(239,68,68,.1);color:#b91c1c;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
        .dark .admin-remote-error-kicker{background:rgba(248,113,113,.16);color:#fecaca}
        .admin-remote-error-title{margin:16px 0 10px;font-size:clamp(28px,4.8vw,40px);line-height:1.05}
        .admin-remote-error-desc{margin:0;color:#475569;line-height:1.8}
        .dark .admin-remote-error-desc{color:#cbd5e1}
        .admin-remote-error-body{padding:26px 30px 30px}
        .admin-remote-error-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:22px}
        .admin-remote-error-stat{padding:15px 16px;border-radius:18px;background:#f8fafc;border:1px solid rgba(148,163,184,.16)}
        .dark .admin-remote-error-stat{background:#111827;border-color:rgba(71,85,105,.5)}
        .admin-remote-error-k{font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#64748b}
        .admin-remote-error-v{margin-top:8px;font-size:14px;line-height:1.7;color:#0f172a;word-break:break-word}
        .dark .admin-remote-error-v{color:#f8fafc}
        .admin-remote-error-actions{display:flex;flex-wrap:wrap;gap:12px;margin:22px 0 20px}
        .admin-remote-error-btn{display:inline-flex;align-items:center;justify-content:center;padding:12px 18px;border-radius:14px;font-weight:700;text-decoration:none}
        .admin-remote-error-btn-primary{background:#0f172a;color:#fff}
        .dark .admin-remote-error-btn-primary{background:#e2e8f0;color:#0f172a}
        .admin-remote-error-btn-secondary{background:#fff;border:1px solid rgba(148,163,184,.22);color:#334155}
        .dark .admin-remote-error-btn-secondary{background:#0f172a;border-color:rgba(71,85,105,.6);color:#e2e8f0}
        .admin-remote-error-note{margin:0;color:#64748b;line-height:1.8}
        .dark .admin-remote-error-note{color:#94a3b8}
        .admin-remote-error-debug{margin-top:18px}
        .admin-remote-error-debug pre{margin:12px 0 0;padding:16px;border-radius:18px;background:#0f172a;color:#e2e8f0;overflow:auto;font-size:12px;line-height:1.6}
        @media (max-width: 820px){
          .admin-remote-error-grid{grid-template-columns:1fr}
          .admin-remote-error-head,.admin-remote-error-body{padding:22px}
        }
      </style>
      <div class="admin-remote-error-shell">
        <section class="admin-remote-error-card">
          <div class="admin-remote-error-head">
            <div class="admin-remote-error-kicker">HTML Error</div>
            <h1 class="admin-remote-error-title">管理台 HTML 暂时不可用</h1>
            <p class="admin-remote-error-desc">${escapeHtml(reasonSummary)}</p>
          </div>
          <div class="admin-remote-error-body">
            <div class="admin-remote-error-grid">
              <article class="admin-remote-error-stat"><div class="admin-remote-error-k">错误原因</div><div class="admin-remote-error-v">${escapeHtml(reasonSummary)}</div></article>
              <article class="admin-remote-error-stat"><div class="admin-remote-error-k">本地版本标识</div><div class="admin-remote-error-v">${escapeHtml(remoteShellIndexUrl || "未找到本地 HTML 版本")}</div></article>
            </div>
            <div class="admin-remote-error-actions">
              <a href="${escapeHtml(adminPath)}" class="admin-remote-error-btn admin-remote-error-btn-primary">刷新 /admin</a>
              <a href="${escapeHtml(setupPath)}" class="admin-remote-error-btn admin-remote-error-btn-secondary">重新上传 index.html</a>
            </div>
            <p class="admin-remote-error-note">如果这里继续报错，请重新上传与当前 Worker 匹配的 index.html。</p>
          </div>
        </section>
      </div>`;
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
  return `<style>
        .admin-gate-shell{max-width:720px;margin:0 auto;padding:48px 20px 64px;color:#0f172a}
        .admin-gate-card{background:#fff;border:1px solid #dbe3ee;border-radius:8px;box-shadow:0 18px 50px rgba(15,23,42,.1);overflow:hidden}
        .dark .admin-gate-card{background:#0f172a;border-color:#334155;color:#e2e8f0}
        .admin-gate-head{padding:24px 24px 18px;border-bottom:1px solid #e2e8f0}
        .dark .admin-gate-head{border-color:#334155}
        .admin-gate-kicker{margin:0 0 8px;color:#0369a1;font-size:12px;font-weight:700;text-transform:uppercase}
        .dark .admin-gate-kicker{color:#7dd3fc}
        .admin-gate-title{margin:0;font-size:24px;line-height:1.3}
        .admin-gate-body{padding:24px;display:grid;gap:18px}
        .admin-gate-field{display:grid;gap:8px;min-width:0}
        .admin-gate-label{font-size:13px;font-weight:700;color:#475569}
        .dark .admin-gate-label{color:#cbd5e1}
        .admin-gate-input{width:100%;min-width:0;padding:12px;border-radius:6px;border:1px solid #cbd5e1;background:#fff;color:#0f172a;font-size:14px;outline:none}
        .dark .admin-gate-input{background:#020617;color:#e2e8f0;border-color:#475569}
        .admin-gate-input:focus{border-color:#0284c7;box-shadow:0 0 0 3px rgba(2,132,199,.14)}
        .admin-gate-hint{font-size:12px;line-height:1.6;color:#64748b;overflow-wrap:anywhere}
        .dark .admin-gate-hint{color:#94a3b8}
        .admin-gate-status{min-height:44px;padding:11px 12px;border-radius:6px;background:#f8fafc;border:1px solid #e2e8f0;color:#475569;line-height:1.6;overflow-wrap:anywhere}
        .dark .admin-gate-status{background:#111827;border-color:#334155;color:#cbd5e1}
        .admin-gate-status.is-error{background:#fff1f2;border-color:#fecdd3;color:#be123c}
        .dark .admin-gate-status.is-error{background:#4c0519;border-color:#881337;color:#fecdd3}
        .admin-gate-status.is-success{background:#ecfdf5;border-color:#a7f3d0;color:#166534}
        .dark .admin-gate-status.is-success{background:#052e16;border-color:#166534;color:#bbf7d0}
        .admin-gate-actions{display:flex;justify-content:flex-end}
        .admin-gate-btn{min-height:42px;padding:10px 16px;border:0;border-radius:6px;background:#0369a1;color:#fff;font-size:14px;font-weight:700;cursor:pointer}
        .admin-gate-btn:hover{background:#075985}
        .admin-gate-btn:disabled{cursor:wait;opacity:.65}
        @media (max-width:640px){.admin-gate-shell{padding:24px 12px 40px}.admin-gate-head,.admin-gate-body{padding:18px}.admin-gate-actions,.admin-gate-btn{width:100%}}
      </style>
      <div class="admin-gate-shell">
        <section class="admin-gate-card">
          <header class="admin-gate-head">
            <p class="admin-gate-kicker">Index Source</p>
            <h1 class="admin-gate-title">上传管理台 HTML</h1>
          </header>
          <form id="admin-index-gate-form" class="admin-gate-body" novalidate>
            <label class="admin-gate-field">
              <span class="admin-gate-label">HTML 文件 (.html)</span>
              <input id="admin-gate-local-file" class="admin-gate-input" type="file" accept=".html,text/html" required />
              <span id="admin-gate-local-hint" class="admin-gate-hint">文件上限 2 MiB</span>
            </label>
            <div id="admin-gate-status" class="admin-gate-status${hasLocalUpload ? " is-success" : ""}" role="status" aria-live="polite">${hasLocalUpload ? "当前已有 HTML 版本，可上传新文件替换。" : "请选择管理台 HTML 文件。"}</div>
            <div class="admin-gate-actions">
              <button id="admin-gate-submit" type="submit" class="admin-gate-btn">上传并进入管理台</button>
            </div>
          </form>
        </section>
      </div>
      <script>
        const ADMIN_INDEX_GATE_RUNTIME = ${runtimePayload};
        const gateForm = document.getElementById("admin-index-gate-form");
        const localFileInput = document.getElementById("admin-gate-local-file");
        const localFileHint = document.getElementById("admin-gate-local-hint");
        const submitButton = document.getElementById("admin-gate-submit");
        const gateStatus = document.getElementById("admin-gate-status");
        function setGateStatus(message, tone) {
          if (!gateStatus) return;
          gateStatus.textContent = message || "";
          gateStatus.classList.remove("is-error", "is-success");
          if (tone === "error") gateStatus.classList.add("is-error");
          if (tone === "success") gateStatus.classList.add("is-success");
        }
        function formatFileSize(bytes) {
          const value = Number(bytes) || 0;
          return value >= 1024 * 1024
            ? (value / (1024 * 1024)).toFixed(2) + " MiB"
            : Math.max(0, Math.round(value / 1024)) + " KiB";
        }
        function validateFile(file) {
          if (!file) return "请选择管理台 HTML 文件。";
          if (file.size > 2 * 1024 * 1024) return "文件超过 2 MiB 上限。";
          return "";
        }
        localFileInput?.addEventListener("change", () => {
          const file = localFileInput.files?.[0];
          const error = validateFile(file);
          if (localFileHint) localFileHint.textContent = file ? file.name + " · " + formatFileSize(file.size) : "文件上限 2 MiB";
          setGateStatus(error || ("已选择 " + file.name + "。"), error ? "error" : "success");
        });
        gateForm?.addEventListener("submit", async (event) => {
          event.preventDefault();
          const file = localFileInput?.files?.[0];
          const validationError = validateFile(file);
          if (validationError) {
            setGateStatus(validationError, "error");
            localFileInput?.focus();
            return;
          }
          if (submitButton) submitButton.disabled = true;
          if (localFileInput) localFileInput.disabled = true;
          setGateStatus("正在上传并校验 HTML...", "");
          let redirecting = false;
          try {
            const response = await fetch(ADMIN_INDEX_GATE_RUNTIME.adminPath || "/admin", {
              method: "POST",
              credentials: "same-origin",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({
                action: "uploadAdminIndex",
                fileName: file.name,
                indexHtml: await file.text()
              })
            });
            const payload = await response.json().catch(() => ({}));
            if (!response.ok) {
              const message = payload?.message || payload?.error?.message || payload?.error || ("上传失败（HTTP " + response.status + "）");
              throw new Error(String(message || "上传失败"));
            }
            redirecting = true;
            setGateStatus("HTML 已更新，正在进入管理台...", "success");
            window.location.assign(ADMIN_INDEX_GATE_RUNTIME.adminPath || "/admin");
          } catch (error) {
            setGateStatus(error?.message ? "上传失败：" + error.message : "上传失败，请稍后重试。", "error");
          } finally {
            if (!redirecting) {
              if (submitButton) submitButton.disabled = false;
              if (localFileInput) localFileInput.disabled = false;
            }
          }
        });
      </script>`;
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
