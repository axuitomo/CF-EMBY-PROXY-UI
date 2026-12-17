import { createStructuredConfigError } from "../../core/errors.js";
import { isPlainObject } from "../../core/primitives.js";
import { resolveConfiguredHost } from "../dns/hostname-model.js";
import { isHostPrefixEntryMode } from "../nodes/policy-model.js";

const ADMIN_LOCAL_INDEX_SOURCE_ORIGIN = "https://admin-local-index.invalid";
const ADMIN_LOCAL_INDEX_ASSET_REVISION_PREFIX = "local-";
// 内置壳（env.ASSETS 里的 index.html）没有 release tag，也没有上传记录：
// 它需要一个自己的 revision 命名空间，才能复用同一套 vendor 改写与投递路径。
export const ADMIN_BUNDLED_INDEX_ASSET_REVISION = "bundled";
export const ADMIN_LOCAL_INDEX_KV_PREFIX = "sys:admin_index_upload:v1:";
export const ADMIN_LOCAL_INDEX_META_KV_PREFIX = "sys:admin_index_upload_meta:v1:";
export const ADMIN_ACTIVE_INDEX_KV_KEY = "sys:admin_index_active:v2";
export const ADMIN_ACTIVE_INDEX_META_KV_KEY = "sys:admin_index_active_meta:v1";

export function normalizeHttpUrl(value = "") {
  const rawValue = String(value || "").trim();
  if (!rawValue) return "";
  try {
    const parsedUrl = new URL(rawValue);
    if (!["http:", "https:"].includes(parsedUrl.protocol)) return "";
    return parsedUrl.toString();
  } catch {
    return "";
  }
}

function isValidGithubReleaseRefValue(value = "") {
  const rawValue = String(value || "").trim();
  if (!rawValue) return false;
  // oxlint-disable-next-line no-control-regex -- intentionally rejects control characters in proxy paths
  if (/[\x00-\x20~^:?*[\\\]]/.test(rawValue)) return false;
  if (rawValue.includes("..") || rawValue.includes("@{") || rawValue.includes("//")) return false;
  if (rawValue.startsWith("/") || rawValue.endsWith("/")) return false;
  if (rawValue.endsWith(".") || rawValue.endsWith(".lock")) return false;
  return true;
}

export function normalizeGithubReleaseRefValue(value = "") {
  const rawValue = String(value || "").trim();
  return isValidGithubReleaseRefValue(rawValue) ? rawValue : "";
}

export function normalizeAdminLocalIndexRevision(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  return /^[a-f0-9]{64}$/.test(normalized) ? normalized : "";
}

export function buildAdminLocalIndexSourceUrl(revision = "") {
  const normalizedRevision = normalizeAdminLocalIndexRevision(revision);
  return normalizedRevision
    ? `${ADMIN_LOCAL_INDEX_SOURCE_ORIGIN}/${normalizedRevision}/index.html`
    : "";
}

export function parseAdminLocalIndexSourceUrl(value = "") {
  const normalizedUrl = normalizeHttpUrl(value);
  if (!normalizedUrl) return "";
  try {
    const parsedUrl = new URL(normalizedUrl);
    if (parsedUrl.origin !== ADMIN_LOCAL_INDEX_SOURCE_ORIGIN || parsedUrl.search || parsedUrl.hash)
      return "";
    return normalizeAdminLocalIndexRevision(
      parsedUrl.pathname.match(/^\/([a-f0-9]{64})\/index\.html$/i)?.[1] || "",
    );
  } catch {
    return "";
  }
}

export function buildAdminLocalIndexAssetRevision(revision = "") {
  const normalizedRevision = normalizeAdminLocalIndexRevision(revision);
  return normalizedRevision
    ? `${ADMIN_LOCAL_INDEX_ASSET_REVISION_PREFIX}${normalizedRevision}`
    : "";
}

export function parseAdminLocalIndexAssetRevision(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (!normalized.startsWith(ADMIN_LOCAL_INDEX_ASSET_REVISION_PREFIX)) return "";
  return normalizeAdminLocalIndexRevision(
    normalized.slice(ADMIN_LOCAL_INDEX_ASSET_REVISION_PREFIX.length),
  );
}

export function buildResolvedAdminIndexState(_env = null, config = {}) {
  const configIndexUrl = normalizeHttpUrl((isPlainObject(config) ? config : {}).indexUrl);
  const localUploadRevision = parseAdminLocalIndexSourceUrl(configIndexUrl);
  const isLocalUpload = Boolean(localUploadRevision);
  const indexUrl = isLocalUpload ? buildAdminLocalIndexSourceUrl(localUploadRevision) : "";
  return {
    effectiveRef: localUploadRevision,
    effectiveRefType: isLocalUpload ? "local_upload" : "",
    configIndexUrl,
    envIndexUrl: "",
    indexUrl,
    persistedIndexUrl: indexUrl,
    indexUrlSource: isLocalUpload ? "local_upload" : "unset",
    isLocalUpload,
    localUploadRevision,
    assetRevision: isLocalUpload ? buildAdminLocalIndexAssetRevision(localUploadRevision) : "",
    hasGithubRelease: false,
    hasLocalUpload: isLocalUpload,
    hasDerivedIndexUrl: false,
    gateState: indexUrl ? "shell_ready" : "setup_required",
  };
}

export function assertAdminIndexSourceConfigValid(rawConfig = {}) {
  const rawIndexUrl = String(isPlainObject(rawConfig) ? rawConfig.indexUrl || "" : "").trim();
  if (!rawIndexUrl || parseAdminLocalIndexSourceUrl(rawIndexUrl)) return;
  throw createStructuredConfigError(
    "ADMIN_INDEX_SOURCE_UPLOAD_ONLY",
    "管理台 HTML 仅支持本地上传，请通过启动门或 Worker 和 HTML 更新面板提交 .html 文件",
    400,
    { field: "indexUrl" },
  );
}

function buildHostPrefixRuntimeRequirementState(config = {}, env = null) {
  const rawHost = String(env?.HOST || "").trim();
  const host = resolveConfiguredHost(env);
  const cfZoneId = String(config?.cfZoneId || "").trim();
  const cfApiToken = String(config?.cfApiToken || "").trim();
  const missingFields = [];
  const invalidFields = [];
  if (!rawHost) missingFields.push("HOST");
  else if (!host) invalidFields.push("HOST");
  if (!cfZoneId) missingFields.push("cfZoneId");
  if (!cfApiToken) missingFields.push("cfApiToken");
  return {
    host,
    cfZoneId,
    cfApiToken,
    missingFields,
    invalidFields,
  };
}

function assertHostPrefixRuntimeHostValid(requirementState = {}) {
  if (
    !Array.isArray(requirementState?.invalidFields) ||
    !requirementState.invalidFields.includes("HOST")
  )
    return;
  throw createStructuredConfigError(
    "HOST_PREFIX_HOST_INVALID",
    "HOST 必须是合法 DNS 主机名，不能包含协议、用户信息、端口、路径、通配符、下划线、空标签或 IP 地址",
    400,
    {
      field: "HOST",
      reason: "invalid_hostname",
    },
  );
}

export function assertHostPrefixProxyConfigReady(config = {}, env = null) {
  if (config?.enableHostPrefixProxy !== true) return;
  const requirementState = buildHostPrefixRuntimeRequirementState(config, env);
  assertHostPrefixRuntimeHostValid(requirementState);
  if (requirementState.missingFields.length <= 0) return;
  throw createStructuredConfigError(
    "HOST_PREFIX_PROXY_CONFIG_REQUIRED",
    "启用域名前缀代理前，必须先配置 HOST、Cloudflare Zone ID 和 API 令牌",
    400,
    {
      missingFields: requirementState.missingFields,
      host: requirementState.host,
    },
  );
}

export function assertHostPrefixDnsSyncReady(config = {}, env = null) {
  const requirementState = buildHostPrefixRuntimeRequirementState(config, env);
  assertHostPrefixRuntimeHostValid(requirementState);
  if (requirementState.missingFields.length <= 0) return requirementState;
  throw createStructuredConfigError(
    "HOST_PREFIX_DNS_CONFIG_REQUIRED",
    "保存域名前缀节点前，必须先配置 HOST、Cloudflare Zone ID 和 API 令牌",
    400,
    {
      missingFields: requirementState.missingFields,
      host: requirementState.host,
    },
  );
}

export function assertPreparedHostPrefixDnsSyncReady(mutations = [], config = {}, env = null) {
  const list = Array.isArray(mutations) ? mutations : [mutations];
  if (!list.some((mutation) => isHostPrefixEntryMode(mutation?.nextNode?.entryMode))) return null;
  return assertHostPrefixDnsSyncReady(config, env);
}
