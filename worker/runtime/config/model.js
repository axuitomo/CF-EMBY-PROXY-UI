import { createStructuredConfigError, logAdminEvent } from "../../core/errors.js";
import { hashStableText } from "../../core/hashing.js";
import { isPlainObject, serializeConfigValue } from "../../core/primitives.js";
import {
  buildAdminLocalIndexSourceUrl,
  parseAdminLocalIndexSourceUrl,
} from "../admin/index-source.js";
import { normalizeHostPrefixCnameTarget } from "../dns/hostname-model.js";
import { applyDailyTelegramReportKindCompat } from "../maintenance/report-model.js";
import {
  normalizeScheduleClockTimeList,
  normalizeScheduleUtcOffsetMinutes,
} from "../maintenance/time-model.js";
import {
  normalizeDefaultMediaAuthMode,
  normalizeDefaultPlaybackInfoMode,
  normalizeDefaultRealClientIpMode,
} from "../nodes/policy-model.js";
import { normalizeHedgeProbePath } from "../nodes/target-model.js";
import {
  normalizeLogSearchMode,
  normalizeLogWriteMode,
  normalizePrewarmDepth,
} from "../observability/log-model.js";
import { normalizeCloudflareQuotaPlanOverride } from "./cloudflare-model.js";
import { Config } from "./defaults.js";
import { normalizeDnsFallbackCnameConfigValue } from "./dns-model.js";
import { migrateRuntimeConfigLegacyAliases } from "./legacy-migration.js";
import { normalizeProtocolStrategy, normalizeRoutingDecisionMode } from "./routing-model.js";
import { CONFIG_SANITIZE_RULES, sanitizeConfigWithRules } from "./schema.js";

export function normalizeAdminUiSkin(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "claude"
    ? "claude"
    : Config.Defaults.AdminUiSkin;
}

/**
 * Sanitize a runtime config object, migrating deprecated pre-V20 aliases.
 *
 * @param {Record<string, any>} [input]
 */
export function sanitizeRuntimeConfig(input = {}) {
  const { config: migratedRawConfig } = migrateRuntimeConfigLegacyAliases(
    isPlainObject(input) ? input : {},
  );
  return sanitizeMigratedRuntimeConfig(migratedRawConfig);
}

/**
 * Fast-path runtime config normalization for hot reads without pre-V20 legacy field migration.
 * 日报类型兼容照常执行：它是现行规则，不是旧版别名迁移。
 *
 * @param {Record<string, any>} [input]
 */
export function sanitizeRuntimeConfigHot(input = {}) {
  return sanitizeMigratedRuntimeConfig(isPlainObject(input) ? input : {});
}

/** @param {Record<string, any>} [migratedRawConfig] */
function sanitizeMigratedRuntimeConfig(migratedRawConfig = {}) {
  /** @type {Record<string, any>} */
  const sanitized = sanitizeConfigWithRules(migratedRawConfig, CONFIG_SANITIZE_RULES);
  sanitized.prewarmDepth = normalizePrewarmDepth(sanitized.prewarmDepth);
  sanitized.hedgeProbePath = normalizeHedgeProbePath(
    sanitized.hedgeProbePath,
    Config.Defaults.HedgeProbePath,
  );
  sanitized.dnsDefaultFallbackCname = normalizeDnsFallbackCnameConfigValue(
    sanitized.dnsDefaultFallbackCname,
  );
  sanitized.defaultHostPrefixCnameTarget = normalizeHostPrefixCnameTarget(
    sanitized.defaultHostPrefixCnameTarget,
  );
  sanitized.settingsExperienceMode =
    String(sanitized.settingsExperienceMode || "")
      .trim()
      .toLowerCase() === "expert"
      ? "expert"
      : "novice";
  if (Object.prototype.hasOwnProperty.call(sanitized, "adminUiSkin"))
    sanitized.adminUiSkin = normalizeAdminUiSkin(sanitized.adminUiSkin);
  sanitized.cfQuotaPlanOverride = normalizeCloudflareQuotaPlanOverride(
    sanitized.cfQuotaPlanOverride,
  );
  sanitized.logSearchMode = normalizeLogSearchMode(sanitized.logSearchMode);
  sanitized.logWriteMode = normalizeLogWriteMode(sanitized.logWriteMode);
  sanitized.routingDecisionMode = normalizeRoutingDecisionMode(sanitized.routingDecisionMode);
  sanitized.protocolStrategy = normalizeProtocolStrategy(sanitized.protocolStrategy);
  sanitized.defaultPlaybackInfoMode = normalizeDefaultPlaybackInfoMode(
    sanitized.defaultPlaybackInfoMode,
  );
  sanitized.defaultRealClientIpMode = normalizeDefaultRealClientIpMode(
    sanitized.defaultRealClientIpMode,
  );
  sanitized.defaultMediaAuthMode = normalizeDefaultMediaAuthMode(sanitized.defaultMediaAuthMode);
  sanitized.scheduleUtcOffsetMinutes = normalizeScheduleUtcOffsetMinutes(
    sanitized.scheduleUtcOffsetMinutes,
  );
  sanitized.tgDailyReportClockTimes = normalizeScheduleClockTimeList(
    sanitized.tgDailyReportClockTimes,
    Config.Defaults.TgDailyReportClockTimes,
  );
  const localIndexRevision = parseAdminLocalIndexSourceUrl(sanitized.indexUrl);
  sanitized.indexUrl = localIndexRevision ? buildAdminLocalIndexSourceUrl(localIndexRevision) : "";
  applyDailyTelegramReportKindCompat(sanitized, migratedRawConfig);
  return sanitized;
}

const CONFIG_SECRET_FIELDS = ["cfApiToken", "tgBotToken", "tmdbApiReadToken", "tmdbApiV3Key"];

export function redactRuntimeConfigSecrets(input = {}) {
  const config = sanitizeRuntimeConfig(input);
  for (const field of CONFIG_SECRET_FIELDS) delete config[field];
  return config;
}

// 备份与局部保存里缺失这些字段时沿用现有值：密钥不能被清空，皮肤也不该被旧备份重置。
/**
 * @param {Record<string, any>} [input]
 * @param {Record<string, any>} [currentConfig]
 */
export function mergeMissingConfigFields(input = {}, currentConfig = {}) {
  /** @type {Record<string, any>} */
  const importedConfig = isPlainObject(input) ? { ...input } : {};
  /** @type {Record<string, any>} */
  const current = sanitizeRuntimeConfig(currentConfig);
  for (const field of CONFIG_SECRET_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(importedConfig, field)) continue;
    if (String(current[field] || "").length > 0) importedConfig[field] = current[field];
  }
  if (!Object.prototype.hasOwnProperty.call(importedConfig, "adminUiSkin") && current.adminUiSkin)
    importedConfig.adminUiSkin = current.adminUiSkin;
  return importedConfig;
}

/**
 * @param {Record<string, any>} [input]
 * @param {Record<string, any>} [currentConfig]
 */
export function mergeAdminSettingsRuntimeConfig(input = {}, currentConfig = {}) {
  /** @type {Record<string, any>} */
  const merged = mergeMissingConfigFields(input, currentConfig);
  const currentIndexRevision = parseAdminLocalIndexSourceUrl(
    /** @type {Record<string, any>} */ (sanitizeRuntimeConfig(currentConfig)).indexUrl,
  );
  merged.indexUrl = currentIndexRevision ? buildAdminLocalIndexSourceUrl(currentIndexRevision) : "";
  return merged;
}

export function assertExpectedRuntimeConfigRevision(expectedRevision = "", currentConfig = {}) {
  const normalizedExpectedRevision = String(expectedRevision || "").trim();
  if (!normalizedExpectedRevision) return;
  const expectedHash = normalizedExpectedRevision.split(".").pop() || "";
  const currentHash = hashStableText(serializeConfigValue(sanitizeRuntimeConfig(currentConfig)));
  if (expectedHash === currentHash) return;
  throw createStructuredConfigError(
    "CONFIG_REVISION_CONFLICT",
    "配置版本已变化，请刷新设置后重新提交",
    409,
    {
      expectedRevision: normalizedExpectedRevision,
      currentHash,
    },
  );
}

// 事故（2026-11-04）：管理端 bootstrap 还没结束时保存皮肤，payload 只带 adminUiSkin；
// mergeMissingConfigFields 只回填密钥与皮肤，其余 80 余个字段被默认值补齐 —— 整份配置静默重置。
// 下面按「当前非默认值 → 写入后默认值」统计这次写入会抹掉的字段，超过预算就拒绝，由调用方二次确认。
const CONFIG_MASS_RESET_FIELD_BUDGET = 8;

function collectConfigMassResetFields(currentConfig = {}, nextConfig = {}) {
  const defaults = sanitizeRuntimeConfig({});
  const current = sanitizeRuntimeConfig(currentConfig);
  const resetFields = [];
  for (const entry of getConfigDiffEntries(current, nextConfig)) {
    const key = String(entry?.key || "");
    if (!key) continue;
    if (serializeConfigValue(entry.nextValue) !== serializeConfigValue(defaults[key])) continue;
    if (serializeConfigValue(current[key]) === serializeConfigValue(defaults[key])) continue;
    resetFields.push(key);
  }
  return resetFields.sort();
}

// 只返回字段名：重置清单会原样回给管理端让用户确认，不能带值（密钥就在同一份配置里）。
export function assertNoUnconfirmedConfigMassReset(
  payload = {},
  currentConfig = {},
  nextConfig = {},
) {
  const resetFields = collectConfigMassResetFields(currentConfig, nextConfig);
  if (resetFields.length === 0) return resetFields;
  if (payload?.confirmMassReset === true) return resetFields;
  if (resetFields.length <= CONFIG_MASS_RESET_FIELD_BUDGET) return resetFields;
  // 只记字段名与数量，值一个都不落——这几个字段里就有密钥。
  logAdminEvent(
    "config.write.rejected",
    {
      resetCount: resetFields.length,
      budget: CONFIG_MASS_RESET_FIELD_BUDGET,
      resetFields: resetFields.slice(0, 20),
      mutationId: String(payload?.mutationId || ""),
    },
    "warn",
  );
  throw createStructuredConfigError(
    "CONFIG_MASS_RESET_BLOCKED",
    `本次保存会把 ${resetFields.length} 项设置恢复为默认值，已拦截：确认要重置请再次确认后提交`,
    409,
    {
      resetCount: resetFields.length,
      resetFields,
      budget: CONFIG_MASS_RESET_FIELD_BUDGET,
    },
  );
}

export function migrateLegacyRuntimeConfig(input = {}) {
  const migrationState = migrateRuntimeConfigLegacyAliases(input);
  return {
    cleanedConfig: sanitizeMigratedRuntimeConfig(migrationState.config),
    legacyKeysPresent: migrationState.legacyKeysPresent,
    deletedLegacyFieldCount: migrationState.deletedLegacyFieldCount,
    migratedConfigKeys: migrationState.migratedConfigKeys,
    migratedKeyMap: migrationState.migratedKeyMap,
  };
}

export function buildRevisionValue(hash = "", updatedAt = "") {
  const safeHash = String(hash || "").trim() || "empty";
  return `${String(updatedAt || "").trim() || new Date().toISOString()}.${safeHash}`;
}

export function buildHashedMetaPayload(payload, extra = {}) {
  const hash = hashStableText(serializeConfigValue(payload));
  const updatedAt = String(extra.updatedAt || "").trim() || new Date().toISOString();
  return {
    ...extra,
    hash,
    updatedAt,
    revision: buildRevisionValue(hash, updatedAt),
  };
}

export function getConfigDiffEntries(prevConfig = {}, nextConfig = {}) {
  const prev = sanitizeRuntimeConfig(prevConfig);
  const next = sanitizeRuntimeConfig(nextConfig);
  const keys = [...new Set([...Object.keys(prev), ...Object.keys(next)])].sort();
  const entries = [];
  for (const key of keys) {
    if (serializeConfigValue(prev[key]) === serializeConfigValue(next[key])) continue;
    entries.push({
      key,
      previousValue: prev[key],
      nextValue: next[key],
    });
  }
  return entries;
}
