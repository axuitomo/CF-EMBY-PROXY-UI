import { hasOwnConfigKey } from "../../core/primitives.js";

const DAILY_TELEGRAM_REPORT_KIND_DEFINITIONS = Object.freeze([
  {
    kind: "summary",
    configKey: "tgDailyReportSummaryEnabled",
  },
  {
    kind: "kv",
    configKey: "tgDailyReportKvEnabled",
  },
  {
    kind: "d1",
    configKey: "tgDailyReportD1Enabled",
  },
]);

export function normalizeDailyTelegramReportKind(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  return normalized === "summary" || normalized === "kv" || normalized === "d1" ? normalized : "";
}

function normalizeDailyTelegramReportKindList(values = []) {
  const result = [];
  const seen = new Set();
  for (const value of Array.isArray(values) ? values : [values]) {
    const normalizedKind = normalizeDailyTelegramReportKind(value);
    if (!normalizedKind || seen.has(normalizedKind)) continue;
    seen.add(normalizedKind);
    result.push(normalizedKind);
  }
  return result;
}

/** @param {Record<string, any>} [config] */
function hasExplicitDailyTelegramReportKindConfig(config = {}) {
  return DAILY_TELEGRAM_REPORT_KIND_DEFINITIONS.some(({ configKey }) =>
    hasOwnConfigKey(config, configKey),
  );
}

/**
 * @param {Record<string, any>} [config]
 * @param {Record<string, any>} [sourceConfig]
 */
function shouldUseLegacyDailyTelegramSummaryFallback(config = {}, sourceConfig = config) {
  /** @type {Record<string, any>} */
  const safeConfig = config && typeof config === "object" ? config : {};
  /** @type {Record<string, any>} */
  const safeSourceConfig = sourceConfig && typeof sourceConfig === "object" ? sourceConfig : {};
  return (
    safeConfig.tgDailyReportEnabled === true &&
    !hasExplicitDailyTelegramReportKindConfig(safeSourceConfig)
  );
}

/**
 * @param {Record<string, any>} [config]
 * @param {Record<string, any>} [sourceConfig]
 */
export function applyDailyTelegramReportKindCompat(config = {}, sourceConfig = {}) {
  /** @type {Record<string, any>} */
  const safeConfig = config && typeof config === "object" ? config : {};
  if (
    shouldUseLegacyDailyTelegramSummaryFallback(
      safeConfig,
      sourceConfig && typeof sourceConfig === "object" ? sourceConfig : {},
    )
  ) {
    safeConfig.tgDailyReportSummaryEnabled = true;
    safeConfig.tgDailyReportKvEnabled = false;
    safeConfig.tgDailyReportD1Enabled = false;
    return safeConfig;
  }
  safeConfig.tgDailyReportSummaryEnabled = safeConfig.tgDailyReportSummaryEnabled === true;
  safeConfig.tgDailyReportKvEnabled = safeConfig.tgDailyReportKvEnabled === true;
  safeConfig.tgDailyReportD1Enabled = safeConfig.tgDailyReportD1Enabled === true;
  return safeConfig;
}

/**
 * @param {Record<string, any>} [config]
 * @param {Record<string, any>} [sourceConfig]
 * @param {Record<string, any>} [options]
 */
export function resolveDailyTelegramReportKinds(config = {}, sourceConfig = config, options = {}) {
  /** @type {Record<string, any>} */
  const safeConfig = config && typeof config === "object" ? config : {};
  const explicitKinds = normalizeDailyTelegramReportKindList(options?.reportKinds);
  if (explicitKinds.length > 0) return explicitKinds;
  const selectedKinds = DAILY_TELEGRAM_REPORT_KIND_DEFINITIONS.filter(
    ({ configKey }) => safeConfig[configKey] === true,
  ).map(({ kind }) => kind);
  if (selectedKinds.length > 0) return selectedKinds;
  if (
    options?.fallbackAllWhenLegacy === true &&
    shouldUseLegacyDailyTelegramSummaryFallback(safeConfig, sourceConfig)
  )
    return ["summary"];
  return [];
}
