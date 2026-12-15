import {
  clampIntegerConfig,
  clampNumberConfig,
  normalizeNodeNameList,
} from "../../core/primitives.js";
import { METADATA_PREWARM_MAX_PREFETCH_BYTES } from "../proxy/constants.js";
import { Config } from "./defaults.js";

const CONFIG_LEGACY_LOG_INCLUDE_FIELDS = ["logIncludeClientIp", "logIncludeColo", "logIncludeUa"];
const CONFIG_RETIRED_FIELD_KEYS = [
  "playbackInfoAutoProxy",
  "playbackInfoBlockWangpanProxy",
  "sameOriginRedirectProxy",
  "externalRedirectProxy",
  "clientVisibleSameOriginRedirects",
  "clientVisibleExternalRedirects",
  "clientVisibleRedirects",
  "enableWangpanDirect",
  "wangpandirect",
  "tgDailyReportTime",
];
export const CONFIG_SOURCE_DIRECT_NODE_ALIAS_FIELDS = ["directSourceNodes", "nodeDirectList"];
const CONFIG_RETIRED_ALIAS_SOURCE_FIELDS = ["sourceSameOriginProxy", "forceExternalProxy"];
export const CONFIG_PROTOCOL_STRATEGY_LEGACY_FIELDS = ["enableH2", "enableH3", "peakDowngrade"];
export const CONFIG_LEGACY_MIGRATION_SOURCE_FIELDS = [
  ...CONFIG_LEGACY_LOG_INCLUDE_FIELDS,
  ...CONFIG_RETIRED_FIELD_KEYS,
  ...CONFIG_SOURCE_DIRECT_NODE_ALIAS_FIELDS,
  ...CONFIG_RETIRED_ALIAS_SOURCE_FIELDS,
  ...CONFIG_PROTOCOL_STRATEGY_LEGACY_FIELDS,
];

export const CONFIG_SANITIZE_RULES = {
  allowedFields: [
    "uiRadiusPx",
    "adminUiSkin",
    "settingsExperienceMode",
    "indexUrl",
    "cfQuotaPlanOverride",
    "protocolStrategy",
    "protocolFallback",
    "enableHostPrefixProxy",
    "enablePrewarm",
    "prewarmDepth",
    "prewarmCacheTtl",
    "prewarmPrefetchBytes",
    "disablePrewarmPrefetch",
    "routingDecisionMode",
    "playbackInfoCacheEnabled",
    "playbackInfoCacheTtlSec",
    "videoProgressForwardEnabled",
    "videoProgressForwardIntervalSec",
    "defaultPlaybackInfoMode",
    "defaultRealClientIpMode",
    "defaultMediaAuthMode",
    "directStaticAssets",
    "directHlsDash",
    "multiLinkCopyPanelEnabled",
    "dashboardShowD1WriteHotspot",
    "dashboardShowKvD1Status",
    "sourceDirectNodes",
    "dnsDefaultFallbackCname",
    "defaultHostPrefixCnameTarget",
    "pingTimeout",
    "pingCacheMinutes",
    "hedgeFailoverEnabled",
    "hedgeProbePreferGet",
    "hedgeProbePath",
    "hedgeProbeTimeoutMs",
    "hedgeProbeParallelism",
    "hedgeWaitTimeoutMs",
    "hedgeLockTtlMs",
    "hedgePreferredTtlSec",
    "hedgeFailureCooldownSec",
    "hedgeWakeJitterMs",
    "upstreamTimeoutMs",
    "upstreamRetryAttempts",
    "geoAllowlist",
    "geoBlocklist",
    "ipBlacklist",
    "rateLimitRpm",
    "cacheTtlImages",
    "corsOrigins",
    "logEnabled",
    "logSearchMode",
    "logWriteMode",
    "logWriteClientIp",
    "logWriteColo",
    "logWriteUa",
    "logDisplayClientIp",
    "logDisplayColo",
    "logDisplayUa",
    "logWriteImagePoster",
    "logWriteMediaMetadata",
    "logRetentionDays",
    "logWriteDelayMinutes",
    "logFlushCountThreshold",
    "logBatchChunkSize",
    "logBatchRetryCount",
    "logBatchRetryBackoffMs",
    "scheduledLeaseMs",
    "scheduleUtcOffsetMinutes",
    "tgDailyReportEnabled",
    "tgDailyReportSummaryEnabled",
    "tgDailyReportKvEnabled",
    "tgDailyReportD1Enabled",
    "tgDailyReportClockTimes",
    "tgBotToken",
    "tgChatId",
    "tgAlertDroppedBatchThreshold",
    "tgAlertFlushRetryThreshold",
    "tgAlertOnScheduledFailure",
    "tgAlertKvUsageEnabled",
    "tgAlertKvUsageThresholdPercent",
    "tgAlertD1UsageEnabled",
    "tgAlertD1UsageThresholdPercent",
    "tgAlertCooldownMinutes",
    "jwtExpiryDays",
    "cfAccountId",
    "cfZoneId",
    "cfApiToken",
    "cfKvNamespaceId",
    "cfD1DatabaseId",
    "cfQuotaPlanCacheMinutes",
    "tmdbApiReadToken",
    "tmdbApiV3Key",
    "tmdbLanguage",
  ],
  trimFields: [
    "tgBotToken",
    "tgChatId",
    "cfAccountId",
    "cfZoneId",
    "cfApiToken",
    "cfKvNamespaceId",
    "cfD1DatabaseId",
    "tmdbApiReadToken",
    "tmdbApiV3Key",
    "tmdbLanguage",
    "indexUrl",
    "cfQuotaPlanOverride",
    "corsOrigins",
    "geoAllowlist",
    "geoBlocklist",
    "ipBlacklist",
    "dnsDefaultFallbackCname",
    "defaultHostPrefixCnameTarget",
    "prewarmDepth",
    "hedgeProbePath",
    "logSearchMode",
    "logWriteMode",
    "routingDecisionMode",
    "protocolStrategy",
    "defaultPlaybackInfoMode",
    "defaultRealClientIpMode",
    "defaultMediaAuthMode",
  ],
  arrayNormalizers: {
    sourceDirectNodes: "nodeNameList",
  },
  integerFields: {
    logRetentionDays: {
      fallback: Config.Defaults.LogRetentionDays,
      min: 1,
      max: Config.Defaults.LogRetentionDaysMax,
    },
    logFlushCountThreshold: {
      fallback: Config.Defaults.LogFlushCountThreshold,
      min: 1,
      max: 5e3,
    },
    logBatchChunkSize: {
      fallback: Config.Defaults.LogBatchChunkSize,
      min: 1,
      max: 100,
    },
    logBatchRetryCount: {
      fallback: Config.Defaults.LogBatchRetryCount,
      min: 0,
      max: 5,
    },
    logBatchRetryBackoffMs: {
      fallback: Config.Defaults.LogBatchRetryBackoffMs,
      min: 0,
      max: 5e3,
    },
    scheduledLeaseMs: {
      fallback: Config.Defaults.ScheduledLeaseMs,
      min: Config.Defaults.ScheduledLeaseMinMs,
      max: 900 * 1e3,
    },
    uiRadiusPx: {
      fallback: Config.Defaults.UiRadiusPx,
      min: 0,
      max: 48,
    },
    tgAlertDroppedBatchThreshold: {
      fallback: Config.Defaults.TgAlertDroppedBatchThreshold,
      min: 0,
      max: 5e3,
    },
    tgAlertFlushRetryThreshold: {
      fallback: Config.Defaults.TgAlertFlushRetryThreshold,
      min: 0,
      max: 10,
    },
    tgAlertKvUsageThresholdPercent: {
      fallback: Config.Defaults.TgAlertKvUsageThresholdPercent,
      min: 1,
      max: 100,
    },
    tgAlertD1UsageThresholdPercent: {
      fallback: Config.Defaults.TgAlertD1UsageThresholdPercent,
      min: 1,
      max: 100,
    },
    tgAlertCooldownMinutes: {
      fallback: Config.Defaults.TgAlertCooldownMinutes,
      min: 1,
      max: 1440,
    },
    cacheTtlImages: {
      fallback: Config.Defaults.CacheTtlImagesDays,
      min: 0,
      max: 365,
    },
    pingTimeout: {
      fallback: Config.Defaults.PingTimeoutMs,
      min: 1e3,
      max: 18e4,
    },
    pingCacheMinutes: {
      fallback: Config.Defaults.PingCacheMinutes,
      min: 0,
      max: 1440,
    },
    hedgeProbeTimeoutMs: {
      fallback: Config.Defaults.HedgeProbeTimeoutMs,
      min: 250,
      max: 1e4,
    },
    hedgeProbeParallelism: {
      fallback: Config.Defaults.HedgeProbeParallelism,
      min: 1,
      max: 2,
    },
    hedgeWaitTimeoutMs: {
      fallback: Config.Defaults.HedgeWaitTimeoutMs,
      min: 250,
      max: 1e4,
    },
    hedgeLockTtlMs: {
      fallback: Config.Defaults.HedgeLockTtlMs,
      min: 1e3,
      max: 1e4,
    },
    hedgePreferredTtlSec: {
      fallback: Config.Defaults.HedgePreferredTtlSec,
      min: 30,
      max: 3600,
    },
    hedgeFailureCooldownSec: {
      fallback: Config.Defaults.HedgeFailureCooldownSec,
      min: 1,
      max: 300,
    },
    hedgeWakeJitterMs: {
      fallback: Config.Defaults.HedgeWakeJitterMs,
      min: 0,
      max: 1e3,
    },
    cfQuotaPlanCacheMinutes: {
      fallback: Config.Defaults.CfQuotaPlanCacheMinutes,
      min: 1,
      max: 1440,
    },
    upstreamTimeoutMs: {
      fallback: Config.Defaults.UpstreamTimeoutMs,
      min: 0,
      max: 18e4,
    },
    upstreamRetryAttempts: {
      fallback: Config.Defaults.UpstreamRetryAttempts,
      min: 0,
      max: 3,
    },
    prewarmCacheTtl: {
      fallback: Config.Defaults.PrewarmCacheTtl,
      min: 0,
      max: 3600,
    },
    prewarmPrefetchBytes: {
      fallback: Config.Defaults.PrewarmPrefetchBytes,
      min: 0,
      max: METADATA_PREWARM_MAX_PREFETCH_BYTES,
    },
    playbackInfoCacheTtlSec: {
      fallback: Config.Defaults.PlaybackInfoCacheTtlSec,
      min: 0,
      max: 60,
    },
    videoProgressForwardIntervalSec: {
      fallback: Config.Defaults.VideoProgressForwardIntervalSec,
      min: 0,
      max: 60,
    },
    scheduleUtcOffsetMinutes: {
      fallback: Config.Defaults.ScheduleUtcOffsetMinutes,
      min: -720,
      max: 840,
    },
  },
  numberFields: {
    logWriteDelayMinutes: {
      fallback: Config.Defaults.LogFlushDelayMinutes,
      min: 0,
      max: 1440,
    },
  },
  booleanTrueFields: [
    "protocolFallback",
    "enablePrewarm",
    "playbackInfoCacheEnabled",
    "videoProgressForwardEnabled",
    "hedgeProbePreferGet",
    "logEnabled",
    "logWriteClientIp",
    "logWriteColo",
    "logWriteUa",
    "logDisplayClientIp",
    "logDisplayColo",
    "logDisplayUa",
  ],
  booleanFalseFields: [
    "tgAlertOnScheduledFailure",
    "tgAlertKvUsageEnabled",
    "tgAlertD1UsageEnabled",
    "tgDailyReportEnabled",
    "tgDailyReportSummaryEnabled",
    "tgDailyReportKvEnabled",
    "tgDailyReportD1Enabled",
    "directStaticAssets",
    "directHlsDash",
    "multiLinkCopyPanelEnabled",
    "dashboardShowD1WriteHotspot",
    "dashboardShowKvD1Status",
    "enableHostPrefixProxy",
    "hedgeFailoverEnabled",
    "disablePrewarmPrefetch",
    "logWriteImagePoster",
    "logWriteMediaMetadata",
  ],
};

function filterConfigAllowedFields(config = {}, rules = {}) {
  const allowedFields = Array.isArray(rules.allowedFields) ? rules.allowedFields : [];
  if (!allowedFields.length) return config;
  const filtered = {};
  for (const key of allowedFields) {
    if (!Object.prototype.hasOwnProperty.call(config, key)) continue;
    filtered[key] = config[key];
  }
  return filtered;
}

export function sanitizeConfigWithRules(input = {}, rules = CONFIG_SANITIZE_RULES) {
  const config = input && typeof input === "object" && !Array.isArray(input) ? { ...input } : {};
  for (const key of rules.trimFields || []) {
    if (config[key] === void 0 || config[key] === null) continue;
    config[key] = String(config[key]).trim();
  }
  for (const [key, normalizerName] of Object.entries(rules.arrayNormalizers || {})) {
    if (!Array.isArray(config[key])) continue;
    if (normalizerName === "nodeNameList") config[key] = normalizeNodeNameList(config[key]);
  }
  for (const [key, rule] of Object.entries(rules.integerFields || {}))
    config[key] = clampIntegerConfig(config[key], rule.fallback, rule.min, rule.max);
  for (const [key, rule] of Object.entries(rules.numberFields || {}))
    config[key] = clampNumberConfig(config[key], rule.fallback, rule.min, rule.max);
  for (const key of rules.booleanTrueFields || []) config[key] = config[key] !== false;
  for (const key of rules.booleanFalseFields || []) config[key] = config[key] === true;
  return filterConfigAllowedFields(config, rules);
}
