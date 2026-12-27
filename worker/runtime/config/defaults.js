import { APP_VERSION } from "../../core/build-info.js";

const AUTH_DEFAULTS = Object.freeze({
  JwtExpiry: 3600 * 24 * 30,
  LoginLockDuration: 900,
  MaxLoginAttempts: 5,
});

export const CACHE_DEFAULTS = Object.freeze({
  CacheTTL: 6e4,
  NodeMissCacheTtlMs: 1e3,
  CryptoKeyCacheTTL: 86400,
  CryptoKeyCacheMax: 100,
  NodeCacheMax: 512,
  PlaybackRouteHotCacheTtlMs: 86400 * 1e3,
  PlaybackRouteHotCacheMax: 256,
  // 只决定跨 colo 的节点变更可见延迟；同 isolate 写入走 generation 立即失效。
  // 1s 时每个有流量的 isolate 恒定 1 次 KV 读/秒（86,400 次/天，免费版额度 100,000/天）；
  // 60s 与 CacheTTL 对齐，降到约 1,440 次/天。
  NodesRevisionCacheTtlMs: 60 * 1e3,
  NodesReadConcurrency: 12,
  CacheTtlImagesDays: 30,
  PingCacheMinutes: 10,
  PlaybackInfoCacheTtlSec: 60,
  PlaybackInfoCacheMax: 64,
  PlaybackInfoCacheEntryMaxBytes: 256 * 1024,
  PlaybackInfoCacheTotalMaxBytes: 4 * 1024 * 1024,
  VideoProgressForwardIntervalSec: 15,
  VideoProgressForwardSessionMax: 128,
  VideoProgressSnapshotMaxBytes: 32 * 1024,
  D1SchemaReadyTtlMs: 600 * 1e3,
  OpsStatusReadCacheTtlMs: 15 * 1e3,
  AdminShellStatusStableWriteIntervalMs: 300 * 1e3,
  CleanupBudgetMs: 1,
  CleanupChunkSize: 64,
  CleanupMinIntervalMs: 1e3,
});

const UI_DEFAULTS = Object.freeze({
  EnableHostPrefixProxy: false,
  MultiLinkCopyPanelEnabled: false,
  DashboardShowD1WriteHotspot: false,
  DashboardShowKvD1Status: false,
  UiRadiusPx: 10,
  AdminUiSkin: "classic",
  NodePanelPingAutoSort: false,
});

const LOG_DEFAULTS = Object.freeze({
  LogRetentionDays: 7,
  LogRetentionDaysMax: 365,
  LogFlushDelayMinutes: 20,
  LogFlushCountThreshold: 100,
  LogBatchChunkSize: 50,
  LogBatchRetryCount: 2,
  LogBatchRetryBackoffMs: 75,
  LogQueryDefaultDays: 1,
  LogKeywordMaxWindowDays: 3,
  LogSearchMode: "fts",
  LogWriteMode: "info",
  LogVacuumMinIntervalMs: 10080 * 60 * 1e3,
  LogFtsRebuildMinIntervalMs: 10080 * 60 * 1e3,
  KvTidyIntervalMs: 3600 * 1e3,
  TgAlertDroppedBatchThreshold: 0,
  TgAlertFlushRetryThreshold: 0,
  TgAlertCooldownMinutes: 30,
  TgAlertOnScheduledFailure: false,
  TgAlertKvUsageEnabled: false,
  TgAlertKvUsageThresholdPercent: 80,
  TgAlertD1UsageEnabled: false,
  TgAlertD1UsageThresholdPercent: 80,
  LogQueueMax: 512,
  LogQueueOverflowDropCount: 256,
  LogDedupeMax: 2048,
  LogDedupeTrimTarget: 1024,
});

const SCHEDULE_DEFAULTS = Object.freeze({
  ScheduledLeaseMinMs: 30 * 1e3,
  ScheduledLeaseMs: 300 * 1e3,
  ScheduleUtcOffsetMinutes: 480,
  TgDailyReportSummaryEnabled: false,
  TgDailyReportKvEnabled: false,
  TgDailyReportD1Enabled: false,
  TgDailyReportClockTimes: ["09:00"],
});

export const PROXY_DEFAULTS = Object.freeze({
  PingTimeoutMs: 1e4,
  HedgeFailoverEnabled: false,
  HedgeProbePreferGet: true,
  HedgeProbePath: "/emby/system/ping",
  HedgeProbeTimeoutMs: 2500,
  HedgeProbeParallelism: 2,
  HedgeWaitTimeoutMs: 3e3,
  HedgeLockTtlMs: 5e3,
  HedgePreferredTtlSec: 300,
  HedgeFailureCooldownSec: 30,
  HedgeWakeJitterMs: 200,
  UpstreamTimeoutMs: 8e3,
  UpstreamRetryAttempts: 0,
  ProxyStreamIdleTimeoutMs: 15e3,
  ProxyPlaylistIdleTimeoutMs: 12e3,
  ProxyLlHlsPlaylistIdleTimeoutMs: 30e3,
  BufferedRetryBodyMaxBytes: 256 * 1024,
  PrewarmCacheTtl: 120,
  MetadataPrewarmTimeoutMs: 3e3,
  PrewarmPrefetchBytes: 4 * 1024 * 1024,
  DefaultPlaybackInfoMode: "passthrough",
  DefaultRealClientIpMode: "forward",
  DefaultMediaAuthMode: "auto",
});

const DNS_DEFAULTS = Object.freeze({
  DnsHistoryLimit: 5,
  DnsIpProbeCacheTtlSec: 600,
  DnsIpProbeTimeoutMs: 2500,
  DnsIpProbeConcurrency: 4,
  DnsIpWorkspaceSyncProbeLimit: 2,
  DnsIpSourceConcurrency: 4,
  DnsIpSourceFetchMaxBytes: 2 * 1024 * 1024,
  DnsIpSourceIpLimit: 5,
});

const CLOUDFLARE_DEFAULTS = Object.freeze({
  CfQuotaPlanCacheMinutes: 60,
  CfQuotaPlanOverride: "",
});

const BUILD_DEFAULTS = Object.freeze({
  AssetHash: `v${APP_VERSION}`,
  Version: APP_VERSION,
});

const CONFIG_DEFAULTS = Object.freeze({
  ...AUTH_DEFAULTS,
  ...CACHE_DEFAULTS,
  ...UI_DEFAULTS,
  ...LOG_DEFAULTS,
  ...SCHEDULE_DEFAULTS,
  ...PROXY_DEFAULTS,
  ...DNS_DEFAULTS,
  ...CLOUDFLARE_DEFAULTS,
  ...BUILD_DEFAULTS,
});

export const Config = Object.freeze({ Defaults: CONFIG_DEFAULTS });
