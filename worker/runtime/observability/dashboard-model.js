import { formatCount, isPlainObject, nowMs } from "../../core/primitives.js";
import { Config } from "../config/defaults.js";
import {
  buildOffsetDayWindow,
  buildScheduleLocalContext,
  formatUtcOffsetMinutesLabel,
  normalizeScheduleUtcOffsetMinutes,
} from "../maintenance/time-model.js";

const CF_DASH_CACHE_DB_KEY_PREFIX = "cf_dashboard_cache";
export const LEGACY_CF_DASH_CACHE_KV_KEY_PREFIX = "sys:cf_dash_cache";
export const DASHBOARD_MONTHLY_TRAFFIC_CACHE_TTL_MS = 1800 * 1e3;
export const DASHBOARD_MONTHLY_TRAFFIC_STALE_TTL_MS = 1440 * 60 * 1e3;
const CF_DAILY_TRAFFIC_KV_KEY_PREFIX = "sys:cf_daily_traffic";
export const CF_ZONE_ANALYTICS_RETENTION_DAYS = 7;
export const CF_DAILY_TRAFFIC_ARCHIVE_TTL_SECONDS = 45 * 24 * 60 * 60;

function buildZoneDateCacheKey(prefix, zoneId = "", dateKey = "") {
  return `${prefix}:${encodeURIComponent(String(zoneId || "default").trim() || "default")}:${encodeURIComponent(String(dateKey || "current").trim() || "current")}`;
}

export function makeCfDashCacheDbKey(zoneId, dateKey = "") {
  return buildZoneDateCacheKey(CF_DASH_CACHE_DB_KEY_PREFIX, zoneId, dateKey);
}

export function makeLegacyCfDashCacheKvKey(zoneId, dateKey = "") {
  return buildZoneDateCacheKey(LEGACY_CF_DASH_CACHE_KV_KEY_PREFIX, zoneId, dateKey);
}

export function makeCfDailyTrafficKvKey(zoneId = "", dateKey = "") {
  return buildZoneDateCacheKey(CF_DAILY_TRAFFIC_KV_KEY_PREFIX, zoneId, dateKey);
}

export function trimCloudflareRuntimeErrorMessage(
  error,
  fallbackText = "cloudflare_runtime_error",
) {
  return (
    String(error?.message || error || fallbackText)
      .trim()
      .replace(/\s+/g, " ")
      .slice(0, 240) || fallbackText
  );
}

export function buildOffsetMonthWindow(
  now = new Date(),
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  const context = buildScheduleLocalContext(now, utcOffsetMinutes);
  const year = context.shiftedDate.getUTCFullYear();
  const monthIndex = context.shiftedDate.getUTCMonth();
  const startTs = Date.UTC(year, monthIndex, 1) - context.utcOffsetMinutes * 60 * 1e3;
  const nextMonthTs = Date.UTC(year, monthIndex + 1, 1) - context.utcOffsetMinutes * 60 * 1e3;
  const nowTimestamp = context.now.getTime();
  return {
    ...context,
    monthKey: `${year}-${String(monthIndex + 1).padStart(2, "0")}`,
    periodLabel: `${year}年${monthIndex + 1}月`,
    startTs,
    endTs: Math.min(Math.max(startTs, nowTimestamp), nextMonthTs - 1),
    nextMonthTs,
  };
}

export function makeDashboardMonthlyTrafficCacheKey(
  zoneId = "",
  monthKey = "",
  utcOffsetMinutes = 0,
) {
  return [
    "dashboard_monthly_traffic",
    1,
    encodeURIComponent(String(zoneId || "default").trim() || "default"),
    encodeURIComponent(String(monthKey || "current").trim() || "current"),
    normalizeScheduleUtcOffsetMinutes(utcOffsetMinutes),
  ].join(":");
}

export function makeDashboardMonthlyTrafficCacheRequest(cacheKey = "") {
  const normalizedKey = String(cacheKey || "").trim();
  if (!normalizedKey) return null;
  return new Request(
    `https://dashboard-monthly-traffic-cache.invalid/${encodeURIComponent(normalizedKey)}`,
  );
}

/** @param {Record<string, any>} [raw] */
export function normalizeDashboardMonthlyTrafficPayload(raw = {}) {
  /** @type {Record<string, any>} */
  const data = raw && typeof raw === "object" ? raw : {};
  return {
    period: "month",
    periodKey: String(data.periodKey || "").trim(),
    periodLabel: String(data.periodLabel || "本月").trim() || "本月",
    traffic: String(data.traffic || "0 B").trim() || "0 B",
    totalBytes: Math.max(0, Number(data.totalBytes) || 0),
    cfAnalyticsLoaded: data.cfAnalyticsLoaded === true,
    cfAnalyticsStatus: String(data.cfAnalyticsStatus || "").trim(),
    cfAnalyticsError: String(data.cfAnalyticsError || "").trim(),
    cfAnalyticsDetail: String(data.cfAnalyticsDetail || "").trim(),
    trafficSourceText: String(
      data.trafficSourceText || "本月视频流量口径：CF Zone 总流量（edgeResponseBytes）",
    ).trim(),
    generatedAt: String(data.generatedAt || "").trim(),
    cacheStatus:
      String(data.cacheStatus || "live")
        .trim()
        .toLowerCase() || "live",
    warning: String(data.warning || "").trim(),
  };
}

function sanitizeDashboardRequestSourceText(value = "", requestSource = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  if (
    String(requestSource || "")
      .trim()
      .toLowerCase() === "workers_usage" &&
    text.includes("Cloudflare Workers Usage")
  )
    return "今日请求量口径：Cloudflare Workers Usage";
  return text;
}

function sanitizeDashboardCfAnalyticsStatus(value = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  if (text.includes("请求数已对齐 Workers Usage")) return "Cloudflare 统计正常";
  return text;
}

function sanitizeDashboardCfAnalyticsDetail(value = "", requestSource = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  const normalizedSource = String(requestSource || "")
    .trim()
    .toLowerCase();
  if (text.includes("已对齐脚本")) return "";
  if (normalizedSource === "workers_usage" && text.includes("脚本:")) return "";
  return text;
}

const DASHBOARD_D1_WRITE_HOTSPOT_WEEKDAY_LABELS = [
  "周日",
  "周一",
  "周二",
  "周三",
  "周四",
  "周五",
  "周六",
];

export function buildDashboardD1WriteHotspotHourLabels() {
  return Array.from({ length: 24 }, (_, hour) => String(hour).padStart(2, "0"));
}

export function formatDashboardD1WriteHotspotDayLabel(dateKey = "") {
  const matched = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateKey || "").trim());
  if (!matched) return String(dateKey || "").trim() || "-";
  const weekday =
    DASHBOARD_D1_WRITE_HOTSPOT_WEEKDAY_LABELS[
      new Date(Date.UTC(Number(matched[1]), Number(matched[2]) - 1, Number(matched[3]))).getUTCDay()
    ] || "";
  return `${matched[2]}-${matched[3]}${weekday ? ` ${weekday}` : ""}`;
}

export function buildDashboardD1WriteHotspotCell(
  dateKey = "",
  hour = 0,
  rowsWritten = 0,
  writeQueries = 0,
  intensity = 0,
) {
  const safeHour = Math.max(0, Math.min(23, Number(hour) || 0));
  const safeRowsWritten = Math.max(0, Number(rowsWritten) || 0);
  const safeWriteQueries = Math.max(0, Number(writeQueries) || 0);
  const safeIntensity = Math.max(0, Math.min(1, Number(intensity) || 0));
  const hourLabel = `${String(safeHour).padStart(2, "0")}:00`;
  const alpha =
    safeRowsWritten > 0 ? Math.min(0.88, Number((0.12 + safeIntensity * 0.68).toFixed(3))) : 0.04;
  return {
    key: `${dateKey}:${safeHour}`,
    hour: safeHour,
    hourLabel,
    rowsWritten: safeRowsWritten,
    writeQueries: safeWriteQueries,
    intensity: safeIntensity,
    className: safeRowsWritten > 0 ? "d1-heat-cell is-active" : "d1-heat-cell is-empty",
    style: `--d1-heat-alpha:${alpha}`,
    title: `${dateKey} ${hourLabel} · 写入 ${formatCount(safeRowsWritten)} 行 · SQL 写 ${formatCount(safeWriteQueries)} 次`,
  };
}

/** @param {Record<string, any>} [options] */
export function buildDashboardD1WriteHotspotPlaceholder(options = {}) {
  const utcOffsetMinutes = normalizeScheduleUtcOffsetMinutes(options.utcOffsetMinutes);
  const nowTimestamp = Math.max(0, Number(options.nowMs) || nowMs());
  const startTs =
    buildOffsetDayWindow(new Date(nowTimestamp), utcOffsetMinutes).startTs - 8640 * 60 * 1e3;
  const rows = Array.from({ length: 7 }, (_, dayIndex) => {
    const dayContext = buildScheduleLocalContext(
      startTs + dayIndex * 24 * 60 * 60 * 1e3,
      utcOffsetMinutes,
    );
    return {
      key: dayContext.dateKey,
      dateKey: dayContext.dateKey,
      label: formatDashboardD1WriteHotspotDayLabel(dayContext.dateKey),
      cells: Array.from({ length: 24 }, (_, hour) =>
        buildDashboardD1WriteHotspotCell(dayContext.dateKey, hour),
      ),
    };
  });
  return {
    title: "D1 写入热点图",
    status:
      String(options.status || "idle")
        .trim()
        .toLowerCase() || "idle",
    source: String(options.source || "").trim(),
    summary: String(options.summary || "D1 写入热点尚未加载").trim() || "D1 写入热点尚未加载",
    detail: String(options.detail || "").trim(),
    periodLabel: String(
      options.periodLabel || `最近 7 天 · ${formatUtcOffsetMinutesLabel(utcOffsetMinutes)}`,
    ).trim(),
    hourLabels: buildDashboardD1WriteHotspotHourLabels(),
    rows,
    available: false,
    totalRowsWritten: 0,
    totalWriteQueries: 0,
    peakLabel: "",
    legendMaxLabel: "0",
  };
}

/** @param {Record<string, any>} [raw] */
function normalizeDashboardD1WriteHotspotPayload(raw = {}) {
  /** @type {Record<string, any>} */
  const data = raw && typeof raw === "object" ? raw : {};
  const fallback = buildDashboardD1WriteHotspotPlaceholder({ status: "idle" });
  return {
    ...fallback,
    ...data,
    title: String(data.title || fallback.title).trim() || fallback.title,
    status:
      String(data.status || fallback.status)
        .trim()
        .toLowerCase() || fallback.status,
    source: String(data.source || fallback.source).trim(),
    summary: String(data.summary || fallback.summary).trim() || fallback.summary,
    detail: String(data.detail || fallback.detail).trim(),
    periodLabel: String(data.periodLabel || fallback.periodLabel).trim() || fallback.periodLabel,
    hourLabels:
      Array.isArray(data.hourLabels) && data.hourLabels.length
        ? data.hourLabels.map((item) => String(item || "").trim()).filter(Boolean)
        : fallback.hourLabels,
    rows: Array.isArray(data.rows) ? data.rows : fallback.rows,
    available: data.available === true,
    totalRowsWritten: Math.max(0, Number(data.totalRowsWritten) || 0),
    totalWriteQueries: Math.max(0, Number(data.totalWriteQueries) || 0),
    peakLabel: String(data.peakLabel || "").trim(),
    legendMaxLabel: String(data.legendMaxLabel || "0").trim() || "0",
  };
}

/** @param {Record<string, any>} [raw] */
export function sanitizeDashboardStatsPayload(raw = {}) {
  /** @type {Record<string, any>} */
  const data = raw && typeof raw === "object" ? { ...raw } : {};
  const requestSource = String(data.requestSource || "")
    .trim()
    .toLowerCase();
  data.requestSourceText = sanitizeDashboardRequestSourceText(
    data.requestSourceText,
    requestSource,
  );
  data.cfAnalyticsStatus = sanitizeDashboardCfAnalyticsStatus(data.cfAnalyticsStatus);
  data.cfAnalyticsDetail = sanitizeDashboardCfAnalyticsDetail(
    data.cfAnalyticsDetail,
    requestSource,
  );
  data.d1WriteHotspot = normalizeDashboardD1WriteHotspotPayload(data.d1WriteHotspot);
  return data;
}

function normalizeDashboardSnapshotCacheStatus(value = "") {
  const status = String(value || "")
    .trim()
    .toLowerCase();
  if (status === "cache" || status === "stale" || status === "live") return status;
  return "live";
}

export function trimDashboardSnapshotErrorMessage(error, fallback = "dashboard_snapshot_failed") {
  const detail = trimCloudflareRuntimeErrorMessage(error, fallback);
  if (detail.length <= 220) return detail;
  return `${detail.slice(0, 217)}...`;
}

/** @param {Record<string, any>} [options] */
export function buildDashboardSnapshotCacheMeta(options = {}) {
  const cacheStatus = normalizeDashboardSnapshotCacheStatus(options.cacheStatus || options.status);
  const cachedAt = Math.max(0, Number(options.cachedAt) || 0);
  return {
    cacheStatus,
    cachedAt,
    expiresAt: Math.max(cachedAt, Number(options.expiresAt) || cachedAt),
    updatedAt: Math.max(cachedAt, Number(options.updatedAt) || cachedAt),
    generatedAt: String(options.generatedAt || "").trim(),
    warning: String(options.warning || "").trim(),
    partial: options.partial === true || cacheStatus === "stale",
  };
}

/** @param {Record<string, any>} [raw] */
export function sanitizeDashboardSnapshotPayload(raw = {}) {
  /** @type {Record<string, any>} */
  const data = raw && typeof raw === "object" ? raw : {};
  const stats = sanitizeDashboardStatsPayload(
    !isPlainObject(data.stats) &&
      (Array.isArray(data.hourlySeries) ||
        Object.prototype.hasOwnProperty.call(data, "todayRequests") ||
        Object.prototype.hasOwnProperty.call(data, "todayTraffic"))
      ? data
      : isPlainObject(data.stats)
        ? data.stats
        : {},
  );
  const runtimeStatus = isPlainObject(data.runtimeStatus) ? { ...data.runtimeStatus } : {};
  /** @type {Record<string, any>} */
  const cacheMetaSource = isPlainObject(data.cacheMeta) ? data.cacheMeta : {};
  const cacheMeta = buildDashboardSnapshotCacheMeta({
    cacheStatus: cacheMetaSource.cacheStatus || stats.cacheStatus || "live",
    cachedAt: cacheMetaSource.cachedAt,
    expiresAt: cacheMetaSource.expiresAt,
    updatedAt: cacheMetaSource.updatedAt,
    generatedAt: cacheMetaSource.generatedAt || stats.generatedAt || "",
    warning: cacheMetaSource.warning,
    partial: cacheMetaSource.partial === true,
  });
  stats.cacheStatus = cacheMeta.cacheStatus;
  return {
    stats,
    runtimeStatus,
    cacheMeta,
  };
}

export function withDashboardSnapshotCacheStatus(
  snapshot = {},
  cacheStatus = "live",
  overrides = {},
) {
  const base = sanitizeDashboardSnapshotPayload(snapshot);
  const normalizedCacheStatus = normalizeDashboardSnapshotCacheStatus(
    cacheStatus || base.cacheMeta.cacheStatus,
  );
  const cacheMeta = buildDashboardSnapshotCacheMeta({
    ...base.cacheMeta,
    ...overrides,
    cacheStatus: normalizedCacheStatus,
    generatedAt: String(
      overrides.generatedAt || base.cacheMeta.generatedAt || base.stats.generatedAt || "",
    ).trim(),
  });
  return {
    stats: {
      ...base.stats,
      cacheStatus: cacheMeta.cacheStatus,
    },
    runtimeStatus: base.runtimeStatus,
    cacheMeta,
  };
}
