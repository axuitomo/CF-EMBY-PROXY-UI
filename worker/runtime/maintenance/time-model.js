import { clampIntegerConfig } from "../../core/primitives.js";
import { Config } from "../config/defaults.js";

export function normalizeScheduleUtcOffsetMinutes(value) {
  return clampIntegerConfig(value, Config.Defaults.ScheduleUtcOffsetMinutes, -720, 840);
}

function normalizeScheduleClockTime(value = "", fallback = "00:00") {
  const fallbackText = String(fallback || "00:00").trim() || "00:00";
  const matched = String(value || "")
    .trim()
    .match(/^(\d{1,2}):(\d{1,2})$/);
  if (!matched) return fallbackText;
  const hour = Number(matched[1]);
  const minute = Number(matched[2]);
  if (!Number.isInteger(hour) || hour < 0 || hour > 23) return fallbackText;
  if (!Number.isInteger(minute) || minute < 0 || minute > 59) return fallbackText;
  return `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`;
}

export function normalizeScheduleClockTimeList(value = [], fallback = []) {
  const rawValues = Array.isArray(value) ? value : String(value || "").split(/[\r\n,]+/);
  const result = [];
  const seen = new Set();
  for (const item of rawValues) {
    const normalized = normalizeScheduleClockTime(item, "");
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    result.push(normalized);
  }
  result.sort(
    (left, right) => scheduleClockTimeToMinuteOfDay(left) - scheduleClockTimeToMinuteOfDay(right),
  );
  if (result.length) return result;
  return [
    ...new Set(
      (Array.isArray(fallback) ? fallback : [fallback])
        .map((item) => normalizeScheduleClockTime(item, ""))
        .filter(Boolean),
    ),
  ].sort(
    (left, right) => scheduleClockTimeToMinuteOfDay(left) - scheduleClockTimeToMinuteOfDay(right),
  );
}

function scheduleClockTimeToMinuteOfDay(clockTime = "") {
  const normalized = normalizeScheduleClockTime(clockTime, "");
  if (!normalized) return -1;
  const [hourText, minuteText] = normalized.split(":");
  return (Number(hourText) || 0) * 60 + (Number(minuteText) || 0);
}

function splitScheduleSlotKey(slotKey = "") {
  const matched = String(slotKey || "")
    .trim()
    .match(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})$/);
  if (!matched)
    return {
      dateKey: "",
      clockTime: "",
    };
  return {
    dateKey: matched[1],
    clockTime: normalizeScheduleClockTime(matched[2], ""),
  };
}

function buildScheduleLocalIsoFromShiftedDate(
  shiftedDate,
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  const offsetMinutes = normalizeScheduleUtcOffsetMinutes(utcOffsetMinutes);
  const year = shiftedDate.getUTCFullYear();
  const month = String(shiftedDate.getUTCMonth() + 1).padStart(2, "0");
  const day = String(shiftedDate.getUTCDate()).padStart(2, "0");
  const hour = String(shiftedDate.getUTCHours()).padStart(2, "0");
  const minute = String(shiftedDate.getUTCMinutes()).padStart(2, "0");
  const second = String(shiftedDate.getUTCSeconds()).padStart(2, "0");
  const millisecond = String(shiftedDate.getUTCMilliseconds()).padStart(3, "0");
  const sign = offsetMinutes >= 0 ? "+" : "-";
  const absoluteMinutes = Math.abs(offsetMinutes);
  return `${year}-${month}-${day}T${hour}:${minute}:${second}.${millisecond}${sign}${String(Math.floor(absoluteMinutes / 60)).padStart(2, "0")}:${String(absoluteMinutes % 60).padStart(2, "0")}`;
}

/**
 * @param {Date | number | string} [now]
 * @param {number} [utcOffsetMinutes]
 */
export function buildScheduleLocalContext(
  now = new Date(),
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  const offsetMinutes = normalizeScheduleUtcOffsetMinutes(utcOffsetMinutes);
  const offsetMs = offsetMinutes * 60 * 1e3;
  const baseDate = now instanceof Date ? new Date(now.getTime()) : new Date(now);
  const shiftedMs = baseDate.getTime() + offsetMs;
  const shiftedDate = new Date(shiftedMs);
  const year = shiftedDate.getUTCFullYear();
  const monthText = String(shiftedDate.getUTCMonth() + 1).padStart(2, "0");
  const dayText = String(shiftedDate.getUTCDate()).padStart(2, "0");
  const hourText = String(shiftedDate.getUTCHours()).padStart(2, "0");
  const minuteText = String(shiftedDate.getUTCMinutes()).padStart(2, "0");
  const secondText = String(shiftedDate.getUTCSeconds()).padStart(2, "0");
  const millisecondText = String(shiftedDate.getUTCMilliseconds()).padStart(3, "0");
  const hour = Number(hourText);
  const minute = Number(minuteText);
  return {
    now: baseDate,
    shiftedDate,
    utcOffsetMinutes: offsetMinutes,
    offsetLabel: formatUtcOffsetMinutesLabel(offsetMinutes),
    dateKey: `${year}-${monthText}-${dayText}`,
    clockTime: `${hourText}:${minuteText}`,
    hour,
    minute,
    second: Number(secondText),
    millisecond: Number(millisecondText),
    minuteOfDay: hour * 60 + minute,
    localIso: buildScheduleLocalIsoFromShiftedDate(shiftedDate, offsetMinutes),
  };
}

/**
 * @param {Date | number | string} [now]
 * @param {number} [utcOffsetMinutes]
 */
export function buildScheduleLocalIso(
  now = new Date(),
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  return buildScheduleLocalContext(now, utcOffsetMinutes).localIso;
}

/**
 * @param {Date | number | string} [now]
 * @param {number} [utcOffsetMinutes]
 * @param {string} [clockTime]
 */
export function buildOffsetDayWindow(
  now = new Date(),
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
  clockTime = "",
) {
  const context = buildScheduleLocalContext(now, utcOffsetMinutes);
  const normalizedClockTime = normalizeScheduleClockTime(
    clockTime || context.clockTime,
    context.clockTime,
  );
  const plannedMinuteOfDay = scheduleClockTimeToMinuteOfDay(normalizedClockTime);
  const startTs =
    Date.UTC(
      context.shiftedDate.getUTCFullYear(),
      context.shiftedDate.getUTCMonth(),
      context.shiftedDate.getUTCDate(),
    ) -
    context.utcOffsetMinutes * 60 * 1e3;
  const endTs = startTs + 1440 * 60 * 1e3 - 1;
  const plannedTs = startTs + Math.max(0, plannedMinuteOfDay) * 60 * 1e3;
  return {
    ...context,
    normalizedClockTime,
    plannedMinuteOfDay,
    plannedTs,
    plannedSlotKey: `${context.dateKey} ${normalizedClockTime}`,
    startTs,
    endTs,
  };
}

export function buildScheduledClockContext(
  now = new Date(),
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  const context = buildScheduleLocalContext(now, utcOffsetMinutes);
  return {
    ...context,
    slotKey: `${context.dateKey} ${context.clockTime}`,
  };
}

export function formatUtcOffsetMinutesLabel(
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
) {
  const minutes = normalizeScheduleUtcOffsetMinutes(utcOffsetMinutes);
  const sign = minutes >= 0 ? "+" : "-";
  const absoluteMinutes = Math.abs(minutes);
  return `UTC${sign}${String(Math.floor(absoluteMinutes / 60)).padStart(2, "0")}:${String(absoluteMinutes % 60).padStart(2, "0")}`;
}

function buildScheduledFixedQueueState(previousState = {}, dateKey = "") {
  const previousQueue =
    previousState?.fixedQueue && typeof previousState.fixedQueue === "object"
      ? previousState.fixedQueue
      : {};
  let localDateKey = String(previousQueue.localDateKey || "").trim();
  let executedSlots = normalizeScheduleClockTimeList(previousQueue.executedSlots || [], []);
  if (!localDateKey) {
    const legacySlot = splitScheduleSlotKey(previousState?.lastPlannedSlot || "");
    if (legacySlot.dateKey && legacySlot.dateKey === dateKey) {
      localDateKey = legacySlot.dateKey;
      executedSlots = normalizeScheduleClockTimeList([...executedSlots, legacySlot.clockTime], []);
    }
  }
  if (!dateKey || localDateKey !== dateKey)
    return {
      localDateKey: dateKey,
      executedSlots: [],
    };
  return {
    localDateKey,
    executedSlots,
  };
}

export function getDueScheduledClockSlots(
  previousState = {},
  clockTimes = [],
  utcOffsetMinutes = Config.Defaults.ScheduleUtcOffsetMinutes,
  now = new Date(),
) {
  const context = buildScheduleLocalContext(now, utcOffsetMinutes);
  const normalizedClockTimes = normalizeScheduleClockTimeList(clockTimes, []);
  const fixedQueue = buildScheduledFixedQueueState(previousState, context.dateKey);
  if (!normalizedClockTimes.length)
    return {
      due: false,
      context,
      normalizedClockTimes,
      fixedQueue,
      dueSlots: [],
      reason: "no_clock_times_configured",
    };
  const executedSet = new Set(fixedQueue.executedSlots);
  const pastOrCurrentSlots = normalizedClockTimes.filter(
    (clockTime) => scheduleClockTimeToMinuteOfDay(clockTime) <= context.minuteOfDay,
  );
  const dueSlots = pastOrCurrentSlots.filter((clockTime) => !executedSet.has(clockTime));
  if (!dueSlots.length)
    return {
      due: false,
      context,
      normalizedClockTimes,
      fixedQueue,
      dueSlots: [],
      reason: pastOrCurrentSlots.length ? "slot_already_processed" : "time_not_matched",
    };
  return {
    due: true,
    context,
    normalizedClockTimes,
    fixedQueue,
    dueSlots,
    reason: "clock_slots_due",
  };
}
