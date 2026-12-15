export function normalizeNodeNameList(input) {
  const rawList = Array.isArray(input) ? input : String(input || "").split(/[\\r\\n,，;；|]+/);
  const seen = new Set();
  const result = [];
  for (const item of rawList) {
    const value = String(item || "").trim();
    if (!value) continue;
    const key = value.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(value);
  }
  return result;
}

export function parseHostnameCandidate(rawHostname) {
  const host = String(rawHostname || "")
    .trim()
    .toLowerCase();
  if (!host) return null;
  const wildcard = host.includes("*");
  const cleaned = host
    .replace(/^\*\./, "")
    .replace(/^\*+/, "")
    .replace(/\*+$/g, "")
    .replace(/^\.+|\.+$/g, "");
  if (!cleaned) return null;
  return { hostname: cleaned, wildcard };
}

export function normalizeHostnameText(rawHostname) {
  return parseHostnameCandidate(rawHostname)?.hostname || "";
}

export function normalizeDistinctConfigKeyList(values = []) {
  const list = Array.isArray(values) ? values : [values];
  const result = [];
  const seen = new Set();
  for (const value of list) {
    const key = String(value || "").trim();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    result.push(key);
  }
  return result;
}

export function isPlainObject(value) {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function clampIntegerConfig(value, fallback, min, max) {
  let num;
  if (typeof value === "number") num = value;
  else if (typeof value === "string") {
    const normalized = value.trim();
    if (!/^-?\d+$/.test(normalized)) return fallback;
    num = Number(normalized);
  } else return fallback;
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(num)));
}

export function clampNumberConfig(value, fallback, min, max) {
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

export function hasOwnConfigKey(value, key) {
  return !!value && typeof value === "object" && Object.prototype.hasOwnProperty.call(value, key);
}

export function escapeSqlLike(value) {
  return String(value || "").replace(/[\\%_]/g, "\\$&");
}

export function isLikelyIpAddress(value) {
  const text = String(value || "").trim();
  if (!text) return false;
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) return true;
  return /^[0-9a-f:]+$/i.test(text) && text.includes(":");
}

export function isLikelyColoCode(value) {
  const text = String(value || "").trim();
  if (!text) return false;
  return /^[a-z]{3,4}$/i.test(text);
}

export function serializeConfigValue(value) {
  return value === undefined ? "" : JSON.stringify(value);
}

export const nowMs = () => Date.now();

export const sleepMs = (ms) =>
  new Promise((resolve) => setTimeout(resolve, Math.max(0, Number(ms) || 0)));

export function createCancelableDelay(ms) {
  let settled = false;
  /** @type {(settledValue: boolean) => void} */
  let resolveDelay = () => {};
  const timerId = setTimeout(
    () => {
      if (settled) return;
      settled = true;
      resolveDelay(true);
    },
    Math.max(0, Number(ms) || 0),
  );
  return {
    promise: new Promise((resolve) => {
      resolveDelay = resolve;
    }),
    cancel() {
      if (settled) return false;
      settled = true;
      clearTimeout(timerId);
      resolveDelay(false);
      return true;
    },
  };
}

export async function runWithConcurrency(items, limit, worker) {
  const queue = Array.isArray(items) ? items : [];
  if (queue.length === 0) return [];
  if (typeof worker !== "function") throw new TypeError("worker must be a function");
  const parsedLimit = Number(limit);
  const concurrency =
    Number.isFinite(parsedLimit) && parsedLimit > 0
      ? Math.min(queue.length, Math.max(1, Math.floor(parsedLimit)))
      : 1;
  const results = Array.from({ length: queue.length });
  let nextIndex = 0;
  const runners = Array.from({ length: concurrency }, async () => {
    while (nextIndex < queue.length) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      const task = Promise.resolve().then(() => worker(queue[currentIndex]));
      results[currentIndex] = task;
      await task.catch(() => {});
    }
  });
  await Promise.all(runners);
  return Promise.all(results);
}

export function mergeStatusPatch(base, patch) {
  const source = isPlainObject(base) ? base : {};
  const delta = isPlainObject(patch) ? patch : {};
  const merged = { ...source };
  for (const [key, value] of Object.entries(delta)) {
    if (value === undefined) continue;
    if (isPlainObject(value) && isPlainObject(source[key]))
      merged[key] = mergeStatusPatch(source[key], value);
    else if (isPlainObject(value)) merged[key] = mergeStatusPatch({}, value);
    else merged[key] = value;
  }
  return merged;
}

export function setBoundedMapEntry(map, key, value, maxSize) {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  const limit = Math.floor(Number(maxSize));
  if (!Number.isFinite(limit) || limit < 1) return;
  while (map.size > limit) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) break;
    map.delete(oldestKey);
  }
}

export function touchMapEntry(map, key) {
  if (!map.has(key)) return undefined;
  const value = map.get(key);
  map.delete(key);
  map.set(key, value);
  return value;
}

const utf8ByteLengthEncoder = new TextEncoder();

export function getUtf8ByteLength(value) {
  return utf8ByteLengthEncoder.encode(String(value ?? "")).byteLength;
}

export function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

export function formatCount(value) {
  const numericValue = Number(value);
  if (!Number.isFinite(numericValue)) return "0";
  return Math.max(0, Math.round(numericValue)).toLocaleString("en-US");
}
