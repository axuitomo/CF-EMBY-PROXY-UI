import { isPlainObject } from "./primitives.js";

export function getErrorMessage(error, fallback = "unknown_error") {
  const message = String(error?.message || "").trim();
  if (message) return message;
  return String(error || "").trim() || fallback;
}

export function normalizeErrorStatus(status, fallback = 500) {
  const value = Number(status);
  if (Number.isFinite(value) && value >= 400 && value <= 599) return Math.floor(value);
  const fallbackValue = Number(fallback);
  return Number.isFinite(fallbackValue) && fallbackValue >= 400 && fallbackValue <= 599
    ? Math.floor(fallbackValue)
    : 500;
}

export function isStructuredAppError(error) {
  if (!error || typeof error !== "object") return false;
  const code = String(error.code || "").trim();
  const status = Number(error.status);
  return !!code || (Number.isFinite(status) && status >= 400 && status <= 599);
}

export function normalizeAppErrorForResponse(error, fallback = {}) {
  const fallbackStatus = normalizeErrorStatus(fallback?.status, 500);
  const fallbackCode =
    String(fallback?.code || "INTERNAL_ERROR")
      .trim()
      .toUpperCase() || "INTERNAL_ERROR";
  const fallbackMessage = String(fallback?.message || "Server Error").trim() || "Server Error";
  const structured = isStructuredAppError(error);
  return {
    status: structured ? normalizeErrorStatus(error.status, fallbackStatus) : fallbackStatus,
    code: structured
      ? String(error.code || fallbackCode)
          .trim()
          .toUpperCase() || fallbackCode
      : fallbackCode,
    message: structured
      ? String(error.message || fallbackMessage).trim() || fallbackMessage
      : fallbackMessage,
    details:
      structured && error.details !== undefined
        ? error.details
        : fallback?.details !== undefined
          ? fallback.details
          : null,
  };
}

export function createStructuredConfigError(
  code = "CONFIG_INVALID",
  message = "配置无效",
  status = 400,
  details = null,
) {
  const error = /** @type {Error & { code?: string; status?: number; details?: unknown }} */ (
    new Error(String(message || "配置无效"))
  );
  error.code = String(code || "CONFIG_INVALID");
  error.status = normalizeErrorStatus(status, 400);
  if (details !== null && details !== undefined) error.details = details;
  return error;
}

export function createStructuredKvReadError(
  operation = "get",
  target = {},
  reason = "unknown_error",
) {
  const normalizedTarget = isPlainObject(target) ? target : {};
  const details = {
    dependency: "KV",
    operation:
      String(operation || "")
        .trim()
        .toLowerCase() === "list"
        ? "list"
        : "get",
    reason: String(reason || "unknown_error").trim() || "unknown_error",
  };
  const key = String(normalizedTarget.key || "").trim();
  const prefix = String(normalizedTarget.prefix || "").trim();
  if (key) details.key = key;
  if (prefix) details.prefix = prefix;
  return createStructuredConfigError("KV_READ_FAILED", "KV 读取异常", 503, details);
}

export function isStructuredKvReadError(error) {
  return (
    isStructuredAppError(error) &&
    String(error.code || "")
      .trim()
      .toUpperCase() === "KV_READ_FAILED" &&
    String(error.details?.dependency || "")
      .trim()
      .toUpperCase() === "KV"
  );
}

export function remapAdminReadKvError(error, code, message, scopeBase = "admin.read") {
  if (!isStructuredKvReadError(error)) return error;
  const operation =
    String(error.details?.operation || "")
      .trim()
      .toLowerCase() === "list"
      ? "list"
      : "get";
  const scope = `${String(scopeBase || "admin.read").trim() || "admin.read"}.kv_${operation}_failed`;
  const mappedError = createStructuredConfigError(code, message, 503, {
    ...(isPlainObject(error.details) ? error.details : {}),
  });
  logRuntimeFailure(scope, mappedError, mappedError.details);
  return mappedError;
}

export function logRuntimeFailure(scope, error, context = null, level = "warn") {
  const logLevel = level === "error" ? "error" : "warn";
  const normalizedScope = String(scope || "runtime_failure").trim() || "runtime_failure";
  const meta = isPlainObject(context) ? { ...context } : {};
  const errorCode = String(error?.code || "").trim();
  const errorStatus = Number(error?.status);
  if (errorCode) meta.errorCode = errorCode;
  if (Number.isFinite(errorStatus)) meta.errorStatus = Math.floor(errorStatus);
  const message = `[${normalizedScope}] ${getErrorMessage(error)}`;
  if (Object.keys(meta).length > 0) console[logLevel](message, meta);
  else console[logLevel](message);
}

// 非错误的结构化事件：写进 console 的同一套 [scope] 前缀，便于和 logRuntimeFailure 一起捞。
export function logAdminEvent(scope, context = null, level = "info") {
  const normalizedScope = String(scope || "admin.event").trim() || "admin.event";
  const meta = isPlainObject(context) ? { ...context } : {};
  const logLevel = level === "warn" || level === "error" ? level : "info";
  if (Object.keys(meta).length > 0) console[logLevel](`[${normalizedScope}]`, meta);
  else console[logLevel](`[${normalizedScope}]`);
}

export async function withNonCriticalFallback(
  promise,
  scope,
  context = null,
  fallbackValue = null,
) {
  try {
    return await promise;
  } catch (error) {
    logRuntimeFailure(scope, error, context);
    return fallbackValue;
  }
}

export function isAbortLikeError(error) {
  if (!error) return false;
  if (error.name === "AbortError") return true;
  return String(error.message || "")
    .toLowerCase()
    .includes("abort");
}
