import { getUtf8ByteLength, isPlainObject } from "../../core/primitives.js";
import {
  D1_SAFE_SERIALIZED_VALUE_MAX_BYTES,
  D1_TEXT_VALUE_MAX_BYTES,
  NODE_BOUNDED_TEXT_FIELDS,
  NODE_HEADER_KEY_MAX_BYTES,
  NODE_HEADER_MAX,
  NODE_HEADER_TOTAL_MAX_BYTES,
  NODE_HEADER_VALUE_MAX_BYTES,
  NODE_LINE_MAX,
  NODE_RECORD_MAX_BYTES,
  NODE_TEXT_FIELD_MAX_BYTES,
} from "../proxy/constants.js";

const nodeResourceLimitViolationMemo = new WeakMap();

/**
 * @param {string} field
 * @param {unknown} value
 * @param {{ limitBytes?: number }} [options]
 */
export function createD1SerializedValueTooLargeError(field, value, options = {}) {
  const actualBytes = getUtf8ByteLength(value);
  const limitBytes = Math.max(1, Number(options.limitBytes) || D1_SAFE_SERIALIZED_VALUE_MAX_BYTES);
  const error = /** @type {Error & { code?: string; status?: number; details?: unknown }} */ (
    new Error(`D1 value exceeds the ${limitBytes}-byte compatibility budget`)
  );
  error.code = "D1_VALUE_TOO_LARGE";
  error.status = 400;
  error.details = {
    field: String(field || "value"),
    actualBytes,
    limitBytes,
    platformLimitBytes: D1_TEXT_VALUE_MAX_BYTES,
  };
  return error;
}

export function assertD1SerializedValueFits(field, value, options = {}) {
  if (
    getUtf8ByteLength(value) >
    Math.max(1, Number(options.limitBytes) || D1_SAFE_SERIALIZED_VALUE_MAX_BYTES)
  )
    throw createD1SerializedValueTooLargeError(field, value, options);
  return value;
}

function computeNodeResourceLimitViolation(nodeName, nodeData = {}) {
  const name = String(nodeName || "")
    .trim()
    .toLowerCase();
  const node = isPlainObject(nodeData) ? nodeData : {};
  const lines = Array.isArray(node.lines) ? node.lines : [];
  if (lines.length > NODE_LINE_MAX)
    return { nodeName: name, field: "lines", actual: lines.length, limit: NODE_LINE_MAX };
  const headers = isPlainObject(node.headers) ? node.headers : {};
  const headerEntries = Object.entries(headers);
  if (headerEntries.length > NODE_HEADER_MAX)
    return {
      nodeName: name,
      field: "headers.count",
      actual: headerEntries.length,
      limit: NODE_HEADER_MAX,
    };
  let headerBytes = 0;
  for (const [headerName, value] of headerEntries) {
    const keyBytes = getUtf8ByteLength(headerName);
    const valueBytes = getUtf8ByteLength(value);
    if (keyBytes > NODE_HEADER_KEY_MAX_BYTES)
      return {
        nodeName: name,
        field: `headers.${headerName}.keyBytes`,
        actual: keyBytes,
        limit: NODE_HEADER_KEY_MAX_BYTES,
      };
    if (valueBytes > NODE_HEADER_VALUE_MAX_BYTES)
      return {
        nodeName: name,
        field: `headers.${headerName}.valueBytes`,
        actual: valueBytes,
        limit: NODE_HEADER_VALUE_MAX_BYTES,
      };
    headerBytes += keyBytes + valueBytes;
  }
  if (headerBytes > NODE_HEADER_TOTAL_MAX_BYTES)
    return {
      nodeName: name,
      field: "headers.bytes",
      actual: headerBytes,
      limit: NODE_HEADER_TOTAL_MAX_BYTES,
    };
  for (const field of NODE_BOUNDED_TEXT_FIELDS) {
    const bytes = getUtf8ByteLength(node[field]);
    if (bytes > NODE_TEXT_FIELD_MAX_BYTES)
      return { nodeName: name, field, actual: bytes, limit: NODE_TEXT_FIELD_MAX_BYTES };
  }
  for (let index = 0; index < (Array.isArray(node.tags) ? node.tags.length : 0); index += 1) {
    const bytes = getUtf8ByteLength(node.tags[index]);
    if (bytes > NODE_TEXT_FIELD_MAX_BYTES)
      return {
        nodeName: name,
        field: `tags.${index}`,
        actual: bytes,
        limit: NODE_TEXT_FIELD_MAX_BYTES,
      };
  }
  for (let index = 0; index < lines.length; index += 1)
    for (const field of ["id", "name", "target"]) {
      const bytes = getUtf8ByteLength(lines[index]?.[field]);
      if (bytes > NODE_TEXT_FIELD_MAX_BYTES)
        return {
          nodeName: name,
          field: `lines.${index}.${field}`,
          actual: bytes,
          limit: NODE_TEXT_FIELD_MAX_BYTES,
        };
    }
  let serializedBytes = 0;
  try {
    serializedBytes = getUtf8ByteLength(JSON.stringify(node));
  } catch {
    return { nodeName: name, field: "record", actual: null, limit: NODE_RECORD_MAX_BYTES };
  }
  if (serializedBytes > NODE_RECORD_MAX_BYTES)
    return {
      nodeName: name,
      field: "record.bytes",
      actual: serializedBytes,
      limit: NODE_RECORD_MAX_BYTES,
    };
  return null;
}

export function getNodeResourceLimitViolation(nodeName, nodeData = {}) {
  const name = String(nodeName || "")
    .trim()
    .toLowerCase();
  const cacheable = nodeData !== null && typeof nodeData === "object";
  if (cacheable) {
    const cached = nodeResourceLimitViolationMemo.get(nodeData);
    if (cached && cached.name === name) return cached.violation;
  }
  const violation = computeNodeResourceLimitViolation(nodeName, nodeData);
  if (cacheable) nodeResourceLimitViolationMemo.set(nodeData, { name, violation });
  return violation;
}

export function buildNodeResourceWarning(nodeName, nodeData = {}) {
  const violation = getNodeResourceLimitViolation(nodeName, nodeData);
  return violation ? { code: "NODE_RESOURCE_LIMIT_EXCEEDED", ...violation } : null;
}
