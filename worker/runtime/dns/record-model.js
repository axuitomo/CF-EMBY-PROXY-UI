import { normalizeHostnameText } from "../../core/primitives.js";

function normalizeDnsRecordMetadata(record = {}) {
  return {
    ttl: Number(record?.ttl) || 1,
    proxied: record?.proxied === true,
    comment: typeof record?.comment === "string" ? record.comment : void 0,
    tags: Array.isArray(record?.tags) ? record.tags.map((tag) => String(tag)) : void 0,
  };
}

export function normalizeDnsEditModeValue(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "a"
    ? "a"
    : "cname";
}

export function normalizeEditableDnsRecord(record = {}) {
  return {
    id: String(record?.id || "").trim(),
    type: String(record?.type || "")
      .trim()
      .toUpperCase(),
    name: normalizeHostnameText(record?.name),
    content: String(record?.content || "").trim(),
    ...normalizeDnsRecordMetadata(record),
  };
}

export function buildCloudflareDnsRecordBody(baseRecord = {}, options = {}) {
  const body = {
    type: String(options.type || baseRecord?.type || "A")
      .trim()
      .toUpperCase(),
    name: normalizeHostnameText(options.host || baseRecord?.name),
    content: String(options.content || "").trim(),
    ttl: Number(baseRecord?.ttl) || 1,
    proxied: baseRecord?.proxied === true,
  };
  if (typeof baseRecord?.comment === "string") body.comment = baseRecord.comment;
  if (Array.isArray(baseRecord?.tags)) body.tags = baseRecord.tags.map((tag) => String(tag));
  return body;
}

function normalizeComparableDnsRecordContent(type = "", content = "") {
  const normalizedType = String(type || "")
    .trim()
    .toUpperCase();
  const text = String(content || "").trim();
  if (!text) return "";
  if (normalizedType === "A") return text;
  return text.toLowerCase();
}

export function buildComparableDnsRecordKey(type = "", content = "") {
  const normalizedType = String(type || "")
    .trim()
    .toUpperCase();
  const normalizedContent = normalizeComparableDnsRecordContent(normalizedType, content);
  if (!normalizedType || !normalizedContent) return "";
  return `${normalizedType}|${normalizedContent}`;
}

export function dedupeEditableDnsRecordSpecs(records = []) {
  const dedupedRecords = [];
  const seen = new Set();
  let duplicateCount = 0;
  for (const record of Array.isArray(records) ? records : []) {
    const type = String(record?.type || "")
      .trim()
      .toUpperCase();
    const content = String(record?.content || "").trim();
    const key = buildComparableDnsRecordKey(type, content);
    if (!key) continue;
    if (seen.has(key)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(key);
    dedupedRecords.push({
      type,
      content,
      ...normalizeDnsRecordMetadata(record),
    });
  }
  return {
    records: dedupedRecords,
    duplicateCount,
  };
}

export function createDnsRecordSyncFamilySummary(type = "", desiredCount = 0) {
  return {
    type: String(type || "")
      .trim()
      .toUpperCase(),
    desiredCount: Math.max(0, Number(desiredCount) || 0),
    identicalCount: 0,
    updatedCount: 0,
    createdCount: 0,
    deletedCount: 0,
  };
}

export function finalizeDnsRecordSyncSummary(mode = "a", summaryByType = {}, options = {}) {
  const familySummaries = {};
  let desiredCount = 0;
  let identicalCount = 0;
  let updatedCount = 0;
  let createdCount = 0;
  let deletedCount = 0;
  for (const type of ["A", "AAAA", "CNAME"]) {
    const summary = summaryByType?.[type];
    if (!summary || typeof summary !== "object") continue;
    familySummaries[type] = {
      type,
      desiredCount: Math.max(0, Number(summary.desiredCount) || 0),
      identicalCount: Math.max(0, Number(summary.identicalCount) || 0),
      updatedCount: Math.max(0, Number(summary.updatedCount) || 0),
      createdCount: Math.max(0, Number(summary.createdCount) || 0),
      deletedCount: Math.max(0, Number(summary.deletedCount) || 0),
    };
    desiredCount += familySummaries[type].desiredCount;
    identicalCount += familySummaries[type].identicalCount;
    updatedCount += familySummaries[type].updatedCount;
    createdCount += familySummaries[type].createdCount;
    deletedCount += familySummaries[type].deletedCount;
  }
  const changedCount = updatedCount + createdCount + deletedCount;
  return {
    mode: String(mode || "a")
      .trim()
      .toLowerCase(),
    desiredCount,
    identicalCount,
    updatedCount,
    createdCount,
    deletedCount,
    changedCount,
    dedupedDesiredCount: Math.max(0, Number(options?.dedupedDesiredCount) || 0),
    familySummaries,
    unchangedOnly: changedCount === 0 && identicalCount > 0,
  };
}
