import { normalizeDistinctConfigKeyList } from "../../core/primitives.js";

export const KV_TIDY_PLAN_TOKEN_TTL_MS = 600 * 1e3;
export const D1_TIDY_PLAN_TOKEN_TTL_MS = KV_TIDY_PLAN_TOKEN_TTL_MS;

export function normalizeTidyMaintenanceMode(value = "", mode = "manual") {
  const normalizedMode =
    String(mode || "manual")
      .trim()
      .toLowerCase() === "scheduled"
      ? "scheduled"
      : "manual";
  const normalizedValue = String(value || "")
    .trim()
    .toLowerCase();
  if (normalizedMode !== "manual") return "smart";
  return normalizedValue === "full" ? "full" : "smart";
}

export function isFullTidyMaintenanceMode(value = "", mode = "manual") {
  return normalizeTidyMaintenanceMode(value, mode) === "full";
}

function collectPreviewSampleStrings(values = [], limit = 20) {
  const maxItems = Math.max(1, Number(limit) || 20);
  return [
    ...new Set(
      (Array.isArray(values) ? values : [values])
        .map((value) => String(value ?? "").trim())
        .filter(Boolean),
    ),
  ].slice(0, maxItems);
}

export function createTidyPreviewGroup(key = "", label = "", values = [], options = {}) {
  const samples = collectPreviewSampleStrings(values, options.limit);
  const rawCount = Number(options.count);
  const count = Number.isFinite(rawCount) ? Math.max(0, Math.floor(rawCount)) : samples.length;
  const note = String(options.note || "").trim();
  return {
    key: String(key || "").trim(),
    label: String(label || "").trim(),
    count,
    countIsLowerBound: options.countIsLowerBound === true,
    samples,
    truncated: count > samples.length,
    note,
  };
}

export function pushTidyPreviewGroup(
  groups,
  enabled,
  key = "",
  label = "",
  values = [],
  count = 0,
  note = "",
) {
  if (!enabled) return groups;
  groups.push(
    createTidyPreviewGroup(key, label, values, {
      count,
      note,
    }),
  );
  return groups;
}

export function buildKvTidyFieldGroups(payload = {}) {
  const fieldGroups = [];
  const configFieldTargets = normalizeDistinctConfigKeyList(payload.configFieldTargets || []);
  if (configFieldTargets.length > 0) {
    const configNoteParts = [];
    if (payload.sourceDirectNodesFromLegacyNodes === true)
      configNoteParts.push("包含节点遗留直连标记折叠进 sourceDirectNodes");
    fieldGroups.push(
      createTidyPreviewGroup("config_current_fields", "全局设置当前字段", configFieldTargets, {
        count: configFieldTargets.length,
        note: configNoteParts.join("；") || "会把旧版配置别名收敛到当前 schema。",
      }),
    );
  }
  const migratedTopLevelPortNodeCount = Math.max(
    0,
    Math.floor(Number(payload.migratedTopLevelPortNodeCount) || 0),
  );
  const migratedLinePortCount = Math.max(0, Math.floor(Number(payload.migratedLinePortCount) || 0));
  const migratedDefaultPortNodeCount = Math.max(
    0,
    Math.floor(Number(payload.migratedDefaultPortNodeCount) || 0),
  );
  const migratedDefaultPortLineCount = Math.max(
    0,
    Math.floor(Number(payload.migratedDefaultPortLineCount) || 0),
  );
  if (
    migratedTopLevelPortNodeCount > 0 ||
    migratedLinePortCount > 0 ||
    migratedDefaultPortNodeCount > 0 ||
    migratedDefaultPortLineCount > 0
  ) {
    const nodeNoteParts = [];
    if (migratedTopLevelPortNodeCount > 0)
      nodeNoteParts.push(`旧版顶层 node.port 节点 ${migratedTopLevelPortNodeCount} 个`);
    if (migratedLinePortCount > 0)
      nodeNoteParts.push(`旧版 lines[].port 线路 ${migratedLinePortCount} 条`);
    if (migratedDefaultPortNodeCount > 0)
      nodeNoteParts.push(`隐式默认端口节点 ${migratedDefaultPortNodeCount} 个`);
    if (migratedDefaultPortLineCount > 0)
      nodeNoteParts.push(`按协议补齐默认端口线路 ${migratedDefaultPortLineCount} 条`);
    fieldGroups.push(
      createTidyPreviewGroup("node_current_fields", "节点当前字段", ["lines[].target"], {
        count: 1,
        note: `会把端口统一收敛到当前字段。${nodeNoteParts.join("，")}。`,
      }),
    );
  }
  return fieldGroups;
}

export function collectTidyPreviewNames(values = []) {
  return (Array.isArray(values) ? values : []).map((value) => value?.name || value?.id);
}
