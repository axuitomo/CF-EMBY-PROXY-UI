import {
  isPlainObject,
  normalizeDistinctConfigKeyList,
  normalizeNodeNameList,
} from "../../core/primitives.js";
import { resolveDefaultPlaybackInfoModeFromLegacyConfig } from "../nodes/legacy-model.js";
import { resolveProtocolStrategyFromLegacyConfig } from "./routing-model.js";
import {
  CONFIG_LEGACY_MIGRATION_SOURCE_FIELDS,
  CONFIG_PROTOCOL_STRATEGY_LEGACY_FIELDS,
  CONFIG_SOURCE_DIRECT_NODE_ALIAS_FIELDS,
} from "./schema.js";

/**
 * Explicit deprecation cutoff policy for historical config and node schema migrations.
 * Request hot paths stop normalizing pre-cutoff legacy schemas and defer repair to offline KV tidy.
 */
export const LEGACY_MIGRATION_POLICY = Object.freeze({
  cutoffEraVersion: "V19",
  currentRuntimeVersion: "V20",
  runtimeConfigSchemaVersion: 2,
  nodeSchemaVersion: 6,
  hotPathLegacyMigration: false,
  owner: "kv_tidy",
});

/** @type {readonly [string, readonly string[]][]} */
const LEGACY_LOG_INCLUDE_MIGRATIONS = [
  ["logIncludeClientIp", ["logWriteClientIp", "logDisplayClientIp"]],
  ["logIncludeColo", ["logWriteColo", "logDisplayColo"]],
  ["logIncludeUa", ["logWriteUa", "logDisplayUa"]],
];

/**
 * Migrate deprecated V19-and-earlier runtime config aliases into current canonical fields.
 *
 * @param {Record<string, any>} [input]
 */
export function migrateRuntimeConfigLegacyAliases(input = {}) {
  const rawConfig = isPlainObject(input) ? input : {};
  /** @type {Record<string, any>} */
  const migratedConfig = { ...rawConfig };
  let migrated = false;
  const legacyKeysPresent = [];
  const migratedConfigKeys = [];
  /** @type {Record<string, string[]>} */
  const migratedKeyMap = {};
  for (const legacyKey of CONFIG_LEGACY_MIGRATION_SOURCE_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(rawConfig, legacyKey)) continue;
    legacyKeysPresent.push(legacyKey);
  }
  const pushMigratedKey = (/** @type {string} */ sourceKey, /** @type {string} */ targetKey) => {
    const normalizedSource = String(sourceKey || "").trim();
    const normalizedTarget = String(targetKey || "").trim();
    if (!normalizedSource || !normalizedTarget) return;
    migratedConfigKeys.push(normalizedTarget);
    if (!migratedKeyMap[normalizedSource]) migratedKeyMap[normalizedSource] = [];
    migratedKeyMap[normalizedSource].push(normalizedTarget);
  };
  if (!Object.prototype.hasOwnProperty.call(migratedConfig, "sourceDirectNodes"))
    for (const sourceKey of CONFIG_SOURCE_DIRECT_NODE_ALIAS_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(rawConfig, sourceKey)) continue;
      migratedConfig.sourceDirectNodes = normalizeNodeNameList(rawConfig[sourceKey]);
      migrated = true;
      pushMigratedKey(sourceKey, "sourceDirectNodes");
      break;
    }
  for (const [legacyKey, targetKeys] of LEGACY_LOG_INCLUDE_MIGRATIONS) {
    if (Reflect.get(rawConfig, legacyKey) === void 0) continue;
    const enabled = rawConfig[legacyKey] !== false;
    for (const targetKey of targetKeys) {
      if (Object.prototype.hasOwnProperty.call(migratedConfig, targetKey)) continue;
      migratedConfig[targetKey] = enabled;
      migrated = true;
      pushMigratedKey(legacyKey, targetKey);
    }
  }
  if (!Object.prototype.hasOwnProperty.call(migratedConfig, "protocolStrategy")) {
    let usedLegacyProtocolStrategy = false;
    for (const sourceKey of CONFIG_PROTOCOL_STRATEGY_LEGACY_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(rawConfig, sourceKey)) continue;
      pushMigratedKey(sourceKey, "protocolStrategy");
      usedLegacyProtocolStrategy = true;
    }
    if (usedLegacyProtocolStrategy) {
      migratedConfig.protocolStrategy = resolveProtocolStrategyFromLegacyConfig(rawConfig);
      migrated = true;
    }
  }
  if (!Object.prototype.hasOwnProperty.call(migratedConfig, "defaultPlaybackInfoMode")) {
    if (Reflect.get(rawConfig, "playbackInfoAutoProxy") !== void 0) {
      migratedConfig.defaultPlaybackInfoMode =
        resolveDefaultPlaybackInfoModeFromLegacyConfig(rawConfig);
      migrated = true;
      pushMigratedKey("playbackInfoAutoProxy", "defaultPlaybackInfoMode");
    } else if (Reflect.get(rawConfig, "playbackInfoBlockWangpanProxy") !== void 0) {
      migratedConfig.defaultPlaybackInfoMode =
        resolveDefaultPlaybackInfoModeFromLegacyConfig(rawConfig);
      migrated = true;
      pushMigratedKey("playbackInfoBlockWangpanProxy", "defaultPlaybackInfoMode");
    }
  }
  if (
    !Object.prototype.hasOwnProperty.call(migratedConfig, "tgDailyReportClockTimes") &&
    Object.prototype.hasOwnProperty.call(rawConfig, "tgDailyReportTime")
  ) {
    migratedConfig.tgDailyReportClockTimes = rawConfig.tgDailyReportTime;
    migrated = true;
    pushMigratedKey("tgDailyReportTime", "tgDailyReportClockTimes");
  }
  for (const legacyKey of CONFIG_LEGACY_MIGRATION_SOURCE_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(migratedConfig, legacyKey)) continue;
    delete migratedConfig[legacyKey];
    migrated = true;
  }
  const distinctLegacyKeys = normalizeDistinctConfigKeyList(legacyKeysPresent);
  return {
    config: migratedConfig,
    migrated,
    legacyKeysPresent: distinctLegacyKeys,
    deletedLegacyFieldCount: distinctLegacyKeys.length,
    migratedConfigKeys: normalizeDistinctConfigKeyList(migratedConfigKeys),
    migratedKeyMap: Object.fromEntries(
      Object.entries(migratedKeyMap).map(([key, targets]) => [
        key,
        normalizeDistinctConfigKeyList(targets),
      ]),
    ),
  };
}
