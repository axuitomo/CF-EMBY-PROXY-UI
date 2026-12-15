import { createStructuredConfigError } from "../../core/errors.js";

export function normalizeCloudflareWorkerScriptName(value = "") {
  const scriptName = String(value || "").trim();
  return /^[a-z0-9_][a-z0-9-_]*$/i.test(scriptName) ? scriptName : "";
}

export function cloneJsonCompatibleValue(value) {
  if (value === void 0) return void 0;
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    return null;
  }
}

function readCloudflareWorkerPlacementString(value, keys = [], options = {}) {
  if (typeof value === "string") return String(value).trim();
  if (!value || typeof value !== "object") return "";
  const normalizedKeys = Array.isArray(keys) ? keys : [];
  const fallbackKeys = [
    "id",
    "value",
    "name",
    "region",
    "provider",
    "providerId",
    "hostname",
    "host",
  ];
  const exactKeys = normalizedKeys.length ? normalizedKeys : fallbackKeys;
  const allowFallback = options?.allowFallback !== false;
  const keyGroups = [exactKeys];
  if (allowFallback && normalizedKeys.length) keyGroups.push(fallbackKeys);
  const triedKeys = new Set();
  for (const group of keyGroups)
    for (const key of group) {
      if (triedKeys.has(key)) continue;
      triedKeys.add(key);
      const candidate = value?.[key];
      if (typeof candidate === "string" && candidate.trim()) return candidate.trim();
      if (!candidate || typeof candidate !== "object") continue;
      for (const nestedKey of group) {
        const nestedValue = candidate?.[nestedKey];
        if (typeof nestedValue === "string" && nestedValue.trim()) return nestedValue.trim();
      }
    }
  return "";
}

function formatCloudflareWorkerPlacementProviderLabel(providerId = "") {
  const normalizedProviderId = String(providerId || "")
    .trim()
    .toLowerCase();
  if (!normalizedProviderId) return "";
  if (normalizedProviderId === "aws") return "AWS";
  if (normalizedProviderId === "gcp" || normalizedProviderId === "google") return "GCP";
  if (normalizedProviderId === "azure") return "Azure";
  return normalizedProviderId.toUpperCase();
}

function inferCloudflareWorkerPlacementGeoMeta(regionId = "", providerId = "") {
  const normalizedRegionId = String(regionId || "")
    .trim()
    .toLowerCase()
    .replace(/_/g, "-");
  const normalizedProviderId = String(providerId || "")
    .trim()
    .toLowerCase();
  const composite = `${normalizedProviderId}:${normalizedRegionId}`;
  if (!normalizedRegionId && !normalizedProviderId)
    return {
      key: "other",
      label: "其他",
      sortOrder: 9,
    };
  const includesAny = (candidates = []) =>
    candidates.some((candidate) =>
      composite.includes(
        String(candidate || "")
          .trim()
          .toLowerCase(),
      ),
    );
  if (
    includesAny([
      "wnam",
      "enam",
      "americas",
      "latam",
      "northamerica",
      "southamerica",
      "canada",
      "brazil",
      "mexico",
      "chile",
      "argentina",
      "eastus",
      "westus",
      "centralus",
      "northcentralus",
      "southcentralus",
      "us-east",
      "us-west",
      "us-central",
      "us-south",
      "ca-central",
      "ca-east",
      "sa-east",
      "na-",
      "sa-",
      "us-",
      "ca-",
    ])
  )
    return {
      key: "americas",
      label: "美洲",
      sortOrder: 0,
    };
  if (
    includesAny([
      "apac",
      "asia",
      "ap-",
      "australia",
      "japan",
      "korea",
      "singapore",
      "taiwan",
      "hongkong",
      "india",
      "jakarta",
      "sydney",
      "melbourne",
      "tokyo",
      "osaka",
      "seoul",
      "mumbai",
      "delhi",
      "perth",
      "newzealand",
    ])
  )
    return {
      key: "asia-pacific",
      label: "亚太",
      sortOrder: 1,
    };
  if (
    includesAny([
      "weur",
      "eeur",
      "europe",
      "eu-",
      "france",
      "germany",
      "italy",
      "spain",
      "poland",
      "sweden",
      "norway",
      "switzerland",
      "netherlands",
      "belgium",
      "ireland",
      "westeurope",
      "northeurope",
      "finland",
      "uk",
      "london",
    ])
  )
    return {
      key: "europe",
      label: "欧洲",
      sortOrder: 2,
    };
  if (
    includesAny([
      "mea",
      "middleeast",
      "me-",
      "af-",
      "africa",
      "uae",
      "qatar",
      "saudi",
      "israel",
      "bahrain",
      "kuwait",
      "southafrica",
      "johannesburg",
      "capetown",
      "doha",
      "telaviv",
    ])
  )
    return {
      key: "middle-east-africa",
      label: "中东与非洲",
      sortOrder: 3,
    };
  return {
    key: "other",
    label: "其他",
    sortOrder: 9,
  };
}

function normalizeCloudflareWorkerPlacementTargetEntries(value) {
  if (Array.isArray(value)) return value;
  if (value && typeof value === "object") return [value];
  if (typeof value === "string" && value.trim()) return [{ value }];
  return [];
}

export function normalizeCloudflareWorkerPlacementRegionOptions(providers = []) {
  const options = [];
  const seenValues = new Set();
  for (const provider of Array.isArray(providers) ? providers : []) {
    const providerId = String(provider?.id || provider?.provider || provider?.providerId || "")
      .trim()
      .toLowerCase();
    if (!providerId) continue;
    const providerLabel = formatCloudflareWorkerPlacementProviderLabel(providerId);
    for (const region of Array.isArray(provider?.regions) ? provider.regions : []) {
      const regionId = String(region?.id || region?.region || region?.value || "").trim();
      if (!regionId) continue;
      const value = `${providerId}:${regionId}`;
      if (seenValues.has(value)) continue;
      seenValues.add(value);
      const geoMeta = inferCloudflareWorkerPlacementGeoMeta(regionId, providerId);
      options.push({
        provider: providerId,
        region: regionId,
        value,
        providerLabel,
        regionLabel: regionId,
        geoKey: geoMeta.key,
        geoLabel: geoMeta.label,
        geoSortOrder: geoMeta.sortOrder,
      });
    }
  }
  return options.sort(
    (left, right) =>
      String(left.providerLabel || left.provider || "").localeCompare(
        String(right.providerLabel || right.provider || ""),
      ) ||
      Number(left.geoSortOrder || 0) - Number(right.geoSortOrder || 0) ||
      String(left.regionLabel || left.region || "").localeCompare(
        String(right.regionLabel || right.region || ""),
      ) ||
      String(left.value || "").localeCompare(String(right.value || "")),
  );
}

export function normalizeCloudflareWorkerPlacementRegionValue(value, provider = "", options = []) {
  const rawValue = readCloudflareWorkerPlacementString(value, ["region", "value", "id"]);
  if (!rawValue) return "";
  if (rawValue.includes(":")) return rawValue;
  const providerId = readCloudflareWorkerPlacementString(provider, [
    "provider",
    "providerId",
    "id",
    "value",
  ]).toLowerCase();
  if (providerId) return `${providerId}:${rawValue}`;
  const matches = (Array.isArray(options) ? options : []).filter(
    (option) =>
      String(option?.region || "").trim() === rawValue ||
      String(option?.value || "").trim() === rawValue,
  );
  if (matches.length === 1) return String(matches[0]?.value || "").trim();
  return rawValue;
}

function resolveTargetedPlacementRegionValue(targetEntries = [], regionOptions = []) {
  for (const entry of targetEntries) {
    const candidate = normalizeCloudflareWorkerPlacementRegionValue(
      readCloudflareWorkerPlacementString(entry, ["region", "value", "id"]),
      readCloudflareWorkerPlacementString(entry, ["provider", "providerId"]),
      regionOptions,
    );
    if (candidate) return candidate;
  }
  return "";
}

function readFirstPlacementTargetField(targetEntries = [], key = "") {
  for (const entry of targetEntries) {
    const value = readCloudflareWorkerPlacementString(entry, [key], { allowFallback: false });
    if (value) return value;
  }
  return "";
}

/**
 * @param {Record<string, any>} [placement]
 * @param {any[]} [regionOptions]
 */
export function normalizeCloudflareWorkerPlacementState(placement = {}, regionOptions = []) {
  const normalizedPlacement = placement && typeof placement === "object" ? placement : {};
  const mode = String(normalizedPlacement?.mode || "")
    .trim()
    .toLowerCase();
  const targetEntries = normalizeCloudflareWorkerPlacementTargetEntries(
    normalizedPlacement?.target,
  );
  const regionValue = normalizeCloudflareWorkerPlacementRegionValue(
    normalizedPlacement?.region,
    normalizedPlacement?.provider || normalizedPlacement?.providerId || "",
    regionOptions,
  );
  const targetedRegionValue = resolveTargetedPlacementRegionValue(targetEntries, regionOptions);
  const hostnameValue =
    readCloudflareWorkerPlacementString(normalizedPlacement?.hostname, ["hostname"], {
      allowFallback: false,
    }) ||
    readCloudflareWorkerPlacementString(normalizedPlacement, ["hostname"], {
      allowFallback: false,
    });
  const targetedHostnameValue = readFirstPlacementTargetField(targetEntries, "hostname");
  const hostValue =
    readCloudflareWorkerPlacementString(normalizedPlacement?.host, ["host"], {
      allowFallback: false,
    }) ||
    readCloudflareWorkerPlacementString(normalizedPlacement, ["host"], { allowFallback: false });
  const targetedHostValue = readFirstPlacementTargetField(targetEntries, "host");
  const targetedRawValue = readCloudflareWorkerPlacementString(targetEntries[0], ["value", "id"]);
  let currentMode = "default";
  let currentValue = "__default__";
  let currentTarget = "";
  let selectedMode = "default";
  let selectedRegion = "";
  if (mode === "smart") {
    currentMode = "smart";
    currentValue = "__smart__";
    selectedMode = "smart";
  } else if (mode === "targeted") {
    if (hostnameValue || targetedHostnameValue) {
      currentMode = "hostname";
      currentValue = "";
      currentTarget = hostnameValue || targetedHostnameValue;
      selectedMode = "";
    } else if (hostValue || targetedHostValue) {
      currentMode = "host";
      currentValue = "";
      currentTarget = hostValue || targetedHostValue;
      selectedMode = "";
    } else {
      currentMode = "targeted";
      currentValue = targetedRegionValue || regionValue || "";
      currentTarget = currentValue || targetedRawValue || "";
      selectedMode = "";
    }
  } else if (regionValue) {
    currentMode = "region";
    currentValue = regionValue;
    selectedMode = "region";
    selectedRegion = regionValue;
  } else if (hostnameValue) {
    currentMode = "hostname";
    currentValue = "";
    currentTarget = hostnameValue;
    selectedMode = "";
  } else if (hostValue) {
    currentMode = "host";
    currentValue = "";
    currentTarget = hostValue;
    selectedMode = "";
  } else if (targetedRegionValue || targetEntries.length > 0) {
    currentMode = "targeted";
    currentValue = targetedRegionValue || "";
    currentTarget = currentValue || targetedRawValue || "";
    selectedMode = "";
  }
  return {
    currentMode,
    currentValue,
    currentTarget,
    selectedMode,
    selectedRegion,
    isTargetedOverride:
      currentMode === "hostname" || currentMode === "host" || currentMode === "targeted",
  };
}

export function formatCloudflareWorkerPlacementPermissionHintEntries(entries = []) {
  return (Array.isArray(entries) ? entries : [])
    .filter((entry) => entry && typeof entry === "object")
    .map((entry) => {
      const scope = String(entry.scope || "").trim();
      const permission = String(entry.permission || "").trim();
      const alternative = String(entry.alternative || "").trim();
      const note = String(entry.note || "").trim();
      const parts = [];
      if (scope) parts.push(`${scope}级`);
      if (permission) parts.push(`"${permission}"`);
      if (alternative) parts.push(`（若当前令牌仅授予写权限，可改用 "${alternative}"）`);
      if (note) parts.push(`：${note}`);
      return parts.join("");
    })
    .filter(Boolean);
}

function getCloudflareWorkerPlacementPermissionEntries(kind = "", options = {}) {
  const normalizedKind = String(kind || "")
    .trim()
    .toLowerCase();
  if (normalizedKind === "discovery") {
    const routeFallbackEnabled = options?.includeRouteFallback !== false;
    const entries = [
      {
        scope: "账号",
        permission: "Workers Scripts Read",
        alternative: "Workers Scripts Write",
        note: "用于读取 Workers Domains，按当前 host 自动识别脚本",
      },
    ];
    if (routeFallbackEnabled)
      entries.push({
        scope: "Zone",
        permission: "Workers Routes Read",
        alternative: "Workers Routes Write",
        note: "当 Domains 未命中时，允许继续从 Workers Routes 回退识别脚本",
      });
    return entries;
  }
  if (normalizedKind === "settings_read")
    return [
      {
        scope: "账号",
        permission: "Workers Scripts Read",
        alternative: "Workers Scripts Write",
        note: "用于读取 Worker Settings",
      },
    ];
  if (normalizedKind === "regions_read")
    return [
      {
        scope: "账号",
        permission: "Workers Scripts Read",
        alternative: "Workers Scripts Write",
        note: "用于读取 Placement 区域列表",
      },
    ];
  if (normalizedKind === "settings_write")
    return [
      {
        scope: "账号",
        permission: "Workers Scripts Write",
        alternative: "",
        note: "用于写入 Worker Settings / Placement",
      },
    ];
  return [];
}

function buildCloudflareWorkerPlacementPermissionMessage(
  kind = "",
  operation = "读取",
  options = {},
) {
  const entries = formatCloudflareWorkerPlacementPermissionHintEntries(
    getCloudflareWorkerPlacementPermissionEntries(kind, options),
  );
  if (entries.length <= 0) return `Cloudflare Worker 放置${operation}失败：API Token 权限不足`;
  return `Cloudflare Worker 放置${operation}失败：API Token 权限不足。至少需要：${entries.join("；")}`;
}

export function createCloudflareWorkerPlacementPermissionError(
  code = "WORKER_PLACEMENT_FORBIDDEN",
  kind = "",
  operation = "读取",
  options = {},
) {
  return createStructuredConfigError(
    code,
    buildCloudflareWorkerPlacementPermissionMessage(kind, operation, options),
    403,
    {
      permissionKind: String(kind || "").trim(),
      requiredPermissions: getCloudflareWorkerPlacementPermissionEntries(kind, options),
    },
  );
}
