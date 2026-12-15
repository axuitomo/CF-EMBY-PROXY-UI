export function normalizeRoutingDecisionMode(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "simplified"
    ? "simplified"
    : "legacy";
}

export function normalizeProtocolStrategy(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "balanced") return "balanced";
  if (normalized === "aggressive") return "aggressive";
  return "compat";
}

export function resolveProtocolStrategyFromLegacyConfig(config = {}) {
  const enableH2 = config?.enableH2 === true;
  const enableH3 = config?.enableH3 === true;
  if (!enableH2 && !enableH3) return "compat";
  return config?.peakDowngrade === false ? "aggressive" : "balanced";
}

export function resolveRoutingDecisionMode(config = {}) {
  return normalizeRoutingDecisionMode(config?.routingDecisionMode);
}

export function normalizeNodeRoutingDecisionMode(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "legacy" || normalized === "simplified") return normalized;
  return "inherit";
}

export function resolveEffectiveRoutingDecisionMode(node = {}, currentConfig = {}) {
  const nodeMode = normalizeNodeRoutingDecisionMode(node?.routingDecisionMode);
  return nodeMode === "inherit" ? resolveRoutingDecisionMode(currentConfig) : nodeMode;
}
