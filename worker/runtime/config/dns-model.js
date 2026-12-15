import { isValidIpv4Address, isValidIpv6Address } from "../dns/pool-model.js";

export function isEditableDnsRecordType(value = "") {
  const upper = String(value || "")
    .trim()
    .toUpperCase();
  return upper === "A" || upper === "AAAA" || upper === "CNAME";
}

export function getDnsContentValidationError(type, content, options = {}) {
  const nextType = String(type || "")
    .trim()
    .toUpperCase();
  const nextContent = String(content || "").trim();
  const allowCname = options.allowCname !== false;
  if (!isEditableDnsRecordType(nextType)) return "Type 仅允许 A / AAAA / CNAME";
  if (!allowCname && nextType === "CNAME") return "A 模式仅允许 A / AAAA";
  if (!nextContent) return "Content 不能为空";
  if (nextType === "A" && !isValidIpv4Address(nextContent))
    return "A 记录 Content 必须是合法 IPv4 地址";
  if (nextType === "AAAA" && !isValidIpv6Address(nextContent))
    return "AAAA 记录 Content 必须是合法 IPv6 地址";
  if (nextType === "CNAME") {
    if (/\s/.test(nextContent)) return "CNAME 记录 Content 不能包含空格";
    if (nextContent.length > 255) return "CNAME 记录 Content 过长";
  }
  return "";
}

export function normalizeDnsFallbackCnameConfigValue(value = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  return getDnsContentValidationError("CNAME", text) ? "" : text;
}
