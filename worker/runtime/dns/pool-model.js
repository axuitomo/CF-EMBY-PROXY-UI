import { hashStableText } from "../../core/hashing.js";
import {
  clampIntegerConfig,
  normalizeHostnameText,
  serializeConfigValue,
} from "../../core/primitives.js";
import { Config } from "../config/defaults.js";
import { normalizeDnsIpSourceIpLimit } from "../nodes/policy-model.js";

const IP_TEXT_CANDIDATE_REGEX =
  /\b(?:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|[0-9a-f:]{2,})\b/gi;

const CF_COLO_META = {
  AKL: { cityName: "Auckland", countryCode: "NZ", countryName: "新西兰" },
  AMS: { cityName: "Amsterdam", countryCode: "NL", countryName: "荷兰" },
  ARN: { cityName: "Stockholm", countryCode: "SE", countryName: "瑞典" },
  ATL: { cityName: "Atlanta", countryCode: "US", countryName: "美国" },
  BKK: { cityName: "Bangkok", countryCode: "TH", countryName: "泰国" },
  BOM: { cityName: "Mumbai", countryCode: "IN", countryName: "印度" },
  CDG: { cityName: "Paris", countryCode: "FR", countryName: "法国" },
  CGK: { cityName: "Jakarta", countryCode: "ID", countryName: "印度尼西亚" },
  CPH: { cityName: "Copenhagen", countryCode: "DK", countryName: "丹麦" },
  DEL: { cityName: "Delhi", countryCode: "IN", countryName: "印度" },
  DFW: { cityName: "Dallas", countryCode: "US", countryName: "美国" },
  DOH: { cityName: "Doha", countryCode: "QA", countryName: "卡塔尔" },
  DXB: { cityName: "Dubai", countryCode: "AE", countryName: "阿联酋" },
  EWR: { cityName: "Newark", countryCode: "US", countryName: "美国" },
  FRA: { cityName: "Frankfurt", countryCode: "DE", countryName: "德国" },
  GRU: { cityName: "Sao Paulo", countryCode: "BR", countryName: "巴西" },
  HKG: { cityName: "Hong Kong", countryCode: "HK", countryName: "中国香港" },
  HND: { cityName: "Tokyo", countryCode: "JP", countryName: "日本" },
  IAD: { cityName: "Ashburn", countryCode: "US", countryName: "美国" },
  ICN: { cityName: "Seoul", countryCode: "KR", countryName: "韩国" },
  JNB: { cityName: "Johannesburg", countryCode: "ZA", countryName: "南非" },
  KIX: { cityName: "Osaka", countryCode: "JP", countryName: "日本" },
  KUL: { cityName: "Kuala Lumpur", countryCode: "MY", countryName: "马来西亚" },
  LAX: { cityName: "Los Angeles", countryCode: "US", countryName: "美国" },
  LHR: { cityName: "London", countryCode: "GB", countryName: "英国" },
  MAD: { cityName: "Madrid", countryCode: "ES", countryName: "西班牙" },
  MEL: { cityName: "Melbourne", countryCode: "AU", countryName: "澳大利亚" },
  MIA: { cityName: "Miami", countryCode: "US", countryName: "美国" },
  MNL: { cityName: "Manila", countryCode: "PH", countryName: "菲律宾" },
  MXP: { cityName: "Milan", countryCode: "IT", countryName: "意大利" },
  NRT: { cityName: "Tokyo", countryCode: "JP", countryName: "日本" },
  ORD: { cityName: "Chicago", countryCode: "US", countryName: "美国" },
  OSL: { cityName: "Oslo", countryCode: "NO", countryName: "挪威" },
  PHX: { cityName: "Phoenix", countryCode: "US", countryName: "美国" },
  PRG: { cityName: "Prague", countryCode: "CZ", countryName: "捷克" },
  SAN: { cityName: "San Diego", countryCode: "US", countryName: "美国" },
  SCL: { cityName: "Santiago", countryCode: "CL", countryName: "智利" },
  SEA: { cityName: "Seattle", countryCode: "US", countryName: "美国" },
  SFO: { cityName: "San Francisco", countryCode: "US", countryName: "美国" },
  SIN: { cityName: "Singapore", countryCode: "SG", countryName: "新加坡" },
  SJC: { cityName: "San Jose", countryCode: "US", countryName: "美国" },
  SYD: { cityName: "Sydney", countryCode: "AU", countryName: "澳大利亚" },
  TPE: { cityName: "Taipei", countryCode: "TW", countryName: "中国台湾" },
  VIE: { cityName: "Vienna", countryCode: "AT", countryName: "奥地利" },
  WAW: { cityName: "Warsaw", countryCode: "PL", countryName: "波兰" },
  YUL: { cityName: "Montreal", countryCode: "CA", countryName: "加拿大" },
  YVR: { cityName: "Vancouver", countryCode: "CA", countryName: "加拿大" },
  YYZ: { cityName: "Toronto", countryCode: "CA", countryName: "加拿大" },
};

const COUNTRY_NAME_FALLBACKS = Object.freeze(
  (() => {
    const entries = {};
    for (const meta of Object.values(CF_COLO_META)) {
      entries[meta.countryCode] ||= meta.countryName;
    }
    entries.CN ||= "中国";
    entries.HK ||= "中国香港";
    entries.MO ||= "中国澳门";
    entries.TW ||= "中国台湾";
    return entries;
  })(),
);

let countryDisplayNamesZhCn = null;

export function isValidIpv4Address(value = "") {
  const text = String(value || "").trim();
  if (!text || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) return false;
  const parts = text.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => {
      const num = Number(part);
      return Number.isInteger(num) && num >= 0 && num <= 255;
    })
  );
}

export function isReservedOrPrivateIpv4Address(value = "") {
  if (!isValidIpv4Address(value)) return false;
  const [first = 0, second = 0, third = 0] = String(value || "")
    .trim()
    .split(".")
    .map((part) => Number(part));
  if (first === 0 || first === 10 || first === 127) return true;
  if (first === 100 && second >= 64 && second <= 127) return true;
  if (first === 169 && second === 254) return true;
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 0 && (third === 0 || third === 2)) return true;
  if (first === 192 && second === 168) return true;
  if (first === 198 && (second === 18 || second === 19)) return true;
  if (first === 198 && second === 51 && third === 100) return true;
  if (first === 203 && second === 0 && third === 113) return true;
  return first >= 224;
}

function parseIpv6Hextets(value = "") {
  const raw = String(value || "")
    .trim()
    .toLowerCase();
  if (!isValidIpv6Address(raw)) return null;
  let working = raw;
  const lastColon = working.lastIndexOf(":");
  if (lastColon >= 0 && working.slice(lastColon + 1).includes(".")) {
    const ipv4Tail = working.slice(lastColon + 1);
    if (!isValidIpv4Address(ipv4Tail)) return null;
    const octets = ipv4Tail.split(".").map((part) => Number(part));
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${high}:${low}`;
  }
  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) return null;
  const parseSide = (segment = "") => {
    if (!segment) return [];
    const groups = segment.split(":");
    const result = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      result.push(Number.parseInt(group, 16));
    }
    return result;
  };
  const left = parseSide(doubleColonParts[0] || "");
  const right = doubleColonParts.length === 2 ? parseSide(doubleColonParts[1] || "") : [];
  if (!left || !right) return null;
  if (doubleColonParts.length === 1) return left.length === 8 ? left : null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

export function isReservedOrPrivateIpv6Address(value = "") {
  const h = parseIpv6Hextets(value);
  if (!h) return false;
  const prefixZeros6 =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  // Unspecified ::/128 or loopback ::1/128
  if (prefixZeros6 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return true;
  // Deprecated IPv4-compatible ::/96 or IPv4-mapped ::ffff:0:0/96
  if (
    h[0] === 0 &&
    h[1] === 0 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    (h[5] === 0 || h[5] === 0xffff)
  ) {
    const mappedIpv4 = `${(h[6] >> 8) & 0xff}.${h[6] & 0xff}.${(h[7] >> 8) & 0xff}.${h[7] & 0xff}`;
    return isReservedOrPrivateIpv4Address(mappedIpv4);
  }
  // Discard prefix 100::/64
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  // Documentation 2001:db8::/32
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  // Benchmarking 2001:2::/48
  if (h[0] === 0x2001 && h[1] === 0x0002 && h[2] === 0) return true;
  // Unique local fc00::/7
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10 & deprecated site-local fec0::/10
  if ((h[0] & 0xffc0) === 0xfe80 || (h[0] & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) return true;
  return false;
}

export function isReservedOrPrivateIpAddress(value = "") {
  const type = detectIpType(value);
  if (type === "IPv4") return isReservedOrPrivateIpv4Address(value);
  if (type === "IPv6") return isReservedOrPrivateIpv6Address(value);
  return false;
}

export function isValidIpv6Address(value = "") {
  const text = String(value || "").trim();
  if (!text || !text.includes(":") || /\s/.test(text)) return false;
  try {
    new URL(`http://[${text}]/`);
    return true;
  } catch {
    return false;
  }
}

export function normalizeIpType(value = "") {
  return String(value || "")
    .trim()
    .toUpperCase() === "IPV6"
    ? "IPv6"
    : "IPv4";
}

export function detectIpType(value = "") {
  if (isValidIpv6Address(value)) return "IPv6";
  return isValidIpv4Address(value) ? "IPv4" : "";
}

export function extractIpListFromText(value = "", options = {}) {
  const text = String(value || "");
  const seen = new Set();
  const items = [];
  const limitValue = Number(options?.limit);
  const limit =
    Number.isFinite(limitValue) && limitValue > 0
      ? Math.max(1, Math.floor(limitValue))
      : Number.POSITIVE_INFINITY;
  const pushIp = (ip) => {
    const normalizedIp = String(ip || "").trim();
    if (!normalizedIp) return false;
    const type = detectIpType(normalizedIp);
    if (!type || isReservedOrPrivateIpAddress(normalizedIp)) return false;
    const key = normalizedIp.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    items.push({
      ip: normalizedIp,
      ipType: type,
    });
    return items.length >= limit;
  };
  IP_TEXT_CANDIDATE_REGEX.lastIndex = 0;
  let match = null;
  while ((match = IP_TEXT_CANDIDATE_REGEX.exec(text)) !== null) if (pushIp(match[0])) break;
  return items;
}

export function extractIpListFromDnsAnswers(payload = null) {
  const answers = Array.isArray(payload?.Answer) ? payload.Answer : [];
  const seen = new Set();
  const items = [];
  for (const answer of answers) {
    const ip = String(answer?.data || "").trim();
    const ipType = detectIpType(ip);
    if (!ipType || isReservedOrPrivateIpAddress(ip)) continue;
    const key = ip.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({
      ip,
      ipType,
    });
  }
  return items;
}

function decodeHtmlCandidateEntities(value = "") {
  return String(value || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

function extractIpAddressValuesFromText(text = "") {
  const candidates = new Map();
  const source = String(text || "");
  const bracketIpv6Matches = source.match(/\[[0-9a-f:]{2,}\]/gi) || [];
  for (const bracketValue of bracketIpv6Matches) {
    const normalized = String(bracketValue || "")
      .replace(/^\[|\]$/g, "")
      .trim();
    if (!detectIpType(normalized)) continue;
    candidates.set(normalized.toLowerCase(), normalized);
  }
  const matches = source.match(IP_TEXT_CANDIDATE_REGEX) || [];
  for (const rawMatch of matches) {
    const normalized = String(rawMatch || "").trim();
    if (!detectIpType(normalized)) continue;
    candidates.set(normalized.toLowerCase(), normalized);
  }
  return [...candidates.values()];
}

function normalizeDnsIpPoolCarrierFilterType(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "联通") return "联通";
  if (normalized === "电信") return "电信";
  if (normalized === "移动") return "移动";
  if (normalized === "多线") return "多线";
  if (normalized === "ipv6") return "ipv6";
  return "";
}

function matchesDnsIpPoolCarrierFilter(lineLabel = "", requestedType = "") {
  const filterType = normalizeDnsIpPoolCarrierFilterType(requestedType);
  if (!filterType) return true;
  return (
    String(lineLabel || "")
      .trim()
      .toLowerCase() === filterType.toLowerCase()
  );
}

export function extractStructuredDnsIpCandidatesFromCarrierHtml(text = "", requestedType = "") {
  const deduped = new Map();
  const addStructuredCandidate = (ipValue, lineLabel = "") => {
    const ip = String(ipValue || "").trim();
    const ipType = detectIpType(ip);
    if (!ipType || isReservedOrPrivateIpAddress(ip)) return;
    const key = ip.toLowerCase();
    const normalizedLineLabel = normalizeDnsIpPoolLineLabel(lineLabel);
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, {
        ip,
        ipType,
        lineLabel: normalizedLineLabel,
      });
      return;
    }
    if (!existing.lineLabel && normalizedLineLabel)
      deduped.set(key, {
        ...existing,
        lineLabel: normalizedLineLabel,
      });
  };
  const source = String(text || "");
  const rows = source.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) || [];
  for (const row of rows) {
    const cells = row.match(/<t[dh]\b[^>]*>[\s\S]*?<\/t[dh]>/gi) || [];
    if (cells.length < 3) continue;
    const lineLabel = decodeHtmlCandidateEntities(String(cells[1] || "").replace(/<[^>]+>/g, " "))
      .replace(/\s+/g, " ")
      .trim();
    if (!matchesDnsIpPoolCarrierFilter(lineLabel, requestedType)) continue;
    const ip =
      extractIpAddressValuesFromText(
        decodeHtmlCandidateEntities(String(cells[2] || "").replace(/<[^>]+>/g, " ")),
      )[0] || "";
    if (!ip) continue;
    addStructuredCandidate(ip, lineLabel);
  }
  if (!deduped.size) {
    const visibleText = decodeHtmlCandidateEntities(source.replace(/<[^>]+>/g, "\n"));
    const regex =
      /(?:^|\n)\s*(?:\d+\s+)?(电信|联通|移动|多线|ipv6)\s+((?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|(?:[a-f0-9]{1,4}:){2,}[a-f0-9:]{1,39})/gi;
    let match = null;
    while ((match = regex.exec(visibleText)) !== null) {
      if (!matchesDnsIpPoolCarrierFilter(match[1], requestedType)) continue;
      addStructuredCandidate(match[2], match[1]);
    }
  }
  return [...deduped.values()];
}

export function normalizeCfColoMeta(code = "") {
  const normalizedCode = String(code || "")
    .trim()
    .toUpperCase();
  if (!normalizedCode)
    return {
      coloCode: "",
      cityName: "",
      countryCode: "UNKNOWN",
      countryName: "未知",
    };
  const meta = CF_COLO_META[normalizedCode];
  if (!meta)
    return {
      coloCode: normalizedCode,
      cityName: normalizedCode,
      countryCode: "UNKNOWN",
      countryName: "未知",
    };
  return {
    coloCode: normalizedCode,
    cityName: meta.cityName,
    countryCode: meta.countryCode,
    countryName: meta.countryName,
  };
}

export function resolveCountryNameFromCode(code = "") {
  const normalizedCode = String(code || "")
    .trim()
    .toUpperCase();
  if (!normalizedCode || normalizedCode === "UNKNOWN") return "未知";
  if (COUNTRY_NAME_FALLBACKS[normalizedCode]) return COUNTRY_NAME_FALLBACKS[normalizedCode];
  try {
    if (countryDisplayNamesZhCn === null)
      countryDisplayNamesZhCn =
        typeof Intl?.DisplayNames === "function"
          ? new Intl.DisplayNames(["zh-CN"], { type: "region" })
          : false;
    if (countryDisplayNamesZhCn) {
      const localizedName = String(countryDisplayNamesZhCn.of(normalizedCode) || "").trim();
      if (localizedName) return localizedName;
    }
  } catch {}
  return normalizedCode;
}

export function extractColoCodeFromCfRay(value = "") {
  const text = String(value || "").trim();
  if (!text) return "";
  const matched = text.match(/-([A-Za-z]{3,4})$/);
  return matched ? matched[1].trim().toUpperCase() : "";
}

function createDnsIpPoolSourceId(seed = "") {
  return `dns-ip-source-${hashStableText(seed || `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)}`;
}

export function normalizeDnsIpSourceType(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "domain"
    ? "domain"
    : "url";
}

const DNS_IP_POOL_BUILTIN_SOURCE_DEFS = Object.freeze([
  Object.freeze({
    id: "all",
    label: "麒麟优选",
    sourceType: "url",
    url: "https://api.uouin.com/cloudflare.html",
  }),
  Object.freeze({
    id: "preferred",
    label: "CF-SPEED-DNS优选",
    sourceType: "url",
    url: "https://raw.githubusercontent.com/ZhiXuanWang/cf-speed-dns/refs/heads/main/ipTop10.html",
  }),
]);

const DNS_IP_POOL_PRESET_SOURCE_DEFS = Object.freeze([
  Object.freeze({
    id: "wetest_ipv4",
    label: "Wetest IPv4 API",
    sourceType: "url",
    url: "https://www.wetest.vip/api/cf2dns/get_cloudflare_ip?key=o1zrmHAF&type=v4",
  }),
  Object.freeze({
    id: "wetest_ipv6",
    label: "Wetest IPv6 API",
    sourceType: "url",
    url: "https://www.wetest.vip/api/cf2dns/get_cloudflare_ip?key=o1zrmHAF&type=v6",
  }),
  Object.freeze({
    id: "vps789_ip_api",
    label: "VPS789 优选IP API",
    sourceType: "url",
    url: "https://hhhhh.eu.org/vps789.txt",
  }),
  Object.freeze({
    id: "164746_source",
    label: "164746源",
    sourceType: "url",
    url: "https://ip.164746.xyz/",
  }),
  Object.freeze({
    id: "haogege_source",
    label: "haogege源",
    sourceType: "url",
    url: "https://hhhhh.eu.org/haogege.txt",
  }),
  Object.freeze({
    id: "bestcf_source",
    label: "bestcf源",
    sourceType: "url",
    url: "https://raw.githubusercontent.com/hubbylei/bestcf/main/bestcf.txt",
  }),
]);

const DNS_PREFERRED_DOMAIN_LINKS = Object.freeze([
  Object.freeze({
    label: "CM优选域名集合",
    url: "https://cf.090227.xyz/",
  }),
  Object.freeze({
    label: "NB优选",
    url: "https://www.byoip.top/",
  }),
  Object.freeze({
    label: "VPS789 域名优选",
    url: "https://vps789.com/cfip/?remarks=domain",
  }),
]);

const DNS_PREFERRED_IP_LINKS = Object.freeze([
  Object.freeze({
    label: "VPS789 优选IP",
    url: "https://vps789.com/cfip/",
  }),
  Object.freeze({
    label: "Wetest IPv4 优选",
    url: "https://www.wetest.vip/page/cloudflare/address_v4.html",
  }),
]);

function normalizeDnsIpPoolSourceKind(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "builtin") return "builtin";
  if (normalized === "preset") return "preset";
  return "custom";
}

export function normalizeDnsIpPoolBuiltInSourceId(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "preferred") return "preferred";
  return normalized === "all" ? "all" : "";
}

function normalizeDnsIpPoolPresetId(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_:-]+/g, "_");
}

function findDnsIpPoolBuiltInSourceDef(value = "") {
  const normalizedId = normalizeDnsIpPoolBuiltInSourceId(value);
  return DNS_IP_POOL_BUILTIN_SOURCE_DEFS.find((item) => item.id === normalizedId) || null;
}

function findDnsIpPoolPresetSourceDef(value = "") {
  const normalizedId = normalizeDnsIpPoolPresetId(value);
  if (!normalizedId) return null;
  return DNS_IP_POOL_PRESET_SOURCE_DEFS.find((item) => item.id === normalizedId) || null;
}

export function buildDnsIpPoolSourceResponseMeta() {
  return {
    builtInSourceOptions: DNS_IP_POOL_BUILTIN_SOURCE_DEFS.map((item) => ({
      id: item.id,
      label: item.label,
      sourceType: item.sourceType,
      value: "domain" in item ? item.domain : item.url,
    })),
    presetList: DNS_IP_POOL_PRESET_SOURCE_DEFS.map((item) => ({
      id: item.id,
      label: item.label,
      sourceType: item.sourceType,
      value: "domain" in item ? item.domain : item.url,
    })),
    preferredDomainLinks: DNS_PREFERRED_DOMAIN_LINKS.map((item) => ({ ...item })),
    preferredIpLinks: DNS_PREFERRED_IP_LINKS.map((item) => ({ ...item })),
  };
}

export function normalizeDnsIpPoolLineLabel(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized.includes("联通")) return "联通";
  if (normalized.includes("电信")) return "电信";
  if (normalized.includes("移动")) return "移动";
  if (normalized.includes("多线")) return "多线";
  if (normalized.includes("ipv6")) return "ipv6";
  return "";
}

function resolveDnsIpPoolSourceResolvedTarget(source = {}) {
  const sourceKind = normalizeDnsIpPoolSourceKind(source?.sourceKind || source?.source_kind || "");
  const builtinDef =
    sourceKind === "builtin"
      ? findDnsIpPoolBuiltInSourceDef(
          source?.builtinId ||
            source?.builtin_id ||
            source?.presetId ||
            source?.preset_id ||
            source?.name,
        )
      : null;
  const presetDef =
    sourceKind === "preset"
      ? findDnsIpPoolPresetSourceDef(
          source?.presetId ||
            source?.preset_id ||
            source?.builtinId ||
            source?.builtin_id ||
            source?.name,
        )
      : null;
  const resolved = builtinDef || presetDef || null;
  const sourceType = normalizeDnsIpSourceType(
    resolved?.sourceType || source?.sourceType || source?.source_type || "",
  );
  const resolvedUrl = resolved && "url" in resolved ? resolved.url : "";
  const resolvedDomain = resolved && "domain" in resolved ? resolved.domain : "";
  const url = String(resolvedUrl || source?.url || "").trim();
  const domain = normalizeHostnameText(resolvedDomain || source?.domain || "");
  const name = String(source?.name || resolved?.label || "").trim();
  return {
    sourceKind,
    builtinId: builtinDef?.id || "",
    presetId: presetDef?.id || "",
    name,
    sourceType,
    url,
    domain,
    resolvedLabel: String(resolved?.label || "").trim(),
  };
}

function getDnsIpPoolSourceTargetValue(source = {}) {
  const resolved = resolveDnsIpPoolSourceResolvedTarget(source);
  return resolved.sourceType === "domain" ? resolved.domain : resolved.url;
}

export function hasDnsIpPoolSourceTarget(source = {}) {
  return !!getDnsIpPoolSourceTargetValue(source);
}

export function normalizeDnsIpPoolItemRecord(item = {}, options = {}) {
  const rawIp = String(item?.ip || item?.content || "").trim();
  const ipType = detectIpType(rawIp);
  if (!rawIp || !ipType) return null;
  if (options.rejectPrivate === true && isReservedOrPrivateIpAddress(rawIp)) return null;
  const nowIso = String(options.updatedAt || new Date().toISOString());
  const sourceKind =
    String(item?.sourceKind || item?.source_kind || options.sourceKind || "manual")
      .trim()
      .toLowerCase() || "manual";
  const sourceLabel = String(
    item?.sourceLabel || item?.source_label || options.sourceLabel || "",
  ).trim();
  const lineLabel = normalizeDnsIpPoolLineLabel(
    item?.lineLabel || item?.line_label || options.lineLabel || "",
  );
  const remark = String(item?.remark || "").trim();
  return {
    id: String(item?.id || `dns-ip-${hashStableText(rawIp.toLowerCase())}`),
    ip: rawIp,
    ipType,
    sourceKind,
    sourceLabel,
    lineLabel,
    remark,
    createdAt: String(item?.createdAt || item?.created_at || options.createdAt || nowIso),
    updatedAt: nowIso,
  };
}

export function normalizeDnsIpPoolSourceRecord(source = {}, index = 0) {
  const nowIso = new Date().toISOString();
  const resolvedTarget = resolveDnsIpPoolSourceResolvedTarget(source);
  const { sourceKind, sourceType, url, domain, resolvedLabel } = resolvedTarget;
  const builtinId = String(
    resolvedTarget.builtinId || source?.builtinId || source?.builtin_id || "",
  ).trim();
  const presetId = String(
    resolvedTarget.presetId || source?.presetId || source?.preset_id || "",
  ).trim();
  const targetValue = sourceType === "domain" ? domain : url;
  const name = String(source?.name || resolvedLabel || "").trim();
  const rawEnabled = source?.enabled;
  const enabled =
    rawEnabled === undefined || rawEnabled === null
      ? true
      : !(rawEnabled === false || rawEnabled === 0 || String(rawEnabled).trim() === "0");
  return {
    id: String(
      source?.id ||
        createDnsIpPoolSourceId(
          `${sourceKind}|${builtinId}|${presetId}|${sourceType}|${targetValue}|${index}`,
        ),
    ),
    name: name || resolvedLabel || `抓取源 ${Number(index) + 1}`,
    url,
    domain,
    sourceType,
    sourceKind,
    presetId,
    builtinId,
    enabled,
    sortOrder: Math.max(
      0,
      Number.parseInt(String(source?.sortOrder ?? source?.sort_order ?? index), 10) || 0,
    ),
    ipLimit: normalizeDnsIpSourceIpLimit(source?.ipLimit ?? source?.ip_limit),
    lastFetchAt: String(source?.lastFetchAt || source?.last_fetch_at || ""),
    lastFetchStatus: String(source?.lastFetchStatus || source?.last_fetch_status || ""),
    lastFetchCount: Math.max(0, Number(source?.lastFetchCount ?? source?.last_fetch_count) || 0),
    createdAt: String(source?.createdAt || source?.created_at || nowIso),
    updatedAt: String(source?.updatedAt || source?.updated_at || nowIso),
  };
}

export function dedupeNormalizedDnsIpPoolItems(items = []) {
  const deduped = [];
  const seenIndex = new Map();
  for (const rawItem of Array.isArray(items) ? items : []) {
    const normalized = normalizeDnsIpPoolItemRecord(rawItem);
    if (!normalized) continue;
    const key = normalized.ip.toLowerCase();
    const existingIndex = seenIndex.get(key);
    if (existingIndex === undefined) {
      seenIndex.set(key, deduped.length);
      deduped.push(normalized);
      continue;
    }
    const existing = deduped[existingIndex];
    if (!existing.lineLabel && normalized.lineLabel)
      deduped[existingIndex] = {
        ...existing,
        lineLabel: normalized.lineLabel,
      };
  }
  return deduped;
}

function createDnsIpRefreshDisplayItem(item = {}) {
  const normalized = normalizeDnsIpPoolItemRecord(item);
  if (!normalized) return null;
  return {
    ...normalized,
    probeStatus: "pending",
    latencyMs: null,
    cfRay: "",
    coloCode: "",
    cityName: "",
    countryCode: "UNKNOWN",
    countryName: "未知",
    probedAt: "",
  };
}

export function buildDnsIpRefreshDisplayItems(items = []) {
  return dedupeNormalizedDnsIpPoolItems(items)
    .map((item) => createDnsIpRefreshDisplayItem(item))
    .filter(Boolean);
}

function normalizeDnsIpSourceFetchStatus(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "success") return "success";
  if (normalized === "failed") return "failed";
  return "empty";
}

export function normalizeDnsIpSourceFetchResultForCache(result = {}, source = {}) {
  const normalizedSource = normalizeDnsIpPoolSourceRecord(source);
  const items = dedupeNormalizedDnsIpPoolItems(result?.items || []).slice(
    0,
    normalizeDnsIpSourceIpLimit(normalizedSource.ipLimit),
  );
  const status = normalizeDnsIpSourceFetchStatus(
    result?.status || (items.length ? "success" : "empty"),
  );
  return {
    id: String(result?.id || normalizedSource.id || ""),
    name: String(result?.name || normalizedSource.name || ""),
    sourceType: normalizeDnsIpSourceType(result?.sourceType || normalizedSource.sourceType || ""),
    status,
    count: Math.max(0, Number(result?.count) || items.length),
    items,
    error: status === "failed" ? String(result?.error || "") : "",
    lastFetchAt: String(result?.lastFetchAt || new Date().toISOString()),
  };
}

export function buildDnsIpRefreshSourceResults(sourceResults = []) {
  return (Array.isArray(sourceResults) ? sourceResults : []).map((result) => {
    const normalized = normalizeDnsIpSourceFetchResultForCache(result, result);
    const displayItems = buildDnsIpRefreshDisplayItems(normalized.items);
    return {
      ...normalized,
      count: Math.max(0, normalized.count || displayItems.length),
      items: displayItems,
    };
  });
}

export function shouldPersistDnsIpPoolFetchAggregateCache(sourceResults = []) {
  const normalizedResults = Array.isArray(sourceResults) ? sourceResults : [];
  if (!normalizedResults.length) return true;
  return normalizedResults.some(
    (result) => normalizeDnsIpSourceFetchStatus(result?.status) !== "failed",
  );
}

export function toIsoFromTimestamp(timestamp) {
  const value = Number(timestamp) || 0;
  if (!Number.isFinite(value) || value <= 0) return "";
  return new Date(value).toISOString();
}

export function buildDnsIpPoolFetchSignature(
  sourceList = [],
  maxBytes = Config.Defaults.DnsIpSourceFetchMaxBytes,
) {
  return hashStableText(
    serializeConfigValue({
      maxBytes: clampIntegerConfig(
        maxBytes,
        Config.Defaults.DnsIpSourceFetchMaxBytes,
        1024,
        8 * 1024 * 1024,
      ),
      enabledSources: (Array.isArray(sourceList) ? sourceList : [])
        .map((source, index) => normalizeDnsIpPoolSourceRecord(source, index))
        .filter((source) => source.enabled === true && hasDnsIpPoolSourceTarget(source))
        .map((source) => ({
          id: source.id,
          name: source.name,
          sourceType: source.sourceType,
          target: getDnsIpPoolSourceTargetValue(source),
          ipLimit: source.ipLimit,
          enabled: true,
        })),
    }),
  );
}

export function normalizeDnsIpPoolDeleteTarget(value = "") {
  return String(value || "")
    .trim()
    .toLowerCase() === "shared_snapshot"
    ? "shared_snapshot"
    : "local_pool";
}

export function normalizeDnsIpPoolDeleteIpEntries(ips = []) {
  const normalizedIps = [];
  const deleteKeySet = new Set();
  for (const rawItem of Array.isArray(ips) ? ips : []) {
    const ip = String(rawItem?.ip || rawItem || "").trim();
    if (!detectIpType(ip)) continue;
    const key = ip.toLowerCase();
    if (deleteKeySet.has(key)) continue;
    deleteKeySet.add(key);
    normalizedIps.push(ip);
  }
  return {
    normalizedIps,
    deleteKeySet,
  };
}

function partitionDnsIpPoolItemsByDeleteSet(items = [], deleteKeySet = new Set()) {
  const keptItems = [];
  const removedItems = [];
  for (const item of dedupeNormalizedDnsIpPoolItems(items)) {
    if (deleteKeySet.has(item.ip.toLowerCase())) {
      removedItems.push(item);
      continue;
    }
    keptItems.push(item);
  }
  return {
    keptItems,
    removedItems,
  };
}

export function removeDnsIpPoolSharedSnapshotItemsFromCacheEntry(cacheEntry = {}, ips = []) {
  const { deleteKeySet } = normalizeDnsIpPoolDeleteIpEntries(ips);
  const initialItems = dedupeNormalizedDnsIpPoolItems(cacheEntry?.items || []);
  const initialSourceResults = Array.isArray(cacheEntry?.sourceResults)
    ? cacheEntry.sourceResults
    : [];
  if (!deleteKeySet.size)
    return {
      deletedCount: 0,
      deletedIps: [],
      items: initialItems,
      sourceResults: initialSourceResults,
    };
  const { keptItems, removedItems } = partitionDnsIpPoolItemsByDeleteSet(
    initialItems,
    deleteKeySet,
  );
  const deletedKeySet = new Set(removedItems.map((item) => item.ip.toLowerCase()));
  const sourceResults = initialSourceResults.map((result) => {
    const { keptItems: keptResultItems } = partitionDnsIpPoolItemsByDeleteSet(
      result?.items || [],
      deletedKeySet,
    );
    const status =
      normalizeDnsIpSourceFetchStatus(result?.status) === "failed"
        ? "failed"
        : keptResultItems.length
          ? "success"
          : "empty";
    return {
      id: String(result?.id || ""),
      name: String(result?.name || ""),
      sourceType: normalizeDnsIpSourceType(result?.sourceType || result?.source_type || ""),
      status,
      count: keptResultItems.length,
      items: keptResultItems,
      error: status === "failed" ? String(result?.error || "") : "",
      lastFetchAt: String(result?.lastFetchAt || new Date().toISOString()),
    };
  });
  return {
    deletedCount: removedItems.length,
    deletedIps: removedItems.map((item) => item.ip),
    items: keptItems,
    sourceResults,
  };
}

export function normalizeDnsIpProbeStatus(value = "") {
  const normalized = String(value || "")
    .trim()
    .toLowerCase();
  if (normalized === "ok") return "ok";
  if (normalized === "pending") return "pending";
  if (normalized === "cf_header_missing") return "cf_header_missing";
  if (normalized === "non_cloudflare") return "non_cloudflare";
  if (normalized === "timeout") return "timeout";
  return "network_error";
}

function summarizeDnsIpWorkspaceItems(items = []) {
  const rows = Array.isArray(items) ? items : [];
  const countrySet = new Set();
  const coloSet = new Set();
  let ipv4Count = 0;
  let ipv6Count = 0;
  for (const item of rows) {
    if (normalizeIpType(item?.ipType || item?.ip_type || item?.type || "") === "IPv6")
      ipv6Count += 1;
    else ipv4Count += 1;
    const countryCode = String(item?.countryCode || item?.country_code || "")
      .trim()
      .toUpperCase();
    const coloCode = String(item?.coloCode || item?.colo_code || "")
      .trim()
      .toUpperCase();
    if (countryCode) countrySet.add(countryCode);
    if (coloCode) coloSet.add(coloCode);
  }
  return {
    ipCount: rows.length,
    ipv4Count,
    ipv6Count,
    countryCount: countrySet.size,
    coloCount: coloSet.size,
  };
}

export function buildDnsIpWorkspaceSummary(currentHostItems = [], sharedPoolItems = []) {
  const currentHostRows = Array.isArray(currentHostItems) ? currentHostItems : [];
  const sharedPoolRows = Array.isArray(sharedPoolItems) ? sharedPoolItems : [];
  return {
    currentHost: summarizeDnsIpWorkspaceItems(currentHostRows),
    sharedPool: summarizeDnsIpWorkspaceItems(sharedPoolRows),
    combined: summarizeDnsIpWorkspaceItems([...currentHostRows, ...sharedPoolRows]),
  };
}
