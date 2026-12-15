export function normalizePortText(value) {
  const trimmed = String(value ?? "").trim();
  if (!trimmed) return "";
  if (!/^\d{1,5}$/.test(trimmed)) return null;
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return String(port);
}

function getDefaultPortForProtocol(protocol) {
  if (protocol === "http:") return "80";
  if (protocol === "https:") return "443";
  return "";
}

function buildUrlAuthSegment(url) {
  const username = String(url?.username || "");
  const password = String(url?.password || "");
  if (!username && !password) return "";
  return `${username}${password ? `:${password}` : ""}@`;
}

function serializeUrlWithPort(url, portValue = "") {
  if (!(url instanceof URL)) return "";
  const protocol = String(url.protocol || "")
    .trim()
    .toLowerCase();
  if (!["http:", "https:"].includes(protocol)) return "";
  const normalizedPort = normalizePortText(portValue);
  if (normalizedPort === null) return "";
  const hostname = String(url.hostname || "").trim();
  if (!hostname) return "";
  const pathname = String(url.pathname || "/") || "/";
  const search = String(url.search || "");
  const hash = String(url.hash || "");
  return `${protocol}//${buildUrlAuthSegment(url)}${hostname}${normalizedPort ? `:${normalizedPort}` : ""}${pathname}${search}${hash}`.replace(
    /\/$/,
    "",
  );
}

export function normalizeTargetUrlWithPort(targetValue, portValue = "", fallbackPort = "") {
  const rawTarget = String(targetValue || "").trim();
  if (!rawTarget) return null;
  try {
    const url = new URL(rawTarget);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    const explicitPort = normalizePortText(url.port);
    const normalizedPort = normalizePortText(portValue);
    const normalizedFallbackPort = normalizePortText(fallbackPort);
    if (explicitPort === null || normalizedPort === null || normalizedFallbackPort === null)
      return null;
    return (
      serializeUrlWithPort(
        url,
        explicitPort ||
          normalizedPort ||
          normalizedFallbackPort ||
          getDefaultPortForProtocol(url.protocol),
      ) || null
    );
  } catch {
    return null;
  }
}

function parseHttpTargetAuthority(targetValue = "") {
  const rawTarget = String(targetValue || "").trim();
  if (!rawTarget) return null;
  try {
    const url = new URL(rawTarget);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    const authorityMatch = rawTarget.match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i);
    if (!authorityMatch) return null;
    let authority = String(authorityMatch[1] || "");
    const authIndex = authority.lastIndexOf("@");
    if (authIndex >= 0) authority = authority.slice(authIndex + 1);
    return authority || null;
  } catch {
    return null;
  }
}

function hasExplicitPortInAuthority(authority) {
  if (!authority) return false;
  if (authority.startsWith("[")) {
    const ipv6EndIndex = authority.indexOf("]");
    if (ipv6EndIndex < 0) return false;
    return /^:\d+$/.test(authority.slice(ipv6EndIndex + 1));
  }
  return /:\d+$/.test(authority);
}

export function targetNeedsDefaultPortCanonicalization(targetValue = "") {
  const authority = parseHttpTargetAuthority(targetValue);
  return authority !== null && !hasExplicitPortInAuthority(authority);
}

export function toGraphQLString(value) {
  return JSON.stringify(String(value ?? ""));
}
