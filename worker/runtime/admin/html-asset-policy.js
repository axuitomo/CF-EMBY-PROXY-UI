/**
 * Shared asset policy rules for the Admin Console HTML shell.
 * Consumed by both Worker runtime validation and frontend build/CDN checks.
 */

export function isMutableJsdelivrGithubAssetUrl(assetUrl = "", baseUrl = "") {
  let parsedUrl = null;
  try {
    parsedUrl = baseUrl
      ? new URL(String(assetUrl || "").trim(), baseUrl)
      : new URL(String(assetUrl || "").trim());
  } catch {
    return false;
  }

  const hostname = parsedUrl.hostname.replace(/\.+$/, "");
  if (!/(^|\.)jsdelivr\.net$/i.test(hostname)) return false;

  if (!/^\/gh\/[^/]+\/[^/]+\//i.test(parsedUrl.pathname)) return false;
  const matchedRef = parsedUrl.pathname.match(/^\/gh\/[^/]+\/[^@/]+@([^/]+)\//i);
  if (!matchedRef) return true;

  let ref = "";
  try {
    ref = decodeURIComponent(String(matchedRef[1] || "").trim());
  } catch {
    return true;
  }
  if (!ref) return true;
  if (/^[0-9a-f]{7,40}$/i.test(ref)) return false;
  if (/^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/i.test(ref)) return false;
  return true;
}

export function getForbiddenAdminShellAssetViolation(rawAssetUrl = "", normalizedAssetUrl = "") {
  const raw = String(rawAssetUrl || "").trim();
  if (!/^(?:https?:)?\/\//i.test(raw)) {
    return `远端 index.html 不允许相对或本地 bundle 资源：${raw}`;
  }

  let assetHostname = "";
  let assetPathname = "";
  try {
    const parsedUrl = new URL(String(normalizedAssetUrl || raw).trim(), "https://release.invalid/");
    assetHostname = parsedUrl.hostname.replace(/\.+$/, "").toLowerCase();
    assetPathname = parsedUrl.pathname;
  } catch {
    return `非法资产 URL：${raw}`;
  }

  if (assetHostname === "esm.sh" || assetHostname.endsWith(".esm.sh")) {
    return `esm.sh 资产不再允许：${normalizedAssetUrl || raw}`;
  }
  if (assetHostname === "raw.githubusercontent.com") {
    return `raw.githubusercontent.com 资产不再允许：${normalizedAssetUrl || raw}`;
  }
  if (
    assetHostname === "github.com" &&
    /^\/[^/]+\/[^/]+\/releases\/download\//i.test(assetPathname)
  ) {
    return `浏览器直连 GitHub Release 资产不再允许：${normalizedAssetUrl || raw}`;
  }
  return "";
}

export function isForbiddenRuntimeAsset(assetUrl = "") {
  const normalized = String(assetUrl || "").trim();
  if (!normalized) return true;
  let parsedUrl = null;
  try {
    parsedUrl = new URL(normalized, "https://release.invalid/");
  } catch {
    return true;
  }
  if (getForbiddenAdminShellAssetViolation(normalized, parsedUrl.toString())) return true;
  return isMutableJsdelivrGithubAssetUrl(normalized, "https://release.invalid/");
}
