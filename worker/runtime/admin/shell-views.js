import { APP_VERSION } from "../../core/build-info.js";
import { applySecurityHeaders, mergeVaryHeader } from "../../core/http.js";
import { sanitizeProxyPath } from "../proxy/routing/path-model.js";
import {
  buildInitHealth,
  buildInitHealthBannerHtml,
  escapeHtml,
  getAdminLoginPath,
  getAdminPath,
  serializeInlineJson,
} from "./route-model.js";
import { buildAdminHtmlResponseHeaders, buildAdminUiContract } from "./shell-template.js";
import { renderLandingPageHtml } from "./templates/landing-page.js";
import { renderAdminLoginDocumentHtml } from "./templates/login-page.js";

export function buildAdminWarmSubrequest(url) {
  return new Request(url, {
    method: "HEAD",
    headers: { Accept: "*/*" },
    cache: "no-store",
  });
}

export function isAdminWarmResponseSuccessful(response) {
  return response?.ok === true || Number(response?.status) === 304;
}

export function renderLandingPage(env, initHealth = buildInitHealth(env)) {
  const adminPath = getAdminPath(env);
  const initBannerHtml = initHealth.ok
    ? ""
    : `<div class="landing-banner"><div class="landing-banner-title">系统未初始化</div><div class="landing-banner-text">缺少关键环境变量：${initHealth.missing.map((item) => escapeHtml(item)).join("、")}</div></div>`;
  const html = renderLandingPageHtml({
    appVersion: APP_VERSION,
    adminPath,
    initBannerHtml,
  });
  const headers = new Headers({
    "Content-Type": "text/html;charset=UTF-8",
    "Cache-Control": "public, max-age=3600, s-maxage=86400",
  });
  applySecurityHeaders(headers);
  headers.set("X-Frame-Options", "DENY");
  return new Response(html, { headers });
}

export function buildRequestPathRedirectResponse(request, targetPath = "/", status = 302) {
  const redirectUrl = new URL(request.url);
  redirectUrl.pathname = sanitizeProxyPath(targetPath || "/");
  redirectUrl.search = "";
  redirectUrl.hash = "";
  const headers = new Headers({
    Location: redirectUrl.toString(),
    "Cache-Control": "no-store, max-age=0",
  });
  applySecurityHeaders(headers);
  return new Response(null, {
    status,
    headers,
  });
}

export async function renderAdminLoginPage(request, env, initHealth = buildInitHealth(env)) {
  const adminPath = getAdminPath(env);
  const loginPath = getAdminLoginPath(env);
  const initHealthBannerHtml = buildInitHealthBannerHtml(initHealth);
  const runtimeJson = serializeInlineJson({
    adminPath,
    loginPath,
    initHealth,
    contract: buildAdminUiContract(),
  });
  const html = renderAdminLoginDocumentHtml({
    adminPath,
    loginPath,
    initHealth,
    initHealthBannerHtml,
    runtimeJson,
  });
  return new Response(request?.method === "HEAD" ? null : html, {
    headers: buildAdminHtmlResponseHeaders("", "no-store, max-age=0"),
  });
}

export function buildEdgeCorsResponse(dynamicCors, body, status = 200, options = {}) {
  const headers = new Headers(dynamicCors);
  applySecurityHeaders(headers);
  if (options.mergeOriginVary === true && headers.get("Access-Control-Allow-Origin") !== "*")
    mergeVaryHeader(headers, "Origin");
  return new Response(body, {
    status,
    headers,
  });
}
