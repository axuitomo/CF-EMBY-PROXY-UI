import { hashStableText } from "../../core/hashing.js";
import { isPlainObject, serializeConfigValue } from "../../core/primitives.js";
import { sanitizeProxyPath } from "../proxy/routing/path-model.js";
import {
  getForbiddenAdminShellAssetViolation,
  isMutableJsdelivrGithubAssetUrl,
} from "./html-asset-policy.js";
import { normalizeGithubReleaseRefValue, normalizeHttpUrl } from "./index-source.js";

/**
 * Define admin HTML asset parsing, rewrite, policy, and remote-shell manifest helpers.
 * @param {Record<string, any>} [_dependencies]
 * @param {Record<string, any>} [shell]
 */
export function defineAdminShellAssets(_dependencies = {}, shell = {}) {
  function buildAdminRemoteBootstrapMarkup(bootstrapJson = "{}") {
    return `${buildAdminRemoteBootstrapScriptMarkup(bootstrapJson)}${ADMIN_REMOTE_BOOTSTRAP_LOADER_HTML}`;
  }
  const ADMIN_REMOTE_BOOTSTRAP_LOADER_HTML =
    '<script id="admin-bootstrap-loader">try{window.__ADMIN_BOOTSTRAP__=JSON.parse(document.getElementById("admin-bootstrap")?.textContent||"{}")}catch(_){window.__ADMIN_BOOTSTRAP__=window.__ADMIN_BOOTSTRAP__||{},window.__ADMIN_UI_BOOT_ERROR__=window.__ADMIN_UI_BOOT_ERROR__||"admin bootstrap parse failed: "+(_?.message||String(_||"unknown_error"))}</script>';
  const ADMIN_REMOTE_TAILWIND_PRELUDE_HTML =
    '<script id="admin-tailwind-prelude">window.tailwind=window.tailwind||{};</script>';
  const ADMIN_HTML_SKIPPED_CONTENT_TAGS = /* @__PURE__ */ new Set([
    "script",
    "style",
    "template",
    "textarea",
    "title",
    "noscript",
  ]);
  function buildAdminRemoteBootstrapScriptMarkup(bootstrapJson = "{}") {
    return `<script id="admin-bootstrap" type="application/json">${String(bootstrapJson || "{}")}</script>`;
  }
  function isAdminHtmlSpace(character = "") {
    return (
      character === " " ||
      character === "\t" ||
      character === "\n" ||
      character === "\f" ||
      character === "\r"
    );
  }
  function findAdminHtmlTagEnd(sourceHtml, startIndex) {
    let quote = "";
    for (let index = startIndex; index < sourceHtml.length; index += 1) {
      const character = sourceHtml[index];
      if (quote) {
        if (character === quote) quote = "";
      } else if (character === '"' || character === "'") quote = character;
      else if (character === ">") return index;
    }
    return -1;
  }
  function parseAdminHtmlOpeningTag(sourceHtml, tagStart) {
    let cursor = tagStart + 1;
    if (!/[A-Za-z]/.test(sourceHtml[cursor] || "")) return null;
    const tagEnd = findAdminHtmlTagEnd(sourceHtml, cursor);
    if (tagEnd < 0) return null;
    const tagNameStart = cursor;
    while (cursor < tagEnd && !isAdminHtmlSpace(sourceHtml[cursor]) && sourceHtml[cursor] !== "/")
      cursor += 1;
    const tagName = sourceHtml.slice(tagNameStart, cursor).toLowerCase();
    const attributes = /* @__PURE__ */ new Map();
    while (cursor < tagEnd) {
      while (cursor < tagEnd && isAdminHtmlSpace(sourceHtml[cursor])) cursor += 1;
      if (cursor >= tagEnd) break;
      if (sourceHtml[cursor] === "/") {
        cursor += 1;
        continue;
      }
      const attributeNameStart = cursor;
      while (
        cursor < tagEnd &&
        !isAdminHtmlSpace(sourceHtml[cursor]) &&
        sourceHtml[cursor] !== "=" &&
        sourceHtml[cursor] !== "/"
      )
        cursor += 1;
      if (cursor === attributeNameStart) {
        cursor += 1;
        continue;
      }
      const attributeName = sourceHtml.slice(attributeNameStart, cursor).toLowerCase();
      while (cursor < tagEnd && isAdminHtmlSpace(sourceHtml[cursor])) cursor += 1;
      let attributeValue = "";
      let quoted = false;
      let valueStart = -1;
      let valueEnd = -1;
      if (sourceHtml[cursor] === "=") {
        cursor += 1;
        while (cursor < tagEnd && isAdminHtmlSpace(sourceHtml[cursor])) cursor += 1;
        const quote = sourceHtml[cursor];
        if (quote === '"' || quote === "'") {
          quoted = true;
          cursor += 1;
          valueStart = cursor;
          while (cursor < tagEnd && sourceHtml[cursor] !== quote) cursor += 1;
          valueEnd = cursor;
          attributeValue = sourceHtml.slice(valueStart, valueEnd);
          if (cursor < tagEnd) cursor += 1;
        } else {
          valueStart = cursor;
          while (cursor < tagEnd && !isAdminHtmlSpace(sourceHtml[cursor])) cursor += 1;
          valueEnd = cursor;
          attributeValue = sourceHtml.slice(valueStart, valueEnd);
        }
      }
      if (!attributes.has(attributeName))
        attributes.set(attributeName, {
          value: attributeValue,
          quoted,
          valueStart,
          valueEnd,
        });
    }
    return {
      tagName,
      attributes,
      start: tagStart,
      tagEnd,
    };
  }
  // 大小写不敏感地找闭合标签，且不为整份文档复制 toLowerCase()（700KB 级 index.html 每次遍历都要复制一次）。
  const adminHtmlClosingTagPatterns = new Map();
  function getAdminHtmlClosingTagPattern(tagName) {
    let pattern = adminHtmlClosingTagPatterns.get(tagName);
    if (!pattern) {
      pattern = new RegExp(`</${escapeRegexForRoute(tagName)}(?=[ \\t\\n\\f\\r/>]|$)`, "gi");
      adminHtmlClosingTagPatterns.set(tagName, pattern);
    }
    pattern.lastIndex = 0;
    return pattern;
  }
  function findAdminHtmlClosingTag(sourceHtml, tagName, contentStart) {
    const pattern = getAdminHtmlClosingTagPattern(tagName);
    pattern.lastIndex = contentStart;
    const match = pattern.exec(sourceHtml);
    if (!match) return null;
    const tagEnd = findAdminHtmlTagEnd(sourceHtml, match.index + match[0].length);
    if (tagEnd < 0) return null;
    return {
      start: match.index,
      tagEnd,
    };
  }
  function* iterateAdminHtmlOpeningTags(html = "") {
    const sourceHtml = String(html || "");
    let cursor = 0;
    while (cursor < sourceHtml.length) {
      const tagStart = sourceHtml.indexOf("<", cursor);
      if (tagStart < 0) return;
      if (sourceHtml.startsWith("<!--", tagStart)) {
        const commentEnd = sourceHtml.indexOf("-->", tagStart + 4);
        cursor = commentEnd < 0 ? sourceHtml.length : commentEnd + 3;
        continue;
      }
      const nextCharacter = sourceHtml[tagStart + 1] || "";
      if (nextCharacter === "!" || nextCharacter === "?" || nextCharacter === "/") {
        const tagEnd = findAdminHtmlTagEnd(sourceHtml, tagStart + 2);
        if (tagEnd < 0) return;
        cursor = tagEnd + 1;
        continue;
      }
      const openingTag = parseAdminHtmlOpeningTag(sourceHtml, tagStart);
      if (!openingTag) {
        if (/[A-Za-z]/.test(nextCharacter)) return;
        cursor = tagStart + 1;
        continue;
      }
      const contentStart = openingTag.tagEnd + 1;
      const closingTag = ADMIN_HTML_SKIPPED_CONTENT_TAGS.has(openingTag.tagName)
        ? findAdminHtmlClosingTag(sourceHtml, openingTag.tagName, contentStart)
        : null;
      const contentEnd = closingTag ? closingTag.start : contentStart;
      cursor = closingTag ? closingTag.tagEnd + 1 : contentStart;
      yield {
        ...openingTag,
        contentStart,
        contentEnd:
          closingTag || !ADMIN_HTML_SKIPPED_CONTENT_TAGS.has(openingTag.tagName)
            ? contentEnd
            : sourceHtml.length,
        contentTagEnd: closingTag ? closingTag.tagEnd : -1,
        contentClosed:
          Boolean(closingTag) || !ADMIN_HTML_SKIPPED_CONTENT_TAGS.has(openingTag.tagName),
      };
      if (ADMIN_HTML_SKIPPED_CONTENT_TAGS.has(openingTag.tagName) && !closingTag) return;
    }
  }
  function injectMarkupIntoHtmlDocument(html = "", markup = "") {
    const sourceHtml = String(html || "");
    const injectedMarkup = String(markup || "");
    if (!sourceHtml || !injectedMarkup) return sourceHtml;
    let bodyInsertIndex = -1;
    for (const openingTag of iterateAdminHtmlOpeningTags(sourceHtml)) {
      if (openingTag.tagName === "head") {
        const insertIndex = openingTag.tagEnd + 1;
        return `${sourceHtml.slice(0, insertIndex)}${injectedMarkup}${sourceHtml.slice(insertIndex)}`;
      }
      if (openingTag.tagName === "body" && bodyInsertIndex < 0)
        bodyInsertIndex = openingTag.tagEnd + 1;
    }
    if (bodyInsertIndex >= 0)
      return `${sourceHtml.slice(0, bodyInsertIndex)}${injectedMarkup}${sourceHtml.slice(bodyInsertIndex)}`;
    return `${injectedMarkup}${sourceHtml}`;
  }
  function ensureAdminRemoteTailwindConfigGlobal(html = "") {
    const sourceHtml = String(html || "");
    if (!sourceHtml) return sourceHtml;
    let configScriptStart = -1;
    for (const openingTag of iterateAdminHtmlOpeningTags(sourceHtml)) {
      if (openingTag.tagName !== "script" || !openingTag.contentClosed) continue;
      if (openingTag.attributes.get("id")?.value === "admin-tailwind-prelude") return sourceHtml;
      if (configScriptStart >= 0 || openingTag.attributes.has("src")) continue;
      const scriptBody = sourceHtml.slice(openingTag.contentStart, openingTag.contentEnd);
      if (/\btailwind\s*\.\s*config\s*=/i.test(scriptBody)) configScriptStart = openingTag.start;
    }
    if (configScriptStart < 0) return sourceHtml;
    return `${sourceHtml.slice(0, configScriptStart)}${ADMIN_REMOTE_TAILWIND_PRELUDE_HTML}${sourceHtml.slice(configScriptStart)}`;
  }
  function applyAdminRemoteBootstrapMarkup(html = "", bootstrapJson = "{}") {
    const sourceHtml = ensureAdminRemoteTailwindConfigGlobal(String(html || ""));
    if (!sourceHtml) return sourceHtml;
    const bootstrapScriptMarkup = buildAdminRemoteBootstrapScriptMarkup(bootstrapJson);
    let bootstrapScript = null;
    let loaderScript = null;
    for (const openingTag of iterateAdminHtmlOpeningTags(sourceHtml)) {
      if (openingTag.tagName !== "script" || !openingTag.contentClosed) continue;
      const scriptId = String(openingTag.attributes.get("id")?.value || "").trim();
      if (
        scriptId === "admin-bootstrap" &&
        String(openingTag.attributes.get("type")?.value || "")
          .trim()
          .toLowerCase() === "application/json"
      )
        bootstrapScript = openingTag;
      else if (scriptId === "admin-bootstrap-loader") loaderScript = openingTag;
    }
    if (bootstrapScript && bootstrapScript.contentTagEnd >= bootstrapScript.tagEnd) {
      const before = sourceHtml.slice(0, bootstrapScript.start);
      const after = sourceHtml.slice(bootstrapScript.contentTagEnd + 1);
      return `${before}${bootstrapScriptMarkup}${loaderScript ? "" : ADMIN_REMOTE_BOOTSTRAP_LOADER_HTML}${after}`;
    }
    if (loaderScript)
      return `${sourceHtml.slice(0, loaderScript.start)}${bootstrapScriptMarkup}${sourceHtml.slice(loaderScript.start)}`;
    return injectMarkupIntoHtmlDocument(sourceHtml, buildAdminRemoteBootstrapMarkup(bootstrapJson));
  }
  function getAdminRemoteShellAssetReference(openingTag) {
    const tagName = String(openingTag?.tagName || "")
      .trim()
      .toLowerCase();
    let attributeName = "";
    let assetKind = "";
    if (tagName === "script" && openingTag.attributes?.has("src")) {
      attributeName = "src";
      assetKind = "script";
    } else if (tagName === "link" && openingTag.attributes?.has("href")) {
      const relTokens = new Set(
        String(openingTag.attributes.get("rel")?.value || "")
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean),
      );
      const preloadKind = String(openingTag.attributes.get("as")?.value || "")
        .trim()
        .toLowerCase();
      if (relTokens.has("stylesheet")) assetKind = "css";
      else if (relTokens.has("modulepreload")) assetKind = "script";
      else if ((relTokens.has("preload") || relTokens.has("prefetch")) && preloadKind === "style")
        assetKind = "css";
      else if ((relTokens.has("preload") || relTokens.has("prefetch")) && preloadKind === "script")
        assetKind = "script";
      if (assetKind) attributeName = "href";
    }
    if (!attributeName || !assetKind) return null;
    const attribute = openingTag.attributes.get(attributeName);
    const valueStart = Number(attribute?.valueStart);
    const valueEnd = Number(attribute?.valueEnd);
    if (
      !Number.isInteger(valueStart) ||
      !Number.isInteger(valueEnd) ||
      valueStart < 0 ||
      valueEnd < valueStart
    )
      return null;
    return {
      rawValue: String(attribute?.value || ""),
      assetKind,
      valueStart,
      valueEnd,
    };
  }
  function collectAdminRemoteShellAssetReferences(html = "") {
    const references = [];
    for (const openingTag of iterateAdminHtmlOpeningTags(html)) {
      const reference = getAdminRemoteShellAssetReference(openingTag);
      if (reference) references.push(reference);
    }
    return references;
  }
  function hasAdminRemoteShellImportMap(html = "") {
    for (const openingTag of iterateAdminHtmlOpeningTags(html)) {
      if (openingTag.tagName !== "script") continue;
      if (
        String(openingTag.attributes.get("type")?.value || "")
          .trim()
          .toLowerCase() === "importmap"
      )
        return true;
    }
    return false;
  }
  function extractAdminRemoteShellAssetDescriptors(html = "", baseUrl = "") {
    const sourceHtml = String(html || "");
    if (!sourceHtml) return [];
    let resolvedBaseUrl = null;
    try {
      resolvedBaseUrl = new URL(String(baseUrl || "").trim());
    } catch {
      resolvedBaseUrl = null;
    }
    const assetDescriptors = [];
    for (const reference of collectAdminRemoteShellAssetReferences(sourceHtml)) {
      const rawAssetUrl = String(reference.rawValue || "").trim();
      if (!rawAssetUrl || /^data:/i.test(rawAssetUrl) || /^javascript:/i.test(rawAssetUrl))
        continue;
      try {
        const normalizedAssetUrl = resolvedBaseUrl
          ? new URL(rawAssetUrl, resolvedBaseUrl).toString()
          : new URL(rawAssetUrl).toString();
        assetDescriptors.push({
          rawValue: rawAssetUrl,
          normalizedUrl: normalizedAssetUrl,
          assetKind: reference.assetKind,
        });
      } catch {
        continue;
      }
    }
    return assetDescriptors.filter(
      (item, index, list) =>
        list.findIndex((candidate) => candidate.normalizedUrl === item.normalizedUrl) === index,
    );
  }
  function extractAdminRemoteShellAssetUrls(html = "", baseUrl = "") {
    return extractAdminRemoteShellAssetDescriptors(html, baseUrl).map((item) => item.normalizedUrl);
  }
  function escapeRegexForRoute(value = "") {
    return String(value || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  function buildAdminReleaseVendorAssetKey(assetUrl = "", assetKind = "") {
    const normalizedAssetUrl = String(assetUrl || "").trim();
    const normalizedAssetKind =
      String(assetKind || "")
        .trim()
        .toLowerCase() === "css"
        ? "css"
        : "js";
    if (!normalizedAssetUrl) return "";
    return `${hashStableText(normalizedAssetUrl)}.${normalizedAssetKind}`;
  }
  function buildAdminReleaseVendorProxyPath(adminPath = "/admin", releaseTag = "", assetKey = "") {
    const normalizedAdminPath =
      sanitizeProxyPath(adminPath || "/admin").replace(/\/+$/, "") || "/admin";
    const normalizedReleaseTag = normalizeGithubReleaseRefValue(releaseTag);
    const normalizedAssetKey = String(assetKey || "").trim();
    if (!normalizedReleaseTag || !normalizedAssetKey) return "";
    return `${normalizedAdminPath}/${shell.ADMIN_RELEASE_PROXY_PATH_SEGMENT}/${encodeURIComponent(normalizedReleaseTag)}/${shell.ADMIN_RELEASE_VENDOR_PATH_SEGMENT}/${encodeURIComponent(normalizedAssetKey)}`;
  }
  /**
   * @param {string} [html]
   * @param {Record<string, any>} [options]
   */
  function buildAdminReleaseVendorManifest(html = "", options = {}) {
    const entries = extractAdminRemoteShellAssetDescriptors(
      html,
      options.baseUrl || options.sourceUrl || "",
    )
      .map((item) => ({
        assetKey: buildAdminReleaseVendorAssetKey(item.normalizedUrl, item.assetKind),
        assetKind: item.assetKind,
        upstreamUrl: item.normalizedUrl,
      }))
      .filter((item) => item.assetKey && item.upstreamUrl)
      .filter(
        (item, index, list) =>
          list.findIndex((candidate) => candidate.assetKey === item.assetKey) === index,
      );
    return {
      version: 1,
      releaseTag: normalizeGithubReleaseRefValue(options.releaseTag),
      sourceUrl: normalizeHttpUrl(options.sourceUrl || options.baseUrl || ""),
      entries,
    };
  }
  /**
   * @param {string} [html]
   * @param {Record<string, any>} [manifest]
   * @param {Record<string, any>} [options]
   */
  function rewriteAdminRemoteShellAssetUrlsToProxy(html = "", manifest = {}, options = {}) {
    const sourceHtml = String(html || "");
    if (!sourceHtml) return sourceHtml;
    const adminPath = String(options.adminPath || "/admin").trim() || "/admin";
    const releaseTag = normalizeGithubReleaseRefValue(options.releaseTag);
    const entryMap = new Map(
      (Array.isArray(manifest?.entries) ? manifest.entries : []).map((item) => [
        String(item?.upstreamUrl || "").trim(),
        String(item?.assetKey || "").trim(),
      ]),
    );
    if (!releaseTag || entryMap.size === 0) return sourceHtml;
    let resolvedBaseUrl = null;
    try {
      resolvedBaseUrl = new URL(String(options.baseUrl || options.sourceUrl || "").trim());
    } catch {
      resolvedBaseUrl = null;
    }
    const replacements = [];
    for (const reference of collectAdminRemoteShellAssetReferences(sourceHtml)) {
      const rawValue = String(reference.rawValue || "").trim();
      if (!rawValue || /^data:/i.test(rawValue) || /^javascript:/i.test(rawValue)) continue;
      try {
        const normalizedAssetUrl = resolvedBaseUrl
          ? new URL(rawValue, resolvedBaseUrl).toString()
          : new URL(rawValue).toString();
        const assetKey = entryMap.get(normalizedAssetUrl);
        const proxyPath = buildAdminReleaseVendorProxyPath(adminPath, releaseTag, assetKey);
        if (!assetKey || !proxyPath) continue;
        replacements.push({
          start: reference.valueStart,
          end: reference.valueEnd,
          value: proxyPath,
        });
      } catch {
        continue;
      }
    }
    let rewrittenHtml = sourceHtml;
    for (const replacement of replacements.sort((left, right) => right.start - left.start))
      rewrittenHtml = `${rewrittenHtml.slice(0, replacement.start)}${replacement.value}${rewrittenHtml.slice(replacement.end)}`;
    return rewrittenHtml;
  }
  /** @param {Record<string, any>} [record] */
  function normalizeAdminReleaseVendorManifestRecord(record = {}) {
    /** @type {Record<string, any>} */
    const rawRecord = isPlainObject(record) ? record : {};
    return {
      version: Number(rawRecord.version) || 1,
      releaseTag: normalizeGithubReleaseRefValue(rawRecord.releaseTag),
      sourceUrl: normalizeHttpUrl(rawRecord.sourceUrl),
      entries: (Array.isArray(rawRecord.entries) ? rawRecord.entries : [])
        .map((item) => ({
          assetKey: String(item?.assetKey || "").trim(),
          assetKind:
            String(item?.assetKind || "")
              .trim()
              .toLowerCase() === "css"
              ? "css"
              : "script",
          upstreamUrl: normalizeHttpUrl(item?.upstreamUrl),
        }))
        .filter((item) => item.assetKey && item.upstreamUrl),
    };
  }
  function collectAdminInlineDynamicImports(scriptBody = "") {
    const source = String(scriptBody || "");
    const imports = [];
    const isIdentifierPart = (character = "") => /[A-Za-z0-9_$]/.test(character);
    const skipTrivia = (startIndex) => {
      let cursor = startIndex;
      while (cursor < source.length) {
        if (/\s/.test(source[cursor])) {
          cursor += 1;
          continue;
        }
        if (source.startsWith("//", cursor)) {
          const lineEnd = source.indexOf("\n", cursor + 2);
          cursor = lineEnd < 0 ? source.length : lineEnd + 1;
          continue;
        }
        if (source.startsWith("/*", cursor)) {
          const commentEnd = source.indexOf("*/", cursor + 2);
          cursor = commentEnd < 0 ? source.length : commentEnd + 2;
          continue;
        }
        break;
      }
      return cursor;
    };
    // 用 indexOf 跳点：逐字符 startsWith 会让 640KB 内联脚本的扫描退化成纯 JS 字符循环（实测 1.7ms/次）。
    // "import" 无自重叠（没有真前缀等于真后缀），命中后从 cursor + 6 继续不会漏匹配。
    let cursor = source.indexOf("import");
    while (cursor >= 0) {
      if (!isIdentifierPart(source[cursor - 1]) && !isIdentifierPart(source[cursor + 6])) {
        let previous = cursor - 1;
        while (previous >= 0 && /\s/.test(source[previous])) previous -= 1;
        const callStart = skipTrivia(cursor + 6);
        if (source[previous] !== "." && source[callStart] === "(")
          imports.push({
            index: cursor,
            reference: source.slice(cursor, callStart + 1),
          });
      }
      cursor = source.indexOf("import", cursor + 6);
    }
    return imports;
  }
  function hasAdminRemoteShellInlineDynamicImport(html = "") {
    const sourceHtml = String(html || "");
    for (const openingTag of iterateAdminHtmlOpeningTags(sourceHtml)) {
      if (openingTag.tagName !== "script" || !openingTag.contentClosed) continue;
      if (openingTag.attributes.get("src")?.value) continue;
      const scriptType = String(openingTag.attributes.get("type")?.value || "")
        .trim()
        .toLowerCase()
        .split(";")[0];
      if (
        scriptType &&
        ![
          "module",
          "text/javascript",
          "application/javascript",
          "text/ecmascript",
          "application/ecmascript",
        ].includes(scriptType)
      )
        continue;
      if (
        collectAdminInlineDynamicImports(
          sourceHtml.slice(openingTag.contentStart, openingTag.contentEnd),
        ).length > 0
      )
        return true;
    }
    return false;
  }
  function getAdminRemoteShellAssetPolicyViolations(html = "", baseUrl = "") {
    const assetDescriptors = extractAdminRemoteShellAssetDescriptors(html, baseUrl);
    const violations = [];
    if (hasAdminRemoteShellImportMap(html))
      violations.push(
        "远端 index.html 不允许 importmap；所有运行时依赖必须通过显式 script/link 标签交付",
      );
    if (hasAdminRemoteShellInlineDynamicImport(html))
      violations.push(
        "index.html 不允许 inline 动态 import()；所有运行时依赖必须通过显式 script/link 标签交付",
      );
    for (const descriptor of assetDescriptors) {
      const rawAssetUrl = String(descriptor?.rawValue || "").trim();
      const assetUrl = String(descriptor?.normalizedUrl || "").trim();
      const violation = getForbiddenAdminShellAssetViolation(rawAssetUrl, assetUrl);
      if (violation) violations.push(violation);
    }
    return violations;
  }
  function hasAdminRemoteShellAppRoot(html = "") {
    for (const openingTag of iterateAdminHtmlOpeningTags(html)) {
      if (ADMIN_HTML_SKIPPED_CONTENT_TAGS.has(openingTag.tagName)) continue;
      const idAttribute = openingTag.attributes.get("id");
      if (idAttribute?.quoted && idAttribute.value === "app") return true;
    }
    return false;
  }
  function hasAdminRemoteShellRuntimeEnhancements(html = "") {
    let styleFound = false;
    let scriptFound = false;
    for (const openingTag of iterateAdminHtmlOpeningTags(html)) {
      if (!openingTag.attributes.has("data-admin-runtime-enhancements")) continue;
      if (openingTag.tagName === "style") styleFound = true;
      else if (openingTag.tagName === "script") scriptFound = true;
      if (styleFound && scriptFound) return true;
    }
    return false;
  }
  function hasAdminRemoteShellHtmlDocument(html = "") {
    const normalizedHtml = String(html || "").trim();
    if (!normalizedHtml) return false;
    return /<!doctype\s+html\b/i.test(normalizedHtml) || /<html\b/i.test(normalizedHtml);
  }
  function isAcceptedAdminHtmlDocumentContentType(contentType = "", htmlDocumentDetected = false) {
    const normalizedContentType = String(contentType || "")
      .trim()
      .toLowerCase();
    if (!normalizedContentType) return true;
    if (
      normalizedContentType.includes("text/html") ||
      normalizedContentType.includes("application/xhtml+xml")
    )
      return true;
    if (!htmlDocumentDetected) return false;
    return (
      normalizedContentType.startsWith("text/plain") ||
      normalizedContentType.startsWith("application/octet-stream")
    );
  }
  /** @param {Record<string, any>} [options] */
  function buildAdminRemoteShellVariantEtag(options = {}) {
    const bootstrap = isPlainObject(options.bootstrap) ? options.bootstrap : {};
    const initHealth = isPlainObject(options.initHealth)
      ? options.initHealth
      : isPlainObject(bootstrap.initHealth)
        ? bootstrap.initHealth
        : {};
    return `admin-remote-shell-${hashStableText(
      serializeConfigValue({
        templateRevision: "admin-remote-shell",
        sourceHash: hashStableText(String(options.sourceUrl || "").trim()),
        originEtag: shell.normalizeEtagToken(options.originEtag || ""),
        originLastModified: shell.normalizeAdminHttpDateHeader(options.originLastModified || ""),
        htmlHash: hashStableText(String(options.html || "")),
        variantSeed: shell.buildAdminHtmlVariantEtag(bootstrap, initHealth, "remote-admin-shell"),
      }),
    )}`;
  }
  return {
    buildAdminRemoteBootstrapMarkup,
    ADMIN_REMOTE_BOOTSTRAP_LOADER_HTML,
    ADMIN_REMOTE_TAILWIND_PRELUDE_HTML,
    ADMIN_HTML_SKIPPED_CONTENT_TAGS,
    buildAdminRemoteBootstrapScriptMarkup,
    isAdminHtmlSpace,
    findAdminHtmlTagEnd,
    parseAdminHtmlOpeningTag,
    findAdminHtmlClosingTag,
    iterateAdminHtmlOpeningTags,
    injectMarkupIntoHtmlDocument,
    ensureAdminRemoteTailwindConfigGlobal,
    applyAdminRemoteBootstrapMarkup,
    getAdminRemoteShellAssetReference,
    collectAdminRemoteShellAssetReferences,
    hasAdminRemoteShellImportMap,
    extractAdminRemoteShellAssetDescriptors,
    extractAdminRemoteShellAssetUrls,
    escapeRegexForRoute,
    buildAdminReleaseVendorAssetKey,
    buildAdminReleaseVendorProxyPath,
    buildAdminReleaseVendorManifest,
    rewriteAdminRemoteShellAssetUrlsToProxy,
    normalizeAdminReleaseVendorManifestRecord,
    isMutableJsdelivrGithubAssetUrl,
    collectAdminInlineDynamicImports,
    hasAdminRemoteShellInlineDynamicImport,
    getAdminRemoteShellAssetPolicyViolations,
    hasAdminRemoteShellAppRoot,
    hasAdminRemoteShellRuntimeEnhancements,
    hasAdminRemoteShellHtmlDocument,
    isAcceptedAdminHtmlDocumentContentType,
    buildAdminRemoteShellVariantEtag,
  };
}
