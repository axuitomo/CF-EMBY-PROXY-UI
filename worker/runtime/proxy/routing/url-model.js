import {
  PLAYBACK_RELAY_QUERY_PARAM,
  PLAYBACK_RELAY_SEGMENT,
  consumeProxyLinkVariantPrefix,
  getProxyLinkVariantSegment,
} from "../../nodes/legacy-model.js";
import {
  isHostPrefixEntryMode,
  normalizeDefaultPlaybackInfoMode,
} from "../../nodes/policy-model.js";
import {
  createTargetRecord,
  isTargetRecord,
  normalizeSearchText,
  normalizeTargetBasePath,
} from "../../nodes/target-model.js";
import { isAbsoluteHttpLikeUrl, isPlaybackInfoMediaProxyPath } from "./path-classification.js";
import { decodeBase64UrlUtf8, encodeBase64UrlUtf8, sanitizeProxyPath } from "./path-model.js";

const PROBE_SHARED_ROOT_SEGMENTS = new Set(["emby", "mediabrowser"]);
const PROBE_ROOT_PREFIX_PATTERN = /^\/(?:emby|mediabrowser)(?=\/)/i;
const PROBE_ROOT_ONLY_PATTERN = /^\/(?:emby|mediabrowser)$/i;
const LEGACY_TARGET_ROOT_SEGMENTS = new Set(["emby", "mediabrowser"]);

const PLAYBACK_RELAY_PATH_TARGET_PREFIX = "~";
function matchCaseInsensitivePathPrefix(path, prefix) {
  if (!prefix) return path;
  const lowerPath = path.toLowerCase();
  const lowerPrefix = prefix.toLowerCase();
  if (lowerPath === lowerPrefix || lowerPath === `${lowerPrefix}/`) return "/";
  if (lowerPath.startsWith(`${lowerPrefix}/`)) return path.slice(prefix.length);
  return null;
}

export function buildUpstreamProxyUrl(targetBase, proxyPath = "/") {
  const baseUrl = isTargetRecord(targetBase)
    ? new URL(targetBase.targetUrl.toString())
    : targetBase instanceof URL
      ? new URL(targetBase.toString())
      : new URL(String(targetBase || ""));
  const basePath = isTargetRecord(targetBase)
    ? targetBase.normalizedBasePath
    : normalizeTargetBasePath(baseUrl.pathname);
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  baseUrl.pathname =
    (safeProxyPath === "/" ? (basePath ? `${basePath}/` : "/") : `${basePath}${safeProxyPath}`) ||
    "/";
  baseUrl.search = "";
  baseUrl.hash = "";
  return baseUrl;
}

function splitProxyPathSegments(path = "/") {
  return sanitizeProxyPath(path).split("/").filter(Boolean);
}

function stripSharedProbeRootSegment(probePath = "/", basePath = "") {
  const baseSegments = splitProxyPathSegments(basePath);
  const probeSegments = splitProxyPathSegments(probePath);
  if (!baseSegments.length || !probeSegments.length) return null;
  const baseTail = String(baseSegments[baseSegments.length - 1] || "").toLowerCase();
  const probeHead = String(probeSegments[0] || "").toLowerCase();
  if (!baseTail || baseTail !== probeHead || !PROBE_SHARED_ROOT_SEGMENTS.has(baseTail)) return null;
  return sanitizeProxyPath(`/${probeSegments.slice(1).join("/")}`);
}

export function buildProbeUpstreamUrl(targetBase, probePath = "/") {
  const targetRecord = isTargetRecord(targetBase) ? targetBase : createTargetRecord(targetBase);
  if (!targetRecord) return null;
  const normalizedProbePath = sanitizeProxyPath(probePath);
  const basePath = targetRecord.normalizedBasePath;
  let relativeProbePath = normalizedProbePath;
  if (basePath) {
    const strippedFullBase = matchCaseInsensitivePathPrefix(normalizedProbePath, basePath);
    if (strippedFullBase !== null) relativeProbePath = sanitizeProxyPath(strippedFullBase);
    else {
      const strippedSharedRoot = stripSharedProbeRootSegment(normalizedProbePath, basePath);
      if (strippedSharedRoot !== null) relativeProbePath = strippedSharedRoot;
    }
  }
  return buildUpstreamProxyUrl(targetRecord, relativeProbePath);
}

function expandProbePathRootVariants(probePath = "/") {
  const normalized = sanitizeProxyPath(probePath);
  if (!normalized || normalized === "/") return [normalized || "/"];
  // 探测路径本身就是一个根前缀（如 "/emby"）时，无前缀变体是站点根 "/"。
  if (PROBE_ROOT_ONLY_PATTERN.test(normalized)) return [normalized, "/"];
  const stripped = normalized.replace(PROBE_ROOT_PREFIX_PATTERN, "");
  if (stripped && stripped !== normalized) return [normalized, stripped];
  return [normalized, `/emby${normalized}`];
}

/**
 * 新版 Jellyfin 移除了 /emby 与 /mediabrowser 路由前缀，同一探测路径需要同时覆盖带前缀与不带前缀两种根。
 * 按最终上游 URL 去重，避免对已经带前缀的节点重复探测同一条路径。
 */
export function buildProbeUrlCandidates(targetRecord, probePaths = []) {
  const seen = new Set();
  const candidates = [];
  for (const probePath of Array.isArray(probePaths) ? probePaths : [probePaths]) {
    for (const variant of expandProbePathRootVariants(probePath)) {
      const probeUrl = buildProbeUpstreamUrl(targetRecord, variant);
      if (!probeUrl) continue;
      const dedupeKey = probeUrl.toString();
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      candidates.push({ probePath: variant, probeUrl });
    }
  }
  return candidates;
}

export function buildFastSegmentUpstreamUrlText(targetRecord, proxyPath = "/", search = "") {
  if (!isTargetRecord(targetRecord)) {
    const legacyUrl = buildUpstreamProxyUrl(targetRecord, proxyPath);
    legacyUrl.search = normalizeSearchText(search);
    return legacyUrl.toString();
  }
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  const safeSearch = normalizeSearchText(search);
  const resolvedPrefix = targetRecord.absoluteBasePrefix || targetRecord.originText;
  return `${(safeProxyPath === "/" ? `${resolvedPrefix}/` : `${resolvedPrefix}${safeProxyPath}`) || `${targetRecord.originText}/`}${safeSearch}`;
}

function stripLegacyTargetRootSuffix(basePath = "") {
  const segments = String(basePath || "")
    .split("/")
    .filter(Boolean);
  if (!segments.length) return null;
  if (!LEGACY_TARGET_ROOT_SEGMENTS.has(segments[segments.length - 1].toLowerCase())) return null;
  const trimmed = segments.slice(0, -1);
  return trimmed.length ? `/${trimmed.join("/")}` : "";
}

function matchTargetBasePath(pathname = "/", basePath = "", options = {}) {
  const safePath = sanitizeProxyPath(pathname || "/");
  const safeBase = normalizeTargetBasePath(String(basePath || ""));
  const direct = matchCaseInsensitivePathPrefix(safePath, safeBase);
  if (direct !== null) return direct;
  // 旧版 /emby、/mediabrowser 根在 Jellyfin 12 被移除；只有重定向映射需要这个兜底，
  // prewarm 与 PlaybackInfo 改写必须严格按配置 base 匹配，避免把 base 外路径映射成代理路径。
  if (options.allowLegacyRootFallback !== true) return null;
  // 节点 target 仍带旧根时，上游返回的无前缀路径也要映射回代理路径，而不是被当成外部地址下发。
  const withoutLegacyRoot = stripLegacyTargetRootSuffix(safeBase);
  if (withoutLegacyRoot === null) return null;
  return matchCaseInsensitivePathPrefix(safePath, withoutLegacyRoot);
}

export function resolveProxyRelativePathFromUpstreamUrl(
  upstreamUrl,
  activeTargetBase,
  options = {},
) {
  try {
    const resolvedUrl =
      upstreamUrl instanceof URL
        ? new URL(upstreamUrl.toString())
        : new URL(String(upstreamUrl || ""));
    const targetBase =
      activeTargetBase instanceof URL
        ? new URL(activeTargetBase.toString())
        : new URL(String(activeTargetBase || ""));
    if (resolvedUrl.origin !== targetBase.origin)
      return {
        resolvedUrl,
        proxyPath: null,
      };
    const basePath = normalizeTargetBasePath(targetBase.pathname);
    const matchedProxyPath = matchTargetBasePath(resolvedUrl.pathname || "/", basePath, options);
    if (matchedProxyPath === null)
      return {
        resolvedUrl,
        proxyPath: null,
      };
    return {
      resolvedUrl,
      proxyPath: sanitizeProxyPath(matchedProxyPath),
    };
  } catch {
    return {
      resolvedUrl: null,
      proxyPath: null,
    };
  }
}

export function translateUpstreamUrlToProxyLocation(
  upstreamUrl,
  activeTargetBase,
  name,
  key,
  options = {},
) {
  try {
    const { resolvedUrl, proxyPath } = resolveProxyRelativePathFromUpstreamUrl(
      upstreamUrl,
      activeTargetBase,
      { allowLegacyRootFallback: true },
    );
    if (!resolvedUrl) return null;
    if (!proxyPath) return resolvedUrl.toString();
    return `${buildProxyPrefix(name, key, options)}${proxyPath === "/" ? "/" : proxyPath}${resolvedUrl.search}${resolvedUrl.hash}`;
  } catch {
    return null;
  }
}

export function remapWorkerSelfLoopRedirectUrl(
  nextUrl,
  activeTargetBase,
  finalUrl = null,
  execution = null,
) {
  if (!(nextUrl instanceof URL) || !(activeTargetBase instanceof URL)) return nextUrl;
  const workerOrigin = String(
    execution?.requestOrigin || execution?.requestUrl?.origin || "",
  ).trim();
  if (!workerOrigin || activeTargetBase.origin === workerOrigin) return nextUrl;
  const responseOrigin = (finalUrl instanceof URL ? finalUrl : activeTargetBase).origin;
  if (responseOrigin !== activeTargetBase.origin) return nextUrl;
  if (nextUrl.origin !== workerOrigin) return nextUrl;
  const proxyPrefix = buildProxyPrefix(execution?.nodeName, execution?.nodeKey, {
    linkVariant: execution?.linkVariant,
    entryMode: execution?.entryMode,
  });
  if (proxyPrefix && proxyPrefix !== "/") {
    const lowerPath = String(nextUrl.pathname || "/").toLowerCase();
    const lowerPrefix = proxyPrefix.toLowerCase();
    if (lowerPath === lowerPrefix || lowerPath.startsWith(`${lowerPrefix}/`)) {
      const remapped = buildUpstreamProxyUrl(
        activeTargetBase,
        nextUrl.pathname.slice(proxyPrefix.length) || "/",
      );
      remapped.search = nextUrl.search;
      remapped.hash = nextUrl.hash;
      return remapped;
    }
  }
  const remapped = new URL(nextUrl.toString());
  remapped.protocol = activeTargetBase.protocol;
  remapped.host = activeTargetBase.host;
  return remapped;
}

function extractPlaybackInfoVisiblePrefix(proxyPath = "") {
  const safePath = sanitizeProxyPath(proxyPath);
  const lowerPath = safePath.toLowerCase();
  let cutIndex = -1;
  for (const marker of ["/items/", "/videos/", "/audio/", "/livetv/", "/api/stream/"]) {
    const index = lowerPath.indexOf(marker);
    if (index > 0 && (cutIndex === -1 || index < cutIndex)) cutIndex = index;
  }
  if (cutIndex <= 0) return "";
  return normalizeTargetBasePath(safePath.slice(0, cutIndex));
}

function stripProxyPathPrefixCaseInsensitive(proxyPath = "", prefix = "") {
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  const safePrefix = normalizeTargetBasePath(prefix);
  if (!safePrefix) return safeProxyPath;
  const stripped = matchCaseInsensitivePathPrefix(safeProxyPath, safePrefix);
  return stripped === null ? safeProxyPath : sanitizeProxyPath(stripped);
}

function stripPlaybackInfoLeadingPrefix(candidatePath = "", prefix = "") {
  const safePrefix = normalizeTargetBasePath(prefix);
  if (!safePrefix) return sanitizeProxyPath(candidatePath);
  let currentPath = sanitizeProxyPath(candidatePath);
  while (true) {
    if (currentPath === safePrefix || currentPath === `${safePrefix}/`) return "/";
    if (!currentPath.startsWith(`${safePrefix}/`)) return currentPath;
    currentPath = sanitizeProxyPath(currentPath.slice(safePrefix.length) || "/");
  }
}

function stripPlaybackInfoKnownBasePaths(
  candidatePath = "",
  activeTargetBase = null,
  proxyPrefix = "",
) {
  let normalizedPath = sanitizeProxyPath(candidatePath);
  normalizedPath = stripPlaybackInfoLeadingPrefix(normalizedPath, proxyPrefix);
  normalizedPath = stripPlaybackInfoLeadingPrefix(
    normalizedPath,
    activeTargetBase instanceof URL ? activeTargetBase.pathname : "/",
  );
  return normalizedPath;
}

export function resolvePlaybackInfoRelativeMediaProxyTarget(
  candidateUrl = "",
  _requestProxyPath = "",
  activeTargetBase = null,
  requestBaseUrl = null,
  proxyPrefix = "",
) {
  const rawCandidate = String(candidateUrl || "").trim();
  if (!rawCandidate) return null;
  let localBaseUrl = null;
  if (requestBaseUrl)
    try {
      localBaseUrl =
        requestBaseUrl instanceof URL
          ? new URL(requestBaseUrl.toString())
          : new URL(String(requestBaseUrl || ""));
    } catch {
      localBaseUrl = null;
    }
  let parsedCandidateUrl;
  try {
    if (isAbsoluteHttpLikeUrl(rawCandidate)) {
      parsedCandidateUrl = new URL(rawCandidate, localBaseUrl || "https://playback-info.local/");
      const protocol = String(parsedCandidateUrl.protocol || "").toLowerCase();
      const localOrigin = String(localBaseUrl?.origin || "")
        .trim()
        .toLowerCase();
      if (
        !["http:", "https:"].includes(protocol) ||
        !localOrigin ||
        parsedCandidateUrl.origin.toLowerCase() !== localOrigin
      )
        return null;
    } else parsedCandidateUrl = new URL(rawCandidate, "https://playback-info.local/");
  } catch {
    return null;
  }
  const normalizedCandidatePath = stripPlaybackInfoKnownBasePaths(
    parsedCandidateUrl.pathname || "/",
    activeTargetBase,
    proxyPrefix,
  );
  const candidateMediaPath = stripProxyPathPrefixCaseInsensitive(
    normalizedCandidatePath,
    extractPlaybackInfoVisiblePrefix(normalizedCandidatePath),
  );
  if (!isPlaybackInfoMediaProxyPath(candidateMediaPath)) return null;
  return {
    proxyPath: sanitizeProxyPath(candidateMediaPath),
    search: parsedCandidateUrl.search || "",
    hash: parsedCandidateUrl.hash || "",
  };
}

export function normalizePlaybackInfoProxyPath(
  proxyPath = "",
  requestProxyPath = "",
  activeTargetBase = null,
) {
  let normalizedProxyPath = sanitizeProxyPath(proxyPath);
  const visiblePrefix = extractPlaybackInfoVisiblePrefix(requestProxyPath);
  if (visiblePrefix) {
    const strippedVisiblePrefixPath = stripPlaybackInfoLeadingPrefix(
      normalizedProxyPath,
      visiblePrefix,
    );
    if (
      strippedVisiblePrefixPath !== normalizedProxyPath &&
      isPlaybackInfoMediaProxyPath(strippedVisiblePrefixPath)
    )
      normalizedProxyPath = strippedVisiblePrefixPath;
  }
  const targetBasePath = normalizeTargetBasePath(
    activeTargetBase instanceof URL ? activeTargetBase.pathname : "/",
  );
  if (!visiblePrefix || !targetBasePath) return normalizedProxyPath;
  const duplicatePrefix = `${visiblePrefix}${targetBasePath}`;
  const lowerProxyPath = normalizedProxyPath.toLowerCase();
  const lowerDuplicatePrefix = duplicatePrefix.toLowerCase();
  if (
    lowerProxyPath !== lowerDuplicatePrefix &&
    !lowerProxyPath.startsWith(`${lowerDuplicatePrefix}/`)
  )
    return normalizedProxyPath;
  const collapsedProxyPath = sanitizeProxyPath(
    `${visiblePrefix}${normalizedProxyPath.slice(duplicatePrefix.length) || "/"}`,
  );
  return isPlaybackInfoMediaProxyPath(collapsedProxyPath)
    ? collapsedProxyPath
    : normalizedProxyPath;
}

export function resolvePlaybackInfoRewriteUrlMode(playbackInfoMode = "") {
  return normalizeDefaultPlaybackInfoMode(playbackInfoMode) === "rewrite" ? "relative" : "";
}

export function sanitizeSyntheticRedirectHeaders(headers) {
  [
    "Age",
    "Accept-Ranges",
    "Content-Digest",
    "Content-Disposition",
    "Content-Encoding",
    "Content-Language",
    "Content-Length",
    "Content-Location",
    "Content-MD5",
    "Content-Range",
    "Content-Type",
    "Digest",
    "ETag",
    "Expires",
    "Last-Modified",
    "Repr-Digest",
    "Set-Cookie",
    "Transfer-Encoding",
  ].forEach((header) => headers.delete(header));
}

export function buildProxyPrefix(name, key, options = {}) {
  const variantSegment = getProxyLinkVariantSegment(options?.linkVariant);
  const variantPath = variantSegment ? "/" + encodeURIComponent(variantSegment) : "";
  if (isHostPrefixEntryMode(options?.entryMode)) return variantPath;
  const encodedName = encodeURIComponent(String(name || ""));
  const encodedSecret = key ? "/" + encodeURIComponent(String(key)) : "";
  return "/" + encodedName + encodedSecret + variantPath;
}

export function buildAbsoluteProxyUrl(requestUrl, name, key, proxyPath = "/", options = {}) {
  const baseUrl =
    requestUrl instanceof URL ? new URL(requestUrl.toString()) : new URL(String(requestUrl || ""));
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  const absoluteProxyUrl = new URL(baseUrl.origin);
  absoluteProxyUrl.pathname = `${buildProxyPrefix(name, key, {
    linkVariant: options.linkVariant,
    entryMode: options.entryMode,
  })}${safeProxyPath === "/" ? "/" : safeProxyPath}`;
  absoluteProxyUrl.search = String(options.search || "");
  absoluteProxyUrl.hash = String(options.hash || "");
  return absoluteProxyUrl;
}

function buildPlaybackRelayTargetPath(targetUrl) {
  const pathname = targetUrl.pathname || "/";
  // HLS/DASH 清单里的相对分片会丢失 __pb_target 查询，把目标 origin 编进路径让分片继承。
  if (!/\.(?:m3u8|mpd)$/i.test(pathname)) return pathname;
  return `/${PLAYBACK_RELAY_PATH_TARGET_PREFIX}${encodeBase64UrlUtf8(targetUrl.origin)}${pathname}`;
}

export function buildPlaybackRelayProxyUrl(requestUrl, name, key, targetUrl, options = {}) {
  const absoluteTargetUrl =
    targetUrl instanceof URL ? new URL(targetUrl.toString()) : new URL(String(targetUrl || ""));
  const relayUrl = new URL(
    requestUrl instanceof URL ? requestUrl.origin : String(requestUrl || ""),
  );
  relayUrl.pathname = `${buildProxyPrefix(name, key, {
    linkVariant: options.linkVariant,
    entryMode: options.entryMode,
  })}/${PLAYBACK_RELAY_SEGMENT}${buildPlaybackRelayTargetPath(absoluteTargetUrl)}`;
  relayUrl.search = absoluteTargetUrl.search || "";
  relayUrl.searchParams.append(
    PLAYBACK_RELAY_QUERY_PARAM,
    encodeBase64UrlUtf8(absoluteTargetUrl.toString()),
  );
  relayUrl.hash = "";
  return relayUrl;
}

export function buildPlaybackRelayPathTargetUri(proxyPrefix = "", resolvedUrl) {
  const normalizedPrefix = proxyPrefix === "/" ? "" : String(proxyPrefix || "");
  return `${normalizedPrefix}/${PLAYBACK_RELAY_SEGMENT}/~${encodeBase64UrlUtf8(resolvedUrl.origin)}${resolvedUrl.pathname}${resolvedUrl.search}${resolvedUrl.hash}`;
}

export function buildM3u8RewriteOptions(options = {}) {
  const targetBases = (Array.isArray(options.targetBases) ? options.targetBases : [])
    .map((value) => {
      if (value instanceof URL) return value;
      const text = String(value || "").trim();
      if (!text) return null;
      try {
        return new URL(text);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
  const requestUrl =
    options.requestUrl instanceof URL
      ? options.requestUrl
      : options.requestUrl
        ? new URL(String(options.requestUrl))
        : null;
  const rawRequestUrl =
    options.rawRequestUrl instanceof URL
      ? options.rawRequestUrl
      : options.rawRequestUrl
        ? new URL(String(options.rawRequestUrl))
        : requestUrl;
  const isPlaybackRelay = options.isPlaybackRelay === true;
  const proxyPrefix = buildProxyPrefix(options.nodeName, options.nodeKey, {
    linkVariant: options.linkVariant,
    entryMode: options.entryMode,
  });
  const normalizedPrefix = proxyPrefix === "/" ? "" : proxyPrefix;
  const relayPathTargetMatch = isPlaybackRelay
    ? /^\/__playback-relay\/~([^/]+)(?:\/|$)/i.exec(String(options.rawProxyPath || ""))
    : null;
  return {
    responseBaseUrl: options.responseBaseUrl || targetBases[0] || null,
    rawRequestUrl,
    proxyPrefix: normalizedPrefix,
    expectedRelayPrefix: relayPathTargetMatch
      ? `${normalizedPrefix}/${PLAYBACK_RELAY_SEGMENT}/~${relayPathTargetMatch[1]}/`
      : "",
    isPlaybackRelay,
    relayExternalAbsoluteUrls: isPlaybackRelay || options.relayExternalAbsoluteUrls === true,
    buildRelayUrl(resolvedUrl) {
      const relayUrl = buildPlaybackRelayProxyUrl(
        requestUrl || rawRequestUrl || "https://playback-relay.local/",
        options.nodeName,
        options.nodeKey,
        resolvedUrl,
        {
          linkVariant: options.linkVariant,
          entryMode: options.entryMode,
        },
      );
      return `${relayUrl.pathname}${relayUrl.search}${relayUrl.hash}`;
    },
    buildRelayPathTargetUri(resolvedUrl) {
      return buildPlaybackRelayPathTargetUri(normalizedPrefix, resolvedUrl);
    },
    resolveProxyPath(resolvedUrl) {
      for (const base of targetBases) {
        const matched = resolveProxyRelativePathFromUpstreamUrl(resolvedUrl, base, {
          allowLegacyRootFallback: true,
        });
        if (matched.resolvedUrl && matched.proxyPath) return matched.proxyPath;
      }
      return null;
    },
  };
}

export function stripPlaybackInfoClientVisibleProxyRoot(
  proxyPath = "",
  name = "",
  key = "",
  options = {},
) {
  let normalizedPath = sanitizeProxyPath(proxyPath);
  const safeName = String(name || "").trim();
  if (!safeName && !isHostPrefixEntryMode(options?.entryMode)) return normalizedPath;
  const candidatePrefixes = [
    ...new Set(
      ["proxy_a", "proxy_b", "main"]
        .map((linkVariant) =>
          buildProxyPrefix(safeName, key, {
            linkVariant,
            entryMode: options.entryMode,
          }),
        )
        .filter((prefix) => prefix && prefix !== "/"),
    ),
  ].sort((left, right) => right.length - left.length);
  if (!candidatePrefixes.length) return normalizedPath;
  let changed = true;
  while (changed) {
    changed = false;
    for (const prefix of candidatePrefixes) {
      const strippedPath = stripProxyPathPrefixCaseInsensitive(normalizedPath, prefix);
      if (strippedPath === normalizedPath) continue;
      normalizedPath = strippedPath;
      changed = true;
      break;
    }
  }
  return normalizedPath;
}

export function resolvePlaybackInfoCompatVisiblePrefix(execution = null) {
  const routeKind = String(execution?.routeContextDiagnostics?.routeKind || "").trim();
  if (routeKind !== "host_prefix_path_compat" && routeKind !== "legacy_host_prefix_path_compat")
    return "";
  return buildProxyPrefix(execution?.nodeName, execution?.nodeKey, {
    linkVariant: execution?.linkVariant,
    entryMode: "kv_route",
  });
}

export function prependPlaybackInfoCompatVisiblePrefix(proxyPath = "", compatPrefix = "") {
  const normalizedPath = sanitizeProxyPath(proxyPath);
  const normalizedPrefix = normalizeTargetBasePath(compatPrefix);
  if (!normalizedPrefix || normalizedPrefix === "/") return normalizedPath;
  const lowerPath = normalizedPath.toLowerCase();
  const lowerPrefix = normalizedPrefix.toLowerCase();
  if (lowerPath === lowerPrefix || lowerPath.startsWith(`${lowerPrefix}/`)) return normalizedPath;
  return `${normalizedPrefix}${normalizedPath === "/" ? "/" : normalizedPath}`;
}

export function resolvePlaybackRelayRequest(proxyPath = "", requestUrl = null) {
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  const relayPrefix = `/${PLAYBACK_RELAY_SEGMENT}`;
  if (!safeProxyPath.startsWith(relayPrefix)) return null;
  const relayPath = safeProxyPath.slice(relayPrefix.length) || "/";
  const targetParam =
    requestUrl instanceof URL
      ? [...requestUrl.searchParams.getAll(PLAYBACK_RELAY_QUERY_PARAM)].pop() || ""
      : "";
  if (targetParam) {
    let targetUrl;
    try {
      targetUrl = new URL(decodeBase64UrlUtf8(targetParam));
    } catch {
      return { error: "invalid_target" };
    }
    if (!["http:", "https:"].includes(String(targetUrl.protocol || "").toLowerCase()))
      return { error: "unsupported_target" };
    return { targetUrl, visibleProxyPath: sanitizeProxyPath(relayPath) };
  }
  // 清单里的相对分片不会继承 __pb_target，改从路径前缀的编码 origin 还原目标。
  const pathTargetMatch = /^\/~([^/]+)(\/.*)?$/.exec(relayPath);
  if (pathTargetMatch) {
    try {
      const targetUrl = new URL(
        (pathTargetMatch[2] || "/").replace(/^\/+/, "/"),
        decodeBase64UrlUtf8(pathTargetMatch[1]),
      );
      if (["http:", "https:"].includes(String(targetUrl.protocol || "").toLowerCase())) {
        if (requestUrl instanceof URL)
          for (const [key, value] of requestUrl.searchParams)
            if (key !== PLAYBACK_RELAY_QUERY_PARAM) targetUrl.searchParams.append(key, value);
        return {
          targetUrl,
          visibleProxyPath: sanitizeProxyPath(pathTargetMatch[2] || "/"),
        };
      }
    } catch {}
  }
  return { error: "missing_target" };
}

export function tryNormalizeEmbeddedSameOriginPlaybackProxyPath(
  proxyPath = "",
  requestUrl = null,
  routePrefix = "",
) {
  const safeProxyPath = sanitizeProxyPath(proxyPath);
  const absoluteIndex = safeProxyPath.search(/https?:\/\//i);
  if (absoluteIndex <= 0) return null;
  let localRequestUrl;
  try {
    localRequestUrl =
      requestUrl instanceof URL
        ? new URL(requestUrl.toString())
        : new URL(String(requestUrl || ""));
  } catch {
    return null;
  }
  let embeddedUrl;
  try {
    embeddedUrl = new URL(safeProxyPath.slice(absoluteIndex));
  } catch {
    return null;
  }
  if (
    String(embeddedUrl.origin || "").toLowerCase() !==
    String(localRequestUrl.origin || "").toLowerCase()
  )
    return null;
  const safeRoutePrefix = normalizeTargetBasePath(routePrefix);
  const embeddedPath = sanitizeProxyPath(embeddedUrl.pathname || "/");
  const strippedEmbeddedPath = safeRoutePrefix
    ? stripProxyPathPrefixCaseInsensitive(embeddedPath, safeRoutePrefix)
    : embeddedPath;
  if (
    safeRoutePrefix &&
    strippedEmbeddedPath === embeddedPath &&
    embeddedPath.toLowerCase() !== safeRoutePrefix.toLowerCase()
  )
    return null;
  const prefixBeforeAbsolute = sanitizeProxyPath(safeProxyPath.slice(0, absoluteIndex) || "/");
  const candidatePaths = [strippedEmbeddedPath];
  if (prefixBeforeAbsolute !== "/") {
    const lowerPrefix = prefixBeforeAbsolute.toLowerCase();
    const lowerCandidate = strippedEmbeddedPath.toLowerCase();
    if (lowerCandidate !== lowerPrefix && !lowerCandidate.startsWith(`${lowerPrefix}/`))
      candidatePaths.unshift(
        sanitizeProxyPath(
          `${prefixBeforeAbsolute}${strippedEmbeddedPath === "/" ? "/" : strippedEmbeddedPath}`,
        ),
      );
  }
  for (const candidatePath of candidatePaths) {
    if (
      !isPlaybackInfoMediaProxyPath(
        sanitizeProxyPath(consumeProxyLinkVariantPrefix(candidatePath).remaining || candidatePath),
      )
    )
      continue;
    return {
      kind: "embedded_absolute",
      originalPath: safeProxyPath,
      normalizedPath: sanitizeProxyPath(candidatePath),
      embeddedUrl: embeddedUrl.toString(),
    };
  }
  return null;
}
