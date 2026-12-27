import {
  AUDIO_STREAM_ROUTE_REGEX,
  STREAM_MANIFEST_EXTENSION_REGEX,
  STREAM_SEGMENT_EXTENSION_REGEX,
  VIDEO_STREAM_ROUTE_REGEX,
} from "../constants.js";
import { decodePathForClassification } from "./path-model.js";

export function isSmartStrmMediaProxyPath(proxyPath = "") {
  return /(?:^|\/)smartstrm(?:$|[/?])/i.test(String(proxyPath || ""));
}

export function isPlaybackInfoMediaProxyPath(proxyPath = "") {
  return (
    isPlaybackCriticalProxyPath(proxyPath) ||
    /\/audio\/[^/]+(?:\/|$)/i.test(String(proxyPath || "")) ||
    /\/livetv\/[^/]+(?:\/|$)/i.test(String(proxyPath || "")) ||
    isSmartStrmMediaProxyPath(proxyPath)
  );
}

export function isAbsoluteHttpLikeUrl(value = "") {
  const text = String(value || "").trim();
  return /^[a-z][a-z0-9+.-]*:/i.test(text) || text.startsWith("//");
}

export function isPlaybackInfoPath(proxyPath = "") {
  return /\/playbackinfo(?:$|[/?])/i.test(String(proxyPath || ""));
}

export function isPlaybackCriticalProxyPath(proxyPath = "") {
  const normalizedPath = decodePathForClassification(proxyPath);
  if (isPlaybackInfoPath(normalizedPath)) return true;
  if (isSmartStrmMediaProxyPath(normalizedPath)) return true;
  if (
    STREAM_MANIFEST_EXTENSION_REGEX.test(normalizedPath) ||
    STREAM_SEGMENT_EXTENSION_REGEX.test(normalizedPath)
  )
    return true;
  return (
    VIDEO_STREAM_ROUTE_REGEX.test(normalizedPath) ||
    AUDIO_STREAM_ROUTE_REGEX.test(normalizedPath) ||
    /\/items\/[^/]+\/download\b/i.test(normalizedPath)
  );
}

export function isPlaybackSessionProgressPath(proxyPath = "") {
  return /\/sessions\/playing\/progress(?:$|[/?])/i.test(String(proxyPath || ""));
}

export function isPlaybackSessionStoppedPath(proxyPath = "") {
  return /\/sessions\/playing\/stopped(?:$|[/?])/i.test(String(proxyPath || ""));
}

function isPlaybackSessionPingPath(proxyPath = "") {
  return /\/sessions\/playing\/ping(?:$|[/?])/i.test(String(proxyPath || ""));
}

export function isPlaybackSessionStartedPath(proxyPath = "") {
  const text = String(proxyPath || "");
  if (
    isPlaybackSessionProgressPath(text) ||
    isPlaybackSessionStoppedPath(text) ||
    isPlaybackSessionPingPath(text)
  )
    return false;
  return /\/sessions\/playing(?:\/started)?(?:$|[/?])/i.test(text);
}
