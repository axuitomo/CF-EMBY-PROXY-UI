import { parseProxyLinkVariantSegment } from "../nodes/legacy-model.js";
import { isPlaybackCriticalProxyPath } from "../proxy/routing/path-classification.js";
import { safeDecodeSegment } from "../proxy/routing/path-model.js";

export function isPlaybackCriticalSegments(segments, startIndex) {
  let segmentIndex = startIndex;
  const firstSegment = safeDecodeSegment(segments[segmentIndex]);
  let candidatePath =
    parseProxyLinkVariantSegment(firstSegment) === "main" ? "/" + firstSegment : "";
  segmentIndex += 1;
  for (; segmentIndex < segments.length; segmentIndex += 1)
    candidatePath += "/" + safeDecodeSegment(segments[segmentIndex]);
  return isPlaybackCriticalProxyPath(candidatePath || "/");
}
