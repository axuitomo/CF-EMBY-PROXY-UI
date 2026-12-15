export function getDefaultCacheHandle(runtimeGlobals = globalThis) {
  try {
    const cacheStorage = /** @type {{ default?: unknown } | undefined} */ (runtimeGlobals?.caches);
    return cacheStorage?.default ?? null;
  } catch {
    return null;
  }
}

export function getCryptoSubtle(runtimeGlobals = globalThis) {
  return runtimeGlobals.crypto.subtle;
}
