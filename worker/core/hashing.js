const utf8Encoder = new TextEncoder();
export function hashStableText(input = "") {
  const text = String(input || "");
  let hash = 2166136261;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

export function hashStableStringParts(parts = []) {
  const normalizedParts = Array.isArray(parts) ? parts : [parts];
  let hash = 2166136261;
  const mixInteger = (value) => {
    for (let shift = 0; shift < 32; shift += 8) {
      hash ^= (value >>> shift) & 255;
      hash = Math.imul(hash, 16777619);
    }
  };
  mixInteger(normalizedParts.length);
  for (const part of normalizedParts) {
    const text = String(part ?? "");
    mixInteger(text.length);
    for (let index = 0; index < text.length; index += 1) {
      hash ^= text.charCodeAt(index);
      hash = Math.imul(hash, 16777619);
    }
  }
  return (hash >>> 0).toString(36);
}

// 同步 64 位 FNV-1a（UTF-8，无 BigInt）。给"需要比 32 位更强、又不值得付 crypto.subtle 异步开销"的
// 缓存分区键与播放会话指纹共用。按 32 位 limb 手算乘 0x100000001B3，避免逐字节 BigInt 分配。
export function hashStableText64(input = "") {
  const bytes = utf8Encoder.encode(String(input || ""));
  let high = 0xcbf29ce4;
  let low = 0x84222325;
  for (let index = 0; index < bytes.length; index += 1) {
    low = (low ^ bytes[index]) >>> 0;
    const lowTimes = low * 435;
    const highTimes = high * 435;
    const nextLow = lowTimes >>> 0;
    const nextHigh =
      (Math.floor(lowTimes / 4294967296) + (highTimes >>> 0) + ((low & 0xffffff) << 8)) >>> 0;
    high = nextHigh;
    low = nextLow;
  }
  return high.toString(16).padStart(8, "0") + low.toString(16).padStart(8, "0");
}

export function hashPlaybackSessionFingerprint(input = "") {
  return hashStableText64(input);
}

export async function sha256HexText(input = "") {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    utf8Encoder.encode(String(input || "")),
  );
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
