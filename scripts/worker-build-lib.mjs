import { fileURLToPath } from "node:url";

import { build } from "vite";

// 硬守卫 1.5 MB，工作目标 1.1 MB：两者相差的余量用于容纳计划内的增长，目标值不在此处强制。
export const MAX_WORKER_BUNDLE_BYTES = 1_500_000;

/**
 * Build the Worker and enforce its single-module delivery contract.
 *
 * @param {{ outDir: string, write?: boolean }} options
 */
export async function buildWorkerBundle({ outDir, write = true }) {
  const result = await build({
    configFile: fileURLToPath(new URL("../vite.worker.config.js", import.meta.url)),
    build: {
      outDir,
      emptyOutDir: true,
      write,
    },
  });
  const outputs = Array.isArray(result) ? result : [result];
  const emitted = outputs.flatMap((output) => (output && "output" in output ? output.output : []));
  const chunks = emitted.filter((item) => item.type === "chunk");
  const assets = emitted.filter(
    (item) => item.type === "asset" && !String(item.fileName).endsWith(".map"),
  );

  if (chunks.length !== 1 || chunks[0].isEntry !== true) {
    throw new Error(`Worker build must emit exactly one entry chunk; received ${chunks.length}`);
  }
  if (chunks[0].imports.length || chunks[0].dynamicImports.length) {
    throw new Error("Worker bundle must not contain static or dynamic external chunk imports");
  }
  if (assets.length) {
    throw new Error(
      `Worker build emitted unsupported assets: ${assets.map((item) => item.fileName).join(", ")}`,
    );
  }
  const bundleBytes = Buffer.byteLength(chunks[0].code, "utf8");
  if (bundleBytes > MAX_WORKER_BUNDLE_BYTES) {
    throw new Error(
      `Worker bundle exceeds ${MAX_WORKER_BUNDLE_BYTES} byte budget; received ${bundleBytes}`,
    );
  }
  console.log(`[worker-build] worker.js ${bundleBytes} bytes (budget ${MAX_WORKER_BUNDLE_BYTES})`);
  return chunks[0];
}

function minifyCssFragment(cssText = "") {
  return String(cssText || "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\s+/g, " ")
    .replace(/\s*([{};,])\s*/g, "$1")
    .replace(/([a-zA-Z0-9-])\s*:\s+/g, "$1:")
    .replace(/;\}/g, "}")
    .trim();
}

function minifyHtmlFragment(htmlText = "") {
  return String(htmlText || "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/\s+/g, " ")
    .replace(/>\s+</g, "><")
    .replace(/^\s+</, "<")
    .replace(/>\s+$/, ">");
}

function minifyStyleTagSegment(segment = "") {
  return String(segment || "").replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_full, openTag, cssBody, closeTag) => `${openTag}${minifyCssFragment(cssBody)}${closeTag}`,
  );
}

/**
 * Minify HTML, SVG, and CSS sections inside raw template string fragments at build time
 * while keeping inline `<script>` JS code intact.
 *
 * @param {string} rawText
 * @param {{ cssOnly?: boolean }} [options]
 */
export function minifyInlineHtmlTemplateFragment(rawText = "", options = {}) {
  const source = String(rawText || "");
  if (!source) return source;
  if (options?.cssOnly === true) {
    return minifyCssFragment(source);
  }
  const segments = source.split(/(<script\b[^>]*>[\s\S]*?<\/script>)/gi);
  return segments
    .map((segment, index) => {
      if (!segment) return "";
      if (index % 2 === 1) {
        return segment.replace(/^[ \t]+(?=\S)/gm, "").replace(/\r?\n[ \t]*\r?\n+/g, "\n");
      }
      const styleSplit = segment.split(/(<style\b[^>]*>[\s\S]*?<\/style>)/gi);
      return styleSplit
        .map((chunk, chunkIndex) => {
          if (!chunk) return "";
          if (chunkIndex % 2 === 1) {
            return minifyStyleTagSegment(chunk);
          }
          return minifyHtmlFragment(chunk);
        })
        .join("");
    })
    .join("");
}
