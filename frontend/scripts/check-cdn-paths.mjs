import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { simple as walkSimple } from "acorn-walk";

import { isForbiddenRuntimeAsset } from "../../worker/runtime/admin/html-asset-policy.js";
import { isExecutableInlineScriptType, iterateHtmlElements, parseScriptAst } from "./shell-ast.mjs";

// 与 Worker 的 ADMIN_REMOTE_SHELL_MAX_BYTES 对齐：壳在请求期会被这个上限拒绝。
const MAX_ADMIN_SHELL_BYTES = 2 * 1024 * 1024;

function collectInlineDynamicImports(scriptBody = "") {
  const source = String(scriptBody || "");
  if (!source.includes("import")) return [];
  const imports = [];
  const ast = parseScriptAst(source);
  walkSimple(ast, {
    ImportExpression(node) {
      const openParen = source.indexOf("(", node.start + 6);
      imports.push({
        index: node.start,
        reference: openParen >= 0 ? source.slice(node.start, openParen + 1) : "import(",
      });
    },
  });
  return imports.sort((left, right) => left.index - right.index);
}

// frontend/src 是保留的源世代（勿删，见 frontend/src/README.md）：出现 module script 就说明有人把组件化迁移做了一半。
function findAdminModuleScriptTags(html = "") {
  const moduleScripts = [];
  for (const tag of iterateHtmlElements(html)) {
    if (tag.tagName !== "script") continue;
    const scriptType = String(tag.attributes.get("type") || "")
      .trim()
      .toLowerCase()
      .split(";")[0];
    if (scriptType === "module") moduleScripts.push(tag);
  }
  return moduleScripts;
}

function inspectRuntimeAssets(html = "") {
  const assets = [];
  let importMapCount = 0;
  const inlineDynamicImports = [];
  for (const tag of iterateHtmlElements(html)) {
    if (tag.tagName === "script") {
      const scriptType = String(tag.attributes.get("type") || "")
        .trim()
        .toLowerCase();
      if (scriptType === "importmap") importMapCount += 1;
      const src = String(tag.attributes.get("src") || "").trim();
      if (src) assets.push(src);
      else if (isExecutableInlineScriptType(scriptType)) {
        inlineDynamicImports.push(...collectInlineDynamicImports(tag.content));
      }
      continue;
    }
    if (tag.tagName !== "link") continue;
    const href = String(tag.attributes.get("href") || "").trim();
    if (!href) continue;
    const relTokens = new Set(
      String(tag.attributes.get("rel") || "")
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean),
    );
    const preloadKind = String(tag.attributes.get("as") || "")
      .trim()
      .toLowerCase();
    if (relTokens.has("stylesheet") || relTokens.has("modulepreload")) assets.push(href);
    else if (
      (relTokens.has("preload") || relTokens.has("prefetch")) &&
      (preloadKind === "script" || preloadKind === "style")
    ) {
      assets.push(href);
    }
  }
  return { assets, importMapCount, inlineDynamicImports };
}

// 模板里的 CDN pin（当前 3 个）会被 Worker 改写成 /ADMIN_PATH/__release/<rev>/vendor/<assetKey>，由本
// Worker 同源返回。这些 assetKey 对应的摇树产物必须随 dist 一起发出去，少一个就是白屏。
async function checkAdminVendorStore() {
  const { ADMIN_VENDOR_PINS, buildAdminVendorAssetKey } = await import("./build-admin-vendor.mjs");
  const vendorDirectory = path.resolve(process.cwd(), "dist/vendor");
  const sourceVendorDirectory = path.resolve(process.cwd(), "vendor");
  const problems = [];
  for (const pin of ADMIN_VENDOR_PINS) {
    const assetKey = buildAdminVendorAssetKey(pin.upstreamUrl, "script");
    let distBuffer = null;
    let sourceBuffer = null;
    try {
      distBuffer = await readFile(path.join(vendorDirectory, assetKey));
    } catch {
      distBuffer = null;
    }
    try {
      sourceBuffer = await readFile(path.join(sourceVendorDirectory, assetKey));
    } catch {
      sourceBuffer = null;
    }
    if (!distBuffer || distBuffer.length <= 0)
      problems.push(`${pin.key}: 缺少 dist/vendor/${assetKey}`);
    else if (!sourceBuffer || sourceBuffer.length <= 0)
      problems.push(`${pin.key}: 缺少 frontend/vendor/${assetKey}`);
    else if (!distBuffer.equals(sourceBuffer))
      problems.push(
        `${pin.key}: dist/vendor/${assetKey} 与 frontend/vendor/${assetKey} 内容不一致`,
      );
  }
  return problems;
}

async function main() {
  const distHtmlPath = path.resolve(process.cwd(), "dist/index.html");
  const sourceHtmlPath = path.resolve(process.cwd(), "index.html");
  const assetsDir = path.resolve(process.cwd(), "dist/assets");
  const html = await readFile(distHtmlPath, "utf8");
  const sourceHtml = await readFile(sourceHtmlPath, "utf8");

  const shellBytes = Buffer.byteLength(html, "utf8");
  if (shellBytes > MAX_ADMIN_SHELL_BYTES) {
    console.error(
      `[check:release] dist/index.html 为 ${shellBytes} 字节，超过 Worker 壳层上限 ${MAX_ADMIN_SHELL_BYTES} 字节。`,
    );
    process.exit(1);
  }

  let builtAssetFiles = [];
  try {
    builtAssetFiles = await readdir(assetsDir);
  } catch {
    builtAssetFiles = [];
  }

  if (builtAssetFiles.length) {
    console.error(
      "[check:release] 单文件管理台禁止输出 dist/assets 运行时文件，但检测到了以下文件：",
    );
    for (const filename of builtAssetFiles) {
      console.error(`- ${filename}`);
    }
    process.exit(1);
  }

  const elements = [...iterateHtmlElements(html)];

  if (!elements.some((tag) => tag.attributes.get("id") === "app")) {
    console.error(
      "[check:release] dist/index.html 缺少 #app 根节点，Worker 无法注入远端壳 bootstrap。",
    );
    process.exit(1);
  }

  if (html.includes("__ADMIN_BOOTSTRAP_JSON__") || html.includes("__ADMIN_APP_ROOT__")) {
    console.error(
      "[check:release] dist/index.html 仍残留 admin runtime 占位符，说明同步脚本未正确落盘。",
    );
    process.exit(1);
  }

  const bootstrapTag = elements.find(
    (tag) =>
      tag.tagName === "script" &&
      tag.attributes.get("id") === "admin-bootstrap" &&
      String(tag.attributes.get("type") || "")
        .trim()
        .toLowerCase() === "application/json",
  );
  if (!bootstrapTag) {
    console.error("[check:release] dist/index.html 缺少 admin-bootstrap JSON 脚本。");
    process.exit(1);
  }

  try {
    JSON.parse(bootstrapTag.content);
  } catch (error) {
    console.error(
      `[check:release] admin-bootstrap JSON 解析失败：${error?.message || String(error)}`,
    );
    process.exit(1);
  }

  const hasBootstrapLoader = elements.some(
    (tag) => tag.tagName === "script" && tag.attributes.get("id") === "admin-bootstrap-loader",
  );
  if (!hasBootstrapLoader) {
    console.error("[check:release] dist/index.html 缺少 admin-bootstrap-loader 脚本。");
    process.exit(1);
  }

  if (html !== sourceHtml) {
    console.error(
      "[check:release] dist/index.html 与同步后的 frontend/index.html 不一致，请重新运行 CDN 构建。",
    );
    process.exit(1);
  }

  const runtimeInspection = inspectRuntimeAssets(html);
  if (runtimeInspection.importMapCount > 0) {
    console.error(
      "[check:release] 正式入口禁止 importmap；运行时依赖必须使用可由 Worker 改写的显式 script/link 标签。",
    );
    process.exit(1);
  }
  if (runtimeInspection.inlineDynamicImports.length > 0) {
    console.error(
      "[check:release] 正式入口禁止 inline 动态 import；运行时依赖必须使用可由 Worker 改写的显式 script/link 标签：",
    );
    for (const inlineImport of runtimeInspection.inlineDynamicImports) {
      console.error(`- ${inlineImport.reference}`);
    }
    process.exit(1);
  }

  const assetMatches = runtimeInspection.assets;

  if (!assetMatches.length) {
    console.error("[check:release] dist/index.html 中没有找到待校验的 JS/CSS 资源。");
    process.exit(1);
  }

  const vendorProblems = await checkAdminVendorStore();
  if (vendorProblems.length) {
    console.error("[check:release] 首屏 vendor 摇树产物不完整：");
    for (const problem of vendorProblems) console.error(`- ${problem}`);
    process.exit(1);
  }

  const invalidAssets = assetMatches.filter((url) => isForbiddenRuntimeAsset(url));
  if (invalidAssets.length) {
    console.error("[check:release] 发现不符合外部资源 + Worker 同源代理策略的资源：");
    for (const assetUrl of invalidAssets) {
      console.error(`- ${assetUrl}`);
    }
    process.exit(1);
  }

  console.log(
    `[check:release] 已确认 ${assetMatches.length} 个 JS/CSS 资源为可代理的外部绝对 URL。`,
  );
  console.log(
    `[check:release] dist/index.html 满足单文件管理台 + Worker 同源代理约束（壳 ${shellBytes} B / 上限 ${MAX_ADMIN_SHELL_BYTES} B）。`,
  );
  console.log(
    `[check:release] dist/vendor 下的摇树产物与 ${assetMatches.length} 个 pin 的 assetKey 对齐。`,
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}

export {
  MAX_ADMIN_SHELL_BYTES,
  findAdminModuleScriptTags,
  inspectRuntimeAssets,
  isForbiddenRuntimeAsset,
};
