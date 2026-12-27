import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { iterateHtmlElements } from "../frontend/scripts/shell-ast.mjs";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// 管理端是单文件交付：这 3 个 CDN URL 就是线上前端真正的生产依赖。
// Tailwind 已改为构建期预编译进壳（见 frontend/scripts/build-admin-tailwind.mjs），不再有浏览器端编译器。
// 改这里等于改用户浏览器里跑的代码，必须同时改 docs/tech-stack.md 并跑 `npm run test:e2e`。
const EXPECTED_VENDOR_PINS = [
  "https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js",
  "https://cdn.jsdelivr.net/npm/lucide@1.8.0/dist/umd/lucide.min.js",
  "https://cdn.jsdelivr.net/npm/vue@3.5.32/dist/vue.runtime.global.prod.js",
];

const PINNED_HTML_FILES = [
  "frontend/admin-runtime.template.html",
  "frontend/index.html",
  "frontend/dist/index.html",
];

async function readRepositoryFile(relativePath) {
  return readFile(path.join(repositoryRoot, relativePath), "utf8");
}

function collectExternalScriptSources(html) {
  const sources = [];
  for (const tag of iterateHtmlElements(html)) {
    if (tag.tagName !== "script") continue;
    const src = String(tag.attributes.get("src") || "").trim();
    if (/^https?:/i.test(src)) sources.push(src);
  }
  return sources.sort();
}

for (const relativePath of PINNED_HTML_FILES) {
  test(`${relativePath} 只引用预期版本的 3 个 CDN 脚本`, async () => {
    const html = await readRepositoryFile(relativePath);
    assert.deepEqual(collectExternalScriptSources(html), [...EXPECTED_VENDOR_PINS].sort());
  });
}

test("docs/tech-stack.md 记录的版本与模板一致", async () => {
  const document = await readRepositoryFile("docs/tech-stack.md");
  for (const pin of EXPECTED_VENDOR_PINS) {
    assert.ok(document.includes(pin), `docs/tech-stack.md 缺少 pin：${pin}`);
  }
});

// allowScripts 按精确版本放行安装脚本：依赖一旦升级，版本号对不上就会静默跳过脚本
// （strict-allow-scripts 默认关闭，npm 不会报错，只有用到二进制时才炸）。让锁文件和
// 放行清单互相校验，升级就会在这里失败，而不是在 miniflare 启动时。
test("allowScripts 与锁文件里的安装脚本完全对应", async () => {
  const manifest = JSON.parse(await readRepositoryFile("package.json"));
  const lockfile = JSON.parse(await readRepositoryFile("package-lock.json"));
  const allowed = Object.keys(manifest.allowScripts || {}).sort();
  const locked = [];
  for (const [entryPath, meta] of Object.entries(lockfile.packages)) {
    if (!meta.hasInstallScript || !meta.version) continue;
    const name = meta.name || entryPath.slice(entryPath.lastIndexOf("node_modules/") + 13);
    locked.push(`${name}@${meta.version}`);
  }
  assert.deepEqual(allowed, locked.sort());
});

// 锁文件里只应存在一份 workerd，并且与 wrangler 声明的运行时版本一致；否则单测的 miniflare
// 与 e2e 的 wrangler dev 会跑在不同版本的 workerd 上。
test("锁文件内只有一份 workerd 且与 wrangler 要求的运行时版本一致", async () => {
  const lockfile = JSON.parse(await readRepositoryFile("package-lock.json"));
  const expectedWorkerd = lockfile.packages["node_modules/wrangler"]?.dependencies?.workerd;
  assert.ok(expectedWorkerd, "wrangler 缺少 workerd 依赖声明");
  const installedWorkerd = Object.entries(lockfile.packages)
    .filter(
      ([entryPath]) =>
        entryPath === "node_modules/workerd" || entryPath.endsWith("/node_modules/workerd"),
    )
    .map(([, meta]) => meta.version);
  assert.deepEqual(installedWorkerd, [expectedWorkerd]);
});

// 参考源（frontend/src）的依赖故意不跟线上 pin 对齐，理由见 docs/tech-stack.md「仓库依赖的
// 真实分层」那节：对齐会让"参考源升级"看起来像"线上升级"。但分叉不能无声扩大——npm 侧只要
// 动了 minor，参考源就可能按线上没有的 API 写成代码，而预览正常、线上图表或组件挂掉。
// 所以这里冻结 minor：patch 随便升，改 minor 必须先回那张表确认线上 pin 要不要跟。
const REFERENCE_DEP_MINORS = {
  vue: "3.5",
  "chart.js": "4.6",
  "@lucide/vue": "1.96",
  // Tailwind 例外：构建期预编译器必须和线上 pin 同版本，否则预编译产物和旧 JIT 产物不是同一套
  // 工具生成。所以这里跟着线上 pin 走 4.2，而不是参考源原来的 4.3。
  tailwindcss: "4.2",
};

function declaredMinor(range) {
  return String(range)
    .replace(/^[\^~>=]+\s*/, "")
    .split(".")
    .slice(0, 2)
    .join(".");
}

test("参考源依赖的 minor 与 docs/tech-stack.md 记录的保持一致", async () => {
  const frontend = JSON.parse(await readRepositoryFile("frontend/package.json"));
  const actual = Object.fromEntries(
    Object.keys(REFERENCE_DEP_MINORS).map((name) => [
      name,
      declaredMinor(frontend.dependencies[name] ?? frontend.devDependencies?.[name]),
    ]),
  );
  assert.deepEqual(actual, REFERENCE_DEP_MINORS);
});

function readWranglerCompatibility(tomlText) {
  const date = tomlText.match(/^\s*compatibility_date\s*=\s*"([^"]+)"/m)?.[1] ?? "";
  const flagsBlock = tomlText.match(/^\s*compatibility_flags\s*=\s*\[([^\]]*)\]/m)?.[1] ?? "";
  const flags = [...flagsBlock.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  return { date, flags };
}

test("wrangler.e2e.toml 与 wrangler.toml 的兼容性设置和 worker-configuration.d.ts 对齐", async () => {
  const [prodToml, e2eToml, workerConfigDts, lockText, oxfmtrcText, oxlintrcText] =
    await Promise.all([
      readRepositoryFile("wrangler.toml"),
      readRepositoryFile("wrangler.e2e.toml"),
      readRepositoryFile("worker-configuration.d.ts"),
      readRepositoryFile("package-lock.json"),
      readRepositoryFile(".oxfmtrc.json"),
      readRepositoryFile(".oxlintrc.json"),
    ]);

  const prodCompat = readWranglerCompatibility(prodToml);
  const e2eCompat = readWranglerCompatibility(e2eToml);
  assert.ok(prodCompat.date.length > 0);
  assert.deepEqual(e2eCompat, prodCompat);

  const lockfile = JSON.parse(lockText);
  const expectedWorkerd = String(
    lockfile.packages["node_modules/wrangler"]?.dependencies?.workerd || "",
  );
  const oxfmtrc = JSON.parse(oxfmtrcText);
  const oxlintrc = JSON.parse(oxlintrcText);
  const runtimeHeader = workerConfigDts.split(/\r?\n/, 3).join("\n");
  assert.match(
    runtimeHeader,
    new RegExp(
      `Runtime types generated with workerd@${expectedWorkerd.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} ${prodCompat.date}(?: ${prodCompat.flags.join(" ")})?`,
    ),
  );
  assert.ok((oxfmtrc.ignorePatterns || []).includes("worker-configuration.d.ts"));
  assert.ok((oxlintrc.ignorePatterns || []).includes("worker-configuration.d.ts"));
});
