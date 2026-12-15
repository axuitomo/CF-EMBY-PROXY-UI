import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { transform as transformCss } from "lightningcss";
import postcss from "postcss";

import { iterateHtmlElements } from "../frontend/scripts/shell-ast.mjs";

// 手写 CSS 的颜色全部走 CSS 变量（--ui-c-* 调色板 / --d1-* 暖纸皮肤语义色）。
// 这里守三件在浏览器里会静默失效的事：
//   1. CSS 语法本身无非法选择器/括号错误（由 lightningcss 解析校验）。
//   2. var() 引用了不存在的变量 —— 整条声明被丢弃，元素直接变透明或继承色，页面不报错。
//   3. 皮肤专属变量被用在不带 data-theme="claude" 的规则里 —— 经典皮肤下同样静默失效。

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const templatePath = path.join(repositoryRoot, "frontend", "admin-runtime.template.html");
const enhancementCssPath = path.join(
  repositoryRoot,
  "frontend",
  "enhancements",
  "admin-enhancements.css",
);

async function loadStyleSheets() {
  const [template, enhancementCss] = await Promise.all([
    readFile(templatePath, "utf8"),
    readFile(enhancementCssPath, "utf8"),
  ]);
  const inline = [...iterateHtmlElements(template)]
    .filter((tag) => tag.tagName === "style")
    .map((tag) => tag.content);
  assert.ok(enhancementCss.length > 1000, "admin runtime enhancement stylesheet not found");
  return { inline, enhancementCss, all: [...inline, enhancementCss] };
}

function extractCssVarCalls(value = "") {
  const calls = [];
  const text = String(value || "");
  let index = 0;
  while (index < text.length) {
    const matchIndex = text.slice(index).search(/\bvar\s*\(/i);
    if (matchIndex < 0) break;
    const varStart = index + matchIndex;
    const openParen = text.indexOf("(", varStart);
    if (openParen < 0) break;
    let depth = 1;
    let cursor = openParen + 1;
    let firstComma = -1;
    let quote = "";
    while (cursor < text.length && depth > 0) {
      const ch = text[cursor];
      if (quote) {
        if (ch === "\\") cursor += 2;
        else if (ch === quote) {
          quote = "";
          cursor += 1;
        } else cursor += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0) break;
      } else if (ch === "," && depth === 1 && firstComma < 0) {
        firstComma = cursor;
      }
      cursor += 1;
    }
    if (depth === 0) {
      const rawName = (
        firstComma >= 0 ? text.slice(openParen + 1, firstComma) : text.slice(openParen + 1, cursor)
      ).trim();
      const nameMatch = /^(--[a-z0-9-]+)$/i.exec(rawName);
      if (nameMatch) {
        calls.push({
          name: nameMatch[1],
          hasFallback: firstComma >= 0,
        });
      }
    }
    index = openParen + 1;
  }
  return calls;
}

function collectStyleTokens(styleSheets) {
  const rules = [];
  const declared = new Set();
  const varCalls = [];
  for (const sheet of styleSheets) {
    const root = postcss.parse(sheet);
    root.walkDecls((decl) => {
      if (decl.prop.startsWith("--")) declared.add(decl.prop);
      varCalls.push(...extractCssVarCalls(decl.value));
    });
    root.walkRules((rule) => {
      const declarations = [];
      rule.each((child) => {
        if (child.type === "decl") {
          declarations.push(`${child.prop}:${child.value}`);
        }
      });
      rules.push({
        selector: rule.selector.trim().replace(/\s+/g, " "),
        body: declarations.join(";"),
        parentAtRule: rule.parent?.type === "atrule" ? rule.parent.name : "",
      });
    });
  }
  return { rules, declared, varCalls };
}

const { enhancementCss, all: css } = await loadStyleSheets();
const { rules, declared, varCalls } = collectStyleTokens(css);

test("enhancement stylesheet parses cleanly without CSS syntax errors", () => {
  const result = transformCss({
    filename: "admin-enhancements.css",
    code: Buffer.from(enhancementCss, "utf8"),
    minify: false,
  });
  assert.equal(result.warnings.length, 0);
});

test("every var() reference resolves to a declared custom property", () => {
  const missing = new Set();
  // 只有"没有兜底值"的 var() 才会在变量缺失时丢掉整条声明；带兜底的写法是安全的。
  for (const { name, hasFallback } of varCalls) {
    // --tw-* 由 Tailwind 在运行时提供；带兜底的变量可以是 JS 在元素上临时写的。
    if (name.startsWith("--tw-") || declared.has(name) || hasFallback) continue;
    missing.add(name);
  }
  assert.deepEqual(
    [...missing].sort(),
    [],
    `undeclared CSS variables (the declaration that uses them is silently dropped): ${[...missing].join(", ")}`,
  );
});

test("claude-only tokens are only used inside data-theme=claude rules", () => {
  const leaks = [];
  for (const rule of rules) {
    if (!rule.body.includes("var(--d1-")) continue;
    if (/data-theme="claude"/.test(rule.selector)) continue;
    leaks.push(rule.selector.slice(0, 120));
  }
  assert.deepEqual(
    [...new Set(leaks)],
    [],
    "--d1-* is only defined under html[data-theme=claude]; using it elsewhere drops the declaration",
  );
});

test("palette tokens are only defined in the skin token blocks", () => {
  const allowedSelectors = new Set([
    ":root",
    'html[data-theme="claude"]',
    'html[data-theme="claude"].dark',
  ]);
  const strayDefinitions = [];
  for (const rule of rules) {
    if (
      !/(^|;)\s*--ui-(c-[a-z0-9-]+|surface-[a-z0-9-]+|border-[a-z0-9-]+|text-[a-z0-9-]+|shadow-[a-z0-9-]+)\s*:/.test(
        rule.body,
      )
    ) {
      continue;
    }
    if (allowedSelectors.has(rule.selector) || rule.parentAtRule === "theme") continue;
    strayDefinitions.push(rule.selector.slice(0, 120));
  }
  assert.deepEqual(
    [...new Set(strayDefinitions)],
    [],
    "palette tokens must be defined once in :root / html[data-theme=claude], not in a component rule",
  );
});
