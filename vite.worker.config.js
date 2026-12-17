import path from "node:path";
import { fileURLToPath } from "node:url";

import { parse } from "acorn";
import { simple as walkSimple } from "acorn-walk";
import { defineConfig } from "vite";

import { minifyInlineHtmlTemplateFragment } from "./scripts/worker-build-lib.mjs";

const repositoryRoot = path.dirname(fileURLToPath(import.meta.url));

function minifyAdminHtmlTemplates() {
  return {
    name: "minify-admin-html-templates",
    enforce: "pre",
    transform(code, id) {
      const normalizedId = String(id || "").replaceAll("\\", "/");
      if (
        !normalizedId.includes("/worker/runtime/admin/templates/") ||
        !normalizedId.endsWith(".js")
      ) {
        return null;
      }
      const cssOnly = normalizedId.endsWith("/tokens.js");
      let ast;
      try {
        ast = parse(code, { ecmaVersion: "latest", sourceType: "module" });
      } catch {
        return null;
      }
      const replacements = [];
      walkSimple(ast, {
        TemplateElement(node) {
          const original = code.slice(node.start, node.end);
          const minified = minifyInlineHtmlTemplateFragment(original, { cssOnly });
          if (minified !== original) {
            replacements.push({ start: node.start, end: node.end, value: minified });
          }
        },
        Literal(node) {
          if (typeof node.value !== "string" || !/[<>]|:\s*#/.test(node.value)) return;
          const quote = code[node.start];
          if (quote !== "'" && quote !== '"') return;
          const minifiedValue = minifyInlineHtmlTemplateFragment(node.value, { cssOnly });
          if (minifiedValue !== node.value) {
            replacements.push({
              start: node.start,
              end: node.end,
              value: JSON.stringify(minifiedValue),
            });
          }
        },
      });
      if (!replacements.length) return null;
      replacements.sort((left, right) => right.start - left.start);
      let nextCode = code;
      for (const patch of replacements) {
        nextCode = nextCode.slice(0, patch.start) + patch.value + nextCode.slice(patch.end);
      }
      return { code: nextCode, map: null };
    },
  };
}

function preserveModuleExportLineBreak() {
  return {
    name: "preserve-module-export-line-break",
    enforce: "post",
    generateBundle(_options, bundle) {
      const entry = bundle["worker.js"];
      if (entry?.type === "chunk" && typeof entry.code === "string") {
        entry.code = entry.code.replace(
          /(^|[;\n}])\s*export\s*\{([^}]+)\};?(\s*)$/,
          "$1\nexport { $2 };$3",
        );
      }
    },
  };
}

export default defineConfig({
  plugins: [minifyAdminHtmlTemplates(), preserveModuleExportLineBreak()],
  define: {
    "import.meta.env.WORKER_PRODUCTION": "true",
  },
  build: {
    target: "es2022",
    outDir: path.join(repositoryRoot, ".worker-dist"),
    emptyOutDir: true,
    copyPublicDir: false,
    minify: "esbuild",
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
    rolldownOptions: {
      input: path.join(repositoryRoot, "worker", "index.js"),
      preserveEntrySignatures: "exports-only",
      output: {
        format: "es",
        codeSplitting: false,
        entryFileNames: "worker.js",
        banner: "// GENERATED FILE. Edit worker/ ESM sources and run npm run build:worker.",
      },
    },
  },
});
