import path from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "vite";

const repositoryRoot = path.dirname(fileURLToPath(import.meta.url));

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
  plugins: [preserveModuleExportLineBreak()],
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
