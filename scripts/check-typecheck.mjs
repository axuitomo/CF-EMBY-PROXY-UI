import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { nodeTask, resolveRepoPaths, runParallelTasks } from "./lib/task-runner.mjs";

/**
 * @param {import("./lib/task-runner.mjs").RepoPaths} paths
 * @returns {import("./lib/task-runner.mjs").TaskSpec[]}
 */
export function createTypecheckTasks(paths) {
  const tscBin = path.join(paths.repositoryRoot, "node_modules", "typescript", "bin", "tsc");
  const vueTscBin = path.join(paths.repositoryRoot, "node_modules", "vue-tsc", "bin", "vue-tsc.js");
  const wranglerBin = path.join(
    paths.repositoryRoot,
    "node_modules",
    "wrangler",
    "bin",
    "wrangler.js",
  );

  return [
    nodeTask("Wrangler runtime types parity", [
      wranglerBin,
      "types",
      "-c",
      "wrangler.e2e.toml",
      "--include-runtime=true",
      "--include-env=false",
      "--check",
      "worker-configuration.d.ts",
    ]),
    nodeTask("Worker JSDoc typecheck", [tscBin, "-p", "tsconfig.json"]),
    nodeTask("Scripts JSDoc typecheck", [tscBin, "-p", "tsconfig.scripts.json"]),
    nodeTask("Frontend enhancements JSDoc typecheck", [
      tscBin,
      "-p",
      "frontend/tsconfig.enhancements.json",
    ]),
    nodeTask("Frontend Vue typecheck", [vueTscBin, "-p", "frontend/tsconfig.json"]),
  ];
}

const isEntrypoint =
  path.resolve(process.argv[1] || "") === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const paths = resolveRepoPaths();
  const exitCode = await runParallelTasks(
    "typecheck",
    createTypecheckTasks(paths),
    paths.repositoryRoot,
  );
  process.exit(exitCode);
}
