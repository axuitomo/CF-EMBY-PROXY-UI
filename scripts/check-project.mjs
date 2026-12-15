import fs from "node:fs";
import path from "node:path";
import process from "node:process";

import { createTypecheckTasks } from "./check-typecheck.mjs";
import {
  formatDuration,
  nodeTask,
  resolveRepoPaths,
  runParallelTasks,
  runSequentialTasks,
} from "./lib/task-runner.mjs";

const paths = resolveRepoPaths();
const oxlintBin = path.join(paths.repositoryRoot, "node_modules", "oxlint", "bin", "oxlint");
const oxfmtBin = path.join(paths.repositoryRoot, "node_modules", "oxfmt", "bin", "oxfmt");

/**
 * @returns {string[]}
 */
function discoverUnitTestFiles() {
  const excluded = new Set([]);
  return fs
    .readdirSync(paths.testsDirectory, { withFileTypes: true })
    .filter(
      (entry) => entry.isFile() && entry.name.endsWith(".test.mjs") && !excluded.has(entry.name),
    )
    .map((entry) => `tests/${entry.name}`)
    .sort();
}

const unitTestFiles = discoverUnitTestFiles();

const stage1StaticAndTypeChecks = [
  nodeTask("Oxlint", [oxlintBin, "--deny-warnings", "--report-unused-disable-directives", "."]),
  nodeTask("Oxfmt", [oxfmtBin, "--check", "."]),
  ...createTypecheckTasks(paths),
  nodeTask("Worker ESM architecture", ["./scripts/check-worker-architecture.mjs"]),
  nodeTask("Version consistency", ["./scripts/check-version-consistency.mjs"]),
  nodeTask("Frontend Vue source syntax", ["./scripts/check-frontend-sources.mjs"]),
  nodeTask("Security and tracked secrets", ["./scripts/check-security.mjs"]),
  {
    name: "Git diff whitespace",
    command: "git",
    args: ["diff", "--check"],
    cwd: paths.repositoryRoot,
  },
];

const stage2ArtifactChecks = [
  nodeTask("Worker bundle freshness", ["./scripts/check-worker-bundle.mjs"]),
  nodeTask("Admin runtime composition", ["./scripts/sync-admin-runtime.mjs", "--check"], {
    cwd: paths.frontendDirectory,
  }),
  nodeTask("Admin vendor tree-shaking artifacts", ["./scripts/build-admin-vendor.mjs", "--check"], {
    cwd: paths.frontendDirectory,
  }),
  nodeTask("Release CDN paths", ["./scripts/check-cdn-paths.mjs"], {
    cwd: paths.frontendDirectory,
  }),
];

const stage3Tests = [
  nodeTask(`Unit & Miniflare tests (${unitTestFiles.length} suites)`, ["--test", ...unitTestFiles]),
];

const totalStartedAt = performance.now();

if (
  (await runParallelTasks("check:stage1", stage1StaticAndTypeChecks, paths.repositoryRoot)) !== 0
) {
  process.exit(1);
}

if ((await runParallelTasks("check:stage2", stage2ArtifactChecks, paths.repositoryRoot)) !== 0) {
  process.exit(1);
}

if ((await runSequentialTasks("check:stage3", stage3Tests, paths.repositoryRoot)) !== 0) {
  process.exit(1);
}

console.log(
  `\n[check-project] all checks passed in ${formatDuration(performance.now() - totalStartedAt)}`,
);
