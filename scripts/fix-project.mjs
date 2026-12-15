import path from "node:path";
import process from "node:process";

import { nodeTask, resolveRepoPaths, runSequentialTasks } from "./lib/task-runner.mjs";

const paths = resolveRepoPaths();
const oxlintBin = path.join(paths.repositoryRoot, "node_modules", "oxlint", "bin", "oxlint");
const oxfmtBin = path.join(paths.repositoryRoot, "node_modules", "oxfmt", "bin", "oxfmt");

const fixTasks = [
  nodeTask("Oxlint auto-fix", [oxlintBin, "--fix", "."]),
  nodeTask("Oxfmt format", [oxfmtBin, "."]),
  nodeTask("Rebuild Worker bundle", ["./scripts/build-worker.mjs"]),
  nodeTask("Sync admin runtime HTML", ["./scripts/sync-admin-runtime.mjs"], {
    cwd: paths.frontendDirectory,
  }),
  nodeTask("Rebuild admin vendor assets", ["./scripts/build-admin-vendor.mjs"], {
    cwd: paths.frontendDirectory,
  }),
  nodeTask("Publish frontend dist assets", ["./scripts/publish-dist.mjs"], {
    cwd: paths.frontendDirectory,
  }),
];

const exitCode = await runSequentialTasks("fix-project", fixTasks, paths.repositoryRoot);
process.exit(exitCode);
