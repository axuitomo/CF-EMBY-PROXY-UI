import { spawn } from "node:child_process";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

/**
 * @typedef {object} TaskSpec
 * @property {string} name Human-readable check name.
 * @property {string} command Executable path or binary name.
 * @property {string[]} args Command-line arguments.
 * @property {string} [cwd] Optional working directory override.
 * @property {boolean} [shell] Whether to invoke via OS shell.
 */

/**
 * @typedef {object} RepoPaths
 * @property {string} repositoryRoot Repository root directory.
 * @property {string} frontendDirectory Frontend workspace directory.
 * @property {string} testsDirectory Tests directory.
 */

/**
 * @returns {RepoPaths}
 */
export function resolveRepoPaths() {
  const libDirectory = path.dirname(fileURLToPath(import.meta.url));
  const repositoryRoot = path.resolve(libDirectory, "..", "..");
  return {
    repositoryRoot,
    frontendDirectory: path.join(repositoryRoot, "frontend"),
    testsDirectory: path.join(repositoryRoot, "tests"),
  };
}

/**
 * @param {string} name
 * @param {string[]} args
 * @param {{ cwd?: string }} [options]
 * @returns {TaskSpec}
 */
export function nodeTask(name, args, options = {}) {
  return {
    name,
    command: process.execPath,
    args,
    ...(options.cwd ? { cwd: options.cwd } : {}),
  };
}

/**
 * @param {number} elapsedMs
 * @returns {string}
 */
export function formatDuration(elapsedMs) {
  return elapsedMs >= 1000 ? `${(elapsedMs / 1000).toFixed(2)}s` : `${Math.round(elapsedMs)}ms`;
}

/**
 * @param {TaskSpec} task
 * @param {{ captureOutput?: boolean, defaultCwd: string }} options
 * @returns {Promise<{ name: string, code: number, durationMs: number, output: string }>}
 */
export function runTask(task, options) {
  const captureOutput = options.captureOutput === true;
  const cwd = task.cwd || options.defaultCwd;
  const startedAt = performance.now();

  return new Promise((resolve, reject) => {
    const child = spawn(task.command, task.args, {
      cwd,
      stdio: captureOutput ? ["ignore", "pipe", "pipe"] : "inherit",
      shell: task.shell === true,
    });

    /** @type {string[]} */
    const chunks = [];
    if (captureOutput) {
      child.stdout?.setEncoding("utf8");
      child.stderr?.setEncoding("utf8");
      child.stdout?.on("data", (chunk) => chunks.push(chunk));
      child.stderr?.on("data", (chunk) => chunks.push(chunk));
    }

    child.on("error", (error) => reject(error));
    child.on("close", (code, signal) => {
      const durationMs = performance.now() - startedAt;
      const exitCode = code ?? (signal ? 1 : 0);
      resolve({
        name: task.name,
        code: exitCode,
        durationMs,
        output: chunks.join("").trim(),
      });
    });
  });
}

/**
 * @param {string} stageLabel
 * @param {TaskSpec[]} tasks
 * @param {string} defaultCwd
 * @returns {Promise<number>}
 */
export async function runParallelTasks(stageLabel, tasks, defaultCwd) {
  const stageStartedAt = performance.now();
  console.log(`\n[${stageLabel}] running ${tasks.length} checks in parallel...`);
  const results = await Promise.all(
    tasks.map((task) => runTask(task, { captureOutput: true, defaultCwd })),
  );

  let failed = false;
  for (const result of results) {
    const statusLabel = result.code === 0 ? "PASS" : "FAIL";
    console.log(`  [${statusLabel}] ${result.name} (${formatDuration(result.durationMs)})`);
    if (result.code !== 0) {
      failed = true;
      if (result.output) {
        console.error(`\n--- ${result.name} output ---\n${result.output}\n---`);
      }
    }
  }

  const stageElapsed = performance.now() - stageStartedAt;
  console.log(`[${stageLabel}] finished in ${formatDuration(stageElapsed)}`);
  if (failed) {
    process.exitCode = 1;
  }
  return results.find((result) => result.code !== 0)?.code ?? 0;
}

/**
 * @param {string} stageLabel
 * @param {TaskSpec[]} tasks
 * @param {string} defaultCwd
 * @returns {Promise<number>}
 */
export async function runSequentialTasks(stageLabel, tasks, defaultCwd) {
  const stageStartedAt = performance.now();
  for (const task of tasks) {
    console.log(`\n[${stageLabel}] ${task.name}`);
    const result = await runTask(task, { captureOutput: false, defaultCwd });
    if (result.code !== 0) {
      process.exitCode = result.code || 1;
      return result.code || 1;
    }
    console.log(`  [PASS] ${task.name} (${formatDuration(result.durationMs)})`);
  }
  const stageElapsed = performance.now() - stageStartedAt;
  console.log(`[${stageLabel}] finished in ${formatDuration(stageElapsed)}`);
  return 0;
}
