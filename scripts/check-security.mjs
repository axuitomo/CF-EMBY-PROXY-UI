import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { parseArgs as parseCliArgs } from "node:util";

import { resolveRepoPaths } from "./lib/task-runner.mjs";

const { repositoryRoot } = resolveRepoPaths();
const { values: cliOptions } = parseCliArgs({
  args: process.argv.slice(2),
  options: {
    audit: { type: "boolean", default: false },
  },
  strict: true,
  allowPositionals: false,
});
const runAudit = Boolean(cliOptions.audit);

const FORBIDDEN_TRACKED_PATHS = [
  {
    label: "Local Wrangler secrets file",
    pattern: /(?:^|\/)\.dev\.vars(?:\.(?!example$)[^/]+)?$/i,
  },
  {
    label: "Environment secret file",
    pattern: /(?:^|\/)\.env(?:\.(?!example$)[^/]+)?$/i,
  },
  {
    label: "Private key or certificate bundle",
    pattern: /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  },
  {
    label: "Local Wrangler state directory",
    pattern: /(?:^|\/)\.wrangler\//i,
  },
];

const SKIP_CONTENT_PATTERNS = [
  /^worker\.js$/,
  /^worker-configuration\.d\.ts$/,
  /^package-lock\.json$/,
  /^frontend\/index\.html$/,
  /^frontend\/dist\//,
  /^frontend\/vendor\//,
  /^scripts\/check-security\.mjs$/,
  /(?:^|\/)[^/]*\.example$/,
  /\.(?:png|jpg|jpeg|gif|webp|ico|woff2?|ttf|eot|map|gz|zip)$/i,
];

const SECRET_RULES = [
  {
    name: "PEM private key header",
    pattern: new RegExp(`-----${"BEGIN"} [A-Z ]*PRIVATE ${"KEY"}-----`),
  },
  {
    name: "GitHub classic or fine-grained token",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  {
    name: "AWS access key id",
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    name: "Slack token",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
  },
  {
    name: "Telegram bot token literal",
    pattern: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/,
  },
  {
    name: "Hardcoded Cloudflare API token literal",
    pattern: /\b(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN)\s*[:=]\s*["'][A-Za-z0-9_-]{24,}["']/,
  },
  {
    name: "Hardcoded JWT_SECRET or ADMIN_PASS literal",
    pattern:
      /\b(?:JWT_SECRET|ADMIN_PASS)\s*[:=]\s*["'](?!e2e-local-|test-|example-|placeholder-|your-)[A-Za-z0-9!@#$%^&*_.-]{16,}["']/,
    skipPaths: [/^tests\//],
  },
];

/**
 * @returns {string[]}
 */
function listTrackedFiles() {
  const raw = execFileSync("git", ["ls-files", "-z"], {
    cwd: repositoryRoot,
    encoding: "utf8",
  });
  return raw.split("\0").filter(Boolean);
}

/** @type {string[]} */
const findings = [];
const trackedFiles = listTrackedFiles();

for (const relativePath of trackedFiles) {
  const normalized = relativePath.replace(/\\/g, "/");
  for (const rule of FORBIDDEN_TRACKED_PATHS) {
    if (rule.pattern.test(normalized)) {
      findings.push(`[tracked-file] ${rule.label}: ${normalized}`);
    }
  }
  if (SKIP_CONTENT_PATTERNS.some((pattern) => pattern.test(normalized))) {
    continue;
  }
  const fullPath = path.join(repositoryRoot, normalized);
  if (!fs.existsSync(fullPath)) continue;
  const stat = fs.statSync(fullPath);
  if (!stat.isFile()) continue;
  if (stat.size > 2 * 1024 * 1024) {
    console.warn(`[check-security] skipped large file (>2 MiB): ${normalized} (${stat.size} B)`);
    continue;
  }

  const content = fs.readFileSync(fullPath, "utf8");
  for (const rule of SECRET_RULES) {
    if (rule.skipPaths?.some((pattern) => pattern.test(normalized))) continue;
    if (rule.pattern.test(content)) {
      findings.push(`[secret-scan] ${rule.name} matched in ${normalized}`);
    }
  }
}

if (findings.length > 0) {
  console.error("[check-security] failed:");
  for (const item of findings) {
    console.error(`  - ${item}`);
  }
  process.exit(1);
}

if (runAudit) {
  // 不加 --omit=dev：本仓所有工具链与本地/CI 运行时都在根 devDependencies，线上 JS 则走 CDN pin。
  const npmCliJs =
    process.env.npm_execpath ||
    path.join(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
  const audit = fs.existsSync(npmCliJs)
    ? spawnSync(process.execPath, [npmCliJs, "audit", "--audit-level=high"], {
        cwd: repositoryRoot,
        stdio: "inherit",
        shell: false,
      })
    : spawnSync("npm", ["audit", "--audit-level=high"], {
        cwd: repositoryRoot,
        stdio: "inherit",
        shell: false,
      });
  if (audit.error) throw audit.error;
  if (audit.status !== 0) {
    process.exit(audit.status || 1);
  }
}

console.log(
  `[check-security] passed (${trackedFiles.length} tracked files checked${runAudit ? ", npm audit clean" : ""})`,
);
