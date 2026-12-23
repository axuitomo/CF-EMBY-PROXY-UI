import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const port = Number(process.env.E2E_PORT || 8787);
const adminPassword = process.env.E2E_ADMIN_PASS || "e2e-local-admin-pass";
const jwtSecret = process.env.E2E_JWT_SECRET || "e2e-local-jwt-secret";
const persistDirectory = ".wrangler/e2e";

fs.rmSync(persistDirectory, { recursive: true, force: true });

const wranglerBin = path.resolve("node_modules/wrangler/bin/wrangler.js");
const child = spawn(
  process.execPath,
  [
    wranglerBin,
    "dev",
    "--config",
    "wrangler.e2e.toml",
    "--port",
    String(port),
    "--persist-to",
    persistDirectory,
    "--var",
    `ADMIN_PASS:${adminPassword}`,
    "--var",
    `JWT_SECRET:${jwtSecret}`,
  ],
  { stdio: "inherit", shell: false },
);

for (const signal of /** @type {const} */ (["SIGINT", "SIGTERM"])) {
  process.on(signal, () => {
    child.kill(signal);
  });
}

child.on("exit", (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});
