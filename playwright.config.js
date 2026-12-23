import { defineConfig, devices } from "@playwright/test";

// 与 frontend/.env.example 的默认管理员路径保持一致；架构文档里这是唯一入口。
const adminPath = "/admin";
const port = Number(process.env.E2E_PORT || 8787);
// 通过独立启动器以 shell: false 传参，避免 E2E_ADMIN_PASS / E2E_JWT_SECRET 含空格或元字符时出错或注入。
const wranglerCommand = "node ./scripts/run-e2e-server.mjs";

export default defineConfig({
  testDir: "./tests/e2e",
  timeout: 90_000,
  expect: { timeout: 20_000 },
  // 管理台是单 Worker + 单 KV/D1 状态分区，并发跑会互相污染日志与设置。
  workers: 1,
  fullyParallel: false,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: wranglerCommand,
    url: `http://127.0.0.1:${port}${adminPath}/login`,
    reuseExistingServer: !process.env.CI,
    timeout: 180_000,
    stdout: "pipe",
  },
});
