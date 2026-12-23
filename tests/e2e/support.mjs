import { expect } from "@playwright/test";

export const adminPassword = process.env.E2E_ADMIN_PASS || "e2e-local-admin-pass";

// 首帧加载 3 个同源 /vendor/ 脚本并配合构建期预编译的 Tailwind CSS：
// 冷启动时等待壳层自己的启动标志；真启动不起来时，失败信息里带上壳层记录的启动错误。
export async function loginAndWaitForAdminBoot(page) {
  await page.goto("/admin");
  await page.fill("#admin-login-password", adminPassword);
  await page.click("#admin-login-submit");
  await expect(page).toHaveURL(/\/admin$/);
  await expect
    .poll(
      () =>
        page.evaluate(() =>
          window.__ADMIN_UI_BOOTED__
            ? "booted"
            : `not booted: ${window.__ADMIN_UI_BOOT_ERROR__ || "no boot error recorded"}`,
        ),
      { timeout: 60_000 },
    )
    .toBe("booted");
}
