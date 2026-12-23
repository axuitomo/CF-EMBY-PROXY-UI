import { escapeHtml } from "../route-model.js";
import { ADMIN_DEGRADED_THEME_CSS } from "./tokens.js";

/**
 * Render the standalone admin login document aligned with primary admin console design tokens.
 *
 * @param {{
 *   adminPath?: string,
 *   loginPath?: string,
 *   initHealth?: { ok?: boolean, missing?: string[] },
 *   initHealthBannerHtml?: string,
 *   runtimeJson?: string,
 * }} [options]
 */
export function renderAdminLoginDocumentHtml(options = {}) {
  const adminPath = String(options.adminPath || "/admin").trim() || "/admin";
  const loginPath = String(options.loginPath || "/admin/login").trim() || "/admin/login";
  const initHealth = options.initHealth || { ok: false, missing: [] };
  const initHealthBannerHtml = String(options.initHealthBannerHtml || "");
  const runtimeJson = String(options.runtimeJson || "{}");
  const healthSummary = initHealth.ok
    ? "已通过"
    : `未通过：${escapeHtml((Array.isArray(initHealth.missing) ? initHealth.missing : []).join(" / ") || "请检查环境变量")}`;

  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><title>Worker 管理台登录</title><style>
    ${ADMIN_DEGRADED_THEME_CSS}
    .login-shell {
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 32px 20px;
    }
    .login-card {
      width: min(100%, 960px);
      border-radius: 28px;
      overflow: hidden;
      border: 1px solid var(--adm-border);
      background: var(--adm-surface);
      box-shadow: 0 28px 96px rgba(2, 6, 23, 0.52);
      backdrop-filter: blur(20px);
    }
    .login-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.12fr) minmax(320px, 420px);
    }
    .login-hero {
      padding: 40px 40px 36px;
      border-right: 1px solid var(--adm-border-subtle);
    }
    .login-form {
      padding: 40px 32px 36px;
      background: var(--adm-surface-subtle);
    }
    .eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 7px 13px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.14em;
      text-transform: uppercase;
      color: var(--adm-pill-text);
      background: var(--adm-pill-bg);
      border: 1px solid var(--adm-pill-border);
    }
    .title {
      margin: 18px 0 12px;
      font-size: clamp(28px, 4.5vw, 44px);
      line-height: 1.08;
      color: var(--adm-text);
    }
    .subtitle,
    .hint,
    .meta-item,
    .status {
      color: var(--adm-text-body);
      line-height: 1.7;
    }
    .meta-grid {
      margin-top: 26px;
      display: grid;
      gap: 14px;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .meta-card {
      padding: 16px 18px;
      border-radius: var(--adm-radius-panel);
      background: var(--adm-surface-elevated);
      border: 1px solid var(--adm-border-subtle);
    }
    .meta-label {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--adm-text-muted);
    }
    .meta-value {
      margin-top: 8px;
      font-size: 14px;
      color: var(--adm-text);
      word-break: break-all;
    }
    .actions {
      margin-top: 26px;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
    }
    .action-link,
    .submit-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: var(--adm-radius-control);
      border: 1px solid var(--adm-border);
      text-decoration: none;
      padding: 12px 18px;
      font-size: 14px;
      font-weight: 700;
      transition: transform 140ms ease, background 140ms ease, border-color 140ms ease;
    }
    .action-link:hover,
    .submit-btn:hover {
      transform: translateY(-1px);
    }
    .action-link.primary,
    .submit-btn {
      background: var(--adm-accent);
      color: #fff;
      border-color: var(--adm-accent-border);
      box-shadow: 0 12px 28px var(--adm-accent-glow);
    }
    .action-link.primary:hover,
    .submit-btn:hover {
      background: var(--adm-accent-hover);
      border-color: var(--adm-text-kicker);
    }
    .action-link.secondary {
      background: var(--adm-surface-elevated);
      color: var(--adm-text);
    }
    .action-link.secondary:hover {
      background: rgba(30, 41, 59, 0.85);
    }
    .form-panel {
      display: grid;
      gap: 18px;
    }
    .form-title {
      margin: 0;
      font-size: 22px;
      line-height: 1.25;
      color: var(--adm-text);
    }
    .field {
      display: grid;
      gap: 10px;
    }
    .field-label {
      font-size: 13px;
      font-weight: 600;
      color: var(--adm-text-body);
    }
    .field-input {
      width: 100%;
      padding: 13px 15px;
      border-radius: var(--adm-radius-control);
      border: 1px solid var(--adm-border);
      background: var(--adm-surface-elevated);
      color: var(--adm-text);
      font-size: 15px;
      outline: none;
    }
    .field-input:focus {
      border-color: var(--adm-text-kicker);
      box-shadow: 0 0 0 4px var(--adm-accent-glow);
    }
    .submit-btn {
      width: 100%;
      cursor: pointer;
    }
    .submit-btn[disabled] {
      cursor: wait;
      opacity: 0.72;
      transform: none;
    }
    .status {
      min-height: 48px;
      padding: 12px 14px;
      border-radius: var(--adm-radius-control);
      border: 1px solid var(--adm-border-subtle);
      background: var(--adm-surface-elevated);
      font-size: 14px;
    }
    .status.is-error {
      color: var(--adm-danger-text);
      background: var(--adm-danger-bg);
      border-color: var(--adm-danger-border);
    }
    .status.is-success {
      color: var(--adm-success-text);
      background: var(--adm-success-bg);
      border-color: var(--adm-success-border);
    }
    .hint {
      font-size: 13px;
      margin: 0;
      color: var(--adm-text-muted);
    }
    .noscript {
      margin-top: 18px;
      padding: 14px 16px;
      border-radius: var(--adm-radius-control);
      border: 1px solid var(--adm-danger-border);
      background: var(--adm-danger-bg);
      color: var(--adm-danger-text);
      font-size: 13px;
      line-height: 1.7;
    }
    @media (max-width: 860px) {
      .login-grid {
        grid-template-columns: 1fr;
      }
      .login-hero {
        border-right: none;
        border-bottom: 1px solid var(--adm-border-subtle);
        padding: 32px 24px 24px;
      }
      .login-form {
        padding: 28px 24px 30px;
      }
      .meta-grid {
        grid-template-columns: 1fr;
      }
    }
  </style></head><body><main class="login-shell"><section class="login-card"><div>${initHealthBannerHtml}</div><div class="login-grid"><section class="login-hero"><div class="eyebrow">Worker Admin Access</div><h1 class="title">登录 Emby 代理管理台</h1><p class="subtitle">输入管理密码即可进入控制台。密码来自 Worker 环境变量 <code>ADMIN_PASS</code>；忘记密码时在 Cloudflare 后台修改该变量并重新部署。同一访问来源连续输错 5 次会被锁定 15 分钟。</p><div class="meta-grid"><article class="meta-card"><div class="meta-label">Admin Path</div><div class="meta-value">${escapeHtml(adminPath)}</div></article><article class="meta-card"><div class="meta-label">管理密码来源</div><div class="meta-value">Cloudflare 环境变量 ADMIN_PASS</div></article><article class="meta-card"><div class="meta-label">Init Health</div><div class="meta-value">${healthSummary}</div></article><article class="meta-card"><div class="meta-label">登录态作用范围</div><div class="meta-value">仅 ${escapeHtml(adminPath)} 及其子路径</div></article></div><div class="actions"><a href="${escapeHtml(adminPath)}" class="action-link secondary">返回管理台</a><a href="/" class="action-link primary">回到根路径说明页</a></div></section><section class="login-form"><form id="admin-login-form" class="form-panel" action="${escapeHtml(loginPath)}" method="post" novalidate><div><p class="form-title">输入管理密码</p><p class="hint">口令区分大小写；登录成功后会自动跳转到 ${escapeHtml(adminPath)}。</p></div><label class="field" for="admin-login-password"><span class="field-label">管理密码</span><input id="admin-login-password" name="password" type="password" class="field-input" autocomplete="current-password" placeholder="请输入 ADMIN_PASS" required /></label><button id="admin-login-submit" type="submit" class="submit-btn">登录并进入控制台</button><div id="admin-login-status" class="status" role="status" aria-live="polite">等待输入密码。登录成功后会跳转到 ${escapeHtml(adminPath)}。</div></form><noscript><div class="noscript">当前登录壳需要浏览器启用 JavaScript，因为 Worker 现阶段继续复用原有 JSON 登录接口来写入 Cookie。</div></noscript></section></div></section></main><script>
    const ADMIN_LOGIN_RUNTIME = ${runtimeJson};
    const form = document.getElementById("admin-login-form");
    const passwordInput = document.getElementById("admin-login-password");
    const submitButton = document.getElementById("admin-login-submit");
    const statusNode = document.getElementById("admin-login-status");

    function updateStatus(message, tone) {
      if (!statusNode) return;
      statusNode.textContent = message || "";
      statusNode.classList.remove("is-error", "is-success");
      if (tone === "error") statusNode.classList.add("is-error");
      if (tone === "success") statusNode.classList.add("is-success");
    }

    form?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const password = String(passwordInput?.value || "");
      if (!password) {
        updateStatus("请输入管理密码。", "error");
        passwordInput?.focus();
        return;
      }
      if (submitButton) submitButton.disabled = true;
      updateStatus("正在验证密码并建立 Cookie 会话...", "");
      try {
        const response = await fetch(ADMIN_LOGIN_RUNTIME.loginPath, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Accept": "application/json"
          },
          credentials: "same-origin",
          body: JSON.stringify({ password })
        });
        const payload = await response.json().catch(() => ({}));
        if (response.ok && payload && payload.ok === true) {
          updateStatus("登录成功，正在进入控制台...", "success");
          void fetch((ADMIN_LOGIN_RUNTIME.adminPath || "/admin").replace(/\\/+$/, "") + "/__warm", {
            method: "HEAD",
            credentials: "same-origin",
            cache: "no-store",
            keepalive: true
          }).catch(() => null);
          window.location.assign(ADMIN_LOGIN_RUNTIME.adminPath || "/admin");
          return;
        }
        const baseErrorMessage = payload?.error?.message || payload?.message || (response.status ? ("登录失败（HTTP " + response.status + "）") : "登录失败");
        const rawRemain = payload?.error?.details?.remain ?? payload?.remain;
        const remainingAttempts =
          rawRemain !== null && rawRemain !== undefined && rawRemain !== "" && Number.isFinite(Number(rawRemain))
            ? Math.max(0, Number(rawRemain))
            : null;
        const errorMessage = remainingAttempts === null
          ? baseErrorMessage
          : remainingAttempts > 0
            ? baseErrorMessage + "，还可尝试 " + remainingAttempts + " 次。"
            : baseErrorMessage + "，已达到失败次数上限，请稍后重试。";
        updateStatus(errorMessage, "error");
      } catch (error) {
        updateStatus(error?.message ? ("登录请求失败：" + error.message) : "登录请求失败，请稍后重试。", "error");
      } finally {
        if (submitButton) submitButton.disabled = false;
      }
    });

    passwordInput?.focus();
  </script></body></html>`;
}
