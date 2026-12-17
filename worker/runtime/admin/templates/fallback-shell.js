import { escapeHtml } from "../route-model.js";
import { ADMIN_DEGRADED_THEME_CSS } from "./tokens.js";

export const ADMIN_FALLBACK_HTML_TEMPLATE = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover"><link rel="icon" href="/favicon.ico" sizes="any"><title>Emby Proxy Admin Shell</title><script id="admin-bootstrap" type="application/json">__ADMIN_BOOTSTRAP_JSON__</script><style>
  ${ADMIN_DEGRADED_THEME_CSS}
  .admin-fallback-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 32px 18px;
  }
  .admin-fallback-card {
    width: min(100%, 980px);
    border: 1px solid var(--adm-border);
    border-radius: 28px;
    background: var(--adm-surface);
    box-shadow: 0 32px 96px rgba(2, 6, 23, 0.52);
    padding: 28px;
    backdrop-filter: blur(20px);
  }
  .admin-fallback-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    border-radius: 999px;
    padding: 8px 14px;
    background: var(--adm-pill-bg);
    border: 1px solid var(--adm-pill-border);
    color: var(--adm-pill-text);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.14em;
    text-transform: uppercase;
  }
  .admin-fallback-title {
    margin: 20px 0 0;
    font-size: clamp(1.9rem, 4vw, 3rem);
    line-height: 1.08;
    color: var(--adm-text);
  }
  .admin-fallback-copy {
    margin: 14px 0 0;
    max-width: 54rem;
    color: var(--adm-text-body);
    font-size: 15px;
    line-height: 1.8;
  }
  .admin-fallback-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-top: 24px;
  }
  .admin-fallback-stat {
    border: 1px solid var(--adm-border);
    border-radius: 20px;
    background: var(--adm-surface-subtle);
    padding: 16px;
  }
  .admin-fallback-k {
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--adm-text-muted);
  }
  .admin-fallback-v {
    margin-top: 10px;
    font-size: 15px;
    line-height: 1.7;
    color: var(--adm-text);
    word-break: break-word;
  }
  .admin-fallback-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-top: 24px;
  }
  .admin-fallback-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--adm-radius-control);
    padding: 12px 18px;
    font-size: 14px;
    font-weight: 700;
    transition: transform 0.18s ease, background-color 0.18s ease, border-color 0.18s ease;
  }
  .admin-fallback-btn:hover {
    transform: translateY(-1px);
  }
  .admin-fallback-btn-primary {
    background: var(--adm-accent);
    color: #fff;
    border: 1px solid var(--adm-accent-border);
    box-shadow: 0 12px 28px var(--adm-accent-glow);
  }
  .admin-fallback-btn-primary:hover {
    background: var(--adm-accent-hover);
    border-color: var(--adm-text-kicker);
  }
  .admin-fallback-btn-secondary {
    background: var(--adm-surface-elevated);
    color: var(--adm-text);
    border: 1px solid var(--adm-border);
  }
  .admin-fallback-btn-secondary:hover {
    background: rgba(30, 41, 59, 0.85);
  }
  .admin-fallback-panel {
    margin-top: 24px;
    border: 1px solid var(--adm-border);
    border-radius: var(--adm-radius-card);
    background: var(--adm-surface-subtle);
    padding: 20px;
  }
  .admin-fallback-panel h2 {
    margin: 0;
    font-size: 15px;
    color: var(--adm-text);
  }
  .admin-fallback-panel p {
    margin: 10px 0 0;
    font-size: 14px;
    line-height: 1.7;
    color: var(--adm-text-body);
  }
  .admin-fallback-panel details {
    margin-top: 16px;
  }
  .admin-fallback-panel summary {
    cursor: pointer;
    color: var(--adm-text-kicker);
    font-weight: 700;
  }
  .admin-fallback-panel pre {
    overflow: auto;
    margin: 12px 0 0;
    padding: 14px;
    border-radius: 16px;
    background: var(--adm-canvas-base);
    color: var(--adm-text-body);
    font-size: 12px;
    line-height: 1.6;
  }
  .admin-fallback-note {
    margin-top: 16px;
    color: var(--adm-text-muted);
    font-size: 13px;
    line-height: 1.7;
  }
  @media (max-width: 640px) {
    .admin-fallback-shell {
      padding: 18px 12px;
    }
    .admin-fallback-card,
    .admin-fallback-stat,
    .admin-fallback-panel {
      border-radius: 20px;
    }
    .admin-fallback-card {
      padding: 22px;
    }
    .admin-fallback-actions {
      flex-direction: column;
    }
    .admin-fallback-btn {
      width: 100%;
    }
  }
</style></head><body><main class="admin-fallback-shell"><section class="admin-fallback-card"><div class="admin-fallback-pill">Admin Shell</div><h1 class="admin-fallback-title">正在加载管理台</h1><p class="admin-fallback-copy">大多在一两秒内自动完成。如果长时间停在这里，先刷新页面；仍然不行就加 ?setup=1 重新上传与当前 Worker 匹配的 index.html。</p>__INIT_HEALTH_BANNER____ADMIN_APP_ROOT__</section></main></body></html>`;

/**
 * Render the remote shell error sub-view fragment.
 *
 * @param {{ adminPath?: string, setupPath?: string, remoteShellIndexUrl?: string, reasonSummary?: string }} [options]
 */
export function buildAdminRemoteShellErrorHtml(options = {}) {
  const adminPath = String(options.adminPath || "/admin").trim() || "/admin";
  const setupPath =
    String(options.setupPath || `${adminPath}?setup=1`).trim() || `${adminPath}?setup=1`;
  const remoteShellIndexUrl = String(options.remoteShellIndexUrl || "").trim();
  const reasonSummary = String(options.reasonSummary || "").trim();
  return `<style>
  .admin-remote-error-shell {
    max-width: 920px;
    margin: 0 auto;
    padding: 44px 20px 56px;
    color: #0f172a;
  }
  .admin-remote-error-card {
    background: rgba(255, 255, 255, 0.96);
    border: 1px solid rgba(248, 113, 113, 0.24);
    border-radius: 24px;
    box-shadow: 0 24px 80px rgba(15, 23, 42, 0.12);
    overflow: hidden;
  }
  .dark .admin-remote-error-card {
    background: rgba(15, 23, 42, 0.94);
    border-color: rgba(248, 113, 113, 0.34);
    color: #e2e8f0;
  }
  .admin-remote-error-head {
    padding: 30px 30px 22px;
    border-bottom: 1px solid rgba(248, 113, 113, 0.16);
  }
  .admin-remote-error-kicker {
    display: inline-flex;
    align-items: center;
    padding: 7px 12px;
    border-radius: 999px;
    background: rgba(239, 68, 68, 0.12);
    color: #b91c1c;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }
  .dark .admin-remote-error-kicker {
    background: rgba(248, 113, 113, 0.16);
    color: #fecaca;
  }
  .admin-remote-error-title {
    margin: 16px 0 10px;
    font-size: clamp(28px, 4.8vw, 40px);
    line-height: 1.06;
  }
  .admin-remote-error-desc {
    margin: 0;
    color: #475569;
    line-height: 1.8;
  }
  .dark .admin-remote-error-desc {
    color: #cbd5e1;
  }
  .admin-remote-error-body {
    padding: 26px 30px 30px;
  }
  .admin-remote-error-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }
  .admin-remote-error-stat {
    padding: 15px 16px;
    border-radius: 18px;
    background: #f8fafc;
    border: 1px solid rgba(148, 163, 184, 0.18);
  }
  .dark .admin-remote-error-stat {
    background: rgba(2, 6, 23, 0.56);
    border-color: rgba(51, 65, 85, 0.85);
  }
  .admin-remote-error-k {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #64748b;
  }
  .admin-remote-error-v {
    margin-top: 8px;
    font-size: 14px;
    line-height: 1.7;
    color: #0f172a;
    word-break: break-word;
  }
  .dark .admin-remote-error-v {
    color: #f8fafc;
  }
  .admin-remote-error-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin: 22px 0 20px;
  }
  .admin-remote-error-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 12px 18px;
    border-radius: 14px;
    font-weight: 700;
    text-decoration: none;
    transition: transform 0.18s ease, background-color 0.18s ease, border-color 0.18s ease;
  }
  .admin-remote-error-btn:hover {
    transform: translateY(-1px);
  }
  .admin-remote-error-btn-primary {
    background: #2563eb;
    color: #fff;
    border: 1px solid rgba(147, 197, 253, 0.68);
  }
  .admin-remote-error-btn-primary:hover {
    background: #1d4ed8;
  }
  .admin-remote-error-btn-secondary {
    background: #fff;
    border: 1px solid rgba(148, 163, 184, 0.28);
    color: #334155;
  }
  .dark .admin-remote-error-btn-secondary {
    background: rgba(15, 23, 42, 0.78);
    border-color: rgba(51, 65, 85, 0.9);
    color: #e2e8f0;
  }
  .admin-remote-error-note {
    margin: 0;
    color: #64748b;
    line-height: 1.8;
  }
  .dark .admin-remote-error-note {
    color: #94a3b8;
  }
  @media (max-width: 820px) {
    .admin-remote-error-grid {
      grid-template-columns: 1fr;
    }
    .admin-remote-error-head,
    .admin-remote-error-body {
      padding: 22px;
    }
  }
</style>
<div class="admin-remote-error-shell">
  <section class="admin-remote-error-card">
    <div class="admin-remote-error-head">
      <div class="admin-remote-error-kicker">HTML Error</div>
      <h1 class="admin-remote-error-title">管理台 HTML 暂时不可用</h1>
      <p class="admin-remote-error-desc">${escapeHtml(reasonSummary)}</p>
    </div>
    <div class="admin-remote-error-body">
      <div class="admin-remote-error-grid">
        <article class="admin-remote-error-stat"><div class="admin-remote-error-k">错误原因</div><div class="admin-remote-error-v">${escapeHtml(reasonSummary)}</div></article>
        <article class="admin-remote-error-stat"><div class="admin-remote-error-k">本地版本标识</div><div class="admin-remote-error-v">${escapeHtml(remoteShellIndexUrl || "未找到本地 HTML 版本")}</div></article>
      </div>
      <div class="admin-remote-error-actions">
        <a href="${escapeHtml(adminPath)}" class="admin-remote-error-btn admin-remote-error-btn-primary">刷新 /admin</a>
        <a href="${escapeHtml(setupPath)}" class="admin-remote-error-btn admin-remote-error-btn-secondary">重新上传 index.html</a>
      </div>
      <p class="admin-remote-error-note">如果这里继续报错，请重新上传与当前 Worker 匹配的 index.html。</p>
    </div>
  </section>
</div>`;
}

/**
 * Render the manual HTML index upload gate fragment aligned with unified console styling.
 *
 * @param {{ hasLocalUpload?: boolean, runtimePayload?: string }} [options]
 */
export function buildAdminIndexSetupHtml(options = {}) {
  const hasLocalUpload = options.hasLocalUpload === true;
  const runtimePayload = String(options.runtimePayload || "{}");
  return `<style>
  .admin-gate-shell {
    max-width: 720px;
    margin: 0 auto;
    padding: 40px 20px 56px;
    color: #0f172a;
  }
  .admin-gate-card {
    background: rgba(255, 255, 255, 0.96);
    border: 1px solid #dbe3ee;
    border-radius: 22px;
    box-shadow: 0 24px 70px rgba(15, 23, 42, 0.14);
    overflow: hidden;
  }
  .dark .admin-gate-card {
    background: rgba(15, 23, 42, 0.94);
    border-color: rgba(51, 65, 85, 0.9);
    color: #e2e8f0;
  }
  .admin-gate-head {
    padding: 26px 26px 20px;
    border-bottom: 1px solid #e2e8f0;
  }
  .dark .admin-gate-head {
    border-color: rgba(51, 65, 85, 0.72);
  }
  .admin-gate-kicker {
    display: inline-flex;
    align-items: center;
    margin: 0 0 10px;
    padding: 6px 12px;
    border-radius: 999px;
    background: rgba(37, 99, 235, 0.1);
    border: 1px solid rgba(59, 130, 246, 0.26);
    color: #1d4ed8;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }
  .dark .admin-gate-kicker {
    background: rgba(59, 130, 246, 0.14);
    border-color: rgba(96, 165, 250, 0.34);
    color: #bfdbfe;
  }
  .admin-gate-title {
    margin: 0;
    font-size: 24px;
    line-height: 1.3;
  }
  .admin-gate-body {
    padding: 26px;
    display: grid;
    gap: 18px;
  }
  .admin-gate-field {
    display: grid;
    gap: 8px;
    min-width: 0;
  }
  .admin-gate-label {
    font-size: 13px;
    font-weight: 700;
    color: #475569;
  }
  .dark .admin-gate-label {
    color: #cbd5e1;
  }
  .admin-gate-input {
    width: 100%;
    min-width: 0;
    padding: 12px 14px;
    border-radius: 14px;
    border: 1px solid #cbd5e1;
    background: #fff;
    color: #0f172a;
    font-size: 14px;
    outline: none;
  }
  .dark .admin-gate-input {
    background: rgba(2, 6, 23, 0.56);
    color: #f8fafc;
    border-color: rgba(51, 65, 85, 0.9);
  }
  .admin-gate-input:focus {
    border-color: #2563eb;
    box-shadow: 0 0 0 4px rgba(37, 99, 235, 0.2);
  }
  .admin-gate-hint {
    font-size: 12px;
    line-height: 1.6;
    color: #64748b;
    overflow-wrap: anywhere;
  }
  .dark .admin-gate-hint {
    color: #94a3b8;
  }
  .admin-gate-status {
    min-height: 44px;
    padding: 12px 14px;
    border-radius: 14px;
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    color: #475569;
    line-height: 1.6;
    overflow-wrap: anywhere;
  }
  .dark .admin-gate-status {
    background: rgba(2, 6, 23, 0.56);
    border-color: rgba(51, 65, 85, 0.85);
    color: #cbd5e1;
  }
  .admin-gate-status.is-error {
    background: #fff1f2;
    border-color: #fecdd3;
    color: #be123c;
  }
  .dark .admin-gate-status.is-error {
    background: rgba(239, 68, 68, 0.14);
    border-color: rgba(248, 113, 113, 0.34);
    color: #fecaca;
  }
  .admin-gate-status.is-success {
    background: #ecfdf5;
    border-color: #a7f3d0;
    color: #166534;
  }
  .dark .admin-gate-status.is-success {
    background: rgba(34, 197, 94, 0.14);
    border-color: rgba(74, 222, 128, 0.32);
    color: #bbf7d0;
  }
  .admin-gate-actions {
    display: flex;
    justify-content: flex-end;
  }
  .admin-gate-btn {
    min-height: 44px;
    padding: 11px 18px;
    border: 1px solid rgba(147, 197, 253, 0.68);
    border-radius: 14px;
    background: #2563eb;
    color: #fff;
    font-size: 14px;
    font-weight: 700;
    box-shadow: 0 12px 28px rgba(37, 99, 235, 0.24);
    cursor: pointer;
    transition: background-color 0.18s ease, transform 0.18s ease;
  }
  .admin-gate-btn:hover {
    background: #1d4ed8;
    transform: translateY(-1px);
  }
  .admin-gate-btn:disabled {
    cursor: wait;
    opacity: 0.65;
    transform: none;
  }
  @media (max-width: 640px) {
    .admin-gate-shell {
      padding: 24px 12px 40px;
    }
    .admin-gate-head,
    .admin-gate-body {
      padding: 18px;
    }
    .admin-gate-actions,
    .admin-gate-btn {
      width: 100%;
    }
  }
</style>
<div class="admin-gate-shell">
  <section class="admin-gate-card">
    <header class="admin-gate-head">
      <p class="admin-gate-kicker">Index Source</p>
      <h1 class="admin-gate-title">上传管理台 HTML</h1>
    </header>
    <form id="admin-index-gate-form" class="admin-gate-body" novalidate>
      <label class="admin-gate-field">
        <span class="admin-gate-label">HTML 文件 (.html)</span>
        <input id="admin-gate-local-file" class="admin-gate-input" type="file" accept=".html,text/html" required />
        <span id="admin-gate-local-hint" class="admin-gate-hint">文件上限 2 MiB</span>
      </label>
      <div id="admin-gate-status" class="admin-gate-status${hasLocalUpload ? " is-success" : ""}" role="status" aria-live="polite">${hasLocalUpload ? "当前已有 HTML 版本，可上传新文件替换。" : "请选择管理台 HTML 文件。"}</div>
      <div class="admin-gate-actions">
        <button id="admin-gate-submit" type="submit" class="admin-gate-btn">上传并进入管理台</button>
      </div>
    </form>
  </section>
</div>
<script>
  const ADMIN_INDEX_GATE_RUNTIME = ${runtimePayload};
  const gateForm = document.getElementById("admin-index-gate-form");
  const localFileInput = document.getElementById("admin-gate-local-file");
  const localFileHint = document.getElementById("admin-gate-local-hint");
  const submitButton = document.getElementById("admin-gate-submit");
  const gateStatus = document.getElementById("admin-gate-status");
  function setGateStatus(message, tone) {
    if (!gateStatus) return;
    gateStatus.textContent = message || "";
    gateStatus.classList.remove("is-error", "is-success");
    if (tone === "error") gateStatus.classList.add("is-error");
    if (tone === "success") gateStatus.classList.add("is-success");
  }
  function formatFileSize(bytes) {
    const value = Number(bytes) || 0;
    return value >= 1024 * 1024
      ? (value / (1024 * 1024)).toFixed(2) + " MiB"
      : Math.max(0, Math.round(value / 1024)) + " KiB";
  }
  function validateFile(file) {
    if (!file) return "请选择管理台 HTML 文件。";
    if (file.size > 2 * 1024 * 1024) return "文件超过 2 MiB 上限。";
    return "";
  }
  localFileInput?.addEventListener("change", () => {
    const file = localFileInput.files?.[0];
    const error = validateFile(file);
    if (localFileHint) localFileHint.textContent = file ? file.name + " · " + formatFileSize(file.size) : "文件上限 2 MiB";
    setGateStatus(error || ("已选择 " + file.name + "。"), error ? "error" : "success");
  });
  gateForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = localFileInput?.files?.[0];
    const validationError = validateFile(file);
    if (validationError) {
      setGateStatus(validationError, "error");
      localFileInput?.focus();
      return;
    }
    if (submitButton) submitButton.disabled = true;
    if (localFileInput) localFileInput.disabled = true;
    setGateStatus("正在上传并校验 HTML...", "");
    let redirecting = false;
    try {
      const response = await fetch(ADMIN_INDEX_GATE_RUNTIME.adminPath || "/admin", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({
          action: "uploadAdminIndex",
          fileName: file.name,
          indexHtml: await file.text()
        })
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        const message = payload?.message || payload?.error?.message || payload?.error || ("上传失败（HTTP " + response.status + "）");
        throw new Error(String(message || "上传失败"));
      }
      redirecting = true;
      setGateStatus("HTML 已更新，正在进入管理台...", "success");
      window.location.assign(ADMIN_INDEX_GATE_RUNTIME.adminPath || "/admin");
    } catch (error) {
      setGateStatus(error?.message ? "上传失败：" + error.message : "上传失败，请稍后重试。", "error");
    } finally {
      if (!redirecting) {
        if (submitButton) submitButton.disabled = false;
        if (localFileInput) localFileInput.disabled = false;
      }
    }
  });
</script>`;
}
