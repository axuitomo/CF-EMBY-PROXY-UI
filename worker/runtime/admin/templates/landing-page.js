import { escapeHtml } from "../route-model.js";
import { ADMIN_DEGRADED_THEME_CSS } from "./tokens.js";

export const LANDING_PAGE_STYLE_HTML = `<style>
  ${ADMIN_DEGRADED_THEME_CSS}
  .landing-shell {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 48px 24px;
  }
  .landing-card {
    width: min(100%, 1080px);
    border: 1px solid var(--adm-border);
    border-radius: 28px;
    background: var(--adm-surface);
    box-shadow: 0 28px 90px rgba(2, 6, 23, 0.5);
    backdrop-filter: blur(20px);
    overflow: hidden;
  }
  .landing-grid {
    display: grid;
    gap: 0;
  }
  .landing-primary,
  .landing-side {
    padding: 36px;
  }
  .landing-primary {
    text-align: left;
  }
  .landing-side {
    border-top: 1px solid var(--adm-border);
    background: var(--adm-surface-subtle);
  }
  .landing-pill {
    display: inline-flex;
    align-items: center;
    border: 1px solid var(--adm-pill-border);
    border-radius: 999px;
    background: var(--adm-pill-bg);
    padding: 6px 12px;
    color: var(--adm-pill-text);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.14em;
    text-transform: uppercase;
  }
  .landing-title {
    margin: 20px 0 0;
    font-size: clamp(2rem, 4vw, 3.1rem);
    line-height: 1.1;
    color: var(--adm-text);
  }
  .landing-text {
    margin: 16px 0 0;
    font-size: 15px;
    line-height: 1.8;
    color: var(--adm-text-body);
  }
  .landing-text-muted {
    color: var(--adm-text-muted);
  }
  .landing-highlight {
    font-weight: 700;
    color: var(--adm-text);
  }
  .landing-actions {
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-top: 32px;
  }
  .landing-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--adm-radius-control);
    padding: 13px 20px;
    font-size: 14px;
    font-weight: 700;
    transition: background-color 0.18s ease, border-color 0.18s ease, transform 0.18s ease;
  }
  .landing-btn:hover {
    transform: translateY(-1px);
  }
  .landing-btn-primary {
    border: 1px solid var(--adm-accent-border);
    background: var(--adm-accent);
    color: #fff;
    box-shadow: 0 12px 28px var(--adm-accent-glow);
  }
  .landing-btn-primary:hover {
    border-color: var(--adm-text-kicker);
    background: var(--adm-accent-hover);
  }
  .landing-btn-secondary {
    border: 1px solid var(--adm-border);
    background: var(--adm-surface-elevated);
    color: var(--adm-text);
  }
  .landing-btn-secondary:hover {
    background: rgba(30, 41, 59, 0.85);
  }
  .landing-notes {
    border: 1px solid var(--adm-border);
    border-radius: 22px;
    background: var(--adm-surface-elevated);
    padding: 24px;
  }
  .landing-notes-title {
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--adm-text-muted);
  }
  .landing-note-list {
    margin: 16px 0 0;
    padding-left: 18px;
    color: var(--adm-text-body);
    font-size: 14px;
    line-height: 1.75;
  }
  .landing-note-list li + li {
    margin-top: 12px;
  }
  .landing-banner {
    margin-bottom: 16px;
    border: 1px solid var(--adm-warn-border);
    border-radius: 16px;
    background: var(--adm-warn-bg);
    padding: 14px 16px;
    color: var(--adm-warn-text);
  }
  .landing-banner-title {
    font-size: 14px;
    font-weight: 700;
    color: var(--adm-warn-text);
  }
  .landing-banner-text {
    margin-top: 6px;
    font-size: 12px;
    line-height: 1.6;
    color: var(--adm-warn-text);
  }
  @media (min-width: 900px) {
    .landing-grid {
      grid-template-columns: minmax(0, 1.1fr) minmax(320px, 0.9fr);
    }
    .landing-primary,
    .landing-side {
      padding: 40px;
    }
    .landing-side {
      border-top: 0;
      border-left: 1px solid var(--adm-border);
    }
  }
  @media (min-width: 640px) {
    .landing-actions {
      flex-direction: row;
    }
  }
  @media (max-width: 639px) {
    .landing-shell {
      padding: 24px 16px;
    }
    .landing-card,
    .landing-notes {
      border-radius: 22px;
    }
    .landing-primary,
    .landing-side {
      padding: 24px;
    }
    .landing-btn {
      width: 100%;
    }
  }
</style>`;

/**
 * Render the root landing document HTML.
 *
 * @param {{ appVersion?: string, adminPath?: string, initBannerHtml?: string }} [options]
 */
export function renderLandingPageHtml(options = {}) {
  const appVersion = escapeHtml(options.appVersion || "");
  const adminPath = escapeHtml(options.adminPath || "/admin");
  const initBannerHtml = String(options.initBannerHtml || "");
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><title>Emby Proxy V${appVersion}</title>${LANDING_PAGE_STYLE_HTML}</head><body><main class="landing-shell"><section class="landing-card"><div class="landing-grid"><div class="landing-primary">${initBannerHtml}<div class="landing-pill">Headless Edge Relay</div><h1 class="landing-title">Emby Proxy V${appVersion}</h1><p class="landing-text">为了极致优化视频代理性能，根路径默认只保留无头中继与说明壳；真正的管理台入口固定收口到 <span class="landing-highlight">${adminPath}</span>，并由 Worker 读取随部署发布或已上传的 <code>index.html</code> 返回。</p><div class="landing-actions"><a href="${adminPath}" class="landing-btn landing-btn-primary">访问 ${adminPath}</a><a href="https://github.com/axuitomo/CF-EMBY-PROXY-UI" target="_blank" rel="noopener noreferrer" class="landing-btn landing-btn-secondary">查看项目说明</a></div></div><div class="landing-side"><div class="landing-notes"><div class="landing-notes-title">Routing Notes</div><ul class="landing-note-list"><li>根路径仅提供静态说明页，不承载实时配置数据。</li><li><code>${adminPath}</code> 只负责返回管理台壳与 bootstrap，动态数据继续走 <code>POST ${adminPath}</code> API。</li><li>正式真相源固定为 <code>frontend/</code>、<code>worker.js</code> 与 <code>worker.md</code>。</li><li>媒体代理、日志与 KV / D1 逻辑保持原 Worker 主链路不变。</li></ul></div></div></div></section></main></body></html>`;
}
