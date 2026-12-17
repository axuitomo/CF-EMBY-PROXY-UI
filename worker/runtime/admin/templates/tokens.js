/**
 * Unified visual design tokens and base primitives shared across all Worker
 * degraded, setup, error, landing, and auth shell HTML views.
 * Palette mirrors the primary Vue admin console (slate-950/900 + cobalt blue).
 */
export const ADMIN_DEGRADED_THEME_CSS = `
:root {
  color-scheme: dark;
  --adm-canvas-top: #0f172a;
  --adm-canvas-base: #020617;
  --adm-surface: rgba(15, 23, 42, 0.94);
  --adm-surface-subtle: rgba(2, 6, 23, 0.56);
  --adm-surface-elevated: rgba(15, 23, 42, 0.78);
  --adm-border: rgba(51, 65, 85, 0.9);
  --adm-border-subtle: rgba(51, 65, 85, 0.65);
  --adm-text: #f8fafc;
  --adm-text-body: #cbd5e1;
  --adm-text-muted: #94a3b8;
  --adm-text-kicker: #93c5fd;
  --adm-accent: #2563eb;
  --adm-accent-hover: #1d4ed8;
  --adm-accent-border: rgba(147, 197, 253, 0.68);
  --adm-accent-glow: rgba(37, 99, 235, 0.28);
  --adm-pill-bg: rgba(59, 130, 246, 0.14);
  --adm-pill-border: rgba(96, 165, 250, 0.34);
  --adm-pill-text: #bfdbfe;
  --adm-danger-bg: rgba(239, 68, 68, 0.14);
  --adm-danger-border: rgba(248, 113, 113, 0.34);
  --adm-danger-text: #fecaca;
  --adm-success-bg: rgba(34, 197, 94, 0.14);
  --adm-success-border: rgba(74, 222, 128, 0.32);
  --adm-success-text: #bbf7d0;
  --adm-warn-bg: rgba(245, 158, 11, 0.14);
  --adm-warn-border: rgba(252, 211, 77, 0.34);
  --adm-warn-text: #fef3c7;
  --adm-radius-card: 24px;
  --adm-radius-panel: 18px;
  --adm-radius-control: 14px;
  --adm-font: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
* {
  box-sizing: border-box;
}
body {
  margin: 0;
  min-height: 100vh;
  background: radial-gradient(circle at top, var(--adm-canvas-top) 0%, var(--adm-canvas-base) 48%, var(--adm-canvas-base) 100%);
  color: var(--adm-text-body);
  font-family: var(--adm-font);
  -webkit-font-smoothing: antialiased;
}
a {
  color: inherit;
  text-decoration: none;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
`;
