(() => {
  if (window.__ADMIN_RUNTIME_ENHANCEMENTS_READY__) return;
  window.__ADMIN_RUNTIME_ENHANCEMENTS_READY__ = true;
  installAdminBootstrapFetchDedupe();

  const enqueue =
    typeof window.requestAnimationFrame === "function"
      ? window.requestAnimationFrame.bind(window)
      : (callback) => window.setTimeout(callback, 16);
  const brandIconSvg =
    '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M7.25 5.75h9.5" stroke="currentColor" stroke-width="2.15" stroke-linecap="round"/><path d="M7.25 12h6.75" stroke="currentColor" stroke-width="2.15" stroke-linecap="round"/><path d="M7.25 18.25h9.5" stroke="currentColor" stroke-width="2.15" stroke-linecap="round"/><path d="M7.25 5.75v12.5" stroke="currentColor" stroke-width="2.15" stroke-linecap="round"/></svg>';
  const wikiTutorialUrl = "https://wiki.8081666.xyz/新手教程";

  const UI_SKIN_STORAGE_KEY = "adminUiSkin";
  const UI_SKIN_CLASSIC = "classic";
  const UI_SKIN_CLAUDE = "claude";
  const UI_SKIN_OPTION_BASE = "px-4 py-2 rounded-control border text-sm font-medium";
  const UI_SKIN_OPTION_ON =
    "border-brand-300 bg-brand-50 text-brand-700 dark:border-slate-600 dark:bg-slate-800 dark:text-white";
  const UI_SKIN_OPTION_OFF =
    "border-slate-200 bg-white text-slate-600 hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-slate-600 dark:hover:bg-slate-800 dark:hover:text-white";
  const UI_SKIN_FONT_LINKS = [
    { rel: "preconnect", href: "https://fonts.googleapis.com" },
    { rel: "preconnect", href: "https://fonts.gstatic.com", crossOrigin: "anonymous" },
    {
      rel: "stylesheet",
      href: "https://fonts.googleapis.com/css2?family=Noto+Serif+SC:wght@500;600;700&family=JetBrains+Mono:wght@400;500&family=Nunito:wght@400;500;600;700&family=DM+Mono:wght@400;500&display=swap",
    },
    { rel: "stylesheet", href: "https://unpkg.com/lxgw-wenkai-screen-webfont@1.7.0/style.css" },
  ];

  function readStoredUiSkin() {
    try {
      return localStorage.getItem(UI_SKIN_STORAGE_KEY) === UI_SKIN_CLAUDE
        ? UI_SKIN_CLAUDE
        : UI_SKIN_CLASSIC;
    } catch {
      return UI_SKIN_CLASSIC;
    }
  }

  function normalizeUiSkin(skin = "") {
    return skin === UI_SKIN_CLAUDE ? UI_SKIN_CLAUDE : UI_SKIN_CLASSIC;
  }

  // 服务端把皮肤注入运行时 bootstrap，首帧就能按 KV 配置落主题，不用等 app 启动。
  function readBootstrapUiSkin() {
    try {
      const skin = window.__ADMIN_BOOTSTRAP__?.adminUiSkin;
      return skin === UI_SKIN_CLASSIC || skin === UI_SKIN_CLAUDE ? skin : "";
    } catch {
      return "";
    }
  }

  function ensureUiSkinFonts() {
    if (typeof document?.createElement !== "function" || !document?.head) return;
    if (document.head.querySelector('link[data-admin-skin-font="1"]')) return;
    for (const item of UI_SKIN_FONT_LINKS) {
      const link = document.createElement("link");
      link.setAttribute("data-admin-skin-font", "1");
      link.rel = item.rel;
      link.href = item.href;
      if (item.crossOrigin) link.crossOrigin = item.crossOrigin;
      document.head.appendChild(link);
    }
  }

  function applyUiSkin(skin, options = {}) {
    const next = normalizeUiSkin(skin);
    if (next === UI_SKIN_CLAUDE) ensureUiSkinFonts();
    document?.documentElement?.setAttribute?.("data-theme", next);
    if (options.persist) {
      try {
        localStorage.setItem(UI_SKIN_STORAGE_KEY, next);
      } catch {}
    }
    return next;
  }

  function resolveCurrentUiSkin(app = window.App) {
    const serverSkin = app?.runtimeConfig?.adminUiSkin;
    if (serverSkin === UI_SKIN_CLASSIC || serverSkin === UI_SKIN_CLAUDE) return serverSkin;
    if (app?.uiSkin === UI_SKIN_CLAUDE) return UI_SKIN_CLAUDE;
    if (document?.documentElement?.getAttribute?.("data-theme") === UI_SKIN_CLAUDE)
      return UI_SKIN_CLAUDE;
    return readStoredUiSkin();
  }

  // 皮肤存 KV；app 拿到 bootstrap 配置后，本机缓存与服务器不一致时以服务器为准。
  function syncServerUiSkin(app = window.App) {
    const serverSkin = app?.runtimeConfig?.adminUiSkin;
    if (serverSkin !== UI_SKIN_CLASSIC && serverSkin !== UI_SKIN_CLAUDE) return;
    if (app?.uiSkin === serverSkin) return;
    if (typeof app?.setUiSkin === "function") app.setUiSkin(serverSkin);
    else applyUiSkin(serverSkin, { persist: true });
  }

  // 皮肤是整份配置写入，必须过乐观锁：连续点击、同一页面上的设置保存、其它设备的改动
  // 都会让版本号对不上。皮肤本身只是单字段开关，冲突时取一份最新配置与版本号再写一次即可，
  // 不该把「配置版本已变化」甩给用户；同时串行化，避免两次并发写互相踩版本号。
  const uiSkinSaveState = { running: false, target: "", saved: "" };

  // 面板拿到服务端配置之前 runtimeConfig 是空对象，这时任何 saveConfig 都会把「本机默认值」写进 KV
  // （2026-11-04 整份全局设置被重置就是这么发生的：bootstrap 卡住 90 秒，期间点了皮肤开关）。
  // 写操作因此先过水合闸；bootstrap 成功拿到非空 config 才放行。
  const CONFIG_HYDRATION_REQUIRED_ACTIONS = new Set([
    "saveConfig",
    "importSettings",
    "importFull",
    "tidyKvData",
  ]);
  // 面板水合后 runtimeConfig 有 70+ 个字段；皮肤点击会先乐观写一个 adminUiSkin 进去，
  // 所以「非空」不算水合，必须到量级才算拿到了服务端配置。
  const CONFIG_HYDRATED_MIN_FIELDS = 20;
  let adminConfigHydrated = false;

  function hasConfigFields(config) {
    return (
      !!config &&
      typeof config === "object" &&
      Object.keys(config).length >= CONFIG_HYDRATED_MIN_FIELDS
    );
  }

  function isAdminConfigHydrated(app) {
    if (adminConfigHydrated) return true;
    const config = app?.runtimeConfig;
    // 没有 runtimeConfig 的调用方（脚本、单测里的假 app）不是管理端面板，不在这里拦；
    // 面板的初始状态恰好是空对象，那个才是这次事故的入口。
    if (!config || typeof config !== "object") return true;
    if (hasConfigFields(config)) {
      adminConfigHydrated = true;
      return true;
    }
    return false;
  }

  function markAdminConfigHydrated() {
    adminConfigHydrated = true;
    clearConfigHydrationBanner();
  }

  function clearConfigHydrationBanner() {
    const bar = document?.getElementById?.("admin-config-hydration");
    if (bar) bar.remove();
  }

  function showConfigHydrationBanner() {
    if (typeof document === "undefined" || !document.body) return;
    if (document.getElementById("admin-config-hydration")) return;
    const bar = document.createElement("div");
    bar.id = "admin-config-hydration";
    bar.setAttribute("role", "alert");
    bar.style.cssText =
      "position:fixed;left:0;right:0;top:0;z-index:2147483000;display:flex;flex-wrap:wrap;gap:.5rem .75rem;" +
      "align-items:center;justify-content:center;padding:.5rem .75rem;font-size:13px;line-height:1.4;" +
      "background:#b45309;color:#fff;box-shadow:0 2px 10px rgba(0,0,0,.25)";
    const text = document.createElement("span");
    text.textContent = "配置尚未加载完成，已阻止一切写入；下面的设置不是服务器上的真实值。";
    const retry = document.createElement("button");
    retry.type = "button";
    retry.textContent = "重新加载";
    retry.style.cssText =
      "background:#fff;color:#b45309;border:0;border-radius:6px;padding:.2rem .6rem;font-weight:600;cursor:pointer";
    retry.addEventListener("click", () => navigateWithAdminCacheBust());
    bar.append(text, retry);
    document.body.appendChild(bar);
  }

  async function saveUiSkinConfig(app, skin, config, expectedRevision) {
    const base = config && typeof config === "object" ? config : app?.runtimeConfig || {};
    // 只带皮肤字段的补丁在服务端会把其余字段补成默认值：没有完整配置基线时宁可不写。
    if (!isAdminConfigHydrated(app) || Object.keys(base).length === 0) {
      console.warn("skip ui skin save: admin config is not hydrated yet");
      return null;
    }
    return await app.apiCall("saveConfig", {
      config: { ...base, adminUiSkin: skin },
      expectedConfigRevision: String(expectedRevision || ""),
      meta: { section: "ui", source: "skin" },
    });
  }

  // 只能拿服务端的当前版本，本地 adminRevisions 正是过期的那一份。
  async function readUiSkinSaveBase(app) {
    const bootstrap = await app.apiCall("getSettingsBootstrap", { forceRefresh: true });
    return {
      config: bootstrap?.config && typeof bootstrap.config === "object" ? bootstrap.config : null,
      revision: String(bootstrap?.revisions?.configRevision || ""),
    };
  }

  async function persistUiSkinPreference(app, skin) {
    if (typeof app?.apiCall !== "function") return;
    uiSkinSaveState.target = normalizeUiSkin(skin);
    if (uiSkinSaveState.running) return;
    uiSkinSaveState.running = true;
    try {
      while (true) {
        const target = uiSkinSaveState.target;
        // 保存中的点击只记最后一次选择：已经落地或已被更晚的选择覆盖就退出。
        if (!target || target === uiSkinSaveState.saved) break;
        uiSkinSaveState.target = "";
        let result;
        try {
          result = await saveUiSkinConfig(
            app,
            target,
            app.runtimeConfig,
            app.adminRevisions?.configRevision,
          );
        } catch (error) {
          if (String(error?.code || "").toUpperCase() !== "CONFIG_REVISION_CONFLICT") throw error;
          const fresh = await readUiSkinSaveBase(app);
          result = await saveUiSkinConfig(app, target, fresh.config, fresh.revision);
        }
        if (!result) break;
        uiSkinSaveState.saved = normalizeUiSkin(result?.config?.adminUiSkin || target);
        if (result?.revisions && typeof app.applyAdminRevisions === "function")
          app.applyAdminRevisions(result.revisions);
        if (app.runtimeConfig && typeof app.runtimeConfig === "object")
          app.runtimeConfig.adminUiSkin = uiSkinSaveState.saved;
      }
    } catch (error) {
      console.error("ui skin save failed", error);
      if (typeof app?.showMessage === "function")
        app.showMessage(
          "界面主题已在本机生效，但保存到 Worker 配置失败：" + (error?.message || "未知错误"),
          { tone: "warning", modal: true },
        );
    } finally {
      uiSkinSaveState.running = false;
    }
  }

  function syncThemeSkinPanel(app = window.App) {
    const root = document?.getElementById?.("admin-theme-skin-root");
    if (!root) return;
    if (!root.dataset.adminThemeSkinReady) {
      root.dataset.adminThemeSkinReady = "1";
      root.innerHTML =
        '<div class="ui-block-head"><div><div class="ui-section-kicker">Theme</div><div class="ui-section-title">界面主题</div></div><span class="ui-chip-muted">全局</span></div>' +
        '<p class="text-xs text-slate-500 mb-3 ml-6">切换管理界面的视觉主题，保存到 Worker 配置后对所有管理端生效，当前浏览器立即应用。</p>' +
        '<div class="ml-6 flex flex-wrap gap-2" role="group" aria-label="界面主题">' +
        '<button type="button" data-admin-skin-option="classic">经典蓝</button>' +
        '<button type="button" data-admin-skin-option="claude">暖纸</button>' +
        "</div>";
      root.querySelectorAll("[data-admin-skin-option]").forEach((button) => {
        button.addEventListener("click", () => {
          const next = normalizeUiSkin(button.getAttribute("data-admin-skin-option"));
          applyUiSkin(next);
          if (typeof app?.setUiSkin === "function") app.setUiSkin(next);
          else applyUiSkin(next, { persist: true });
          // 先乐观更新运行时配置，避免下一帧的 syncServerUiSkin 把选择回滚成旧值。
          if (app?.runtimeConfig && typeof app.runtimeConfig === "object")
            app.runtimeConfig.adminUiSkin = next;
          syncThemeSkinPanel(app);
          persistUiSkinPreference(app, next);
        });
      });
    }
    const active = resolveCurrentUiSkin(app);
    root.querySelectorAll("[data-admin-skin-option]").forEach((button) => {
      const isActive = button.getAttribute("data-admin-skin-option") === active;
      button.setAttribute("aria-pressed", isActive ? "true" : "false");
      button.className =
        UI_SKIN_OPTION_BASE + " " + (isActive ? UI_SKIN_OPTION_ON : UI_SKIN_OPTION_OFF);
    });
  }

  // 主题模式存在 localStorage，但 dark 类原本只由 app 挂载时的 bundle 落。
  // 放进 head 阶段后，首帧主题不再依赖 Vue 运行时是否成功起来。
  // 'theme' 与 bundle 的 UI_STORAGE_KEYS.theme 同值。
  function resolveInitialUiThemeMode() {
    let stored = "";
    try {
      stored = localStorage.getItem("theme");
    } catch {}
    if (stored === "dark" || stored === "light") return stored;
    try {
      return window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
    } catch {
      return "light";
    }
  }

  function applyUiThemeMode(mode) {
    const isDark = mode === "dark";
    for (const target of [document?.documentElement, document?.body]) {
      if (!target?.classList) continue;
      target.classList.remove("dark", "light");
      if (isDark) target.classList.add("dark");
    }
  }

  try {
    applyUiThemeMode(resolveInitialUiThemeMode());
  } catch (error) {
    console.error("ui theme init failed", error);
  }

  try {
    const bootstrapSkin = readBootstrapUiSkin();
    if (bootstrapSkin) applyUiSkin(bootstrapSkin, { persist: true });
    else applyUiSkin(readStoredUiSkin());
  } catch (error) {
    console.error("ui skin init failed", error);
  }

  const shellHookSelector =
    '[data-admin-toolbar-group="title"],[data-admin-toolbar-group="actions"],[data-admin-page-title="1"],[data-admin-brand-shell="1"],[data-admin-brand-title="1"],[data-admin-brand-mark="1"],#view-dashboard,#view-nodes,#view-logs,#view-settings,#node-modal';
  let iconFrameId = 0;
  let shellFrameId = 0;
  let nodeModalWasOpen = false;
  let patchedSafetyContractApp = null;
  let tmdbPatchedApp = null;
  const dashboardTrafficState = {
    period: "day",
    daily: null,
    monthly: null,
    monthlyPeriodKey: "",
    monthlyExpiresAt: 0,
    monthlyAvailable: false,
    pending: false,
  };
  const DASHBOARD_MONTHLY_TRAFFIC_CLIENT_TTL_MS = 30 * 60 * 1000;
  // 四层仪表盘请求合并成一次快照读取；60 秒内重复进出直接复用上次结果。
  const DASHBOARD_LAYER_CACHE_TTL_MS = 60 * 1000;
  // 保存后服务端已把完整 config 回传，设置页短时间内不必再拉 bootstrap。
  const SETTINGS_BOOTSTRAP_CACHE_TTL_MS = 10 * 1000;
  // 日志第一页的重复进入不发请求；超过 30 秒或筛选变化才重新拉取。
  const LOG_PAGE_ONE_CACHE_TTL_MS = 30 * 1000;
  const logPageOneCacheState = { signature: "", at: 0 };
  const dashboardLayerState = {
    loadSeq: 0,
    statsLoadedAt: 0,
    runtimeLoadedAt: 0,
    hotspotLoadedAt: 0,
    statsLoading: false,
    runtimeLoading: false,
    hotspotLoading: false,
  };

  function normalizeHostPrefixDnsHostname(value = "") {
    const rawText = String(value || "")
      .trim()
      .toLowerCase();
    if (!rawText) return "";
    const text = rawText.endsWith(".") ? rawText.slice(0, -1) : rawText;
    if (!text || text.length > 253 || text.endsWith(".")) return "";
    if (/\s|[:/@*?#\\]/.test(text)) return "";
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) {
      const parts = text.split(".").map(Number);
      if (parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) return "";
    }
    const labels = text.split(".");
    if (
      labels.some(
        (label) =>
          !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
      )
    )
      return "";
    return text;
  }

  function isHostPrefixNodeLinkActive(app, node = {}) {
    const entryMode = String(node?.entryMode || "")
      .trim()
      .toLowerCase();
    return (
      entryMode === "host_prefix" &&
      app?.runtimeConfig?.enableHostPrefixProxy === true &&
      !!normalizeHostPrefixDnsHostname(app?.hostDomain)
    );
  }

  function shouldRetainDashboardD1WriteHotspot(hotspot) {
    if (!hotspot || typeof hotspot !== "object") return false;
    return (
      String(hotspot.status || "")
        .trim()
        .toLowerCase() !== "idle"
    );
  }

  function retainDashboardD1WriteHotspotInStats(stats, hotspot) {
    const payload = stats && typeof stats === "object" ? stats : {};
    if (!shouldRetainDashboardD1WriteHotspot(hotspot)) return payload;
    return { ...payload, d1WriteHotspot: hotspot };
  }
  const workerHtmlUpdateState = {
    root: null,
    workerFile: null,
    indexFile: null,
    submitting: false,
    status: "必须同时选择 Worker 脚本和 HTML 文件。",
    tone: "",
  };
  function canRenderIcons() {
    return !!window.lucide && typeof window.lucide.createIcons === "function";
  }

  /** @param {Element | Document | null} [root] */
  function renderIcons(root = document.body) {
    if (!canRenderIcons()) return false;
    try {
      if (root && root.nodeType === Node.ELEMENT_NODE) {
        window.lucide.createIcons({ root });
      } else {
        window.lucide.createIcons({});
      }
      return true;
    } catch (error) {
      console.error("admin runtime lucide refresh failed", error);
      return false;
    }
  }

  /** @param {Element | Document | null} [root] */
  function scheduleIconRefresh(root = document.body) {
    if (iconFrameId) return;
    iconFrameId = enqueue(() => {
      iconFrameId = 0;
      renderIcons(root);
    });
  }

  const SENSITIVE_VALUE_PLACEHOLDER = "********";

  function setSensitiveInputVisibility(input, button, revealed) {
    if (!input || !button) return;
    input.type = revealed ? "text" : "password";
    button.setAttribute("aria-pressed", revealed ? "true" : "false");
    button.setAttribute("aria-label", revealed ? "隐藏敏感信息" : "显示敏感信息");
    button.setAttribute("title", revealed ? "隐藏敏感信息" : "显示敏感信息");
    button.innerHTML =
      '<i data-lucide="' +
      (revealed ? "eye-off" : "eye") +
      '" class="h-4 w-4" aria-hidden="true"></i>';
    scheduleIconRefresh(button);
  }

  function syncSensitiveInputPresentation(input, hint = "") {
    if (!input) return;
    const normalizedHint = String(hint || "").trim();
    input.placeholder = SENSITIVE_VALUE_PLACEHOLDER;
    input.dataset.sensitiveHint = normalizedHint;
    if (normalizedHint) input.setAttribute("title", normalizedHint);
    else input.removeAttribute("title");
    input
      .closest?.("[data-sensitive-input-toggle]")
      ?.querySelector?.("button")
      ?.toggleAttribute("disabled", input.disabled === true);
  }

  function mountSensitiveInputToggle(input) {
    if (!input || input.readOnly || input.dataset.sensitiveToggleBound === "true") return;
    const basePlaceholder = input.getAttribute("placeholder") || "";
    input.dataset.sensitiveToggleBound = "true";
    syncSensitiveInputPresentation(input, basePlaceholder);
    input.setAttribute("aria-label", input.getAttribute("aria-label") || "敏感信息");

    const parent = input.parentElement;
    if (!parent) return;
    const wrapper = document.createElement("span");
    wrapper.setAttribute("data-sensitive-input-toggle", "1");
    wrapper.style.cssText = "position:relative;display:block;min-width:0;";
    parent.insertBefore(wrapper, input);
    wrapper.appendChild(input);
    input.style.paddingRight = "2.75rem";

    const button = document.createElement("button");
    button.type = "button";
    button.className =
      "absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-8 w-8 items-center justify-center text-slate-400 transition hover:text-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-500/30 disabled:cursor-not-allowed disabled:opacity-50 dark:text-slate-500 dark:hover:text-sky-300";
    button.disabled = input.disabled;
    button.addEventListener("click", () => {
      setSensitiveInputVisibility(input, button, input.type === "password");
    });
    wrapper.appendChild(button);
    setSensitiveInputVisibility(input, button, false);
    syncSensitiveInputPresentation(input, basePlaceholder);
  }

  function mountSensitiveInputToggles(root = document) {
    root
      ?.querySelectorAll?.('input[type="password"]:not([readonly])')
      .forEach((input) => mountSensitiveInputToggle(input));
  }

  function scheduleShellRefresh() {
    if (shellFrameId) return;
    shellFrameId = enqueue(() => {
      shellFrameId = 0;
      syncServerUiSkin(window.App);
      applyBrandEnhancements();
      applyToolbarEnhancements();
      applyLayoutEnhancements();
      applySafetyContractEnhancements();
      patchThemeTransitionMethods(window.App);
      patchDnsIpPoolDeleteMethods(window.App);
      mountSensitiveInputToggles(document);
      syncDashboardTrafficToggle(window.App);
    });
  }

  function containsLucidePlaceholder(node) {
    if (!node) return false;
    if (node.matches?.("i[data-lucide]")) return true;
    return !!node.querySelector?.("i[data-lucide]");
  }

  function touchesShellHooks(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.matches?.(shellHookSelector)) return true;
    if (node.closest?.(shellHookSelector)) return true;
    return !!node.querySelector?.(shellHookSelector);
  }

  function touchesDialogLayer(node) {
    if (!node || node.nodeType !== Node.ELEMENT_NODE) return false;
    if (node.matches?.("[data-ui-backdrop], [data-ui-dialog-surface]")) return true;
    return !!node.querySelector?.("[data-ui-backdrop], [data-ui-dialog-surface]");
  }

  function getToolbarNodes() {
    const titleGroup = document.querySelector('[data-admin-toolbar-group="title"]');
    const actionGroup = document.querySelector('[data-admin-toolbar-group="actions"]');
    const titleNode = document.querySelector('[data-admin-page-title="1"]');
    const githubLink =
      actionGroup?.querySelector('a[href*="github.com/axuitomo/CF-EMBY-PROXY-UI"]') || null;
    const themeButton = actionGroup
      ? [...actionGroup.querySelectorAll("button")].find((button) =>
          button.querySelector('[data-lucide="moon"],[data-lucide="sun"]'),
        ) || null
      : null;
    return { titleGroup, actionGroup, titleNode, githubLink, themeButton };
  }

  function getBrandNodes() {
    const brandShell = document.querySelector('[data-admin-brand-shell="1"]');
    if (!brandShell) return {};
    const brandTitle = brandShell.querySelector('[data-admin-brand-title="1"]');
    const brandMark = /** @type {HTMLElement | null} */ (
      brandShell.querySelector('[data-admin-brand-mark="1"]')
    );
    return { brandShell, brandTitle, brandMark };
  }

  function applyBrandEnhancements() {
    const { brandTitle, brandMark } = getBrandNodes();
    if (brandTitle) {
      brandTitle.setAttribute("title", String(brandTitle.textContent || "").trim());
    }
    if (!brandMark) return;
    brandMark.setAttribute("data-admin-brand-mark", "1");
    brandMark.setAttribute("aria-hidden", "true");
    if (brandMark.dataset.adminBrandSvgApplied === "1") return;
    brandMark.dataset.adminBrandSvgApplied = "1";
    brandMark.textContent = "";
    brandMark.innerHTML = brandIconSvg;
  }

  function ensureWikiToolbarLink(actionGroup, themeButton) {
    if (!actionGroup) return null;
    let wikiLink = actionGroup.querySelector('[data-admin-toolbar-action="wiki"]');
    if (!wikiLink) {
      wikiLink = document.createElement("a");
      wikiLink.setAttribute("data-admin-toolbar-action", "wiki");
      wikiLink.setAttribute("href", wikiTutorialUrl);
      wikiLink.setAttribute("target", "_blank");
      wikiLink.setAttribute("rel", "noopener noreferrer");
      wikiLink.innerHTML = '<i data-lucide="book-open" aria-hidden="true"></i>';
      actionGroup.insertBefore(wikiLink, themeButton || null);
    }
    wikiLink.setAttribute("title", "打开 WIKI 新手教程");
    wikiLink.setAttribute("aria-label", "打开 WIKI 新手教程");
    return wikiLink;
  }

  function applyToolbarEnhancements() {
    const { actionGroup, titleNode, githubLink, themeButton } = getToolbarNodes();
    if (titleNode) {
      const titleText = String(titleNode.textContent || "").trim();
      titleNode.setAttribute("title", titleText);
    }
    if (githubLink) {
      githubLink.setAttribute("data-admin-toolbar-action", "github");
      githubLink.setAttribute(
        "aria-label",
        githubLink.getAttribute("aria-label") || "打开 GitHub 项目主页",
      );
    }
    ensureWikiToolbarLink(actionGroup, themeButton);
    if (themeButton) {
      themeButton.setAttribute("data-admin-toolbar-action", "theme");
      themeButton.setAttribute("type", "button");
      const isDark =
        document.documentElement.classList.contains("dark") ||
        document.body?.classList.contains("dark");
      const nextThemeLabel = isDark ? "切换到亮色模式" : "切换到暗色模式";
      themeButton.setAttribute("data-theme-state", isDark ? "dark" : "light");
      themeButton.setAttribute("title", nextThemeLabel);
      themeButton.setAttribute("aria-label", nextThemeLabel);
      if (!themeButton.dataset.adminThemeRefreshBound) {
        themeButton.dataset.adminThemeRefreshBound = "1";
        themeButton.addEventListener("click", () => scheduleShellRefresh());
      }
    }
  }

  function applyNodeToolbarLayout() {
    const search = document.querySelector("#node-search");
    const toolbarRow = search?.parentElement;
    const toolbarMain = toolbarRow?.parentElement;
    const toolbar = toolbarMain?.parentElement;
    if (!toolbarRow || !toolbarMain || !toolbar) return;
    toolbar.setAttribute("data-admin-node-toolbar", "1");
    toolbarMain.setAttribute("data-admin-node-toolbar-main", "1");
    toolbarRow.setAttribute("data-admin-node-toolbar-row", "1");
    const actionGroup = [...toolbar.children].find((child) => child !== toolbarMain) || null;
    actionGroup?.setAttribute("data-admin-node-toolbar-actions", "1");
    // 初始化 DB 复用日志页那条两阶段修复流程（含确认弹窗），排在动作组首位就是为了和
    // 上方的「新建节点」左对齐：两行在 768–1535 断点共用同一列网格起点。
    if (actionGroup) ensureNodeToolbarDbInitButton(actionGroup);
  }

  function ensureNodeToolbarDbInitButton(actionGroup) {
    let button = actionGroup.querySelector('[data-admin-node-db-init="1"]');
    if (!button) {
      button = document.createElement("button");
      button.type = "button";
      button.setAttribute("data-admin-node-db-init", "1");
      button.setAttribute("title", "初始化 D1 日志表结构");
      button.className =
        "inline-flex items-center justify-center whitespace-nowrap rounded-xl bg-slate-200 px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/30 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700";
      button.innerHTML =
        '<i data-lucide="database" class="mr-2 h-4 w-4" aria-hidden="true"></i>初始化 DB';
      button.addEventListener("click", () => {
        const app = window.App;
        if (!app || typeof app.initLogsDbFromUi !== "function" || button.disabled) return;
        button.disabled = true;
        // 失败提示已经在 initLogsDbFromUi 内部弹过，这里只负责解锁按钮。
        Promise.resolve(app.initLogsDbFromUi())
          .catch(() => {})
          .finally(() => {
            button.disabled = false;
          });
      });
    }
    if (actionGroup.firstElementChild !== button) {
      actionGroup.insertBefore(button, actionGroup.firstElementChild);
    }
    return button;
  }

  function formatWorkerHtmlUploadBytes(bytes) {
    const value = Math.max(0, Number(bytes) || 0);
    return value >= 1024 * 1024
      ? (value / (1024 * 1024)).toFixed(2) + " MiB"
      : Math.round(value / 1024) + " KiB";
  }

  function buildAdminHardRefreshUrl(revision = "") {
    const url = new URL(window.location.href);
    const normalizedRevision = String(revision || "").trim();
    if (normalizedRevision) url.searchParams.set("__admin_revision", normalizedRevision);
    url.searchParams.set("__admin_reload", Date.now().toString());
    return url;
  }

  function navigateWithAdminCacheBust(revision = "") {
    window.location.replace(buildAdminHardRefreshUrl(revision).toString());
  }

  async function waitForAdminShellRevision(revision = "") {
    const expectedRevision = String(revision || "").trim();
    if (!expectedRevision) return true;
    const delays = [500, 1000, 2000, 4000, 8000];
    for (let attempt = 0; attempt < delays.length; attempt += 1) {
      if (attempt > 0)
        await new Promise((resolve) => window.setTimeout(resolve, delays[attempt - 1]));
      const probeUrl = buildAdminHardRefreshUrl(expectedRevision);
      probeUrl.searchParams.set("__admin_probe", String(attempt + 1));
      try {
        const response = await window.fetch(probeUrl.toString(), {
          method: "HEAD",
          credentials: "same-origin",
          cache: "reload",
          headers: { Accept: "text/html" },
        });
        if (
          response.ok &&
          String(response.headers.get("X-Admin-Shell-Revision") || "").trim() === expectedRevision
        )
          return true;
      } catch {
        // Deployment propagation is retried with a bounded backoff.
      }
    }
    return false;
  }

  function validateWorkerHtmlUploadFiles(workerFile, indexFile) {
    // 只看文件类型不看名字：Worker 脚本任意 .js 名、HTML 任意 .html 名都接受。
    if (!workerFile || !indexFile) return "必须同时选择 Worker 脚本和 HTML 文件。";
    if (!String(workerFile.name || "").trim()) return "Worker 脚本未选择文件。";
    if (!String(indexFile.name || "").trim()) return "HTML 文件未选择文件。";
    if (workerFile.size > 3 * 1024 * 1024) return "Worker 脚本超过 3 MiB 上限。";
    if (indexFile.size > 2 * 1024 * 1024) return "HTML 文件超过 2 MiB 上限。";
    return "";
  }

  function renderWorkerHtmlUpdateState() {
    const state = workerHtmlUpdateState;
    const root = state.root;
    if (!root) return;
    const workerMeta = root.querySelector('[data-admin-worker-file-meta="1"]');
    const indexMeta = root.querySelector('[data-admin-index-file-meta="1"]');
    const status = root.querySelector('[data-admin-worker-html-status="1"]');
    const submitButton = root.querySelector('[data-admin-worker-html-submit="1"]');
    const refreshButton = root.querySelector('[data-admin-worker-html-refresh="1"]');
    const workerInput = root.querySelector('[data-admin-worker-file-input="1"]');
    const indexInput = root.querySelector('[data-admin-index-file-input="1"]');
    const validationError = validateWorkerHtmlUploadFiles(state.workerFile, state.indexFile);
    if (workerMeta)
      workerMeta.textContent = state.workerFile
        ? state.workerFile.name + " · " + formatWorkerHtmlUploadBytes(state.workerFile.size)
        : "未选择";
    if (indexMeta)
      indexMeta.textContent = state.indexFile
        ? state.indexFile.name + " · " + formatWorkerHtmlUploadBytes(state.indexFile.size)
        : "未选择";
    if (status) {
      status.textContent = state.status || validationError || "两个文件已就绪。";
      status.classList.remove(
        "border-rose-200",
        "text-rose-700",
        "border-emerald-200",
        "text-emerald-700",
      );
      if (state.tone === "error") status.classList.add("border-rose-200", "text-rose-700");
      if (state.tone === "success") status.classList.add("border-emerald-200", "text-emerald-700");
    }
    if (submitButton) {
      submitButton.disabled = state.submitting || Boolean(validationError);
      const label = submitButton.querySelector("span");
      if (label) label.textContent = state.submitting ? "更新中..." : "同时更新 Worker 和 HTML";
    }
    if (refreshButton) refreshButton.disabled = state.submitting;
    if (workerInput) workerInput.disabled = state.submitting;
    if (indexInput) indexInput.disabled = state.submitting;
    root.setAttribute("aria-busy", state.submitting ? "true" : "false");
  }

  async function submitWorkerHtmlUpdate(app) {
    const state = workerHtmlUpdateState;
    const validationError = validateWorkerHtmlUploadFiles(state.workerFile, state.indexFile);
    if (validationError || state.submitting) {
      state.status = validationError || "更新正在执行中。";
      state.tone = "error";
      renderWorkerHtmlUpdateState();
      return;
    }
    const accepted =
      typeof app?.askConfirm === "function"
        ? await app.askConfirm(
            "将同时更新当前 Worker 脚本和管理台 HTML。两个文件必须来自同一版本。",
            {
              title: "确认 Worker 和 HTML 更新",
              tone: "warning",
              confirmText: "开始更新",
            },
          )
        : true;
    if (!accepted) return;

    state.submitting = true;
    state.status = "正在读取并校验两个文件...";
    state.tone = "";
    renderWorkerHtmlUpdateState();
    try {
      const fileContents = await Promise.all([state.workerFile.text(), state.indexFile.text()]);
      state.status = "正在更新 HTML 与 Worker...";
      renderWorkerHtmlUpdateState();
      const result = await app.apiCall("updateWorkerAndAdminIndex", {
        workerFileName: state.workerFile.name,
        workerScriptContent: fileContents[0],
        indexFileName: state.indexFile.name,
        indexHtml: fileContents[1],
      });
      if (result?.revisions && typeof app.applyAdminRevisions === "function")
        app.applyAdminRevisions(result.revisions);
      state.workerFile = null;
      state.indexFile = null;
      const workerInput = state.root?.querySelector('[data-admin-worker-file-input="1"]');
      const indexInput = state.root?.querySelector('[data-admin-index-file-input="1"]');
      if (workerInput) workerInput.value = "";
      if (indexInput) indexInput.value = "";
      state.status = "Worker 和 HTML 已同时更新。";
      state.tone = "success";
      app.showMessage?.("Worker 和 HTML 已更新。", { tone: "success" });
      const targetRevision = String(result?.html?.revision || "").trim();
      state.status = "更新已提交，正在确认新页面版本...";
      renderWorkerHtmlUpdateState();
      if (await waitForAdminShellRevision(targetRevision)) {
        navigateWithAdminCacheBust(targetRevision);
        return;
      }
      state.status = "更新已完成，但边缘节点尚未确认新页面；请稍后手动刷新。";
    } catch (error) {
      state.status = "更新失败：" + (error?.message || "未知错误");
      state.tone = "error";
      app.showMessage?.(state.status, { tone: "error", modal: true });
    } finally {
      state.submitting = false;
      renderWorkerHtmlUpdateState();
    }
  }

  function syncWorkerHtmlUpdatePanel(app = window.App) {
    const root = /** @type {HTMLElement | null} */ (
      document.querySelector("#admin-worker-html-update-root")
    );
    if (!root || !app) return;
    if (workerHtmlUpdateState.root !== root) {
      workerHtmlUpdateState.root = root;
      workerHtmlUpdateState.workerFile = null;
      workerHtmlUpdateState.indexFile = null;
      workerHtmlUpdateState.status = "必须同时选择 Worker 脚本和 HTML 文件。";
      workerHtmlUpdateState.tone = "";
    }
    if (!root.dataset.adminWorkerHtmlReady) {
      root.dataset.adminWorkerHtmlReady = "1";
      root.innerHTML =
        '<div class="ui-block-head"><div><div class="ui-section-kicker">Runtime Update</div><div class="ui-section-title">Worker 和 HTML 更新</div></div><span class="ui-chip-muted">双文件</span></div>' +
        '<div data-admin-worker-html-grid="1">' +
        '<label data-admin-worker-html-file="1"><span class="ui-field-label">Worker 脚本 (.js)</span><input data-admin-worker-file-input="1" type="file" accept=".js,text/javascript,application/javascript"><span data-admin-worker-file-meta="1" class="text-xs text-slate-500">未选择</span></label>' +
        '<label data-admin-worker-html-file="1"><span class="ui-field-label">HTML 文件 (.html)</span><input data-admin-index-file-input="1" type="file" accept=".html,text/html"><span data-admin-index-file-meta="1" class="text-xs text-slate-500">未选择</span></label>' +
        "</div>" +
        '<div data-admin-worker-html-status="1" role="status" aria-live="polite" class="mt-4 rounded-control border border-slate-200 px-4 py-3 text-xs text-slate-600 dark:border-slate-700 dark:text-slate-300"></div>' +
        '<div data-admin-worker-html-actions="1" class="mt-4"><button data-admin-worker-html-refresh="1" type="button" class="settings-secondary-btn h-10 w-10" title="刷新当前页面" aria-label="刷新当前页面"><i data-lucide="refresh-cw" class="w-4 h-4" aria-hidden="true"></i></button><button data-admin-worker-html-submit="1" type="button" class="inline-flex items-center justify-center gap-2 px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white rounded-xl text-sm transition disabled:opacity-50 disabled:pointer-events-none"><i data-lucide="upload-cloud" class="w-4 h-4" aria-hidden="true"></i><span>同时更新 Worker 和 HTML</span></button></div>';
      root
        .querySelector('[data-admin-worker-file-input="1"]')
        ?.addEventListener("change", (event) => {
          const input = /** @type {HTMLInputElement | null} */ (event.currentTarget);
          workerHtmlUpdateState.workerFile = input?.files?.[0] || null;
          workerHtmlUpdateState.status =
            validateWorkerHtmlUploadFiles(
              workerHtmlUpdateState.workerFile,
              workerHtmlUpdateState.indexFile,
            ) || "两个文件已就绪。";
          workerHtmlUpdateState.tone = validateWorkerHtmlUploadFiles(
            workerHtmlUpdateState.workerFile,
            workerHtmlUpdateState.indexFile,
          )
            ? ""
            : "success";
          renderWorkerHtmlUpdateState();
        });
      root
        .querySelector('[data-admin-index-file-input="1"]')
        ?.addEventListener("change", (event) => {
          const input = /** @type {HTMLInputElement | null} */ (event.currentTarget);
          workerHtmlUpdateState.indexFile = input?.files?.[0] || null;
          workerHtmlUpdateState.status =
            validateWorkerHtmlUploadFiles(
              workerHtmlUpdateState.workerFile,
              workerHtmlUpdateState.indexFile,
            ) || "两个文件已就绪。";
          workerHtmlUpdateState.tone = validateWorkerHtmlUploadFiles(
            workerHtmlUpdateState.workerFile,
            workerHtmlUpdateState.indexFile,
          )
            ? ""
            : "success";
          renderWorkerHtmlUpdateState();
        });
      root
        .querySelector('[data-admin-worker-html-refresh="1"]')
        ?.addEventListener("click", () => navigateWithAdminCacheBust());
      root
        .querySelector('[data-admin-worker-html-submit="1"]')
        ?.addEventListener("click", () => submitWorkerHtmlUpdate(app));
      scheduleIconRefresh(root);
    }
    renderWorkerHtmlUpdateState();
  }

  // 覆盖是单键覆盖，没有版本历史；这里把「上一次保存前」的快照做成一个按钮。
  function syncConfigRestorePanel(app = window.App) {
    const anchor = document.querySelector("#admin-worker-html-update-root");
    if (!anchor || !app) return;
    let root = /** @type {HTMLElement | null} */ (
      document.querySelector("#admin-config-restore-root")
    );
    if (!root) {
      anchor.insertAdjacentHTML(
        "afterend",
        '<div id="admin-config-restore-root" class="ui-settings-panel settings-block hidden"></div>',
      );
      root = /** @type {HTMLElement | null} */ (
        document.querySelector("#admin-config-restore-root")
      );
    }
    if (!root || root.dataset.adminConfigRestoreReady) return;
    root.dataset.adminConfigRestoreReady = "1";
    root.classList.remove("hidden");
    root.innerHTML =
      '<div class="ui-block-head"><div><div class="ui-section-kicker">Config Snapshot</div><div class="ui-section-title">恢复上次配置</div></div><span class="ui-chip-muted">一代</span></div>' +
      '<p class="text-sm text-slate-500 mb-4">每次保存设置前都会把当时的配置留一份快照，只有最近一代。误改配置、导入错文件或整份重置之后，可以在这里退回上一次保存之前的状态。</p>' +
      '<button data-admin-config-restore="1" type="button" class="inline-flex items-center justify-center gap-2 px-4 py-2 bg-brand-600 hover:bg-brand-700 text-white rounded-xl text-sm transition"><i data-lucide="history" class="w-4 h-4" aria-hidden="true"></i><span>恢复上次配置</span></button>';
    root
      .querySelector('[data-admin-config-restore="1"]')
      ?.addEventListener("click", () => app.restorePreviousConfig?.());
    scheduleIconRefresh(root);
  }

  function applySettingsLayout() {
    syncWorkerHtmlUpdatePanel(window.App);
    syncConfigRestorePanel(window.App);
    syncThemeSkinPanel(window.App);
    syncTmdbCredentialPanel(window.App);
    syncCloudflareTokenTest();
    syncCredentialHelpLinks();
  }

  // 凭据字段旁的跳转图标：目标是签发或查看该凭据的官方页面。图标用内联 SVG，
  // 不走 lucide，免得图标库还没替换 <i data-lucide> 时这里留下一个空格子。
  const CREDENTIAL_HELP_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>';
  const CREDENTIAL_HELP_TARGETS = [
    ["#cfg-tg-token", "https://t.me/BotFather"],
    ["#cfg-cf-account", "https://dash.cloudflare.com/?to=/:account/workers-and-pages"],
    [
      "#cfg-cf-zone",
      "https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/",
    ],
    ["#cfg-cf-token", "https://dash.cloudflare.com/profile/api-tokens"],
    ["#cfg-cf-kv-namespace", "https://dash.cloudflare.com/?to=/:account/workers/kv/namespaces"],
    ["#cfg-cf-d1-database", "https://dash.cloudflare.com/?to=/:account/workers/d1"],
  ];

  // title 与 aria-label 直接写地址：悬停或读屏都能知道这枚图标跳去哪。
  function credentialHelpLink(href) {
    return (
      '<a href="' +
      href +
      '" target="_blank" rel="noopener noreferrer" data-admin-credential-link="1" title="' +
      href +
      '" aria-label="打开 ' +
      href +
      '">' +
      CREDENTIAL_HELP_ICON +
      "</a>"
    );
  }

  function syncCredentialHelpLinks() {
    for (const [selector, href] of CREDENTIAL_HELP_TARGETS) {
      const input = document.querySelector(selector);
      if (!input) continue;
      // 密码框会被 mountSensitiveInputToggle 包进一层 span，所以标签是容器（不是输入框）的前兄弟。
      const holder = input.parentElement?.hasAttribute("data-sensitive-input-toggle")
        ? input.parentElement
        : input;
      const label = holder.previousElementSibling;
      if (!label || label.tagName !== "LABEL") continue;
      if (label.querySelector("[data-admin-credential-link]")) continue;
      label.insertAdjacentHTML("beforeend", credentialHelpLink(href));
    }
  }

  // 账号设置的 TMDB 凭据：V20 删掉了这三段输入框，但 CONFIG_FORM_BINDINGS 与保存载荷还在，
  // 所以只补 DOM，值直接读写 settingsForm（保存时由字段表带进 payload）。
  const TMDB_CREDENTIAL_FIELDS = [
    ["#cfg-tmdb-read-token", "tmdbApiReadToken"],
    ["#cfg-tmdb-api-key", "tmdbApiV3Key"],
    ["#cfg-tmdb-language", "tmdbLanguage"],
  ];
  const TMDB_CREDENTIAL_FIELD_CLASS =
    "w-full p-2 rounded-control border border-border-soft bg-surface-panel outline-none dark:border-border-dark dark:bg-surface-dark dark:text-white";
  const TMDB_CREDENTIAL_MARKUP =
    '<div class="ui-block-head"><div>' +
    '<div class="ui-section-kicker">TMDB</div>' +
    '<div class="ui-section-title">TMDB 聚合凭据' +
    credentialHelpLink("https://www.themoviedb.org/settings/api") +
    "</div>" +
    '</div><span class="ui-chip-muted">节点级开关</span></div>' +
    '<label class="ui-field-label" for="cfg-tmdb-read-token">TMDB API Read Token</label>' +
    '<input type="password" id="cfg-tmdb-read-token" autocomplete="new-password" class="' +
    TMDB_CREDENTIAL_FIELD_CLASS +
    ' mb-3">' +
    '<label class="ui-field-label" for="cfg-tmdb-api-key">TMDB API Key（v3）</label>' +
    '<input type="password" id="cfg-tmdb-api-key" autocomplete="new-password" class="' +
    TMDB_CREDENTIAL_FIELD_CLASS +
    ' mb-3">' +
    '<label class="ui-field-label" for="cfg-tmdb-language">TMDB 语言</label>' +
    '<input type="text" id="cfg-tmdb-language" placeholder="zh-CN" class="' +
    TMDB_CREDENTIAL_FIELD_CLASS +
    ' mb-3">' +
    '<p class="text-xs leading-5 text-slate-500">节点弹窗「高级设置」里的 TMDB 聚合开关用它把 AnyProviderIdEquals=tmdb.&lt;id&gt; 换成标题 + 年份查询。两项凭据只要填了任意一项就整组覆盖 Worker 环境变量 TMDB_API_READ_TOKEN / TMDB_API_KEY；都留空才用环境变量。语言留空默认 zh-CN。</p>' +
    '<div class="mt-3 flex flex-wrap items-center gap-2" data-admin-credential-test="1">' +
    '<button type="button" class="rounded-control" data-credential-test="tmdb">测试 TMDB 凭据</button>' +
    '<span data-credential-test-result="1" class="text-xs leading-5 text-slate-500"></span>' +
    "</div>";

  function syncTmdbCredentialPanel(app) {
    const form = app?.settingsForm;
    if (!form) return;
    // 位置固定为「后台登录有效期」与「Cloudflare 联动」两块之间。
    const loginPanel = document.querySelector("#cfg-jwt-days")?.closest(".ui-settings-panel");
    if (!loginPanel || !loginPanel.parentElement) return;
    let panel = document.querySelector('[data-admin-tmdb-credentials="1"]');
    if (!panel) {
      panel = document.createElement("div");
      panel.setAttribute("data-admin-tmdb-credentials", "1");
      panel.className = "ui-settings-panel settings-block h-full";
      panel.innerHTML = TMDB_CREDENTIAL_MARKUP;
      for (const [selector, key] of TMDB_CREDENTIAL_FIELDS) {
        const input = /** @type {HTMLInputElement | null} */ (panel.querySelector(selector));
        if (!input) continue;
        input.addEventListener("input", () => {
          const currentForm = window.App?.settingsForm;
          if (currentForm) currentForm[key] = input.value;
        });
      }
    }
    // Vue 重渲染会丢掉注入节点，位置不对就补回去（存在时是幂等的）。
    if (panel.previousElementSibling !== loginPanel) {
      loginPanel.insertAdjacentElement("afterend", panel);
    }
    for (const [selector, key] of TMDB_CREDENTIAL_FIELDS) {
      const input = /** @type {HTMLInputElement | null} */ (panel.querySelector(selector));
      // 正在输入时不回写，避免和光标抢值。
      if (!input || document.activeElement === input) continue;
      const next = String(form[key] ?? "");
      if (input.value !== next) input.value = next;
    }
    bindCredentialTests(panel);
  }

  // 「测试 Cloudflare 令牌」要贴着它测的那个输入框，所以落在「Cloudflare 联动」面板里，
  // 而不是跟着 TMDB 凭据面板走（那边测的是另一组凭据）。
  const CLOUDFLARE_TOKEN_TEST_MARKUP =
    '<div class="mb-3 flex flex-wrap items-center gap-2" data-admin-credential-test="1">' +
    '<button type="button" class="rounded-control" data-credential-test="cloudflare">测试 Cloudflare 令牌</button>' +
    '<span data-credential-test-result="1" class="text-xs leading-5 text-slate-500"></span>' +
    "</div>";

  function syncCloudflareTokenTest() {
    const input = document.querySelector("#cfg-cf-token");
    const panel = input?.closest(".ui-settings-panel");
    if (!panel) return;
    // 密码框会被 mountSensitiveInputToggle 包进一层 span，插在包裹层后面才是标签之间的正常行。
    const holder = input.parentElement?.hasAttribute("data-sensitive-input-toggle")
      ? input.parentElement
      : input;
    let row = panel.querySelector('[data-admin-credential-test="1"]');
    if (!row) {
      row = document.createElement("div");
      row.innerHTML = CLOUDFLARE_TOKEN_TEST_MARKUP;
      row = row.firstElementChild;
    }
    // Vue 重渲染会丢掉注入节点，位置不对就补回去（存在时是幂等的）。
    if (row.previousElementSibling !== holder) {
      holder.insertAdjacentElement("afterend", row);
    }
    bindCredentialTests(row);
  }

  // 凭据连通性测试：直接拿页面里当前的值去问一次，填错不用等到节点列表变空才发现。
  function bindCredentialTests(panel) {
    const result = panel.querySelector('[data-credential-test-result="1"]');
    const setResult = (text, tone) => {
      if (!result) return;
      result.textContent = text;
      if (tone) result.setAttribute("data-tone", tone);
      else result.removeAttribute("data-tone");
    };
    panel.querySelectorAll("[data-credential-test]").forEach((button) => {
      if (button.getAttribute("data-admin-credential-test-bound") === "1") return;
      button.setAttribute("data-admin-credential-test-bound", "1");
      button.addEventListener("click", async () => {
        const app = window.App;
        if (!app || typeof app.apiCall !== "function") return;
        const readForm = (key) => String(app.settingsForm?.[key] ?? "");
        const readInput = (selector, key) =>
          String(document.querySelector(selector)?.value ?? readForm(key));
        const kind = button.getAttribute("data-credential-test");
        button.disabled = true;
        setResult("测试中…", "");
        try {
          if (kind === "cloudflare") {
            const response = await app.apiCall("testCloudflareApiToken", {
              apiToken: readInput("#cfg-cf-token", "cfApiToken"),
            });
            setResult("Cloudflare 令牌可用（" + String(response?.status || "active") + "）", "ok");
          } else {
            const response = await app.apiCall("testTmdbCredential", {
              readToken: readInput("#cfg-tmdb-read-token", "tmdbApiReadToken"),
              apiKey: readInput("#cfg-tmdb-api-key", "tmdbApiV3Key"),
              language: readInput("#cfg-tmdb-language", "tmdbLanguage"),
            });
            const title = String(response?.title || "");
            setResult(
              "TMDB 可用：" +
                (title || "连通") +
                (response?.language ? "（" + response.language + "）" : "") +
                (response?.credentialKind === "api_key" ? " · v3 Key" : " · Read Token"),
              "ok",
            );
          }
        } catch (error) {
          setResult(
            (kind === "cloudflare" ? "Cloudflare 令牌测试失败：" : "TMDB 凭据测试失败：") +
              String(error?.message || error || "未知错误"),
            "error",
          );
        } finally {
          button.disabled = false;
        }
      });
    });
  }

  function applyNodeAdvancedSettingsLayout() {
    const nodeModal = /** @type {HTMLDialogElement | null} */ (
      document.querySelector("#node-modal")
    );
    const linesContainer = document.querySelector("#node-lines-container");
    const linesPanel = linesContainer?.closest(".rounded-2xl.border");
    const playbackInfoField = document.querySelector("#form-playback-info-mode");
    const advancedFields = playbackInfoField?.closest(".grid");
    const headersContainer = document.querySelector("#headers-container");
    const headersPanel = headersContainer?.parentElement;
    if (!linesPanel || !advancedFields || !headersPanel) return;
    linesPanel.setAttribute("data-admin-node-lines-panel", "1");

    let advancedSection = /** @type {HTMLDetailsElement | null} */ (
      document.querySelector('[data-admin-node-advanced="1"]')
    );
    if (!advancedSection) {
      advancedSection = document.createElement("details");
      advancedSection.setAttribute("data-admin-node-advanced", "1");
      advancedSection.open = false;
      advancedSection.innerHTML =
        '<summary><span>高级设置</span><i data-lucide="chevron-down" aria-hidden="true"></i></summary><div data-admin-node-advanced-content="1"></div>';
      linesPanel.insertAdjacentElement("afterend", advancedSection);
    }
    const content = advancedSection.querySelector('[data-admin-node-advanced-content="1"]');
    if (!content) return;
    // 高级设置默认折叠：每次重新打开节点弹窗都回到折叠态。
    const nodeModalIsOpen = !!nodeModal?.open;
    if (nodeModalIsOpen && !nodeModalWasOpen) {
      advancedSection.open = false;
      // 每次重开弹窗都重算「继承全局」文案：settingsForm 可能在上次渲染之后才就绪。
      syncNodeInheritCopy(window.App);
    }
    nodeModalWasOpen = nodeModalIsOpen;
    advancedFields.setAttribute("data-admin-node-advanced-fields", "1");
    headersPanel.setAttribute("data-admin-node-advanced-headers", "1");
    if (advancedFields.parentElement !== content) content.appendChild(advancedFields);
    // 入口模式与访问密钥属于低频配置，和 Headers 一起收进高级设置，基础区只留常用字段。
    // 这两个字段在模板里分别包在各自的 div 里，所以按字段而不是按共同父级移动。
    const entryFields = ["#form-entry-mode", "#form-secret"]
      .map((selector) => document.querySelector(selector)?.parentElement)
      .filter((field) => field && !field.closest('[data-admin-node-advanced="1"]'));
    if (entryFields.length === 2) {
      for (const field of entryFields) {
        field.setAttribute("data-admin-node-advanced-entry", "1");
        if (field.parentElement !== content) content.insertBefore(field, advancedFields);
      }
    }
    if (headersPanel.parentElement !== content) content.appendChild(headersPanel);
    syncTmdbAggregationControl(window.App, content, advancedFields);
    syncNodeInheritCopy(window.App);
  }

  // 标签颜色自绘下拉：原生 select 的弹出菜单由系统绘制，选项颜色改不动。
  // select 仍是唯一状态源（v-model 绑在它身上），这里只画一个按钮 + 面板去驱动它。
  const TAG_COLOR_TONES = {
    amber: "#d97706",
    emerald: "#059669",
    sky: "#0284c7",
    violet: "#7c3aed",
    rose: "#e11d48",
    slate: "#64748b",
  };

  function closeTagColorPanel() {
    document.querySelector('[data-admin-node-tag-color-panel="1"]')?.remove();
    document
      .querySelector('[data-admin-node-tag-color-trigger="1"]')
      ?.setAttribute("aria-expanded", "false");
  }

  function syncTagColorTrigger(select, trigger) {
    if (!select || !trigger) return;
    const option = select.selectedOptions?.[0];
    const tone = TAG_COLOR_TONES[select.value] || TAG_COLOR_TONES.slate;
    const label = String(option?.textContent || "").trim() || "默认";
    const labelNode = trigger.querySelector('[data-admin-node-tag-color-label="1"]');
    const swatch = trigger.querySelector('[data-admin-node-tag-color-swatch="1"]');
    if (labelNode && labelNode.textContent !== label) labelNode.textContent = label;
    if (swatch) swatch.style.color = tone;
    trigger.setAttribute("aria-label", "标签颜色：" + label);
  }

  function openTagColorPanel(select, trigger) {
    closeTagColorPanel();
    const panel = document.createElement("div");
    panel.setAttribute("data-admin-node-tag-color-panel", "1");
    panel.setAttribute("role", "listbox");
    for (const option of select.options) {
      const item = document.createElement("button");
      item.type = "button";
      item.setAttribute("data-admin-node-tag-color-option", "1");
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", option.value === select.value ? "true" : "false");
      const swatch = document.createElement("span");
      swatch.setAttribute("data-admin-node-tag-color-swatch", "1");
      swatch.style.color = TAG_COLOR_TONES[option.value] || TAG_COLOR_TONES.slate;
      const text = document.createElement("span");
      text.textContent = String(option.textContent || "").trim();
      item.append(swatch, text);
      item.addEventListener("click", () => {
        select.value = option.value;
        // 模板用 v-model 绑 select，必须派发 change 才会写回 nodeModalForm.tagColor。
        select.dispatchEvent(new Event("change", { bubbles: true }));
        syncTagColorTrigger(select, trigger);
        closeTagColorPanel();
        trigger.focus();
      });
      panel.appendChild(item);
    }
    // 原生 <dialog> 处于 top layer，挂到 body 会被永远压在下面；挂进 dialog 才能显示在其上。
    (document.querySelector("#node-modal[open]") || document.body).appendChild(panel);
    const rect = trigger.getBoundingClientRect();
    const panelRect = panel.getBoundingClientRect();
    const openUp = rect.bottom + panelRect.height + 8 > window.innerHeight;
    panel.style.left =
      Math.max(8, Math.min(rect.right - panelRect.width, window.innerWidth - panelRect.width - 8)) +
      "px";
    panel.style.top = (openUp ? rect.top - panelRect.height - 4 : rect.bottom + 4) + "px";
    trigger.setAttribute("aria-expanded", "true");
    /** @type {HTMLElement | null} */ (panel.querySelector('[aria-selected="true"]'))?.focus?.();
  }

  function mountTagColorTrigger(select) {
    if (!select || select.dataset.adminTagColorMounted === "1") return;
    const row = select.parentElement;
    if (!row) return;
    select.dataset.adminTagColorMounted = "1";
    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.setAttribute("data-admin-node-tag-color-trigger", "1");
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML =
      '<span data-admin-node-tag-color-swatch="1" style="width:.75rem;height:.75rem;border-radius:4px;border:1px solid currentColor;display:inline-block;flex:0 0 auto"></span>' +
      '<span data-admin-node-tag-color-label="1" style="flex:1 1 auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></span>' +
      '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true" style="flex:0 0 auto"><path d="m6 9 6 6 6-6"/></svg>';
    trigger.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (document.querySelector('[data-admin-node-tag-color-panel="1"]')) closeTagColorPanel();
      else openTagColorPanel(select, trigger);
    });
    // select 被别处改动（载入节点、表单重置）时同步按钮文案。
    select.addEventListener("change", () => syncTagColorTrigger(select, trigger));
    row.appendChild(trigger);
    syncTagColorTrigger(select, trigger);
  }

  function applyTagColorDropdown() {
    const select = document.querySelector("#form-tag-color");
    if (select) mountTagColorTrigger(select);
    else closeTagColorPanel();
  }

  function applyNodePrimaryFieldsLayout() {
    const displayName = document.querySelector("#form-display-name");
    const tag = document.querySelector("#form-tag");
    const tagColor = document.querySelector("#form-tag-color");
    const remark = document.querySelector("#form-remark");
    const streamMode = document.querySelector("#form-main-video-stream-mode");
    const basicGrid = displayName?.parentElement?.parentElement;
    const metaGrid = tag?.closest(".grid.grid-cols-1");
    const streamField = streamMode?.parentElement;
    const streamPanel = streamField?.closest(".rounded-2xl.border");
    if (basicGrid) basicGrid.setAttribute("data-admin-node-basic-grid", "1");
    // 标签颜色不再是独立一格：贴在标签输入框右侧，共用同一行的输入区。
    const tagRow = tag?.parentElement;
    if (tagRow && tagColor && tagColor.parentElement === tagRow)
      tagRow.setAttribute("data-admin-node-tag-field", "1");
    if (metaGrid && remark && streamField) {
      metaGrid.setAttribute("data-admin-node-meta-grid", "1");
      streamField.setAttribute("data-admin-node-stream-field", "1");
      const remarkField = remark.parentElement;
      if (
        streamField.parentElement !== metaGrid ||
        remarkField?.nextElementSibling !== streamField
      ) {
        remarkField?.insertAdjacentElement("afterend", streamField);
      }
    }
    streamPanel?.remove();
  }
  // 线路表格：表头与数据行共用同一套列宽，数量跟随行数，按钮点击后重算。
  function applyNodeLinesTableLayout() {
    const panel = /** @type {HTMLElement | null} */ (
      document.querySelector('#node-modal [data-admin-node-lines-panel="1"]')
    );
    if (!panel) return;
    panel.querySelector('[class*="grid-cols-["]')?.setAttribute("data-admin-node-lines-head", "1");
    const container = document.querySelector("#node-lines-container");
    container?.querySelectorAll('[data-node-line-row="1"]').forEach((row) => {
      row.querySelector('[class*="grid-cols-["]')?.setAttribute("data-admin-node-line-grid", "1");
    });
    const label = panel.querySelector(":scope > div:first-child > div:first-child > label");
    let count = panel.querySelector('[data-admin-node-line-count="1"]');
    if (label && !count) {
      count = document.createElement("span");
      count.setAttribute("data-admin-node-line-count", "1");
      label.insertAdjacentElement("afterend", count);
    }
    if (count) {
      const text =
        (container?.querySelectorAll('[data-node-line-row="1"]').length || 0) + " 条线路";
      if (count.textContent !== text) count.textContent = text;
    }
    if (panel.dataset.adminLineChromeBound === "1") return;
    panel.dataset.adminLineChromeBound = "1";
    // 删除/重排只移除节点，不会触发观察器的节点新增分支，这里补一次点击后的重算。
    panel.addEventListener("click", (event) => {
      if (/** @type {Element | null} */ (event.target)?.closest?.("button")) scheduleShellRefresh();
    });
  }

  // 说明文字默认只留一行：同字段的第二段起折叠，长说明带「展开」。
  function applyNodeModalHintFold() {
    const form = document.querySelector("#node-modal form");
    if (!form) return;
    form
      .querySelectorAll('[data-admin-hint="1"]')
      .forEach((hint) => hint.removeAttribute("data-admin-hint"));
    const hints = [...form.querySelectorAll('p[class*="text-xs"]')].filter((hint) => {
      if (/text-red/.test(String(hint.className || ""))) return false;
      return String(hint.textContent || "").trim().length > 12;
    });
    hints.forEach((hint) => hint.setAttribute("data-admin-hint", "1"));
    for (const field of new Set(hints.map((hint) => hint.parentElement))) {
      if (!field) continue;
      const own = [...field.children].filter((child) => child.hasAttribute?.("data-admin-hint"));
      // 入口模式与访问密钥的提示不做折叠：这两行本身是操作指引，收起反而看不到。
      const inAdvancedEntry = field.hasAttribute("data-admin-node-advanced-entry");
      const needsToggle =
        !inAdvancedEntry &&
        (own.length > 1 || own.some((child) => String(child.textContent || "").trim().length > 26));
      let toggle = /** @type {HTMLButtonElement | null} */ (
        field.querySelector('[data-admin-hint-toggle="1"]')
      );
      if (!needsToggle) {
        toggle?.remove();
        field.removeAttribute("data-admin-hint-field");
        continue;
      }
      field.setAttribute("data-admin-hint-field", "1");
      if (!toggle) {
        toggle = document.createElement("button");
        toggle.type = "button";
        toggle.setAttribute("data-admin-hint-toggle", "1");
        toggle.addEventListener("click", () => {
          const open = field.getAttribute("data-admin-hint-open") !== "1";
          toggle.setAttribute("aria-expanded", String(open));
          toggle.textContent = open ? "收起" : "展开";
          if (open) field.setAttribute("data-admin-hint-open", "1");
          else field.removeAttribute("data-admin-hint-open");
        });
        field.appendChild(toggle);
      }
      const open = field.getAttribute("data-admin-hint-open") === "1";
      toggle.setAttribute("aria-expanded", String(open));
      toggle.textContent = open ? "收起" : "展开";
    }
  }

  function applyLayoutEnhancements() {
    applyNodeToolbarLayout();
    applySettingsLayout();
    applyNodePrimaryFieldsLayout();
    applyNodeAdvancedSettingsLayout();
    applyNodeLinesTableLayout();
    applyNodeModalHintFold();
    applyTagColorDropdown();
  }

  /**
   * @param {string} message
   * @param {string | null} [code]
   * @param {number | null} [status]
   * @param {unknown} [details]
   * @returns {AdminEnhancementError}
   */
  function createEnhancementError(message, code, status, details) {
    /** @type {AdminEnhancementError} */
    const error = new Error(message);
    if (code !== undefined) error.code = code;
    if (status !== undefined) error.status = status;
    if (details !== undefined) error.details = details;
    return error;
  }

  function normalizeAdminActionError(responsePayload, status) {
    return createEnhancementError(
      responsePayload?.error?.message || "HTTP " + status,
      responsePayload?.error?.code || null,
      status,
      responsePayload?.error?.details ?? null,
    );
  }

  async function callConfirmedAdminAction(app, action, payload, confirmAction) {
    /** @type {RequestInit} */
    const requestInit = {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Admin-Confirm": confirmAction,
      },
      body: JSON.stringify({ action, ...payload }),
    };
    const adminPath = String(window.location?.pathname || "/admin");
    let response = await window.fetch(adminPath, requestInit);
    if (response.status === 401 && typeof app?.promptLogin === "function") {
      await app.promptLogin();
      response = await window.fetch(adminPath, requestInit);
    }
    const responsePayload = await response.json().catch(() => ({}));
    if (!response.ok) throw normalizeAdminActionError(responsePayload, response.status);
    return responsePayload;
  }

  function getTidyResultGroups(result, key) {
    if (Array.isArray(result?.[key])) return result[key];
    return Array.isArray(result?.preview?.[key]) ? result.preview[key] : [];
  }

  function buildTidyExecutionResultMessage(app, result, summaryMessage, refreshIncomplete) {
    const groupDefinitions = [
      ["实际迁移字段", "fieldGroups", true],
      ["实际删除", "deleteGroups", false],
      ["实际重写", "rewriteGroups", false],
      ["实际保留", "preserveGroups", false],
    ];
    const lines = [summaryMessage];
    for (const [title, key, isFieldGroup] of groupDefinitions) {
      const groups = getTidyResultGroups(result, key);
      lines.push("", title + "：");
      if (!groups.length) {
        lines.push("• 无");
        continue;
      }
      for (const group of groups) {
        const formatter = isFieldGroup
          ? app.formatTidyFieldGroupText
          : app.formatTidyPreviewGroupText;
        lines.push(
          typeof formatter === "function"
            ? formatter.call(app, group)
            : "• " + String(group?.label || "未命名分组"),
        );
      }
    }
    if (refreshIncomplete) {
      lines.push("", "设置或列表只完成了部分刷新，请手动刷新页面确认最新状态。");
    }
    return lines.join("\n");
  }

  function collectD1ReadinessLines(status) {
    const readiness =
      status?.readiness && typeof status.readiness === "object" ? status.readiness : {};
    const candidates = {
      ...(status?.tables && typeof status.tables === "object" ? status.tables : {}),
      ...(status?.indexes && typeof status.indexes === "object" ? status.indexes : {}),
      ...readiness,
    };
    const lines = [];
    for (const [key, value] of Object.entries(candidates)) {
      if (typeof value === "boolean") lines.push("• " + key + "：" + (value ? "就绪" : "未就绪"));
      if (value && typeof value === "object" && typeof value.ready === "boolean") {
        lines.push("• " + key + "：" + (value.ready ? "就绪" : "未就绪"));
      }
    }
    if (
      typeof status?.ftsReady === "boolean" &&
      !Object.prototype.hasOwnProperty.call(candidates, "fts")
    ) {
      lines.push("• FTS：" + (status.ftsReady ? "就绪" : "未就绪"));
    }
    return [...new Set(lines)];
  }

  function formatD1SchemaStatus(status = {}) {
    const issues = Array.isArray(status?.issues)
      ? status.issues.map((item) => String(item || "").trim()).filter(Boolean)
      : [];
    const lines = ["当前结构：" + (status?.schemaReady === true ? "已就绪" : "未就绪")];
    const readinessLines = collectD1ReadinessLines(status);
    if (readinessLines.length) lines.push("", "表与索引：", ...readinessLines);
    const columns = status?.columns && typeof status.columns === "object" ? status.columns : {};
    const columnLines = [];
    for (const [tableName, tableColumns] of Object.entries(columns)) {
      if (!tableColumns || typeof tableColumns !== "object") continue;
      for (const [columnName, ready] of Object.entries(tableColumns)) {
        if (typeof ready === "boolean")
          columnLines.push("• " + tableName + "." + columnName + "：" + (ready ? "就绪" : "缺失"));
      }
    }
    if (columnLines.length) lines.push("", "列状态：", ...columnLines);
    if (issues.length) lines.push("", "结构问题：", ...issues.map((issue) => "• " + issue));
    return lines.join("\n");
  }

  function formatD1InitializationResult(result = {}) {
    const initialization =
      result?.initialization && typeof result.initialization === "object"
        ? result.initialization
        : {};
    const createdTables = Array.isArray(initialization.createdTables)
      ? initialization.createdTables
      : [];
    const actionLines = createdTables.length ? ["• 新建表：" + createdTables.join("、")] : [];
    const addedColumns = Array.isArray(initialization.addedColumns)
      ? initialization.addedColumns
      : [];
    const createdIndexes = Array.isArray(initialization.createdIndexes)
      ? initialization.createdIndexes
      : [];
    const repairedIndexes = Array.isArray(initialization.repairedIndexes)
      ? initialization.repairedIndexes
      : [];
    const uniqueIndexesCreated = Array.isArray(initialization.uniqueIndexesCreated)
      ? initialization.uniqueIndexesCreated
      : [];
    const droppedTriggers = Array.isArray(initialization.droppedTriggers)
      ? initialization.droppedTriggers
      : [];
    const rebuiltTables = Array.isArray(initialization.rebuiltTables)
      ? initialization.rebuiltTables
      : [];
    if (addedColumns.length) actionLines.push("• 补全列：" + addedColumns.join("、"));
    if (createdIndexes.length) actionLines.push("• 新建索引：" + createdIndexes.join("、"));
    if (repairedIndexes.length) actionLines.push("• 修复索引：" + repairedIndexes.join("、"));
    if (uniqueIndexesCreated.length)
      actionLines.push("• 补全唯一索引：" + uniqueIndexesCreated.join("、"));
    if (droppedTriggers.length) actionLines.push("• 清理历史触发器：" + droppedTriggers.join("、"));
    for (const item of rebuiltTables) {
      const dataWasDiscarded = item?.willDiscardData === true && item?.dataMode === "discard";
      if (dataWasDiscarded || item?.allowsDataLoss === true) {
        if (item?.rowCountMeasured === false) {
          actionLines.push(
            "• 重建表：" + String(item?.table || "") + "（已清空全部日志，未扫描旧日志数量）",
          );
          continue;
        }
        const discardedRows = Math.max(0, Number(item?.discardedRows) || 0);
        const discardedLabel =
          item?.discardedRowsIsLowerBound === true ? "10000+" : String(discardedRows);
        actionLines.push(
          "• 重建表：" + String(item?.table || "") + "（已清空 " + discardedLabel + " 行日志）",
        );
      } else
        actionLines.push(
          "• 重建表：" +
            String(item?.table || "") +
            "（" +
            Math.max(0, Number(item?.rowCount) || 0) +
            " 行）",
        );
    }
    if (initialization.ftsRebuilt === true) actionLines.push("• 构建 FTS 全文索引");
    if (initialization.recoveryBookmark)
      actionLines.push("• 恢复 bookmark：" + String(initialization.recoveryBookmark));
    if (!actionLines.length) actionLines.push("• 当前结构无需调整");
    return (
      formatD1SchemaStatus(result?.status || {}) + "\n\n本次初始化：\n" + actionLines.join("\n")
    );
  }

  function formatD1RepairIssue(rawIssue = "") {
    const issue = String(rawIssue || "").trim();
    /** @type {Array<[RegExp, string]>} */
    const mappings = [
      [/^missing_table:(.+)$/, "缺少表: $1"],
      [/^missing_column:(.+)$/, "缺少列: $1"],
      [/^invalid_column_affinity:(.+)$/, "列类型不兼容: $1"],
      [/^invalid_primary_key:(.+)$/, "主键结构不兼容: $1"],
      [/^missing_unique_key:(.+)$/, "缺少唯一约束: $1"],
      [/^unique_key_duplicate:(.+)$/, "唯一键存在重复数据: $1"],
      [/^unique_key_empty:(.+)$/, "唯一键存在空值: $1"],
      [/^rebuild_row_limit_exceeded:([^:]+):(.+)$/, "表 $1 超过自动重建上限（$2 行）"],
      [/^fts_contract_invalid$/, "FTS 结构不兼容"],
      [/^missing_index:(.+)$/, "缺少索引: $1"],
      [/^invalid_index:(.+)$/, "索引定义不兼容: $1"],
      [
        /^schema_version_ahead:([0-9]+)$/,
        "D1 结构版本（v$1）高于当前 Worker，将按当前契约重新认证",
      ],
      [/^legacy_fts_trigger:([^:]+):(.+)$/, "历史 FTS 同步触发器: $2"],
    ];
    for (const [pattern, replacement] of mappings)
      if (pattern.test(issue)) return issue.replace(pattern, replacement) + " [" + issue + "]";
    return issue;
  }

  function formatD1RepairPlan(plan = {}) {
    const lines = [];
    const low = Array.isArray(plan?.repairableIssues) ? plan.repairableIssues : [];
    const high = Array.isArray(plan?.highRiskIssues) ? plan.highRiskIssues : [];
    const blocked = Array.isArray(plan?.blockingIssues) ? plan.blockingIssues : [];
    if (low.length)
      lines.push("可安全修复：", ...low.map((issue) => "• " + formatD1RepairIssue(issue)));
    if (high.length)
      lines.push(
        ...(lines.length ? [""] : []),
        "需重建表的高风险修复：",
        ...high.map((issue) => "• " + formatD1RepairIssue(issue)),
      );
    if (blocked.length)
      lines.push(
        ...(lines.length ? [""] : []),
        "无法自动修复：",
        ...blocked.map((issue) => "• " + formatD1RepairIssue(issue)),
      );
    if (!lines.length) lines.push("当前 D1 结构已符合契约。");
    return lines.join("\n");
  }

  function formatD1RepairError(error, fallbackTitle = "D1 结构修复失败") {
    const details = error?.details && typeof error.details === "object" ? error.details : {};
    const repairPlan =
      details.repairPlan && typeof details.repairPlan === "object"
        ? details.repairPlan
        : { blockingIssues: details.blockingIssues, repairableIssues: [], highRiskIssues: [] };
    const lines = [fallbackTitle + ": " + (error?.message || "未知错误")];
    const hasIssues = ["repairableIssues", "highRiskIssues", "blockingIssues"].some(
      (key) => Array.isArray(repairPlan?.[key]) && repairPlan[key].length > 0,
    );
    if (hasIssues) lines.push("", formatD1RepairPlan(repairPlan));
    const remainingIssues = Array.isArray(details.issues) ? details.issues : [];
    if (remainingIssues.length)
      lines.push(
        "",
        "最终校验仍存在问题：",
        ...remainingIssues.map((issue) => "• " + formatD1RepairIssue(issue)),
      );
    if (details.recoveryBookmark)
      lines.push("", "恢复 bookmark：" + String(details.recoveryBookmark));
    if (error?.code) lines.push("", "错误代码：" + String(error.code));
    return lines.join("\n");
  }

  function getDashboardTrafficNodes() {
    const count = document.querySelector("#dash-traffic-count");
    const card = count?.closest?.(".glass-card") || null;
    if (!card) return {};
    return {
      card,
      label: card.querySelector("p"),
      count,
      hint: card.querySelector("#dash-traffic-hint"),
      badges: card.querySelector("#dash-traffic-meta"),
      detail: card.querySelector("#dash-traffic-detail"),
      toggle: /** @type {HTMLButtonElement | null} */ (
        card.querySelector('[data-dashboard-traffic-toggle="1"]')
      ),
    };
  }

  function snapshotDashboardTrafficCard(nodes = getDashboardTrafficNodes()) {
    if (!nodes.card || !nodes.count) return null;
    return {
      count: String(nodes.count.textContent || ""),
      hint: String(nodes.hint?.textContent || ""),
      title: String(nodes.count.getAttribute("title") || ""),
      detail: String(nodes.detail?.textContent || ""),
      badgeHtml: String(nodes.badges?.innerHTML || ""),
    };
  }

  function renderDashboardTrafficBadges(nodes, badges = [], app = window.App) {
    if (!nodes.badges) return;
    nodes.badges.replaceChildren();
    const normalizedBadges = Array.isArray(badges) ? badges : [];
    for (const badge of normalizedBadges) {
      if (!badge?.label) continue;
      const span = document.createElement("span");
      span.className =
        "px-2.5 py-1 rounded-full text-[11px] font-medium " +
        (app?.getDashboardBadgeClass?.(badge.tone) || "bg-slate-100 text-slate-600");
      span.textContent = String(badge.label);
      nodes.badges.appendChild(span);
    }
  }

  function renderDashboardTrafficCard(view = {}, period = "day", app = window.App) {
    const nodes = getDashboardTrafficNodes();
    if (!nodes.card || !nodes.count) return false;
    nodes.label.textContent =
      period === "month" ? "本月视频流量 (CF Zone 总流量)" : "今日视频流量 (CF Zone 总流量)";
    nodes.count.textContent = String(view.count || "0 B");
    nodes.count.setAttribute("title", String(view.title || ""));
    if (nodes.hint) {
      nodes.hint.textContent = String(view.hint || " ");
      nodes.hint.setAttribute("title", String(view.title || ""));
    }
    if (nodes.detail) nodes.detail.textContent = String(view.detail || " ");
    if (view.badgeHtml !== undefined && nodes.badges)
      nodes.badges.innerHTML = String(view.badgeHtml || "");
    else renderDashboardTrafficBadges(nodes, view.badges, app);
    return true;
  }

  function buildMonthlyTrafficCardView(payload = {}, app = window.App) {
    const title = [
      payload.trafficSourceText,
      payload.cfAnalyticsStatus,
      payload.cfAnalyticsError,
      payload.cfAnalyticsDetail,
      payload.warning,
    ]
      .filter(Boolean)
      .join(" | ");
    const statusBadge = app?.getTrafficStatusBadge?.(payload) || {
      label: payload.cfAnalyticsLoaded ? "流量状态: Cloudflare 正常" : "流量状态: 查询失败",
      tone: payload.cfAnalyticsLoaded ? "emerald" : "red",
    };
    const freshnessBadge = app?.getStatsFreshnessBadge?.(payload) || {
      label: payload.cacheStatus === "cache" ? "月统计: 缓存命中" : "月统计: 实时汇总",
      tone: payload.cacheStatus === "cache" ? "blue" : "emerald",
    };
    return {
      count: payload.traffic || "0 B",
      hint:
        payload.trafficSourceText || payload.cfAnalyticsStatus || payload.cfAnalyticsError || " ",
      title,
      detail:
        [
          payload.cfAnalyticsStatus,
          payload.cfAnalyticsError,
          payload.cfAnalyticsDetail,
          payload.warning,
        ]
          .filter(Boolean)
          .join("\n") || " ",
      badges: [statusBadge, freshnessBadge],
    };
  }

  function updateDashboardTrafficToggleButton(nodes = getDashboardTrafficNodes()) {
    const button = nodes.toggle;
    if (!button) return;
    const showingMonth = dashboardTrafficState.period === "month";
    const nextLabel = showingMonth ? "切换为今日流量" : "切换为本月流量";
    button.title = nextLabel;
    button.setAttribute("aria-label", nextLabel);
    button.setAttribute("aria-pressed", showingMonth ? "true" : "false");
    button.setAttribute("aria-busy", dashboardTrafficState.pending ? "true" : "false");
    button.disabled = dashboardTrafficState.pending;
    const icon = button.querySelector("i,svg");
    if (icon) icon.classList.toggle("animate-spin", dashboardTrafficState.pending);
  }

  function getDashboardMonthPeriodKey(app = window.App, timestamp = Date.now()) {
    const configuredOffset = Number(app?.runtimeConfig?.scheduleUtcOffsetMinutes ?? 480);
    const utcOffsetMinutes = Number.isFinite(configuredOffset) ? Math.trunc(configuredOffset) : 480;
    const shifted = new Date(
      Math.max(0, Number(timestamp) || Date.now()) + utcOffsetMinutes * 60 * 1000,
    );
    return shifted.getUTCFullYear() + "-" + String(shifted.getUTCMonth() + 1).padStart(2, "0");
  }

  function isDashboardMonthlyTrafficCacheFresh(app = window.App, timestamp = Date.now()) {
    const now = Math.max(0, Number(timestamp) || Date.now());
    return (
      dashboardTrafficState.monthlyAvailable === true &&
      !!dashboardTrafficState.monthly &&
      dashboardTrafficState.monthlyPeriodKey === getDashboardMonthPeriodKey(app, now) &&
      Number(dashboardTrafficState.monthlyExpiresAt) > now
    );
  }

  async function toggleDashboardTrafficPeriod(app = window.App) {
    if (!app || dashboardTrafficState.pending) return;
    if (dashboardTrafficState.period === "month") {
      dashboardTrafficState.period = "day";
      if (dashboardTrafficState.daily)
        renderDashboardTrafficCard(dashboardTrafficState.daily, "day", app);
      updateDashboardTrafficToggleButton();
      return;
    }

    dashboardTrafficState.daily = snapshotDashboardTrafficCard() || dashboardTrafficState.daily;
    dashboardTrafficState.period = "month";
    const expectedPeriodKey = getDashboardMonthPeriodKey(app);
    if (isDashboardMonthlyTrafficCacheFresh(app)) {
      renderDashboardTrafficCard(dashboardTrafficState.monthly, "month", app);
      updateDashboardTrafficToggleButton();
      return;
    }

    const retainedMonthly =
      dashboardTrafficState.monthlyAvailable === true &&
      dashboardTrafficState.monthlyPeriodKey === expectedPeriodKey
        ? dashboardTrafficState.monthly
        : null;
    dashboardTrafficState.pending = true;
    renderDashboardTrafficCard(
      retainedMonthly || {
        count: "加载中...",
        hint: "正在汇总本月 CF Zone 流量",
        title: "本月流量按需加载",
        detail: " ",
        badges: [{ label: "月统计: 加载中", tone: "slate" }],
      },
      "month",
      app,
    );
    updateDashboardTrafficToggleButton();
    try {
      const payload = await app.apiCall("getMonthlyTrafficStats");
      const monthlyView = buildMonthlyTrafficCardView(payload, app);
      const payloadPeriodKey =
        String(payload?.periodKey || expectedPeriodKey).trim() || expectedPeriodKey;
      const currentPeriodKey = getDashboardMonthPeriodKey(app);
      const querySucceeded =
        payload?.cfAnalyticsLoaded === true &&
        String(payload?.cacheStatus || "live")
          .trim()
          .toLowerCase() !== "stale" &&
        payloadPeriodKey === currentPeriodKey;
      if (querySucceeded) {
        dashboardTrafficState.monthly = monthlyView;
        dashboardTrafficState.monthlyPeriodKey = payloadPeriodKey;
        dashboardTrafficState.monthlyExpiresAt =
          Date.now() + DASHBOARD_MONTHLY_TRAFFIC_CLIENT_TTL_MS;
        dashboardTrafficState.monthlyAvailable = true;
      } else if (!retainedMonthly) {
        dashboardTrafficState.monthly = monthlyView;
        dashboardTrafficState.monthlyPeriodKey = payloadPeriodKey;
        dashboardTrafficState.monthlyExpiresAt = 0;
        dashboardTrafficState.monthlyAvailable = false;
      }
      if (dashboardTrafficState.period === "month") {
        renderDashboardTrafficCard(
          querySucceeded ? monthlyView : retainedMonthly || monthlyView,
          "month",
          app,
        );
      }
      if (payload?.cfAnalyticsLoaded !== true) {
        app.showMessage?.(
          "本月流量查询失败: " +
            (payload?.cfAnalyticsError || payload?.cfAnalyticsStatus || "未知错误"),
          { tone: "error" },
        );
      }
    } catch (error) {
      const failureView = {
        count: "加载失败",
        hint: "本月流量查询失败",
        title: String(error?.message || "未知错误"),
        detail: String(error?.message || "未知错误"),
        badges: [{ label: "月统计: 查询失败", tone: "red" }],
      };
      if (!retainedMonthly) {
        dashboardTrafficState.monthly = failureView;
        dashboardTrafficState.monthlyPeriodKey = expectedPeriodKey;
        dashboardTrafficState.monthlyExpiresAt = 0;
        dashboardTrafficState.monthlyAvailable = false;
      }
      if (dashboardTrafficState.period === "month") {
        renderDashboardTrafficCard(retainedMonthly || failureView, "month", app);
      }
      app.showMessage?.("本月流量查询失败: " + (error?.message || "未知错误"), { tone: "error" });
    } finally {
      dashboardTrafficState.pending = false;
      updateDashboardTrafficToggleButton();
      scheduleIconRefresh(getDashboardTrafficNodes().card || document.body);
    }
  }

  function syncDashboardTrafficToggle(app = window.App) {
    const nodes = getDashboardTrafficNodes();
    if (!app || !nodes.card || !nodes.count) return;
    nodes.card.setAttribute("data-dashboard-traffic-card", "1");
    nodes.label?.setAttribute("data-dashboard-traffic-label", "1");
    if (!nodes.toggle) {
      const button = document.createElement("button");
      button.type = "button";
      button.setAttribute("data-dashboard-traffic-toggle", "1");
      button.innerHTML = '<i data-lucide="repeat-2" aria-hidden="true"></i>';
      button.addEventListener("click", () => toggleDashboardTrafficPeriod(app));
      nodes.card.appendChild(button);
      nodes.toggle = button;
      scheduleIconRefresh(nodes.card);
    }
    if (dashboardTrafficState.period === "day" && !dashboardTrafficState.pending) {
      dashboardTrafficState.daily =
        snapshotDashboardTrafficCard(nodes) || dashboardTrafficState.daily;
      if (String(nodes.label?.textContent || "") !== "今日视频流量 (CF Zone 总流量)") {
        nodes.label.textContent = "今日视频流量 (CF Zone 总流量)";
      }
    } else if (dashboardTrafficState.period === "month" && dashboardTrafficState.monthly) {
      const monthlyCount = String(dashboardTrafficState.monthly.count || "0 B");
      if (
        String(nodes.count.textContent || "") !== monthlyCount ||
        String(nodes.label?.textContent || "") !== "本月视频流量 (CF Zone 总流量)"
      ) {
        renderDashboardTrafficCard(dashboardTrafficState.monthly, "month", app);
      }
    }
    updateDashboardTrafficToggleButton(nodes);
  }

  const GET_PROBE_PATH = "/emby/system/info/public";
  const NODE_GET_PROBE_CONCURRENCY = 4;
  const HEAD_PROBE_REASONS = new Set([
    "ok",
    "http_error",
    "timeout",
    "tls_error",
    "network_error",
    "invalid_target",
  ]);

  function normalizeHeadProbePath(value = "") {
    // 兜底路径命中时 worker 会回传实际探测路径，卡片按实际显示。
    return String(value || "").trim() || GET_PROBE_PATH;
  }

  async function runWithConcurrency(items = [], concurrency = 1, task = null) {
    const entries = Array.isArray(items) ? items : [];
    if (!entries.length || typeof task !== "function") return;
    const workerCount = Math.min(entries.length, Math.max(1, Math.floor(Number(concurrency) || 1)));
    let cursor = 0;
    const worker = async () => {
      while (cursor < entries.length) {
        const index = cursor;
        cursor += 1;
        await task(entries[index], index);
      }
    };
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
  }

  /**
   * @param {any} [value]
   * @param {string} [fallbackPath]
   */
  function normalizeHeadProbeResult(value = {}, fallbackPath = "") {
    const container = value && typeof value === "object" ? value : {};
    const source =
      container.probe && typeof container.probe === "object" ? container.probe : container;
    const rawReason = String(source.reason || "")
      .trim()
      .toLowerCase();
    const legacyLatency = Number(container.latencyMs);
    const hasLegacyLatency =
      container.latencyMs !== null &&
      container.latencyMs !== undefined &&
      String(container.latencyMs).trim() !== "" &&
      Number.isFinite(legacyLatency) &&
      legacyLatency >= 0 &&
      legacyLatency !== 9999;
    const statusCode = Number(source.statusCode);
    // 403 是源站拦住探测而不是节点故障：按可达处理，卡片也不再显示 403。
    const ok = source.ok === true || (!rawReason && hasLegacyLatency) || statusCode === 403;
    const reason = ok ? "ok" : HEAD_PROBE_REASONS.has(rawReason) ? rawReason : "network_error";
    const rawElapsedMs = Number(
      source.elapsedMs ?? (hasLegacyLatency ? legacyLatency : Number.NaN),
    );
    const elapsedMs =
      Number.isFinite(rawElapsedMs) && rawElapsedMs >= 0 ? Math.round(rawElapsedMs) : null;
    const methodUsed = String(source.methodUsed || "")
      .trim()
      .toUpperCase();
    return {
      ok,
      reason,
      statusCode:
        Number.isInteger(statusCode) && statusCode >= 100 && statusCode <= 599 ? statusCode : null,
      elapsedMs,
      methodUsed: methodUsed === "HEAD" || methodUsed === "GET" ? methodUsed : null,
      probePath: normalizeHeadProbePath(source.probePath || fallbackPath),
    };
  }

  function buildClientHeadProbeFailure(probePath = "", startedAt = Date.now()) {
    return {
      ok: false,
      reason: "network_error",
      statusCode: null,
      elapsedMs: Math.max(0, Date.now() - Number(startedAt || Date.now())),
      methodUsed: "GET",
      probePath: normalizeHeadProbePath(probePath),
    };
  }

  /** @param {any} [value] */
  function hasHeadProbeValue(value = {}) {
    if (!value || typeof value !== "object") return false;
    if (value.probe && typeof value.probe === "object") return true;
    if (String(value.reason || "").trim()) return true;
    return (
      value.latencyMs !== null &&
      value.latencyMs !== undefined &&
      String(value.latencyMs).trim() !== ""
    );
  }

  function formatHeadProbeResult(value = {}) {
    if (!hasHeadProbeValue(value)) return "--";
    const probe = normalizeHeadProbeResult(value);
    const elapsed = probe.elapsedMs === null ? "" : " · " + probe.elapsedMs + " ms";
    if (probe.ok) return probe.elapsedMs === null ? "--" : probe.elapsedMs + " ms";
    if (probe.reason === "http_error") return "HTTP " + (probe.statusCode || "错误") + elapsed;
    if (probe.reason === "timeout") return "超时" + elapsed;
    if (probe.reason === "tls_error") return "TLS 错误" + elapsed;
    if (probe.reason === "invalid_target") return "目标无效";
    return "网络错误" + elapsed;
  }

  function formatHeadProbeTitle(value = {}) {
    if (!hasHeadProbeValue(value)) return "尚未进行 GET 测试";
    const probe = normalizeHeadProbeResult(value);
    const details = [formatHeadProbeResult(probe)];
    if (probe.methodUsed) details.push("方法 " + probe.methodUsed);
    if (probe.probePath) details.push("路径 " + probe.probePath);
    return details.join(" · ");
  }

  const UI_REQUEST_TIMEOUT_MS = 60000;
  // 上传类请求跳过超时：中断提示无法证明服务端没写入，重试可能重复部署。
  const UI_REQUEST_NO_TIMEOUT_ACTIONS = new Set(["updateWorkerAndAdminIndex", "uploadAdminIndex"]);

  function withUiRequestTimeout(app, action, task, timeoutMs = UI_REQUEST_TIMEOUT_MS) {
    if (UI_REQUEST_NO_TIMEOUT_ACTIONS.has(action)) return task;
    let timer = 0;
    const timeout = new Promise((_, reject) => {
      const arm = () => {
        timer = window.setTimeout(() => {
          // 重新登录期间请求被有意挂起，不算超时。
          if (app?.promptDialog?.open) {
            arm();
            return;
          }
          reject(
            createEnhancementError(
              "请求超时，操作可能仍在后台执行；请刷新页面确认结果，避免重复提交。",
              "UI_REQUEST_TIMEOUT",
            ),
          );
        }, timeoutMs);
      };
      arm();
    });
    return Promise.race([task, timeout]).finally(() => window.clearTimeout(timer));
  }

  let settingsBootstrapSyncedAt = 0;

  // 启动时 onMounted 与路由加载会各请求一次设置 bootstrap；这里合并成一次网络请求。
  const SETTINGS_BOOTSTRAP_FETCH_TTL_MS = 5 * 1000;
  function installAdminBootstrapFetchDedupe() {
    if (
      typeof window === "undefined" ||
      typeof window.fetch !== "function" ||
      /** @type {(typeof window.fetch) & { __adminBootstrapDedupe?: boolean }} */ (window.fetch)
        .__adminBootstrapDedupe
    )
      return;
    const originalFetch = window.fetch.bind(window);
    const inFlight = new Map();
    const recent = new Map();
    let mutationEpoch = 0;
    const dedupeFetch = function adminBootstrapFetchDedupe(input, init) {
      const method = String(init?.method || input?.method || "GET").toUpperCase();
      const body = typeof init?.body === "string" ? init.body : "";
      const isBootstrapRead =
        method === "POST" && /"action"\s*:\s*"getSettingsBootstrap"/.test(body);
      if (!isBootstrapRead) {
        // 仅在非 GET/HEAD 请求时递增世代并清空短缓存，避免无关 GET/HEAD 抖动或旧响应回填。
        if (method !== "GET" && method !== "HEAD") {
          mutationEpoch += 1;
          recent.clear();
        }
        return originalFetch(input, init);
      }
      const key = String(input?.url || input || "") + "|" + body;
      const hit = recent.get(key);
      if (hit && Date.now() - hit.at < SETTINGS_BOOTSTRAP_FETCH_TTL_MS)
        return Promise.resolve(hit.response.clone());
      let pending = inFlight.get(key);
      if (!pending) {
        const requestEpoch = mutationEpoch;
        pending = originalFetch(input, init)
          .then((response) => {
            if (response?.ok && requestEpoch === mutationEpoch)
              recent.set(key, { at: Date.now(), response: response.clone() });
            return response;
          })
          .finally(() => inFlight.delete(key));
        inFlight.set(key, pending);
      }
      return pending.then((response) => response.clone());
    };
    dedupeFetch.__adminBootstrapDedupe = true;
    window.fetch = dedupeFetch;
  }

  function readFreshSettingsBootstrap(app) {
    if (
      settingsBootstrapSyncedAt <= 0 ||
      Date.now() - settingsBootstrapSyncedAt > SETTINGS_BOOTSTRAP_CACHE_TTL_MS
    )
      return null;
    const data = app?.adminBootstrapCache?.data;
    if (!data || typeof data !== "object") return null;
    return {
      config: data.config && typeof data.config === "object" ? { ...data.config } : {},
      hostDomain: String(data.hostDomain || ""),
      nodes: Array.isArray(data.nodes) ? data.nodes.slice() : [],
      runtimeStatus:
        data.runtimeStatus && typeof data.runtimeStatus === "object"
          ? { ...data.runtimeStatus }
          : {},
      revisions: data.revisions && typeof data.revisions === "object" ? { ...data.revisions } : {},
      generatedAt: String(data.generatedAt || ""),
    };
  }

  // saveConfig 已返回完整 config，回填缓存后设置页刷新不必再拉 bootstrap。
  function updateAdminBootstrapCache(app, config, revisions) {
    const cache = app?.adminBootstrapCache;
    if (!cache || typeof cache !== "object" || !cache.data || typeof cache.data !== "object")
      return;
    app.adminBootstrapCache = {
      cachedAt: Date.now(),
      data: {
        ...cache.data,
        config: { ...config },
        revisions: {
          ...(revisions && typeof revisions === "object" ? revisions : app.adminRevisions),
        },
      },
    };
    settingsBootstrapSyncedAt = Date.now();
  }

  function buildCurrentLogPageSignature(app) {
    if (typeof app?.buildLogPaginationSignature !== "function") return "";
    let range = { startDate: app.logStartDate, endDate: app.logEndDate };
    if (typeof app.ensureLogDateRange === "function") {
      try {
        range = app.ensureLogDateRange() || range;
      } catch {
        range = { startDate: app.logStartDate, endDate: app.logEndDate };
      }
    }
    return app.buildLogPaginationSignature({
      keyword: app.logSearchKeyword || "",
      searchMode:
        typeof app.getRuntimeLogSearchMode === "function" ? app.getRuntimeLogSearchMode() : "fts",
      requestGroup: app.logsRequestGroupFilter || "",
      statusGroup: app.logsStatusGroupFilter || "",
      startDate: range?.startDate || "",
      endDate: range?.endDate || "",
    });
  }

  // 日志第一页：同筛选条件 30 秒内复用，避免每次进入都清缓存再重拉。
  function patchLogPageCache(app) {
    if (!app || app.__adminLogPageCachePatched || typeof app.loadLogs !== "function") return;
    app.__adminLogPageCachePatched = true;
    const originalLoadLogs = app.loadLogs.bind(app);
    app.loadLogs = /** @this {any} */ function loadLogsWithFirstPageCache(
      page = this.logPage,
      routeToken = null,
      force = false,
    ) {
      const targetPage = Math.max(1, parseInt(page, 10) || 1);
      if (force || targetPage !== 1) {
        if (force && targetPage === 1) {
          logPageOneCacheState.signature = "";
          logPageOneCacheState.at = 0;
        }
        return originalLoadLogs(page, routeToken, force);
      }
      // 关闭日志功能时由原逻辑清空列表，不能拿旧缓存顶替。
      if (typeof this.isLogFeatureEnabled === "function" && !this.isLogFeatureEnabled())
        return originalLoadLogs(page, routeToken, force);
      const signature = buildCurrentLogPageSignature(this);
      const cached =
        signature &&
        signature === logPageOneCacheState.signature &&
        Date.now() - logPageOneCacheState.at < LOG_PAGE_ONE_CACHE_TTL_MS &&
        typeof this.getCachedLogPage === "function"
          ? this.getCachedLogPage(1, signature)
          : null;
      if (cached && typeof this.applyCachedLogPage === "function") {
        if (typeof this.isRouteLoadCurrent === "function" && !this.isRouteLoadCurrent(routeToken))
          return Promise.resolve(null);
        this.logsLoadSeq = (Number(this.logsLoadSeq) || 0) + 1;
        this.logsPageLoading = false;
        this.applyCachedLogPage(cached, signature);
        return Promise.resolve(cached);
      }
      const result = originalLoadLogs(page, routeToken, force);
      // 先记录签名：跨 realm 的 promise 回调会晚于 await 恢复，不能等到这里再写状态。
      if (signature) {
        logPageOneCacheState.signature = signature;
        logPageOneCacheState.at = Date.now();
      }
      return result;
    };
  }
  function configNotHydratedError(action) {
    return createEnhancementError(
      "配置尚未加载完成，已阻止「" +
        String(action || "") +
        "」写入；请刷新页面等配置加载完成后再保存。",
      "CONFIG_NOT_HYDRATED",
      409,
    );
  }

  // 服务端的整份重置闸门只回“要动哪些字段”，真正要不要重置由用户在这里确认。
  async function confirmConfigMassResetAndRetry(app, action, requestPayload, error, callAction) {
    const details = error?.details && typeof error.details === "object" ? error.details : {};
    const fields = Array.isArray(details.resetFields)
      ? details.resetFields.map(String).filter(Boolean)
      : [];
    const count = Number(details.resetCount) || fields.length;
    const sample = fields.slice(0, 10).join("、");
    const accepted = await app.askConfirm(
      "本次保存会把 " +
        count +
        " 项设置恢复为默认值" +
        (sample ? "：" + sample + (fields.length > 10 ? " 等" : "") : "") +
        "。确认要继续吗？",
      { title: "确认重置设置", tone: "warning", confirmText: "确认重置" },
    );
    if (!accepted) {
      throw createEnhancementError(
        "已取消保存：这次保存会重置 " + count + " 项设置",
        "CONFIG_MASS_RESET_CANCELLED",
        409,
      );
    }
    return await withUiRequestTimeout(
      app,
      action,
      callAction(action, { ...requestPayload, confirmMassReset: true }),
    );
  }
  // 模板里只有一个隐藏的自动下载锚点，它挂在懒挂载的 #view-nodes 里。没进过「节点管理」的页面
  // 会话中，设置页与 DNS 页的导出会拿到 200、Blob 也生成了，但没有元素可以点，浏览器什么都不做
  // —— 界面上就是"导出没反应"。这里把下载出口换成与视图无关的 body 级 sink，并且不再写模板的
  // downloadHref，所以 v-auto-download 不会重复触发同一次下载。
  const DOWNLOAD_URL_REVOKE_DELAY_MS = 1000;
  function installAdminDownloadSink(app) {
    if (!app || typeof app.triggerDownload !== "function") return;
    const resolveSink = () => {
      let sink = document.getElementById("admin-download-sink");
      if (!sink) {
        sink = document.createElement("a");
        sink.id = "admin-download-sink";
        sink.hidden = true;
        sink.setAttribute("aria-hidden", "true");
        document.body.appendChild(sink);
      }
      return sink;
    };
    app.triggerDownload = function triggerDownloadFromAnyView(href, filename) {
      const url = String(href || "");
      const name = String(filename || "");
      if (url) {
        const sink = resolveSink();
        sink.setAttribute("href", url);
        sink.setAttribute("download", name);
        sink.click();
        window.setTimeout(() => {
          try {
            URL.revokeObjectURL(url);
          } catch {}
        }, DOWNLOAD_URL_REVOKE_DELAY_MS);
      }
      return Promise.resolve({ href: url, filename: name });
    };
  }

  // 与服务端 ADMIN_FULL_BACKUP_MAX_REQUEST_BYTES 对齐（12 MiB 减去请求体余量）：超过这个值 Worker 只会回 413。
  const FULL_BACKUP_IMPORT_MAX_BYTES = 12517376;
  function isPlainBackupObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
  }

  function buildFullBackupImportMessage({ config, nodes, adminIndexUpload, containsSecrets }) {
    const lines = [];
    lines.push(
      nodes.length
        ? "• 节点 " + nodes.length + " 个：同名节点会被覆盖，备份里没有的节点保留（不会删除）"
        : "• 节点：备份里没有，节点列表保持不变",
    );
    lines.push(
      config
        ? "• 全局设置 " +
            Object.keys(config).length +
            " 个字段：备份未包含的字段回退为默认值（密钥与管理端皮肤保留当前值）"
        : "• 全局设置：备份里没有，配置保持不变",
    );
    if (adminIndexUpload) lines.push("• 管理端 HTML：包含，导入后立即启用");
    if (containsSecrets) lines.push("• 密钥：这份备份含明文密钥");
    lines.push("");
    lines.push("导入会立即覆盖当前数据；写入失败会整体回滚。");
    return lines.join("\n");
  }

  function buildFullBackupImportedMessage(result) {
    const lines = [];
    const imported = Number(result?.importedNodeCount) || 0;
    const skipped = Number(result?.skippedNodeCount) || 0;
    lines.push("完整数据导入成功，已立即生效。");
    lines.push(
      "节点：已导入 " + imported + " 个" + (skipped > 0 ? "，跳过 " + skipped + " 个" : ""),
    );
    if (skipped > 0) {
      const names = (Array.isArray(result?.skippedNodes) ? result.skippedNodes : [])
        .map((item) => String(item?.name || "").trim())
        .filter(Boolean)
        .slice(0, 5);
      lines.push(
        "跳过原因：目标不是有效的 http/https 地址" +
          (names.length
            ? "（" + names.join("、") + (skipped > names.length ? " 等" : "") + "）"
            : ""),
      );
    }
    if (result?.adminIndexUpload?.revision) lines.push("管理端 HTML：已恢复到备份中的版本");
    return lines.join("\n");
  }

  async function applyFullBackupImportResult(app, result) {
    if (result?.revisions && typeof app.applyAdminRevisions === "function")
      app.applyAdminRevisions(result.revisions);
    if (
      result?.config &&
      isPlainBackupObject(result.config) &&
      typeof app.applyRuntimeConfig === "function"
    )
      app.applyRuntimeConfig(result.config);
    if (Array.isArray(result?.nodes) && typeof app.applyNodesState === "function")
      app.applyNodesState(result.nodes);
    if (typeof app.patchAdminBootstrapCache === "function") {
      app.patchAdminBootstrapCache({
        config: app.runtimeConfig,
        nodes: app.nodes,
        hostDomain: app.hostDomain,
        revisions: app.adminRevisions,
      });
    }
    // 面板刷新失败不该把"导入已成功"报成失败，所以单独兜住。
    try {
      await app.loadSettings?.();
    } catch (error) {
      console.error("importFull refresh failed", error);
      if (typeof app.showMessage === "function") {
        app.showMessage(
          "备份已导入，但设置面板刷新失败：" +
            (error?.message || "未知错误") +
            "。刷新页面即可看到最新数据。",
          {
            tone: "warning",
            modal: true,
          },
        );
      }
    }
  }

  function patchApiAndD1SafetyMethods(app) {
    if (typeof app.apiCall === "function") {
      const originalApiCall = app.apiCall.bind(app);
      app.apiCall =
        /**
         * @this {any}
         * @param {string} action
         * @param {any} [payload]
         */
        async function apiCallWithNodeResourceWarnings(action, payload = {}) {
          const normalizedAction = String(action || "");
          let requestPayload = payload && typeof payload === "object" ? payload : {};
          // forceRefresh 是失败重试用的：缓存里的版本号正是冲突掉的那一份，必须回源。
          if (normalizedAction === "getSettingsBootstrap" && requestPayload.forceRefresh !== true) {
            const cachedBootstrap = readFreshSettingsBootstrap(app);
            if (cachedBootstrap) return cachedBootstrap;
          }
          if (normalizedAction === "saveConfig") {
            requestPayload = {
              ...requestPayload,
              mutationId: String(
                requestPayload.mutationId ||
                  "cfg-" + Date.now() + "-" + Math.random().toString(36).slice(2, 10),
              ),
            };
          }
          if (
            CONFIG_HYDRATION_REQUIRED_ACTIONS.has(normalizedAction) &&
            !isAdminConfigHydrated(app)
          ) {
            showConfigHydrationBanner();
            throw configNotHydratedError(normalizedAction);
          }
          let result;
          try {
            result = await withUiRequestTimeout(
              app,
              normalizedAction,
              originalApiCall(action, requestPayload),
            );
          } catch (error) {
            const errorCode = String(error?.code || "").toUpperCase();
            if (normalizedAction === "saveConfig" && errorCode === "CONFIG_MASS_RESET_BLOCKED") {
              result = await confirmConfigMassResetAndRetry(
                app,
                action,
                requestPayload,
                error,
                originalApiCall,
              );
            } else {
              if (normalizedAction === "saveConfig" && errorCode === "CONFIG_REVISION_CONFLICT") {
                error.message =
                  "配置版本已变化，请刷新设置确认差异后重新提交；当前编辑内容已保留。";
              }
              throw error;
            }
          }
          if (
            normalizedAction === "getSettingsBootstrap" ||
            normalizedAction === "getAdminBootstrap" ||
            normalizedAction === "loadConfig"
          ) {
            settingsBootstrapSyncedAt = Date.now();
            if (hasConfigFields(result?.config)) markAdminConfigHydrated();
          }
          if (
            normalizedAction === "saveConfig" &&
            result?.config &&
            typeof result.config === "object"
          ) {
            updateAdminBootstrapCache(app, result.config, result.revisions);
            // 配置变了，仪表盘数字可能同时变化，下一次进入重新取。
            dashboardLayerState.statsLoadedAt = 0;
            dashboardLayerState.runtimeLoadedAt = 0;
            dashboardLayerState.hotspotLoadedAt = 0;
          }
          if (
            normalizedAction === "getNode" &&
            Array.isArray(result?.warnings) &&
            result.warnings.length > 0
          ) {
            const warning =
              result.warnings.find((item) => item?.code === "NODE_RESOURCE_LIMIT_EXCEEDED") ||
              result.warnings[0];
            const field = String(warning?.field || "record");
            const actual = warning?.actual == null ? "?" : String(warning.actual);
            const limit = warning?.limit == null ? "?" : String(warning.limit);
            this.showMessage(
              "该旧节点超过 Worker 资源限制（" +
                field +
                ": " +
                actual +
                "/" +
                limit +
                "），仍可读取和代理，但不会进入内存缓存或自动回写。",
              { tone: "warning" },
            );
          }
          return result;
        };
    }

    patchLogPageCache(app);

    app.runD1SchemaRepairFlow = async function runTwoPhaseD1SchemaRepairFlow(options = {}) {
      const readSnapshot = async () => {
        const snapshot = await this.apiCall("getD1SchemaStatus");
        return {
          snapshot,
          status: snapshot?.status && typeof snapshot.status === "object" ? snapshot.status : {},
          repairPlan:
            snapshot?.repairPlan && typeof snapshot.repairPlan === "object"
              ? snapshot.repairPlan
              : {},
        };
      };
      const showBlocked = async (repairPlan) => {
        await this.showMessage(formatD1RepairPlan(repairPlan), {
          title: "D1 结构无法自动修复",
          tone: "error",
          modal: true,
        });
      };

      let { snapshot, status, repairPlan } = await readSnapshot();
      if (Array.isArray(repairPlan.blockingIssues) && repairPlan.blockingIssues.length > 0) {
        await showBlocked(repairPlan);
        return { completed: false, blocked: true, status, repairPlan };
      }
      if (
        status.schemaReady === true ||
        repairPlan.phase === "ready" ||
        repairPlan.risk === "none"
      ) {
        if (options.showNoop !== false)
          await this.showMessage(formatD1SchemaStatus(status) + "\n\n当前结构无需调整。", {
            title: "初始化 DB 结果",
            tone: "success",
            modal: true,
          });
        return { completed: true, status, repairPlan, result: snapshot };
      }

      const accepted = await this.askConfirm(formatD1RepairPlan(repairPlan), {
        title: "初始化 DB",
        tone: "warning",
        confirmText: "开始安全修复",
      });
      if (!accepted) return { completed: false, cancelled: true, status, repairPlan };

      let result = null;
      if (repairPlan.phase === "safe") {
        result = await this.apiCall("initLogsDb", { repairMode: "safe" });
        if (result?.revisions) this.applyAdminRevisions(result.revisions);
        if (result?.pendingHighRisk === true) {
          ({ snapshot, status, repairPlan } = await readSnapshot());
          if (Array.isArray(repairPlan.blockingIssues) && repairPlan.blockingIssues.length > 0) {
            await showBlocked(repairPlan);
            return { completed: false, blocked: true, status, repairPlan, result };
          }
        } else {
          await this.showMessage(formatD1InitializationResult(result), {
            title: "初始化 DB 结果",
            tone: result?.schemaReady === true ? "success" : "error",
            modal: true,
          });
          return {
            completed: result?.schemaReady === true,
            status: result?.status || status,
            repairPlan,
            result,
          };
        }
      }

      if (repairPlan.phase === "destructive" || repairPlan.risk === "high") {
        const rebuildSteps = Array.isArray(repairPlan.steps)
          ? repairPlan.steps.filter(
              (step) => step?.kind === "rebuild_table" || step?.kind === "recreate_log_table",
            )
          : [];
        const hasLossyLogsRebuild = rebuildSteps.some(
          (step) => step?.willDiscardData === true && step?.dataMode === "discard",
        );
        const highRiskMessage = [
          "以下表需要执行高风险主键修复：",
          ...rebuildSteps.map((step) =>
            step?.willDiscardData === true && step?.dataMode === "discard"
              ? "• " +
                String(step?.target || "") +
                "（直接销毁重建，将清空全部日志，不扫描旧日志，不创建本地备份）"
              : "• " +
                String(step?.target || "") +
                "（使用影子表无损复制 " +
                Math.max(0, Number(step?.estimatedRows) || 0) +
                " 行）",
          ),
          "",
          ...(hasLossyLogsRebuild
            ? ["执行成功后，旧日志只能通过 D1 Time Travel bookmark 恢复。", ""]
            : []),
          "执行前必须成功获取 D1 Time Travel bookmark。",
        ].join("\n");
        const highRiskAccepted = await this.askConfirm(highRiskMessage, {
          title: "确认重建 D1 表",
          tone: "warning",
          confirmText: hasLossyLogsRebuild ? "确认重建并清空日志" : "确认重建",
        });
        if (!highRiskAccepted) return { completed: false, cancelled: true, status, repairPlan };
        const repairToken = String(repairPlan.repairToken || "").trim();
        if (!repairToken) {
          throw createEnhancementError(
            "高风险修复令牌缺失，请重新检查 D1 结构。",
            "D1_SCHEMA_REPAIR_PLAN_STALE",
          );
        }
        result = await callConfirmedAdminAction(
          this,
          "initLogsDb",
          {
            repairMode: "confirmed-destructive",
            repairToken,
          },
          "repairD1Schema",
        );
      } else if (!result) result = await this.apiCall("initLogsDb", { repairMode: "safe" });

      if (result?.revisions) this.applyAdminRevisions(result.revisions);
      await this.showMessage(formatD1InitializationResult(result), {
        title: "初始化 DB 结果",
        tone: result?.schemaReady === true ? "success" : "error",
        modal: true,
      });
      return {
        completed: result?.schemaReady === true,
        status: result?.status || status,
        repairPlan,
        result,
      };
    };

    if (typeof app.formatTidyPreviewGroupText === "function") {
      const originalFormatTidyPreviewGroupText = app.formatTidyPreviewGroupText.bind(app);
      app.formatTidyPreviewGroupText = function formatBoundedTidyPreviewGroupText(group = {}) {
        if (group?.countIsLowerBound !== true) return originalFormatTidyPreviewGroupText(group);
        const label = String(group?.label || "").trim() || "未命名分组";
        const samples = Array.isArray(group?.samples)
          ? group.samples.map((item) => String(item || "").trim()).filter(Boolean)
          : [];
        const note = String(group?.note || "").trim();
        return (
          "• " +
          label +
          "：10000+ 项" +
          (samples.length ? "：" + samples.join("、") + (group?.truncated ? " 等" : "") : "") +
          (note ? "（" + note + "）" : "")
        );
      };
    }

    if (typeof app.buildTidyPreviewConfirmDialog === "function") {
      const originalBuildTidyPreviewConfirmDialog = app.buildTidyPreviewConfirmDialog.bind(app);
      app.buildTidyPreviewConfirmDialog = function buildBoundedTidyPreviewConfirmDialog(
        preview = {},
        scope = "kv",
      ) {
        const dialog = originalBuildTidyPreviewConfirmDialog(preview, scope);
        const lowerBoundKeys = new Set(
          [
            ...(Array.isArray(preview?.fieldGroups) ? preview.fieldGroups : []),
            ...(Array.isArray(preview?.deleteGroups) ? preview.deleteGroups : []),
            ...(Array.isArray(preview?.rewriteGroups) ? preview.rewriteGroups : []),
            ...(Array.isArray(preview?.preserveGroups) ? preview.preserveGroups : []),
          ]
            .filter((group) => group?.countIsLowerBound === true)
            .map((group) => String(group?.key || "")),
        );
        for (const section of Array.isArray(dialog?.sections) ? dialog.sections : []) {
          for (const item of Array.isArray(section?.items) ? section.items : []) {
            if (!lowerBoundKeys.has(String(item?.key || ""))) continue;
            item.countLabel = "10000+";
            item.label = String(item.label || "").trim() + "（10000+）";
          }
        }
        return dialog;
      };
    }

    app.buildD1TidySuccessMessage = function buildBudgetedD1TidySuccessMessage(summary = {}) {
      const parts = [
        "D1 整理完成：删除 " + (Number(summary.deletedExpiredLogCount) || 0) + " 条超保留期日志",
        "本轮处理 " + (Number(summary?.budget?.processedRows) || 0) + " 行",
      ];
      if (Number(summary.deletedExpiredStatsHourlyCount) > 0)
        parts.push("清理 " + Number(summary.deletedExpiredStatsHourlyCount) + " 条过期统计桶");
      if (summary.rebuiltLogsFts === true) parts.push("重建 proxy_logs_fts");
      if (summary.statsRebuildStatus === "reset_for_new_logs")
        parts.push("统计已清空并将从新日志重新累计");
      if (summary.hasMore === true) {
        const scopes = Array.isArray(summary.remainingScopes)
          ? summary.remainingScopes.filter(Boolean).join("、")
          : "";
        parts.push(
          "本轮达到维护预算，仍有待处理数据" +
            (scopes ? "（" + scopes + "）" : "") +
            "，可再次预览并继续执行",
        );
      }
      return parts.join("，") + "。";
    };

    // Older shells call this helper while hydrating settings, but did not expose it.
    // Keep the preview field populated from either the current or legacy repository key.
    if (typeof app.syncReleaseSourcePreviewInSettingsForm !== "function") {
      app.syncReleaseSourcePreviewInSettingsForm =
        function syncReleaseSourcePreviewInSettingsForm() {
          const form =
            this.settingsForm && typeof this.settingsForm === "object" ? this.settingsForm : {};
          const source = String(form.githubRepo || form.releaseRepo || form.repo || "").trim();
          if (source && form.githubRepo !== source) form.githubRepo = source;
          return source;
        };
    }
  }

  function patchNodeLinksAndStatsMethods(app) {
    if (typeof app.buildNodeLinkPath === "function") {
      const buildNodeLinkPath = app.buildNodeLinkPath.bind(app);
      app.isHostPrefixNodeLinkActive = function isHostPrefixNodeLinkActiveForApp(node = {}) {
        return isHostPrefixNodeLinkActive(this, node);
      };
      app.buildHostPrefixNodeOrigin = function buildEffectiveHostPrefixNodeOrigin(node = {}) {
        const nodeName = String(node?.name || "")
          .trim()
          .toLowerCase();
        const host = normalizeHostPrefixDnsHostname(this.hostDomain);
        return nodeName && host ? "https://" + nodeName + "." + host : "";
      };
      app.buildNodeLink = function buildEffectiveNodeLink(node = {}, kind = "main") {
        const normalizedNode = node && typeof node === "object" ? node : {};
        const hostPrefixActive = this.isHostPrefixNodeLinkActive(normalizedNode);
        if (hostPrefixActive) {
          const origin = this.buildHostPrefixNodeOrigin(normalizedNode);
          if (origin) {
            const path = buildNodeLinkPath(normalizedNode, kind);
            return path ? origin + path : origin;
          }
        }
        const pathNode = hostPrefixActive
          ? normalizedNode
          : { ...normalizedNode, entryMode: "kv_route" };
        return String(window.location?.origin || "") + buildNodeLinkPath(pathNode, kind);
      };
    }

    if (typeof app.applyDashboardStatsState === "function") {
      const applyDashboardStatsState = app.applyDashboardStatsState.bind(app);
      app.applyDashboardStatsState = function applyDashboardStatsStateWithTrafficPeriod(...args) {
        const retainedHotspot = this.dashboardD1WriteHotspot;
        const stats = retainDashboardD1WriteHotspotInStats(args[0], retainedHotspot);
        const result = applyDashboardStatsState(stats, ...args.slice(1));
        enqueue(() => {
          const nodes = getDashboardTrafficNodes();
          if (dashboardTrafficState.period === "day") {
            dashboardTrafficState.daily =
              snapshotDashboardTrafficCard(nodes) || dashboardTrafficState.daily;
          } else if (dashboardTrafficState.monthly) {
            renderDashboardTrafficCard(dashboardTrafficState.monthly, "month", app);
          }
          syncDashboardTrafficToggle(app);
        });
        return result;
      };
    }
    app.toggleDashboardTrafficPeriodFromUi = () => toggleDashboardTrafficPeriod(app);
  }

  async function runSingleNodeProbe(
    app,
    nodeOrName,
    fallbackTargetName,
    timeout,
    probePath,
    healthTarget = null,
  ) {
    const startedAt = Date.now();
    const node =
      typeof nodeOrName === "string"
        ? app.nodes.find(
            (item) => app.normalizeNodeKey(item?.name) === app.normalizeNodeKey(nodeOrName),
          )
        : nodeOrName;
    const applyTarget = fallbackTargetName === undefined ? node || nodeOrName : nodeOrName;
    const healthName = fallbackTargetName === undefined ? nodeOrName : fallbackTargetName;
    try {
      const activeLine = app.getActiveNodeLine(node);
      const target = app.getNodeModalLineResolvedTarget(activeLine) || "";
      const request = target
        ? { target, timeout, forceRefresh: true, probePath }
        : { ...app.buildActiveLinePingPayload(nodeOrName), timeout, forceRefresh: true, probePath };
      const payload = await app.apiCall("pingNode", request);
      const probe = normalizeHeadProbeResult(payload, probePath);
      app.applyPingNodeResponse(applyTarget, { ...payload, probe });
      app.recordNodeHealthResult(healthName, probe, healthTarget);
    } catch {
      const probe = buildClientHeadProbeFailure(probePath, startedAt);
      app.applyPingNodeResponse(applyTarget, { probe });
      app.recordNodeHealthResult(healthName, probe, healthTarget);
    }
  }

  function patchNodeProbeMethods(app) {
    const originalGetNodeLatencyMeta =
      typeof app.getNodeLatencyMeta === "function" ? app.getNodeLatencyMeta.bind(app) : null;
    const originalApplyNodesState =
      typeof app.applyNodesState === "function" ? app.applyNodesState.bind(app) : null;
    app.normalizeNodeProbeResult = function normalizeNodeProbeResult(
      value = {},
      fallbackPath = "",
    ) {
      return normalizeHeadProbeResult(value, fallbackPath);
    };
    app.formatNodeProbeResult = function formatNodeProbeResult(value = {}) {
      return formatHeadProbeResult(value);
    };
    app.getNodeProbeTitle = function getNodeProbeTitle(value = {}) {
      return formatHeadProbeTitle(value);
    };
    app.getNodeProbeMeta = function getNodeProbeMeta(line = {}, healthCount = 0) {
      if (!hasHeadProbeValue(line)) {
        return originalGetNodeLatencyMeta
          ? originalGetNodeLatencyMeta(null, healthCount)
          : {
              dotClass: "bg-slate-200 dark:bg-slate-700",
              textClass: "text-slate-500 dark:text-slate-400 font-medium",
              text: "--",
              titleClass: "",
            };
      }
      const probe = normalizeHeadProbeResult(line);
      if (probe.ok) {
        const meta = originalGetNodeLatencyMeta
          ? originalGetNodeLatencyMeta(probe.elapsedMs, healthCount)
          : {
              dotClass: "bg-emerald-500",
              textClass: "text-emerald-600 dark:text-emerald-400 font-medium",
              titleClass: "",
            };
        return { ...meta, text: formatHeadProbeResult(probe) };
      }
      return {
        dotClass:
          "bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.6)] dark:shadow-[0_0_8px_rgba(248,113,113,0.4)]",
        textClass: "text-red-600 dark:text-red-400 font-medium",
        text: formatHeadProbeResult(probe),
        titleClass: Number(healthCount) > 3 ? "text-red-600 dark:text-red-400" : "",
      };
    };
    app.getNodePingRuntimeEntry = function getNodePingRuntimeEntryWithProbe(nodeName, lineId = "") {
      const key = this.buildNodePingRuntimeKey(nodeName, lineId);
      if (!key) return null;
      const entry =
        this.nodePingRuntimeMap && typeof this.nodePingRuntimeMap === "object"
          ? this.nodePingRuntimeMap[key]
          : null;
      if (!entry || typeof entry !== "object") return null;
      const ttlMs = this.getNodePingRuntimeTtlMs();
      const updatedAtMs = Date.parse(String(entry.latencyUpdatedAt || ""));
      if (ttlMs > 0 && Number.isFinite(updatedAtMs) && Date.now() - updatedAtMs > ttlMs)
        return null;
      const probe = normalizeHeadProbeResult(entry);
      const latencyUpdatedAt = this.normalizeNodePingRuntimeTimestamp(entry.latencyUpdatedAt);
      if (!hasHeadProbeValue(entry) && !latencyUpdatedAt) return null;
      return {
        latencyMs: probe.ok ? probe.elapsedMs : null,
        latencyUpdatedAt,
        ...(hasHeadProbeValue(entry) ? { probe } : {}),
      };
    };
    app.getNodeLines = function getNodeLinesWithProbe(node = {}) {
      const lines = this.getNodeConfigLines(node);
      const nodeName = this.normalizeNodeKey(node?.name);
      if (!nodeName) return lines;
      return lines.map((line) => {
        const runtime = this.getNodePingRuntimeEntry(nodeName, line?.id);
        return runtime ? { ...line, ...runtime } : line;
      });
    };
    app.setNodeLineRuntimeProbe =
      /**
       * @this {any}
       * @param {any} nodeName
       * @param {any} lineId
       * @param {any} [value]
       * @param {string} [updatedAt]
       */
      function setNodeLineRuntimeProbe(nodeName, lineId, value = {}, updatedAt = "") {
        const key = this.buildNodePingRuntimeKey(nodeName, lineId);
        if (!key) return null;
        const probe = normalizeHeadProbeResult(value);
        const latencyUpdatedAt =
          this.normalizeNodePingRuntimeTimestamp(updatedAt) || new Date().toISOString();
        const entry = {
          latencyMs: probe.ok ? probe.elapsedMs : null,
          latencyUpdatedAt,
          probe,
        };
        this.nodePingRuntimeMap = {
          ...(this.nodePingRuntimeMap && typeof this.nodePingRuntimeMap === "object"
            ? this.nodePingRuntimeMap
            : {}),
          [key]: entry,
        };
        return entry;
      };
    app.applyPingNodeResponse =
      /**
       * @this {any}
       * @param {any} nodeOrName
       * @param {any} [payload]
       * @param {any} [_legacyLatency]
       * @param {string} [updatedAt]
       */
      function applyPingNodeResponseWithProbe(
        nodeOrName,
        payload = {},
        _legacyLatency,
        updatedAt = "",
      ) {
        const inputNode =
          typeof nodeOrName === "string"
            ? this.nodes.find(
                (node) => this.normalizeNodeKey(node?.name) === this.normalizeNodeKey(nodeOrName),
              )
            : nodeOrName;
        const response = payload && typeof payload === "object" ? payload : {};
        const node =
          inputNode && typeof inputNode === "object"
            ? inputNode
            : response.node && typeof response.node === "object"
              ? this.hydrateNode(response.node)
              : null;
        const lineId = this.normalizeNodeKey(
          response.line?.id || response.activeLineId || this.getActiveNodeLine(node)?.id || "",
        );
        const nodeName = String(
          node?.name || response.node?.name || (typeof nodeOrName === "string" ? nodeOrName : ""),
        ).trim();
        const timestamp =
          this.normalizeNodePingRuntimeTimestamp(updatedAt || response.line?.latencyUpdatedAt) ||
          new Date().toISOString();
        return lineId && nodeName
          ? this.setNodeLineRuntimeProbe(nodeName, lineId, response, timestamp)
          : null;
      };
    app.recordNodeHealthResult =
      /**
       * @this {any}
       * @param {any} nodeName
       * @param {any} [value]
       * @param {any} [target]
       */
      function recordNodeHealthResultWithProbe(nodeName, value = {}, target = null) {
        const key = this.normalizeNodeKey(nodeName);
        const state = target && typeof target === "object" ? target : this.nodeHealth;
        if (!key) return state;
        const probe = normalizeHeadProbeResult(value);
        state[key] = !probe.ok || Number(probe.elapsedMs) > 300 ? (state[key] || 0) + 1 : 0;
        return state;
      };
    if (originalApplyNodesState) {
      app.applyNodesState = /** @this {any} */ function applyNodesStatePreservingProbe(...args) {
        const previousRuntime =
          this.nodePingRuntimeMap && typeof this.nodePingRuntimeMap === "object"
            ? this.nodePingRuntimeMap
            : {};
        const result = originalApplyNodesState(...args);
        const nextRuntime = { ...this.nodePingRuntimeMap };
        for (const [key, entry] of Object.entries(nextRuntime)) {
          if (previousRuntime[key]?.probe)
            nextRuntime[key] = { ...entry, probe: previousRuntime[key].probe };
        }
        this.nodePingRuntimeMap = nextRuntime;
        return result;
      };
    }
    app.checkSingleNodeHealth =
      /** @this {any} */
      async function checkSingleNodeHealthWithProbe(nodeOrName) {
        const token = this.beginNodePingRequest(nodeOrName, "single");
        if (!token) return;
        const probePath = GET_PROBE_PATH;
        try {
          const timeout = Number(this.getEffectiveSettingValue("pingTimeout")) || 10000;
          await runSingleNodeProbe(this, nodeOrName, undefined, timeout, probePath);
        } finally {
          this.finishNodePingRequest(nodeOrName, token);
        }
      };
    app.checkAllNodesHealth = /** @this {any} */ async function checkAllNodesHealthWithProbe() {
      const timeout = Number(this.getEffectiveSettingValue("pingTimeout")) || 10000;
      const probePath = GET_PROBE_PATH;
      const nodes = Array.isArray(this.nodes) ? this.nodes.slice() : [];
      if (!nodes.length) return;
      const health = { ...this.nodeHealth };
      const tokens = new Map();
      for (const node of nodes) {
        const nodeName = this.normalizeNodeKey(node?.name);
        if (!nodeName) continue;
        const token = this.beginNodePingRequest(nodeName, "batch");
        if (token) tokens.set(nodeName, token);
      }
      await runWithConcurrency(nodes, NODE_GET_PROBE_CONCURRENCY, async (node) => {
        const nodeName = this.normalizeNodeKey(node?.name);
        const token = nodeName ? tokens.get(nodeName) : "";
        if (!nodeName || !token) return;
        try {
          await runSingleNodeProbe(this, node, node.name, timeout, probePath, health);
        } finally {
          this.finishNodePingRequest(nodeName, token);
        }
      });
      this.nodeHealth = health;
    };
    app.pingAllNodeLinesInModal =
      /** @this {any} */
      async function pingAllNodeLinesInModalWithProbe() {
        const lines = this.nodeModalLines.filter((line) => this.validateNodeModalLineTarget(line));
        if (!lines.length) {
          this.showMessage("请先至少填写一条有效的 http/https 目标源站", { tone: "warning" });
          return;
        }
        const autoSort = this.isNodePanelPingAutoSortEnabled();
        const timeout = Number(this.getEffectiveSettingValue("pingTimeout")) || 10000;
        const probePath = GET_PROBE_PATH;
        this.nodeModalPingAllPending = true;
        this.nodeModalPingAllText = "GET 测试中...";
        try {
          for (let index = 0; index < lines.length; index += 1) {
            const line = lines[index];
            const target = this.getNodeModalLineResolvedTarget(line);
            const startedAt = Date.now();
            this.nodeModalPingAllText = "GET 测试中 " + (index + 1) + "/" + lines.length;
            try {
              const payload = await this.apiCall("pingNode", {
                target,
                timeout,
                forceRefresh: true,
                probePath,
              });
              const probe = normalizeHeadProbeResult(payload, probePath);
              line.probe = probe;
              line.latencyMs = probe.ok ? probe.elapsedMs : null;
            } catch {
              line.probe = buildClientHeadProbeFailure(probePath, startedAt);
              line.latencyMs = null;
            }
            const draft = this.splitNodeModalLineDraft(target);
            line.target = draft.target;
            line.port = draft.port;
            line.latencyUpdatedAt = new Date().toISOString();
          }
          if (autoSort) {
            this.nodeModalLines = this.sortLinesByLatency(this.nodeModalLines);
            this.syncNodeModalLinesState(this.nodeModalLines[0]?.id || "");
          } else {
            this.syncNodeModalLinesState();
          }
        } finally {
          this.nodeModalPingAllPending = false;
          this.nodeModalPingAllText = "全局 GET 测试";
        }
      };
  }

  function patchLayeredDashboardLoader(app) {
    if (typeof app.loadDashboard === "function") {
      app.loadDashboard =
        /**
         * @this {any}
         * @param {any} [routeToken]
         * @param {any} [options]
         */
        async function loadDashboardInLayers(routeToken = null, options = {}) {
          const forceRefresh = options?.forceRefresh === true;
          if (forceRefresh && this.dashboardRefreshPending) return null;
          const loadSeq = ++dashboardLayerState.loadSeq;
          const routeIsCurrent = () =>
            loadSeq === dashboardLayerState.loadSeq && this.isRouteLoadCurrent(routeToken);
          const previousHotspot = this.dashboardD1WriteHotspot;
          const previousStatsAvailable =
            dashboardLayerState.statsLoadedAt > 0 ||
            String(this.dashboardView?.nodes?.meta || "").includes("统计时间");
          const previousRuntimeText = String(this.dashboardRuntimeView?.updatedText || "").trim();
          const previousRuntimeAvailable =
            dashboardLayerState.runtimeLoadedAt > 0 ||
            (!!previousRuntimeText && !previousRuntimeText.includes("未加载"));
          const showHotspot = this.runtimeConfig?.dashboardShowD1WriteHotspot === true;
          const now = Date.now();
          const layerIsFresh = (loadedAt) =>
            loadedAt > 0 && now - loadedAt < DASHBOARD_LAYER_CACHE_TTL_MS;
          const statsFresh = layerIsFresh(dashboardLayerState.statsLoadedAt);
          const runtimeFresh = layerIsFresh(dashboardLayerState.runtimeLoadedAt);
          const hotspotFresh = layerIsFresh(dashboardLayerState.hotspotLoadedAt);
          if (forceRefresh) this.dashboardRefreshPending = true;

          const refreshHotspot = async () => {
            dashboardLayerState.hotspotLoading = true;
            if (!dashboardLayerState.hotspotLoadedAt) {
              this.dashboardD1WriteHotspot = {
                ...(previousHotspot && typeof previousHotspot === "object" ? previousHotspot : {}),
                status: "loading",
                summary: "D1 写入热点加载中",
                detail: "",
                available: false,
              };
            }
            try {
              const hotspot = await this.apiCall("getDashboardD1WriteHotspot", { forceRefresh });
              if (!routeIsCurrent()) return;
              this.dashboardD1WriteHotspot = hotspot && typeof hotspot === "object" ? hotspot : {};
              dashboardLayerState.hotspotLoadedAt = Date.now();
            } catch (error) {
              if (!routeIsCurrent() || dashboardLayerState.hotspotLoadedAt > 0) return;
              this.dashboardD1WriteHotspot = {
                ...this.dashboardD1WriteHotspot,
                status: "failed",
                summary: "D1 写入热点加载失败",
                detail: error?.message || "未知错误",
                available: false,
              };
            } finally {
              if (loadSeq === dashboardLayerState.loadSeq)
                dashboardLayerState.hotspotLoading = false;
            }
          };

          // 60 秒内重复进入：复用上次结果，0 个请求（热点过期时最多 1 个）。
          if (!forceRefresh && statsFresh && runtimeFresh) {
            if (showHotspot && !hotspotFresh) void refreshHotspot();
            return null;
          }

          dashboardLayerState.statsLoading = true;
          dashboardLayerState.runtimeLoading = true;
          let snapshotFresh = false;

          if (!forceRefresh) {
            try {
              const payload = await this.apiCall("getDashboardCachedSnapshot");
              if (!routeIsCurrent()) return null;
              const snapshot =
                payload?.snapshot && typeof payload.snapshot === "object" ? payload.snapshot : null;
              if (snapshot) {
                const cacheMeta =
                  snapshot.cacheMeta && typeof snapshot.cacheMeta === "object"
                    ? snapshot.cacheMeta
                    : {};
                snapshotFresh =
                  String(cacheMeta.cacheStatus || "")
                    .trim()
                    .toLowerCase() === "cache";
                if (snapshot.stats && typeof snapshot.stats === "object") {
                  this.applyDashboardStatsState({
                    ...snapshot.stats,
                    cacheStatus: cacheMeta.cacheStatus || "cache",
                  });
                  dashboardLayerState.statsLoadedAt = Date.now();
                }
                if (snapshot.runtimeStatus && typeof snapshot.runtimeStatus === "object") {
                  this.applyRuntimeStatusState(snapshot.runtimeStatus);
                  dashboardLayerState.runtimeLoadedAt = Date.now();
                }
                this.dashboardCacheMeta = cacheMeta;
              }
            } catch (error) {
              console.warn("dashboard cached snapshot unavailable", error);
            }
            if (!routeIsCurrent()) return null;
            // D1 快照仍在 1 小时有效期内：它就是原生路径会返回的内容，不再重复拉活数据。
            if (snapshotFresh) {
              dashboardLayerState.statsLoading = false;
              dashboardLayerState.runtimeLoading = false;
              if (showHotspot && !hotspotFresh) void refreshHotspot();
              return null;
            }
          }

          const needStats = forceRefresh || !statsFresh;
          const needRuntime = forceRefresh || !runtimeFresh;
          if (!needStats) dashboardLayerState.statsLoading = false;
          if (!needRuntime) dashboardLayerState.runtimeLoading = false;

          const statsTask = needStats
            ? this.apiCall("getDashboardCoreStats", { forceRefresh })
                .then((stats) => {
                  if (!routeIsCurrent()) return stats;
                  this.applyDashboardStatsState(stats && typeof stats === "object" ? stats : {});
                  dashboardLayerState.statsLoadedAt = Date.now();
                  return stats;
                })
                .catch((error) => {
                  if (routeIsCurrent() && !previousStatsAvailable)
                    this.applyDashboardErrorState(error?.message || "仪表盘统计加载失败");
                  throw error;
                })
                .finally(() => {
                  if (loadSeq === dashboardLayerState.loadSeq)
                    dashboardLayerState.statsLoading = false;
                })
            : Promise.resolve(null);

          const runtimeTask = needRuntime
            ? this.apiCall("getRuntimeStatus", { forceRefresh })
                .then((payload) => {
                  if (!routeIsCurrent()) return payload;
                  const runtimeStatus =
                    payload?.status && typeof payload.status === "object" ? payload.status : {};
                  this.applyRuntimeStatusState(runtimeStatus);
                  this.patchAdminBootstrapCache({ runtimeStatus: this.runtimeStatus });
                  dashboardLayerState.runtimeLoadedAt = Date.now();
                  return payload;
                })
                .catch((error) => {
                  if (routeIsCurrent() && !previousRuntimeAvailable)
                    this.applyRuntimeStatusErrorState(error?.message || "运行状态加载失败");
                  throw error;
                })
                .finally(() => {
                  if (loadSeq === dashboardLayerState.loadSeq)
                    dashboardLayerState.runtimeLoading = false;
                })
            : Promise.resolve(null);

          if (showHotspot && (forceRefresh || !hotspotFresh)) void refreshHotspot();

          const results = await Promise.allSettled([statsTask, runtimeTask]);
          if (forceRefresh && routeIsCurrent()) {
            const failures = results.filter((item) => item.status === "rejected" && item.reason);
            if (failures.length) {
              this.showMessage("仪表盘部分刷新失败，已保留其余可用状态。", {
                tone: "warning",
                modal: true,
              });
            }
          }
          // 强制刷新同一时刻只有一个在飞，被后来的普通加载顶掉也必须解锁，否则刷新按钮永久失效。
          if (forceRefresh) this.dashboardRefreshPending = false;
          return results;
        };
    }
  }

  async function exportAdminBackupJson(app, options = {}) {
    if (options.confirmMessage) {
      const accepted = await app.askConfirm(options.confirmMessage, {
        title: options.confirmTitle,
        tone: "danger",
        confirmText: "确认导出",
      });
      if (!accepted) return;
    }
    try {
      const result = await callConfirmedAdminAction(
        app,
        options.action,
        options.payload || {},
        options.action,
      );
      const data = typeof options.mapResult === "function" ? options.mapResult(result) : result;
      if (data) app.downloadJson(data, options.prefix + Date.now() + ".json");
    } catch (error) {
      console.error(options.logTag, error);
      app.showMessage(options.errorLabel + ": " + (error?.message || "未知错误"), {
        tone: "error",
        modal: true,
      });
    }
  }

  function patchTidyAndBackupMethods(app) {
    app.runPreviewedTidy = async function runPreviewedTidyWithPlanToken(rawScope = "kv") {
      const scope =
        String(rawScope || "kv")
          .trim()
          .toLowerCase() === "d1"
          ? "d1"
          : "kv";
      const title = scope === "d1" ? "整理 D1 数据" : "整理 KV 数据";
      const action = scope === "d1" ? "tidyD1Data" : "tidyKvData";
      const confirmText = scope === "d1" ? "开始整理 D1" : "开始整理 KV";
      try {
        let preview = await this.apiCall("previewTidyData", { scope });
        if (scope === "d1" && preview?.requiresSchemaInitialization === true) {
          const repair = await this.runD1SchemaRepairFlow({ showNoop: false });
          if (repair?.completed !== true) return;
          preview = await this.apiCall("previewTidyData", { scope });
          if (preview?.requiresSchemaInitialization === true) {
            throw createEnhancementError(
              "D1 初始化后仍未通过兼容检查，请检查 Schema 状态",
              "D1_SCHEMA_INCOMPATIBLE",
            );
          }
        }
        const dialog = this.buildTidyPreviewConfirmDialog(preview, scope);
        const message = this.buildTidyPreviewConfirmText(preview, scope);
        const quotaBlocked = preview?.quotaBudget?.blocked === true;
        const accepted = await this.askConfirm(message, {
          title,
          tone: "warning",
          confirmText: quotaBlocked ? "关闭" : confirmText,
          summary: dialog.summary,
          sections: dialog.sections,
          warnings: dialog.warnings,
        });
        if (!accepted || quotaBlocked) return;
        const planToken = String(preview?.planToken || "");
        const executionPayload = { planToken };
        const result = await this.apiCall(action, executionPayload);
        const refreshTasks = [this.loadSettings()];
        if (scope === "kv") {
          refreshTasks.push(this.loadNodes());
        } else {
          logPageOneCacheState.signature = "";
          logPageOneCacheState.at = 0;
          if (String(this.currentHash || "") === "#logs")
            refreshTasks.push(this.loadLogs(1, null, true));
          if (String(this.currentHash || "") === "#dashboard")
            refreshTasks.push(this.loadDashboard(null, { forceRefresh: true }));
        }
        const refreshIncomplete = (await Promise.allSettled(refreshTasks)).some(
          (item) => item.status === "rejected",
        );
        const summaryMessage =
          scope === "d1"
            ? this.buildD1TidySuccessMessage(result?.summary || {})
            : this.buildKvTidySuccessMessage(result);
        const resultMessage = buildTidyExecutionResultMessage(
          this,
          result,
          summaryMessage,
          refreshIncomplete,
        );
        await this.showMessage(resultMessage, {
          title: scope === "d1" ? "D1 整理结果" : "KV 整理结果",
          tone: refreshIncomplete ? "warning" : "success",
          modal: true,
        });
      } catch (error) {
        console.error("runPreviewedTidy failed", error);
        const errorCode = String(error?.code || "");
        const scopeLabel = scope === "d1" ? "D1" : "KV";
        const planRecoveryMessage =
          errorCode === "TIDY_PLAN_STALE"
            ? scopeLabel + " 整理计划已过期或数据已变化，请重新预览并确认后再执行。"
            : errorCode === "TIDY_PLAN_INVALID"
              ? scopeLabel + " 整理计划凭证无效，请重新预览并确认后再执行。"
              : "";
        const schemaRepairMessage = errorCode.startsWith("D1_SCHEMA_REPAIR_")
          ? formatD1RepairError(error, title + "失败")
          : "";
        this.showMessage(
          planRecoveryMessage ||
            schemaRepairMessage ||
            title + "失败: " + (error?.message || "未知错误"),
          { tone: "error", modal: true },
        );
      }
    };

    app.restorePreviousConfig = async function restorePreviousConfigToUi() {
      const accepted = await this.askConfirm(
        "将把全局配置恢复到上一次保存之前的内容（当前配置会留成新的快照，可以再切回来）。",
        {
          title: "恢复上次配置",
          tone: "warning",
          confirmText: "确认恢复",
        },
      );
      if (!accepted) return;
      try {
        const result = await this.apiCall("restorePreviousConfig", {});
        if (result?.revisions && typeof this.applyAdminRevisions === "function")
          this.applyAdminRevisions(result.revisions);
        await this.loadSettings?.();
        this.showMessage("已恢复上一次保存前的配置", { tone: "success" });
      } catch (error) {
        console.error("restorePreviousConfig failed", error);
        const message =
          String(error?.code || "") === "CONFIG_PREV_SNAPSHOT_MISSING"
            ? "没有可恢复的快照：从本次升级后的第一次保存开始记录，之前只能靠导入备份。"
            : "恢复上次配置失败: " + (error?.message || "未知错误");
        this.showMessage(message, { tone: "error", modal: true });
      }
    };

    installAdminDownloadSink(app);

    app.exportNodes = async function exportNodes() {
      return exportAdminBackupJson(this, {
        action: "exportNodes",
        mapResult: (result) => (Array.isArray(result?.nodes) ? result.nodes : []),
        prefix: "emby_nodes_",
        errorLabel: "节点导出失败",
        logTag: "exportNodes failed",
      });
    };

    app.exportFull = async function exportFullWithSecrets() {
      return exportAdminBackupJson(this, {
        confirmTitle: "导出完整备份",
        confirmMessage: "完整备份将包含服务密钥，请仅保存到可信位置。",
        action: "exportConfig",
        payload: { includeSecrets: true },
        prefix: "emby_proxy_full_backup_",
        errorLabel: "完整备份导出失败",
        logTag: "exportFull failed",
      });
    };

    app.exportSettingsWithSecrets = async function exportSettingsWithSecrets() {
      return exportAdminBackupJson(this, {
        confirmTitle: "导出设置与密钥",
        confirmMessage:
          "设置与密钥备份会包含 Cloudflare API Token、Telegram Bot Token 等敏感密钥。请仅保存到可信位置。",
        action: "exportSettings",
        payload: { includeSecrets: true },
        prefix: "emby_proxy_settings_with_secrets_",
        errorLabel: "设置与密钥导出失败",
        logTag: "exportSettingsWithSecrets failed",
      });
    };

    // 模板里的 importFull 只转发 {config, nodes}，把备份里的 adminIndexUpload（管理端 HTML）丢了。
    // config.indexUrl 引用的就是这个 revision，丢了它、目标 KV 又没这条记录时，Worker 会用
    // ADMIN_INDEX_BACKUP_MISSING 拒掉整次还原 —— 完整备份在全新部署上永远导不进去。
    app.importFull = async function importFullFromBackupFile(event) {
      const selectedFile = event?.target?.files?.[0];
      if (selectedFile && selectedFile.size > FULL_BACKUP_IMPORT_MAX_BYTES) {
        event.target.value = "";
        this.showMessage(
          "完整备份超过导入上限（" +
            Math.round(FULL_BACKUP_IMPORT_MAX_BYTES / (1024 * 1024)) +
            " MiB）：当前文件 " +
            formatWorkerHtmlUploadBytes(selectedFile.size) +
            "。可分别导出设置与节点后分次导入。",
          { tone: "error", modal: true },
        );
        return;
      }
      let backup = null;
      try {
        backup = await this.readJsonFileFromInputEvent?.(event);
      } catch (error) {
        console.error("importFull read failed", error);
        this.showMessage(
          error instanceof SyntaxError
            ? "文件解析失败：不是有效的 JSON"
            : "读取备份文件失败: " + (error?.message || "未知错误"),
          { tone: "error", modal: true },
        );
        return;
      }
      if (!backup) return;
      // 空对象等同"备份里没有配置"：Worker 侧同样这么处理，否则整份设置会被默认值刷掉。
      const config =
        isPlainBackupObject(backup?.config) && Object.keys(backup.config).length > 0
          ? backup.config
          : null;
      const nodes = Array.isArray(backup?.nodes) ? backup.nodes : [];
      if (!config && nodes.length === 0) {
        this.showMessage("无效的备份文件：需要 config（全局设置）或 nodes（节点）至少一项。", {
          tone: "warning",
          modal: true,
        });
        return;
      }
      const adminIndexUpload =
        backup?.adminIndexUpload &&
        typeof backup.adminIndexUpload.html === "string" &&
        backup.adminIndexUpload.html
          ? backup.adminIndexUpload
          : null;
      const accepted = await this.askConfirm(
        buildFullBackupImportMessage({
          config,
          nodes,
          adminIndexUpload,
          containsSecrets: backup?.containsSecrets === true,
        }),
        { title: "导入完整备份", tone: "warning", confirmText: "覆盖导入" },
      );
      if (!accepted) return;
      try {
        const result = await this.apiCall("importFull", {
          config: config || undefined,
          nodes,
          adminIndexUpload,
        });
        await applyFullBackupImportResult(this, result);
        this.showMessage(buildFullBackupImportedMessage(result), {
          title: "导入完整备份",
          tone: "success",
          modal: true,
        });
      } catch (error) {
        console.error("importFull failed", error);
        const code = String(error?.code || "");
        const message =
          code === "ADMIN_INDEX_BACKUP_MISSING"
            ? "导入被拒绝：这份备份的配置引用了本地上传的管理端 HTML，但备份文件里没有它，当前 KV 里也查不到同一版本。\n\n先用「Worker 和 HTML 更新」上传同一份 index.html 再导入，或用当前版本的面板重新导出一次完整备份。"
            : code === "ADMIN_INDEX_BACKUP_REVISION_MISMATCH"
              ? "导入被拒绝：备份里的 index.html 与配置引用的版本不一致，请用同一份文件重新导出备份。"
              : code === "INVALID_BACKUP_CONFIG" || code === "INVALID_BACKUP_NODES"
                ? "导入被拒绝：" + (error?.message || "备份文件格式不正确")
                : "完整数据导入失败: " + (error?.message || "未知错误");
        this.showMessage(message, { tone: "error", modal: true });
      }
    };

    app.initLogsDbFromUi = async function initializeDatabaseFromUi() {
      try {
        await this.runD1SchemaRepairFlow();
      } catch (error) {
        console.error("initLogsDbFromUi failed", error);
        this.showMessage(formatD1RepairError(error, "初始化 DB 失败"), {
          tone: "error",
          modal: true,
        });
      }
    };
  }

  function patchSafetyContractMethods(app) {
    if (!app || patchedSafetyContractApp === app) return;
    patchedSafetyContractApp = app;
    patchApiAndD1SafetyMethods(app);
    patchNodeLinksAndStatsMethods(app);
    patchNodeProbeMethods(app);
    patchLayeredDashboardLoader(app);
    patchTidyAndBackupMethods(app);
  }

  function syncPlaybackInfoModeCopy() {
    const select = document.querySelector("#form-playback-info-mode");
    if (!select) return;
    const passthrough = select.querySelector('option[value="passthrough"]');
    const rewrite = select.querySelector('option[value="rewrite"]');
    if (passthrough) passthrough.textContent = "透传";
    if (rewrite) rewrite.textContent = "改写模式";
  }
  // 前三个字段的「继承全局」跟的是设置页的全局默认值，选中前就能看到会继承到什么。
  const NODE_INHERIT_GLOBAL_LABELS = {
    "form-playback-info-mode": () =>
      formatNodeInheritGlobalMode("defaultPlaybackInfoMode", {
        rewrite: "改写",
        passthrough: "透传",
      }),
    "form-media-auth-mode": () =>
      formatNodeInheritGlobalMode("defaultMediaAuthMode", {
        emby: "Emby",
        jellyfin: "Jellyfin",
        passthrough: "透传",
        auto: "自动识别",
      }),
    "form-real-client-ip-mode": () =>
      formatNodeInheritGlobalMode("defaultRealClientIpMode", {
        forward: "透传",
        strip: "仅 X-Real-IP",
        disable: "不透传",
      }),
    // 主视频流策略没有全局默认值：inherit 由该节点自身的直连标记决定，所以按节点算。
    "form-main-video-stream-mode": () => formatNodeVideoStreamInheritLabel(window.App),
  };
  // 与 Worker 的 isNodeDirectSourceEnabled 同语义：proxyMode/direct 标记优先，其次看标签与备注里的「直连」。
  function isNodeMarkedDirectSource(node = {}) {
    const proxyMode = String(node?.proxyMode || node?.mode || "")
      .trim()
      .toLowerCase();
    if (["direct", "source-direct", "origin-direct", "node-direct"].includes(proxyMode))
      return true;
    if (
      node?.direct === true ||
      node?.sourceDirect === true ||
      node?.directSource === true ||
      node?.direct2xx === true
    )
      return true;
    const explicitText =
      (Array.isArray(node?.tags) ? node.tags.join(" ") : String(node?.tag || "")) +
      " " +
      String(node?.remark || "");
    return /(?:^|[\s[(【])(?:直连|source-direct|origin-direct|node-direct)(?:$|[\s\])】])/i.test(
      explicitText,
    );
  }

  function formatNodeVideoStreamInheritLabel(app) {
    const form = app?.nodeModalForm;
    if (!form) return "继承全局";
    // 已保存节点带着 proxyMode/direct 这类表单里没有的标记，按名字回查一次。
    const name = String(form.originalName || form.name || "")
      .trim()
      .toLowerCase();
    const saved =
      name && Array.isArray(app?.nodes)
        ? app.nodes.find(
            (node) =>
              String(node?.name || "")
                .trim()
                .toLowerCase() === name,
          )
        : null;
    // 标签和备注以表单草稿为准：用户正在改的内容才是保存后的结果。
    const merged = { ...saved, tag: form.tag, tags: undefined, remark: form.remark };
    return isNodeMarkedDirectSource(merged) ? "继承全局（直连）" : "继承全局（反代）";
  }
  function readNodeInheritGlobalMode(app, key, labelMap) {
    const read = (source) => {
      const value = source && typeof source === "object" ? source[key] : "";
      return String(value || "")
        .trim()
        .toLowerCase();
    };
    // settingsForm 只在设置页真正渲染后才被填充（可能是空对象），所以逐层回退而不是只读它。
    const value = read(app?.settingsForm) || read(app?.runtimeConfig) || read(app?.config);
    // 未知值不直接透给用户看，否则界面会冒出 something_unknown 这种内部标识。
    return labelMap[value] || "";
  }

  function formatNodeInheritGlobalMode(key, labelMap) {
    const label = readNodeInheritGlobalMode(window.App, key, labelMap);
    return label ? "继承全局（" + label + "）" : "继承全局";
  }

  // 节点「TMDB 聚合」开关：节点保存载荷是模板里的固定字段表，没有可改的组装函数，
  // 所以给 apiCall 打一次性补丁：只给节点保存那一次调用补上字段，其余原样透传。
  function patchTmdbNodeMethods(app) {
    if (!app || tmdbPatchedApp === app) return;
    const originalBuildNodeModalFormState = app.buildNodeModalFormState;
    const originalApiCall = app.apiCall;
    if (
      typeof originalBuildNodeModalFormState !== "function" ||
      typeof originalApiCall !== "function"
    )
      return;
    app.buildNodeModalFormState = function (...args) {
      const state = originalBuildNodeModalFormState.apply(this, args);
      const source = state?.hydratedNode || args[0] || {};
      if (state?.form) state.form.tmdbAggregationEnabled = source?.tmdbAggregationEnabled === true;
      return state;
    };
    // 一次性替换，而不是每次保存前后换入换出：两个保存重叠时，后者的 finally 会还原掉
    // 前者的包装，于是那次保存悄悄丢掉开关。'originalName' 只有节点保存载荷才带。
    app.apiCall = function (action, payload, ...rest) {
      if (
        action === "save" &&
        payload &&
        typeof payload === "object" &&
        "originalName" in payload
      ) {
        const tmdbInput = /** @type {HTMLInputElement | null} */ (
          document.querySelector('[data-admin-node-tmdb-aggregation="1"] input')
        );
        const enabled = tmdbInput
          ? tmdbInput.checked === true
          : this?.nodeModalForm?.tmdbAggregationEnabled === true;
        if (this?.nodeModalForm) this.nodeModalForm.tmdbAggregationEnabled = enabled;
        return originalApiCall.call(
          this,
          action,
          { ...payload, tmdbAggregationEnabled: enabled },
          ...rest,
        );
      }
      return originalApiCall.call(this, action, payload, ...rest);
    };
    tmdbPatchedApp = app;
  }

  function syncTmdbAggregationControl(app, content, advancedFields) {
    if (!app || !content || !advancedFields) return;
    patchTmdbNodeMethods(app);
    if (app.nodeModalForm) {
      const currentName = String(app.nodeModalForm.originalName || app.nodeModalForm.name || "")
        .trim()
        .toLowerCase();
      const currentNode = (Array.isArray(app.nodes) ? app.nodes : []).find(
        (node) =>
          String(node?.name || "")
            .trim()
            .toLowerCase() === currentName,
      );
      if (typeof app.nodeModalForm.tmdbAggregationEnabled !== "boolean") {
        app.nodeModalForm.tmdbAggregationEnabled = currentNode?.tmdbAggregationEnabled === true;
      }
    }
    let field = /** @type {HTMLLabelElement | null} */ (
      document.querySelector('[data-admin-node-tmdb-aggregation="1"]')
    );
    if (!field) {
      field = document.createElement("label");
      field.setAttribute("data-admin-node-tmdb-aggregation", "1");
      field.className =
        "col-span-full flex items-start justify-between gap-4 border-b border-slate-100 pb-3.5 dark:border-slate-800";
      field.innerHTML =
        '<span class="min-w-0"><span class="block text-sm text-slate-500">TMDB 聚合</span><span class="mt-1 block text-xs leading-5 text-slate-400">把列表请求里的 AnyProviderIdEquals=tmdb.&lt;id&gt; 换成 TMDB 的标题 + 年份再向本节点查询；集与季请求不改写。凭据取「账号设置」里的 TMDB 两项，留空时读 Worker 环境变量。</span></span><span class="relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center"><input type="checkbox" class="peer absolute inset-0 h-full w-full cursor-pointer opacity-0"><span class="pointer-events-none absolute inset-0 rounded-full bg-slate-200 transition-colors peer-checked:bg-brand-600 peer-focus-visible:ring-2 peer-focus-visible:ring-brand-400 peer-focus-visible:ring-offset-2 dark:bg-slate-700"></span><span class="pointer-events-none absolute left-0.5 h-4 w-4 rounded-full bg-white shadow-sm transition-transform peer-checked:translate-x-4"></span></span>';
    }
    const input = field.querySelector("input");
    if (input) {
      const syncValue = () => {
        if (app.nodeModalForm) app.nodeModalForm.tmdbAggregationEnabled = input.checked === true;
      };
      input.onchange = syncValue;
      input.onclick = syncValue;
      const renderKey = String(app.nodeModalRenderKey ?? "");
      if (field.dataset.renderKey !== renderKey) {
        input.checked = app.nodeModalForm?.tmdbAggregationEnabled === true;
        field.dataset.renderKey = renderKey;
      }
    }
    if (field.parentElement !== advancedFields) advancedFields.prepend(field);
  }

  function syncNodeInheritCopy(app) {
    if (!app) return;
    for (const [id, resolveLabel] of Object.entries(NODE_INHERIT_GLOBAL_LABELS)) {
      const inherit = document.querySelector("#" + id + ' option[value="inherit"]');
      if (!inherit) continue;
      const text = resolveLabel();
      if (inherit.textContent !== text) inherit.textContent = text;
    }
    // 主视频流策略的继承结果取决于标签/备注，这两项是输入框，改完要立即重算。
    bindNodeVideoStreamInheritInputs();
  }

  let nodeVideoStreamInheritBound = false;
  function bindNodeVideoStreamInheritInputs() {
    if (nodeVideoStreamInheritBound) return;
    const tag = document.querySelector("#form-tag");
    const remark = document.querySelector("#form-remark");
    if (!tag || !remark) return;
    nodeVideoStreamInheritBound = true;
    for (const input of [tag, remark]) {
      input.addEventListener("input", () => syncNodeInheritCopy(window.App));
    }
  }

  function applySafetyContractEnhancements() {
    const app = window.App;
    if (!app) return;
    patchSafetyContractMethods(app);
    syncPlaybackInfoModeCopy();
    syncNodeInheritCopy(app);
  }

  // 亮暗切换不能靠逐元素的颜色过渡：它们的时长和缓动是为 hover 定的，
  // 一次换色会让上百个元素各跑各的，且 sRGB 插值中途过灰。这里先关掉全部过渡
  // 让颜色一步落地，再用 View Transition 的一次全页交叉淡入代替逐元素插值。
  let patchedThemeTransitionApp = null;

  function swapUiTheme(applyThemeChange) {
    const root = document?.documentElement;
    if (!root?.setAttribute) {
      applyThemeChange();
      return;
    }
    root.setAttribute("data-theme-switching", "1");
    let settled = false;
    const settle = () => {
      if (settled) return;
      settled = true;
      root.removeAttribute("data-theme-switching");
    };
    let reduceMotion = false;
    try {
      reduceMotion = !!window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    } catch {}
    let transition = null;
    if (!reduceMotion) {
      try {
        transition = document.startViewTransition?.(applyThemeChange) || null;
      } catch (error) {
        console.error("theme view transition failed", error);
      }
    }
    if (!transition) {
      applyThemeChange();
      // 过渡已经关掉，颜色这一帧就落完了；下一帧再放开，放开时已没有属性变化可过渡。
      enqueue(() => enqueue(settle));
      return;
    }
    transition.finished.then(settle, settle);
  }

  // 工具栏按钮走 App.toggleTheme()；替换成带过渡守护的版本，别处调用同一函数也一并生效。
  function patchThemeTransitionMethods(app) {
    if (!app || patchedThemeTransitionApp === app) return;
    patchedThemeTransitionApp = app;
    if (typeof app.toggleTheme !== "function") return;
    const originalToggleTheme = app.toggleTheme.bind(app);
    app.toggleTheme = function toggleThemeWithoutColorFlicker() {
      swapUiTheme(originalToggleTheme);
    };
  }

  let patchedDnsIpPoolDeleteApp = null;

  // 优选 IP 工作台删除后残留：getDnsIpWorkspace 会把浏览器本地池并进 sharedPoolItems 返回
  // （为给本地 IP 补探活结果），客户端又把这份合列表当成「共享快照」存进
  // dnsIpSourceSharedPoolItems。于是删掉本地池条目时，服务端 fetch 缓存里根本没有这个 IP，
  // deletedIps 是空的，那份影子副本就留在共享列表里。删完再强制拉一次工作台接口，
  // 列表跟着服务端重算，不用等手动刷新或重开页面。
  function patchDnsIpPoolDeleteMethods(app) {
    if (!app || patchedDnsIpPoolDeleteApp === app) return;
    if (typeof app.deleteSelectedDnsIpPoolItems !== "function") return;
    patchedDnsIpPoolDeleteApp = app;
    const originalDelete = app.deleteSelectedDnsIpPoolItems.bind(app);
    app.deleteSelectedDnsIpPoolItems =
      async function deleteSelectedDnsIpPoolItemsThenReloadWorkspace(...args) {
        const result = await originalDelete(...args);
        await app.refreshDnsIpWorkspace?.(true);
        return result;
      };
  }

  let dialogTitleSeq = 0;

  // 弹层是自绘 div，这里补上原生 dialog 的语义、焦点和 Esc 关闭。
  function syncDialogAccessibility() {
    const surfaces = Array.prototype.slice.call(
      document.querySelectorAll?.("[data-ui-backdrop] [data-ui-dialog-surface]") || [],
    );
    // 弹层是 #app-shell 的子节点，不能给 shell 加 inert（会连弹层一起失效）。
    for (const surface of surfaces) {
      if (!surface?.dataset || surface.dataset.adminDialogA11y === "1") continue;
      surface.dataset.adminDialogA11y = "1";
      surface.setAttribute("role", "dialog");
      surface.setAttribute("aria-modal", "true");
      const title = surface.querySelector("h3");
      if (title) {
        if (!title.id) {
          dialogTitleSeq += 1;
          title.id = "admin-dialog-title-" + dialogTitleSeq;
        }
        surface.setAttribute("aria-labelledby", title.id);
      }
      const active = document.activeElement;
      if (active && surface.contains?.(active)) continue;
      const target =
        surface.querySelector('input:not([type="hidden"]), textarea, select') ||
        surface.querySelector("button:last-of-type");
      try {
        target?.focus?.({ preventScroll: true });
      } catch (error) {
        console.error("apply dialog focus failed", error);
      }
    }
  }

  function handleDialogEscapeKey(event) {
    if (!event || event.key !== "Escape" || event.defaultPrevented) return;
    const backdrops = Array.prototype.slice
      .call(document.querySelectorAll?.("[data-ui-backdrop]") || [])
      .filter((node) => node?.querySelector?.("[data-ui-dialog-surface]"));
    if (backdrops.length === 0) return;
    // 弹层按 z-index 递增顺序渲染，最后一个就是最上层。
    const top = backdrops[backdrops.length - 1];
    event.preventDefault?.();
    top.click?.();
  }

  document.addEventListener?.("keydown", handleDialogEscapeKey);
  // 自绘下拉是 fixed 定位的独立面板：点外部、按 Esc、滚动或改窗口尺寸都要收起，否则会飘在错位置。
  document.addEventListener?.(
    "pointerdown",
    (event) => {
      const panel = document.querySelector('[data-admin-node-tag-color-panel="1"]');
      if (!panel) return;
      const target = /** @type {Element | null} */ (event.target);
      if (
        (target && panel.contains(target)) ||
        target?.closest?.('[data-admin-node-tag-color-trigger="1"]')
      )
        return;
      closeTagColorPanel();
    },
    true,
  );
  document.addEventListener?.(
    "keydown",
    (event) => {
      if (
        event.key === "Escape" &&
        document.querySelector('[data-admin-node-tag-color-panel="1"]')
      ) {
        event.preventDefault?.();
        closeTagColorPanel();
      }
    },
    true,
  );
  window.addEventListener?.("scroll", closeTagColorPanel, true);
  window.addEventListener?.("resize", closeTagColorPanel);
  syncDialogAccessibility();

  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      () => {
        scheduleIconRefresh(document.body);
        scheduleShellRefresh();
      },
      { once: true },
    );
  } else {
    scheduleIconRefresh(document.body);
    scheduleShellRefresh();
  }

  window.addEventListener(
    "load",
    () => {
      scheduleIconRefresh(document.body);
      scheduleShellRefresh();
    },
    { once: true },
  );

  if (typeof MutationObserver === "function") {
    const observer = new MutationObserver((records) => {
      let shouldRefreshIcons = false;
      let shouldRefreshShell = false;
      let shouldSyncDialogs = false;
      for (const record of records) {
        if (record.type === "attributes") {
          if (containsLucidePlaceholder(record.target)) shouldRefreshIcons = true;
          if (
            record.target === document.documentElement ||
            record.target === document.body ||
            touchesShellHooks(record.target)
          ) {
            shouldRefreshShell = true;
          }
          continue;
        }
        for (const node of record.addedNodes) {
          if (!node || node.nodeType !== Node.ELEMENT_NODE) continue;
          if (containsLucidePlaceholder(node)) shouldRefreshIcons = true;
          if (touchesShellHooks(node)) shouldRefreshShell = true;
          if (touchesDialogLayer(node)) shouldSyncDialogs = true;
        }
        for (const node of record.removedNodes) {
          if (!node || node.nodeType !== Node.ELEMENT_NODE) continue;
          if (touchesDialogLayer(node)) shouldSyncDialogs = true;
        }
      }
      if (shouldRefreshIcons) scheduleIconRefresh(document.body);
      if (shouldRefreshShell) scheduleShellRefresh();
      if (shouldSyncDialogs) syncDialogAccessibility();
    });

    const observe = () => {
      if (document.documentElement) {
        observer.observe(document.documentElement, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["class", "open"],
        });
      }
    };

    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", observe, { once: true });
    } else {
      observe();
    }
  }
})();
