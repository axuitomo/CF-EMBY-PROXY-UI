import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { minifyInlineHtmlTemplateFragment } from "../scripts/worker-build-lib.mjs";
import { serializeBoundedJson as serializeBoundedLogDetailJson } from "../worker/core/bounded-json.js";
import {
  hashPlaybackSessionFingerprint,
  hashStableStringParts,
  hashStableText,
  hashStableText64,
} from "../worker/core/hashing.js";
import { normalizeNodeNameList, runWithConcurrency } from "../worker/core/primitives.js";
import { isForbiddenRuntimeAsset } from "../worker/runtime/admin/html-asset-policy.js";
import { buildResolvedAdminIndexState } from "../worker/runtime/admin/index-source.js";
import { detectCloudflareWorkerScriptUploadSyntax } from "../worker/runtime/admin/worker-upload.js";
import {
  AdminConsoleFacade,
  NodeProxyFacade,
  ScheduledMaintenanceFacade,
  buildDailyTelegramSummaryMessage,
  buildProxyAccessRuleProfile,
  fetchDnsIpItemsFromUrlSource,
  createProxyRequestLifecycle,
  createWorkerApplication,
  convertTmdbRequestFromUrl,
  defineAnalyticsCacheMethods,
  defineDatabaseStatusMethods,
  defineNodeRepositoryMethods,
  logBindingStates,
  getExecutionBindingCacheState,
  getNodeBindingCacheState,
  getRuntimeConfig,
  getRuntimeConfigCacheState,
  invalidateNodesRevisionCache,
  invalidateRuntimeConfigCache,
  isolateState,
  runKvDataMutation,
  runSingleFlight,
  resetRuntimeBindingStates,
  serveMedbItemsCounts,
} from "../worker/runtime/application-facades.js";
import { Config } from "../worker/runtime/config/defaults.js";
import { sanitizeRuntimeConfig } from "../worker/runtime/config/model.js";
import {
  resolveEffectiveRoutingDecisionMode,
  resolveRoutingDecisionMode,
} from "../worker/runtime/config/routing-model.js";
import {
  buildDnsIpWorkspaceSummary,
  extractIpListFromText,
  extractStructuredDnsIpCandidatesFromCarrierHtml,
  isReservedOrPrivateIpAddress,
} from "../worker/runtime/dns/pool-model.js";
import { getDueScheduledClockSlots } from "../worker/runtime/maintenance/time-model.js";
import { resolveEffectiveNodeRealClientIpMode } from "../worker/runtime/nodes/legacy-model.js";
import { normalizeNodeRealClientIpMode } from "../worker/runtime/nodes/policy-model.js";
import { createTargetRecord } from "../worker/runtime/nodes/target-model.js";
import { IMAGE_MISS_CACHE_TTL_SEC } from "../worker/runtime/proxy/constants.js";
import { buildProxyErrorState } from "../worker/runtime/proxy/http/proxy-error-response.js";
import {
  buildCanonicalWorkerMetadataCacheKey,
  buildNodeDerivedCacheRevision,
  buildWorkerMetadataCacheIdentityPartition,
  buildWorkerMetadataCacheLookupRequest,
  buildWorkerMetadataCachePolicyRevision,
  buildWorkerMetadataPrewarmIdentityPartition,
  hasWorkerMetadataPrivateIdentity,
  isHeavyVideoBytePath,
  PUBLIC_METADATA_IDENTITY_PARTITION,
} from "../worker/runtime/proxy/metadata-cache/model.js";
import { PlaybackInfoCacheStore } from "../worker/runtime/proxy/playback/cache.js";
import {
  createPlaybackInfoRepresentation,
  inspectPlaybackInfoResponse,
} from "../worker/runtime/proxy/playback/contract.js";
import {
  maybeRewriteM3u8Response,
  rewriteM3u8PlaylistText,
} from "../worker/runtime/proxy/playback/m3u8-rewrite.js";
import { sanitizePlaybackInfoSerializedResponseHeaders } from "../worker/runtime/proxy/playback/rewrite.js";
import { isPlaybackCriticalProxyPath } from "../worker/runtime/proxy/routing/path-classification.js";
import {
  getCorsHeadersForResponse,
  isEmbyWebProxyPath,
} from "../worker/runtime/proxy/routing/path-model.js";
import {
  buildM3u8RewriteOptions,
  buildPlaybackRelayProxyUrl,
  buildProbeUpstreamUrl,
  buildUpstreamProxyUrl,
  resolvePlaybackInfoRewriteUrlMode,
  resolvePlaybackRelayRequest,
  sanitizeSyntheticRedirectHeaders,
} from "../worker/runtime/proxy/routing/url-model.js";
import { matchPrivateMediaAuthHeaderName } from "../worker/runtime/proxy/transport/header-model.js";
import {
  evaluateMediaClientRedirectAuthPolicy,
  isExpiringSignedUrl,
  isPresignedStorageUrl,
} from "../worker/runtime/proxy/transport/media-auth.js";
import { createTestApplication } from "../worker/testing/hooks.js";
// 与 frontend/scripts/build-admin-vendor.mjs 的 pins 一致：vendor 产物文件名 = hashStableText(upstreamUrl)。
const BUNDLED_VENDOR_PINS = [
  "https://cdn.jsdelivr.net/npm/vue@3.5.32/dist/vue.runtime.global.prod.js",
  "https://cdn.jsdelivr.net/npm/lucide@1.8.0/dist/umd/lucide.min.js",
  "https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js",
];

// 生产管理台壳由 sync-admin-runtime 注入 enhancement 层；Worker 会拒绝缺失该层的壳。
const ADMIN_SHELL_ENHANCEMENT_MARKUP =
  '<style data-admin-runtime-enhancements="1"></style>' +
  '<script data-admin-runtime-enhancements="1"></script>';

function adminShellDocument({ head = "", body = "" } = {}) {
  return `<!doctype html><html><head>${head}${ADMIN_SHELL_ENHANCEMENT_MARKUP}</head><body>${body}</body></html>`;
}

const hooks = createTestApplication();
assert.ok(hooks, "worker.js must expose Node test hooks");

const { adminConsole, nodeProxy, scheduledMaintenance, testPlatform, workerHandler } = hooks;
const { adminActions, adminShell, _logger, proxyService, routeTesting } = testPlatform.fetch;
const {
  buildAdminLocalIndexUploadRecord,
  buildAdminRemoteShellErrorContent,
  buildAdminRemoteShellCacheKeyRequest,
  buildAdminRemoteShellLegacyCacheKeyRequest,
  buildAdminRemoteShellStoredResponse,
  buildAdminWarmSubrequest,
  collectAdminInlineDynamicImports,
  ensureAdminRemoteTailwindConfigGlobal,
  fetchAdminRemoteShellStoredResponse,
  getAdminRemoteShellAssetPolicyViolations,
  isAcceptedAdminHtmlDocumentContentType,
  hasAdminRemoteShellAppRoot,
  isAdminWarmResponseSuccessful,
  isAdminIndexSetupForced,
  isAdminWarmRoute,
  isMutableJsdelivrGithubAssetUrl,
  iterateAdminHtmlOpeningTags,
  patchAdminShellRuntimeStatus,
  renderAdminLoginPage,
  renderAdminPage,
  renderAdminReleaseVendorAsset,
  renderAdminRemoteShellErrorPage,
  renderRemoteAdminPage,
  warmAdminReleaseVendorEntries,
} = adminShell;
const kernel = testPlatform.kv;
const cachePort = testPlatform.cache;

assert.ok(routeTesting && typeof routeTesting === "object", "missing route test adapter");

test("stable string-part hashing avoids delimiter collisions without JSON serialization", () => {
  assert.equal(hashStableStringParts(["alpha", "beta"]), hashStableStringParts(["alpha", "beta"]));
  assert.notEqual(hashStableStringParts(["alpha", "beta"]), hashStableStringParts(["alpha:beta"]));
  assert.notEqual(hashStableStringParts(["a", "bc"]), hashStableStringParts(["ab", "c"]));
});

test("workflow facades replace capability ports and compatibility composition", () => {
  const facades = createWorkerApplication();
  assert.equal(Object.isFrozen(facades), true);
  assert.ok(facades.adminConsole instanceof AdminConsoleFacade);
  assert.ok(facades.nodeProxy instanceof NodeProxyFacade);
  assert.ok(facades.scheduledMaintenance instanceof ScheduledMaintenanceFacade);
  assert.equal("capabilityPorts" in facades, false);
  assert.equal("compatibilityOperations" in facades, false);
  assert.equal("testingSupport" in facades, false);
  assert.equal(typeof facades.adminConsole.handle, "function");
  assert.equal(typeof facades.nodeProxy.handle, "function");
  assert.equal(typeof facades.scheduledMaintenance.handle, "function");
  for (const facade of [facades.adminConsole, facades.nodeProxy, facades.scheduledMaintenance]) {
    assert.deepEqual(
      Object.getOwnPropertyNames(Object.getPrototypeOf(facade)).filter(
        (name) => name !== "constructor",
      ),
      ["handle"],
    );
  }
});

test("test composition exposes the production facades and handler", () => {
  assert.deepEqual(Object.keys(hooks).sort(), [
    "adminConsole",
    "nodeProxy",
    "scheduledMaintenance",
    "testPlatform",
    "workerHandler",
  ]);
  assert.deepEqual(Object.keys(testPlatform).sort(), ["cache", "clock", "d1", "fetch", "kv"]);
  assert.ok(adminConsole instanceof AdminConsoleFacade);
  assert.ok(nodeProxy instanceof NodeProxyFacade);
  assert.ok(scheduledMaintenance instanceof ScheduledMaintenanceFacade);
  assert.notStrictEqual(testPlatform.kv, testPlatform.d1);
  assert.equal(typeof testPlatform.fetch.fetchRequest, "function");
  assert.equal(typeof testPlatform.clock.now, "function");
  assert.equal(typeof workerHandler.fetch, "function");
  assert.equal(typeof workerHandler.scheduled, "function");
  assert.equal(Object.isFrozen(workerHandler), true);
});

test("node proxy facade consumes a precomputed route context", async () => {
  const request = new Request("https://worker.test/");
  const env = {};
  const ctx = { waitUntil() {} };
  const routeContext = routeTesting.buildFetchRouteContext(request, env);

  const response = await nodeProxy.handle(request, env, ctx, routeContext);

  assert.equal(response.status, 404);
  assert.equal(routeContext.hostPrefixMatch, null);
  await assert.rejects(nodeProxy.handle(request, env, ctx, null), {
    name: "TypeError",
    message: "NodeProxyFacade.handle requires routeContext",
  });
});

test("production handler dispatches ordinary node routes without entering the admin facade", async () => {
  const application = createWorkerApplication();
  application.adminConsole.handle = async () => {
    throw new Error("ordinary node route entered AdminConsoleFacade");
  };

  const response = await application.workerHandler.fetch(
    new Request("https://worker.test/missing-node/System/Info"),
    {},
    { waitUntil() {} },
  );

  assert.equal(response.status, 404);
});

test("direct Admin facade and production handler reject unauthenticated read and write actions", async () => {
  const env = {
    ADMIN_PATH: "/admin",
    ADMIN_PASS: "admin-password",
    JWT_SECRET: "admin-secret",
  };
  const ctx = { waitUntil() {} };
  const buildRequest = (action) =>
    new Request("https://worker.test/admin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action,
        data: action === "saveConfig" ? { pingCacheMinutes: 30 } : {},
      }),
    });

  for (const action of ["getConfig", "saveConfig"]) {
    const direct = await adminConsole.handle(buildRequest(action), env, ctx);
    const production = await workerHandler.fetch(buildRequest(action), env, ctx);
    assert.equal(direct.status, 401, `${action} direct facade status`);
    assert.equal(production.status, 401, `${action} production status`);
    assert.deepEqual(await direct.json(), await production.json());
  }
});

test("production scheduled handler owns waitUntil for empty and busy bindings", async () => {
  const emptyTasks = [];
  workerHandler.scheduled(
    { scheduledTime: Date.UTC(2026, 6, 30, 0, 0, 0) },
    {},
    {
      waitUntil(task) {
        emptyTasks.push(task);
      },
    },
  );
  assert.equal(emptyTasks.length, 1);
  await emptyTasks[0];

  const originals = {
    getDB: kernel.getDB,
    getKV: kernel.getKV,
    patchOpsStatus: kernel.patchOpsStatus,
    tryAcquireScheduledLeaseWithDb: kernel.tryAcquireScheduledLeaseWithDb,
  };
  const statusPatches = [];
  try {
    kernel.getDB = () => ({});
    kernel.getKV = () => null;
    kernel.tryAcquireScheduledLeaseWithDb = async () => ({
      acquired: false,
      backend: "d1",
      reason: "lease_busy",
      lock: { expiresAt: "2026-07-30T00:05:00.000Z" },
    });
    kernel.patchOpsStatus = async (_env, patch) => {
      statusPatches.push(patch);
      return patch;
    };
    const busyTasks = [];
    workerHandler.scheduled(
      { scheduledTime: Date.UTC(2026, 6, 30, 0, 1, 0) },
      {},
      {
        waitUntil(task) {
          busyTasks.push(task);
        },
      },
    );
    assert.equal(busyTasks.length, 1);
    await busyTasks[0];
    assert.equal(statusPatches.length, 1);
    assert.equal(statusPatches[0].scheduled.lock.status, "busy");
    assert.equal(statusPatches[0].scheduled.lock.backend, "d1");
  } finally {
    for (const [name, value] of Object.entries(originals)) kernel[name] = value;
  }
});

test("formal Worker source tree omits legacy composition and public service forwarders", async () => {
  const [facadeSource, bundleSource] = await Promise.all([
    readFile(new URL("../worker/runtime/application-facades.js", import.meta.url), "utf8"),
    readFile(new URL("../worker.js", import.meta.url), "utf8"),
  ]);
  assert.match(facadeSource, /class \{[\s\S]*AdminConsoleFacade|AdminConsoleFacade = class/);
  const retiredFeatureNeedles = [
    ["watch", "Repository"].join(""),
    ["definePlayback", "WatchLifecycleMethods"].join(""),
    ["expiry", "WarningDays"].join(""),
    ["initLogs", "Fts"].join(""),
    ["initD1", "Schema"].join(""),
    ["tmdb", "ApiKey"].join(""),
    ["serverRecord", "EmbyUsername"].join(""),
    ["mediaAggregation", "EmbyUsername"].join(""),
  ];
  for (const source of [facadeSource, bundleSource]) {
    for (const needle of retiredFeatureNeedles) {
      assert.equal(source.includes(needle), false, needle);
    }
  }
  for (const relativePath of [
    "../worker/runtime/capabilities.js",
    "../worker/runtime/compat-facades.js",
    "../worker/features/admin/public/actions/service.js",
  ]) {
    await assert.rejects(readFile(new URL(relativePath, import.meta.url), "utf8"), {
      code: "ENOENT",
    });
  }
});

function createStatusTestService(db) {
  return defineDatabaseStatusMethods({
    bindingPort: {
      getDB: () => db,
      getKV: () => null,
    },
    schemaReadinessPort: {
      isD1SchemaReadyCached: () => true,
      markD1SchemaReady() {},
    },
    statusPersistence: {
      buildOpsStatusRootPatch: (patch) => patch,
      cacheOpsStatusPayload() {},
      ensureSysStatusTable: async () => true,
      flushOpsStatusShadow: async () => ({}),
      getOpsStatusDbScope: (sectionName) =>
        sectionName
          ? kernel.OPS_STATUS_SECTION_SCOPES[sectionName]
          : kernel.OPS_STATUS_DB_SCOPE_ROOT,
      getOpsStatusPayloadCache: () => null,
      getOpsStatusShadowPatch: (activeDb) =>
        isolateState.OpsStatusShadowCache.get(activeDb)?.pendingPatch || {},
      getOpsStatusShadowState: () => null,
      resolveOpsStatusStores: (value) => ({ db: value, kv: null }),
    },
  });
}

test("DNS IP workspace summary includes current-host and combined rows", () => {
  const summary = buildDnsIpWorkspaceSummary(
    [{ ipType: "IPv4", countryCode: "US", coloCode: "SJC" }],
    [{ ipType: "IPv6", countryCode: "DE", coloCode: "FRA" }],
  );

  assert.deepEqual(summary.currentHost, {
    ipCount: 1,
    ipv4Count: 1,
    ipv6Count: 0,
    countryCount: 1,
    coloCount: 1,
  });
  assert.equal(summary.sharedPool.ipv6Count, 1);
  assert.deepEqual(summary.combined, {
    ipCount: 2,
    ipv4Count: 1,
    ipv6Count: 1,
    countryCount: 2,
    coloCount: 2,
  });
});

test("PlaybackInfo URL mode is emitted only for rewrite mode", () => {
  assert.equal(resolvePlaybackInfoRewriteUrlMode("rewrite"), "relative");
  assert.equal(resolvePlaybackInfoRewriteUrlMode("passthrough"), "");
  assert.equal(resolvePlaybackInfoRewriteUrlMode("unknown"), "");
});

test("routing decision mode honors global config and node inheritance", () => {
  assert.equal(resolveRoutingDecisionMode({ routingDecisionMode: "legacy" }), "legacy");
  assert.equal(resolveRoutingDecisionMode({ routingDecisionMode: "simplified" }), "simplified");
  assert.equal(
    resolveEffectiveRoutingDecisionMode(
      { routingDecisionMode: "inherit" },
      { routingDecisionMode: "legacy" },
    ),
    "legacy",
  );
  assert.equal(
    resolveEffectiveRoutingDecisionMode(
      { routingDecisionMode: "simplified" },
      { routingDecisionMode: "legacy" },
    ),
    "simplified",
  );

  const requestTraits = {
    legacyEntryOffloadEnabled: true,
    legacyEntryOffloadReason: "legacy_direct",
    nodeDirectMedia: false,
    directStaticAssets: false,
    directHlsDash: false,
  };
  assert.equal(
    proxyService.getEntryRoutingDecision({ routingDecisionMode: "legacy", requestTraits }).action,
    "DIRECT",
  );
  assert.equal(
    proxyService.getEntryRoutingDecision({ routingDecisionMode: "simplified", requestTraits })
      .action,
    "PROXY",
  );
});

test("runtime config sanitization migrates aliases once and drops retired fields", () => {
  const sanitized = sanitizeRuntimeConfig({
    directSourceNodes: ["Alpha"],
    enableH2: true,
    releaseRepo: "retired/repo",
    tgDailyReportTime: "08:30",
  });

  assert.deepEqual(sanitized.sourceDirectNodes, ["Alpha"]);
  assert.equal(sanitized.protocolStrategy, "balanced");
  assert.deepEqual(sanitized.tgDailyReportClockTimes, ["08:30"]);
  for (const key of ["directSourceNodes", "enableH2", "releaseRepo", "tgDailyReportTime"]) {
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, key), false);
  }
});

test("runWithConcurrency preserves order and enforces normalized limits", async () => {
  const measure = async (limit) => {
    let active = 0;
    let peak = 0;
    const values = await runWithConcurrency([1, 2, 3, 4, 5], limit, async (value) => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, 2));
      active -= 1;
      return value * 2;
    });
    return { peak, values };
  };

  assert.deepEqual(await measure(2), { peak: 2, values: [2, 4, 6, 8, 10] });
  assert.deepEqual(await measure(Number.NaN), { peak: 1, values: [2, 4, 6, 8, 10] });
});

test("node probes preserve target base paths and require a successful response", async () => {
  const rootTarget = createTargetRecord("https://origin.example");
  const embyTarget = createTargetRecord("https://origin.example/emby");
  const mixedCaseTarget = createTargetRecord("https://origin.example/Emby");
  const nestedTarget = createTargetRecord("https://origin.example/proxy/emby");
  const mediaTarget = createTargetRecord("https://origin.example/media");
  assert.ok(rootTarget);
  assert.ok(embyTarget);
  assert.ok(mixedCaseTarget);
  assert.ok(nestedTarget);
  assert.ok(mediaTarget);
  assert.equal(
    buildProbeUpstreamUrl(rootTarget, "/emby/System/Info/Public").toString(),
    "https://origin.example/emby/System/Info/Public",
  );
  assert.equal(
    buildProbeUpstreamUrl(embyTarget, "/emby/System/Info/Public").toString(),
    "https://origin.example/emby/System/Info/Public",
  );
  assert.equal(
    buildProbeUpstreamUrl(embyTarget, "/System/Info/Public").toString(),
    "https://origin.example/emby/System/Info/Public",
  );
  assert.equal(
    buildProbeUpstreamUrl(mixedCaseTarget, "/emby/system/ping").toString(),
    "https://origin.example/Emby/system/ping",
  );
  assert.equal(
    buildProbeUpstreamUrl(embyTarget, "/EMBY/system/ping").toString(),
    "https://origin.example/emby/system/ping",
  );
  assert.equal(
    buildProbeUpstreamUrl(nestedTarget, "/emby/system/ping").toString(),
    "https://origin.example/proxy/emby/system/ping",
  );
  assert.equal(
    buildProbeUpstreamUrl(nestedTarget, "/proxy/emby/system/ping").toString(),
    "https://origin.example/proxy/emby/system/ping",
  );
  assert.equal(
    buildProbeUpstreamUrl(nestedTarget, "/PROXY/EMBY/system/ping").toString(),
    "https://origin.example/proxy/emby/system/ping",
  );
  assert.equal(
    buildProbeUpstreamUrl(mediaTarget, "/emby/system/ping").toString(),
    "https://origin.example/media/emby/system/ping",
  );
  assert.equal(
    buildUpstreamProxyUrl(embyTarget, "/System/Info/Public").toString(),
    "https://origin.example/emby/System/Info/Public",
  );
  assert.equal(
    buildUpstreamProxyUrl(nestedTarget, "/emby/system/ping").toString(),
    "https://origin.example/proxy/emby/emby/system/ping",
  );

  const responses = [404, 503, 204, 403, 403];
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        requests.push({
          url: String(url),
          method: String(init.method || "GET"),
          userAgent: new Headers(init.headers).get("User-Agent"),
        });
        return new Response(null, { status: responses.shift() });
      },
    },
    async () => {
      // 主路径 404 后补打兜底路径 503：两条路径都不成功，按兜底路径的结果报失败。
      const notFound = await kernel.pingTarget("https://origin.example/emby", 1000);
      assert.equal(notFound.ok, false);
      assert.equal(notFound.reason, "http_error");
      assert.equal(notFound.statusCode, 503);
      assert.equal(notFound.methodUsed, "GET");
      assert.equal(notFound.probePath, "/emby/system/ping");

      // 主路径 204 就已成功，不再触发兜底请求。
      const success = await kernel.pingTarget("https://origin.example", 1000, {
        probePath: "/emby/system/ping",
      });
      assert.equal(success.ok, true);
      assert.equal(success.reason, "ok");
      assert.equal(success.statusCode, 204);
      assert.equal(success.methodUsed, "GET");
      assert.equal(success.probePath, "/emby/system/info/public");
      assert.ok(success.elapsedMs >= 0);

      // 两条路径都返回 403：403 只说明源站拦探测，节点仍然可达。
      const forbidden = await kernel.pingTarget("https://origin.example/emby", 1000);
      assert.equal(forbidden.ok, true);
      assert.equal(forbidden.reason, "ok");
      assert.equal(forbidden.statusCode, 403);
      assert.equal(forbidden.methodUsed, "GET");
    },
  );
  assert.deepEqual(
    requests.map(({ url, method }) => ({ url, method })),
    [
      { url: "https://origin.example/emby/system/info/public", method: "GET" },
      { url: "https://origin.example/emby/system/ping", method: "GET" },
      { url: "https://origin.example/emby/system/info/public", method: "GET" },
      { url: "https://origin.example/emby/system/info/public", method: "GET" },
      { url: "https://origin.example/emby/system/ping", method: "GET" },
    ],
  );
  assert.ok(requests.every((request) => (request.userAgent || "").startsWith("Hills/")));
});

test("node probes fall back to the Jellyfin root path when /emby is removed", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requests.push(String(url));
        // Jellyfin 12 移除了 /emby/* 前缀，无前缀路径才返回成功。
        return new Response(null, { status: String(url).includes("/emby/") ? 404 : 204 });
      },
    },
    async () => {
      const probe = await kernel.pingTarget("https://origin.example", 1000);
      assert.equal(probe.ok, true);
      assert.equal(probe.statusCode, 204);
      assert.equal(probe.probePath, "/system/info/public");
    },
  );
  assert.deepEqual(requests, [
    "https://origin.example/emby/system/info/public",
    "https://origin.example/system/info/public",
  ]);
});

test("node and failover probes send a complete client header set", async () => {
  const captured = [];
  await withWorkerGlobals(
    {
      fetch: async (_url, init = {}) => {
        captured.push(Object.fromEntries(new Headers(init.headers).entries()));
        return new Response(null, { status: 204 });
      },
    },
    async () => {
      await kernel.pingTarget("https://origin.example/emby", 1000, { userAgent: "Inbound/9" });
      await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: { probePath: "/emby/system/ping", probeTimeoutMs: 1000 },
        },
        createTargetRecord("https://origin.example/emby"),
      );
    },
  );
  assert.equal(captured.length, 2);
  for (const headers of captured) {
    assert.deepEqual(headers, {
      accept: "*/*",
      "accept-language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
      "cache-control": "no-store",
      "user-agent": "Inbound/9",
    });
  }
});

test("failover probes fall back to the Jellyfin root path when /emby is removed", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requests.push(String(url));
        return new Response(null, { status: String(url).includes("/emby/") ? 404 : 204 });
      },
    },
    async () => {
      const result = await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: { probePath: "/emby/system/ping", probeTimeoutMs: 1000 },
        },
        createTargetRecord("https://origin.example"),
      );
      assert.equal(result.ok, true);
      assert.equal(result.status, 204);
    },
  );
  assert.deepEqual(requests, [
    "https://origin.example/emby/system/ping",
    "https://origin.example/system/ping",
  ]);
});

test("failover probes fall back to the site root when the probe path is just a root prefix", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requests.push(String(url));
        return new Response(null, {
          status: String(url) === "https://origin.example/emby" ? 404 : 204,
        });
      },
    },
    async () => {
      const result = await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: { probePath: "/emby", probeTimeoutMs: 1000 },
        },
        createTargetRecord("https://origin.example"),
      );
      assert.equal(result.ok, true);
      assert.equal(result.status, 204);
    },
  );
  assert.deepEqual(requests, ["https://origin.example/emby", "https://origin.example/"]);
});

test("failover probes add the /emby root prefix for an unprefixed probe path", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requests.push(String(url));
        return new Response(null, { status: String(url).includes("/emby/") ? 204 : 404 });
      },
    },
    async () => {
      const result = await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: { probePath: "/system/ping", probeTimeoutMs: 1000 },
        },
        createTargetRecord("https://origin.example"),
      );
      assert.equal(result.ok, true);
      assert.equal(result.status, 204);
    },
  );
  assert.deepEqual(requests, [
    "https://origin.example/system/ping",
    "https://origin.example/emby/system/ping",
  ]);
});

test("node GET probes follow the provided inbound User-Agent", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        requests.push(new Headers(init.headers).get("User-Agent"));
        return new Response(null, { status: 200 });
      },
    },
    async () => {
      await kernel.pingTarget("https://origin.example", 1000, { userAgent: "Inbound/9" });
    },
  );
  assert.deepEqual(requests, ["Inbound/9"]);
});

test("admin pingNode forwards the inbound User-Agent to the node probe", async () => {
  const { kv } = createInMemoryKvStore();
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: `ping-ua-${Date.now()}` };
  const calls = [];
  const originalPingTarget = kernel.pingTarget;
  kernel.pingTarget = async (_target, _timeoutMs, options = {}) => {
    calls.push(options);
    return {
      ok: true,
      reason: "ok",
      statusCode: 200,
      elapsedMs: 1,
      methodUsed: "GET",
      probePath: "/emby/system/info/public",
    };
  };
  try {
    await adminActions.pingNode(
      { target: "https://origin.example", timeout: 1000 },
      {
        env,
        ctx: { waitUntil() {} },
        request: new Request("https://admin.example/admin", {
          method: "POST",
          headers: { "User-Agent": "Inbound/9" },
        }),
      },
    );
  } finally {
    kernel.pingTarget = originalPingTarget;
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0].userAgent, "Inbound/9");
});

test("DNS IP source fetches identify as a browser client", async () => {
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        requests.push({
          url: String(url),
          userAgent: new Headers(init.headers).get("User-Agent"),
        });
        return new Response("1.2.3.4\n5.6.7.8", { status: 200 });
      },
    },
    async () => {
      await fetchDnsIpItemsFromUrlSource(
        { url: "https://source.example/list", sourceType: "url" },
        4096,
      );
    },
  );
  assert.equal(requests.length, 1);
  assert.ok((requests[0].userAgent || "").startsWith("Mozilla/"));
});

test("failover probes prefer GET by default and retain the optional HEAD fallback", async () => {
  assert.equal(Config.Defaults.HedgeProbePreferGet, true);
  assert.equal(sanitizeRuntimeConfig({}).hedgeProbePreferGet, true);
  assert.equal(sanitizeRuntimeConfig({ hedgeProbePreferGet: false }).hedgeProbePreferGet, false);
  assert.ok(proxyService.buildFailoverProbeHeaders().get("User-Agent").startsWith("Hills/"));
  assert.equal(proxyService.buildFailoverProbeHeaders("Inbound/9").get("User-Agent"), "Inbound/9");
  const originalProbeRequest = proxyService.performFailoverProbeRequest;
  const requests = [];
  proxyService.performFailoverProbeRequest = async (_execution, probeUrl, method) => {
    requests.push({ url: probeUrl.toString(), method });
    return new Response(null, { status: method === "HEAD" ? 405 : 204 });
  };
  try {
    const preferredGetResult = await proxyService.runFailoverProbeCandidate(
      {
        failoverContext: { probePath: "/emby/system/ping", probeTimeoutMs: 1000 },
      },
      createTargetRecord("https://origin.example/emby"),
    );
    assert.equal(preferredGetResult.ok, true);
    assert.equal(preferredGetResult.status, 204);
    assert.equal(preferredGetResult.methodUsed, "GET");

    const headFallbackResult = await proxyService.runFailoverProbeCandidate(
      {
        failoverContext: {
          probePath: "/emby/system/ping",
          probeTimeoutMs: 1000,
          probePreferGet: false,
        },
      },
      createTargetRecord("https://origin.example/emby"),
    );
    assert.equal(headFallbackResult.ok, true);
    assert.equal(headFallbackResult.status, 204);
    assert.equal(headFallbackResult.methodUsed, "GET");
    assert.deepEqual(requests, [
      { url: "https://origin.example/emby/system/ping", method: "GET" },
      { url: "https://origin.example/emby/system/ping", method: "HEAD" },
      { url: "https://origin.example/emby/system/ping", method: "GET" },
    ]);
  } finally {
    proxyService.performFailoverProbeRequest = originalProbeRequest;
  }
});

test("failover probe requests carry the inbound User-Agent", async () => {
  const captured = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        captured.push(new Headers(init.headers).get("User-Agent"));
        return new Response(null, { status: 204 });
      },
    },
    async () => {
      await proxyService.performFailoverProbeRequest(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
        },
        new URL("https://origin.example/emby/system/ping"),
        "GET",
        1000,
      );
    },
  );
  assert.deepEqual(captured, ["Inbound/9"]);
});

test("failover probes retry with the fallback User-Agent when the inbound User-Agent is rejected", async () => {
  const attempts = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        const userAgent = new Headers(init.headers).get("User-Agent");
        attempts.push(userAgent);
        return new Response(null, { status: userAgent === "Inbound/9" ? 403 : 204 });
      },
    },
    async () => {
      const result = await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: { probePath: "/emby/system/ping", probeTimeoutMs: 1000 },
        },
        createTargetRecord("https://origin.example/emby"),
      );
      assert.equal(result.ok, true);
      assert.equal(result.status, 204);
    },
  );
  assert.equal(attempts.length, 2);
  assert.equal(attempts[0], "Inbound/9");
  assert.ok(attempts[1].startsWith("Hills/"));
});

test("failover probes skip the fallback retry when the remaining wait budget is too small", async () => {
  const attempts = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        attempts.push(new Headers(init.headers).get("User-Agent"));
        return new Response(null, { status: 403 });
      },
    },
    async () => {
      const result = await proxyService.runFailoverProbeCandidate(
        {
          request: new Request("https://client.example/", {
            headers: { "User-Agent": "Inbound/9" },
          }),
          failoverContext: {
            probePath: "/emby/system/ping",
            probeTimeoutMs: 1000,
            waitTimeoutMs: 200,
          },
        },
        createTargetRecord("https://origin.example/emby"),
      );
      // 等待预算不足所以跳过换 UA 重试；403 本身已经不算失败。
      assert.equal(result.ok, true);
      assert.equal(result.status, 403);
    },
  );
  assert.deepEqual(attempts, ["Inbound/9"]);
});

test("failover probes survive the initiating client's disconnect", async () => {
  const fakeEnv = {};
  const failoverContext = {
    eligible: true,
    cacheKey: "probe-client-abort",
    preferredTtlMs: 300000,
    probeParallelism: 2,
    probePath: "/emby/system/ping",
    probePreferGet: true,
    probeTimeoutMs: 2000,
    waitTimeoutMs: 3000,
  };
  const client = new AbortController();
  const requestLifecycle = createProxyRequestLifecycle(client.signal);
  const execution = {
    env: fakeEnv,
    request: { signal: client.signal, headers: new Headers() },
    requestLifecycle,
    failoverContext,
  };
  let probeSignal = null;
  let probeResult = null;
  await withWorkerGlobals(
    {
      fetch: async (_url, init = {}) => {
        probeSignal = init.signal || null;
        await new Promise((resolve) => setTimeout(resolve, 10));
        if (probeSignal?.aborted)
          throw Object.assign(new Error("The operation was aborted"), { name: "AbortError" });
        return new Response(null, { status: 200 });
      },
    },
    async () => {
      const pending = proxyService.runFailoverProbeTask(execution, [
        createTargetRecord("https://origin-a.test"),
      ]);
      client.abort();
      probeResult = await pending;
    },
  );
  requestLifecycle.dispose();
  // 探测是 isolate 级共享的（join 同一个 inFlightProbe）：发起者断线不能把它掐断，
  // 否则其他正在等这次探测的请求只会收到一个假 miss。
  assert.equal(probeResult.status, "ok");
  assert.equal(
    probeSignal?.aborted,
    false,
    "the probe fetch must not be bound to the initiator's disconnect",
  );
  assert.ok(
    String(probeResult.winnerTargetKey || "").trim(),
    "the probe must still elect a winner",
  );
  const entry = getExecutionBindingCacheState(fakeEnv).ProxyFailoverStateCache.get(
    failoverContext.cacheKey,
  );
  assert.equal(entry?.lastProbeResult?.status, "ok");
});

test("an all-aborted failover probe is not recorded as a shared miss", async () => {
  const fakeEnv = {};
  const failoverContext = {
    eligible: true,
    cacheKey: "probe-all-aborted",
    preferredTtlMs: 300000,
    probeParallelism: 2,
    probePath: "/emby/system/ping",
    probePreferGet: true,
    probeTimeoutMs: 2000,
    waitTimeoutMs: 3000,
  };
  const execution = { env: fakeEnv, request: { headers: new Headers() }, failoverContext };
  let probeResult = null;
  await withWorkerGlobals(
    {
      fetch: async () => {
        throw Object.assign(new Error("The operation was aborted"), { name: "AbortError" });
      },
    },
    async () => {
      probeResult = await proxyService.runFailoverProbeTask(execution, [
        createTargetRecord("https://origin-a.test"),
      ]);
    },
  );
  assert.equal(probeResult.status, "miss");
  assert.ok(probeResult.attempts.every((attempt) => attempt.aborted === true));
  const entry = getExecutionBindingCacheState(fakeEnv).ProxyFailoverStateCache.get(
    failoverContext.cacheKey,
  );
  // 没有任何真实失败信号时不写 miss：否则一次断开会把这个节点/路由的后台故障转移刷新冻住一个 TTL。
  assert.equal(entry?.lastProbeResult ?? null, null);
});

test("node GET probes use the fixed public-info path with a ten second default", async () => {
  assert.equal(Config.Defaults.PingTimeoutMs, 10000);
  const requests = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        requests.push({ url: String(url), method: String(init.method || "GET") });
        return new Response(null, { status: 204 });
      },
    },
    async () => {
      const probe = await kernel.pingTarget("https://origin.example/emby", 1000, {
        probePath: "/emby/system/ping",
      });
      assert.equal(probe.ok, true);
      assert.equal(probe.reason, "ok");
      assert.equal(probe.statusCode, 204);
      assert.equal(probe.methodUsed, "GET");
      assert.equal(probe.probePath, "/emby/system/info/public");
      assert.ok(probe.elapsedMs >= 0);
    },
  );
  assert.deepEqual(requests, [
    { url: "https://origin.example/emby/system/info/public", method: "GET" },
  ]);
});

test("node GET probes distinguish TLS, network, invalid target, and true timeout failures", async () => {
  let requestCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        requestCount += 1;
        if (requestCount === 1) throw new TypeError("TLS certificate handshake failed");
        throw new TypeError("Network connection lost");
      },
    },
    async () => {
      const tlsFailure = await kernel.pingTarget("https://tls.example", 1000);
      assert.equal(tlsFailure.ok, false);
      assert.equal(tlsFailure.reason, "tls_error");
      assert.equal(tlsFailure.statusCode, null);
      assert.equal(tlsFailure.methodUsed, "GET");

      const networkFailure = await kernel.pingTarget("https://network.example", 1000);
      assert.equal(networkFailure.ok, false);
      assert.equal(networkFailure.reason, "network_error");
      assert.equal(networkFailure.statusCode, null);

      const invalidTarget = await kernel.pingTarget("not-a-url", 1000);
      assert.equal(invalidTarget.ok, false);
      assert.equal(invalidTarget.reason, "invalid_target");
      assert.equal(invalidTarget.methodUsed, null);
    },
  );

  await withWorkerGlobals(
    {
      fetch: async (_url, init = {}) =>
        await new Promise((_resolve, reject) => {
          init.signal?.addEventListener(
            "abort",
            () => {
              const error = new Error("aborted");
              error.name = "AbortError";
              reject(error);
            },
            { once: true },
          );
        }),
    },
    async () => {
      const timeoutFailure = await kernel.pingTarget("https://timeout.example", 5);
      assert.equal(timeoutFailure.ok, false);
      assert.equal(timeoutFailure.reason, "timeout");
      assert.equal(timeoutFailure.statusCode, null);
      assert.equal(timeoutFailure.methodUsed, "GET");
      assert.ok(timeoutFailure.elapsedMs >= 5);
    },
  );
});

test("PlaybackInfo rewrite decodes object sources and removes invalid entries before client delivery", () => {
  const result = proxyService.rewritePlaybackInfoPayload(
    {
      proxyPath: "/Items/primary/PlaybackInfo",
      requestUrl: new URL("https://proxy.test/node/Items/primary/PlaybackInfo"),
      rawRequestUrl: new URL("https://proxy.test/node/Items/primary/PlaybackInfo"),
      nodeName: "node",
      nodeKey: "secret",
      entryMode: "kv_route",
    },
    {
      MediaSources: [
        JSON.stringify({ Id: "encoded-source" }),
        { Id: "valid-source", Path: "/Videos/primary/stream" },
        "invalid-source",
      ],
    },
    new URL("https://upstream.test"),
    new URL("https://upstream.test/Items/primary/PlaybackInfo"),
  );

  assert.equal(result.rewriteState, "applied");
  assert.deepEqual(
    result.payload.MediaSources.map((source) => source.Id),
    ["encoded-source", "valid-source"],
  );
  assert.ok(
    result.payload.MediaSources.every(
      (source) => source && typeof source === "object" && !Array.isArray(source),
    ),
  );
});

const requiredFunctionHooks = {
  runSingleFlight,
  isEmbyWebProxyPath,
  buildWorkerMetadataCacheIdentityPartition,
  buildWorkerMetadataPrewarmIdentityPartition,
  buildWorkerMetadataCachePolicyRevision,
  buildCanonicalWorkerMetadataCacheKey,
  buildWorkerMetadataCacheLookupRequest,
  hasWorkerMetadataPrivateIdentity,
  buildProxyAccessRuleProfile,
  serializeBoundedLogDetailJson,
  getRuntimeConfig,
  invalidateRuntimeConfigCache,
  invalidateNodesRevisionCache,
  buildResolvedAdminIndexState,
  buildAdminLocalIndexUploadRecord,
  buildAdminRemoteShellErrorContent,
  renderAdminRemoteShellErrorPage,
  isAdminIndexSetupForced,
  ensureAdminRemoteTailwindConfigGlobal,
  buildAdminRemoteShellCacheKeyRequest,
  buildAdminRemoteShellLegacyCacheKeyRequest,
  fetchAdminRemoteShellStoredResponse,
  buildAdminRemoteShellStoredResponse,
  patchAdminShellRuntimeStatus,
  renderRemoteAdminPage,
  renderAdminLoginPage,
  renderAdminPage,
  isAcceptedAdminHtmlDocumentContentType,
  isMutableJsdelivrGithubAssetUrl,
  renderAdminReleaseVendorAsset,
  isAdminWarmRoute,
  warmAdminReleaseVendorEntries,
  buildAdminWarmSubrequest,
  isAdminWarmResponseSuccessful,
  buildDailyTelegramSummaryMessage,
  getDueScheduledClockSlots,
};

for (const [name, value] of Object.entries(requiredFunctionHooks)) {
  assert.equal(typeof value, "function", `missing Node test hook: ${name}`);
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

async function withWorkerGlobals(overrides, callback) {
  const originalDescriptors = new Map();
  for (const [name, value] of Object.entries(overrides)) {
    originalDescriptors.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    Object.defineProperty(globalThis, name, {
      configurable: true,
      writable: true,
      value,
    });
  }
  try {
    return await callback();
  } finally {
    for (const [name, descriptor] of originalDescriptors) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
}

function countOccurrences(value, fragment) {
  return String(value).split(fragment).length - 1;
}

function createInMemoryKvStore(initialValues = {}) {
  const storedValues = new Map(
    Object.entries(initialValues).map(([key, value]) => [
      key,
      typeof value === "string" ? value : JSON.stringify(value),
    ]),
  );
  const putKeys = [];
  const deleteKeys = [];
  const kv = {
    async get(key, options = {}) {
      const stored = storedValues.get(key);
      if (stored === undefined) return null;
      return options.type === "json" ? JSON.parse(stored) : stored;
    },
    async put(key, value) {
      putKeys.push(key);
      storedValues.set(key, String(value));
    },
    async delete(key) {
      deleteKeys.push(key);
      storedValues.delete(key);
    },
    async list(options = {}) {
      const prefix = String(options.prefix || "");
      return {
        keys: [...storedValues.keys()]
          .filter((key) => key.startsWith(prefix))
          .map((name) => ({ name })),
        list_complete: true,
      };
    },
  };
  return { kv, storedValues, putKeys, deleteKeys };
}

function createCloudflareDnsFetch(initialRecords = [], options = {}) {
  const records = new Map(
    initialRecords.map((record) => [String(record.id), structuredClone(record)]),
  );
  let nextId = initialRecords.length + 1;
  let mutationCount = 0;
  const jsonResponse = (payload) =>
    new Response(JSON.stringify(payload), {
      headers: { "Content-Type": "application/json" },
    });
  const fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    const method = String(init.method || "GET").toUpperCase();
    if (method === "GET" && url.pathname.endsWith("/zones/zone-id")) {
      return jsonResponse({ success: true, result: { id: "zone-id", name: "proxy.example" } });
    }
    if (!url.pathname.includes("/zones/zone-id/dns_records")) {
      throw new Error(`unexpected Cloudflare request: ${method} ${url}`);
    }
    if (method === "GET") {
      const recordPathMatch = /\/dns_records\/([^/]+)$/.exec(url.pathname);
      if (recordPathMatch) {
        const recordId = decodeURIComponent(recordPathMatch[1]);
        return jsonResponse({ success: true, result: records.get(recordId) || null });
      }
      const name = String(url.searchParams.get("name") || "").toLowerCase();
      const result = [...records.values()].filter(
        (record) => !name || String(record.name || "").toLowerCase() === name,
      );
      return jsonResponse({ success: true, result, result_info: { total_pages: 1 } });
    }
    mutationCount += 1;
    if (mutationCount === Number(options.failMutationAt)) {
      throw new Error(String(options.failureMessage || "dns_mutation_failed"));
    }
    const recordId = decodeURIComponent(url.pathname.split("/").at(-1) || "");
    if (method === "DELETE") {
      records.delete(recordId);
      return jsonResponse({ success: true, result: { id: recordId } });
    }
    const body = JSON.parse(String(init.body || "{}"));
    if (method === "PUT") {
      records.set(recordId, { id: recordId, ...body });
      return jsonResponse({ success: true, result: records.get(recordId) });
    }
    if (method === "POST") {
      const id = `created-${nextId++}`;
      records.set(id, { id, ...body });
      return jsonResponse({ success: true, result: records.get(id) });
    }
    throw new Error(`unexpected Cloudflare request: ${method} ${url}`);
  };
  return { fetch, records };
}

function getComparableDnsRecords(records) {
  return [...records.values()]
    .map((record) => ({
      name: record.name,
      type: record.type,
      content: record.content,
      ttl: record.ttl,
      proxied: record.proxied === true,
    }))
    .sort((left, right) =>
      `${left.type}:${left.content}`.localeCompare(`${right.type}:${right.content}`),
    );
}

test("daily Telegram summary places monthly traffic below today's traffic", async () => {
  const originalBuildDashboardStatsPayload = kernel.buildDashboardStatsPayload;
  const originalGetDashboardMonthlyTrafficPayload = kernel.getDashboardMonthlyTrafficPayload;
  const ctx = { waitUntil() {} };
  try {
    kernel.buildDashboardStatsPayload = async () => ({
      requestCountDisplay: "1,234",
      todayTraffic: "12.5 GB",
      playCount: 56,
      infoCount: 78,
      todayRequests: 1234,
    });
    kernel.getDashboardMonthlyTrafficPayload = async (_env, options = {}) => {
      assert.equal(options.ctx, ctx);
      return { traffic: "345.6 GB" };
    };

    const payload = await kernel.buildDailyTelegramSummaryPayload(
      {},
      {
        config: { scheduleUtcOffsetMinutes: 480 },
        ctx,
        now: new Date("2026-07-19T04:00:00.000Z"),
      },
    );
    assert.equal(payload.monthlyTraffic, "345.6 GB");

    const message = buildDailyTelegramSummaryMessage(payload, { dateKey: "2026-07-19" });
    assert.equal(
      message,
      [
        "📊 EMBY-PROXY每日报表 (2026-07-19)",
        "",
        "请求数: 1,234",
        "视频流量 (CF 总计): 12.5 GB",
        "本月流量 (CF 总计): 345.6 GB",
        "请求: 播放请求 56 次 | 获取播放信息 78 次",
        "#Cloudflare #Emby #日报",
      ].join("\n"),
    );
  } finally {
    kernel.buildDashboardStatsPayload = originalBuildDashboardStatsPayload;
    kernel.getDashboardMonthlyTrafficPayload = originalGetDashboardMonthlyTrafficPayload;
  }
});

test("oversized log detail fallback remains valid JSON", () => {
  const serialized = serializeBoundedLogDetailJson({ detail: "x".repeat(9000) });
  assert.ok(serialized.length <= 8192);
  assert.deepEqual(JSON.parse(serialized), { truncated: true });
});

test("log detail serialization distinguishes shared references from circular references", () => {
  const shared = { value: "shared" };
  const circular = { value: "circular" };
  circular.self = circular;

  assert.deepEqual(
    JSON.parse(serializeBoundedLogDetailJson({ first: shared, second: shared, circular })),
    {
      first: { value: "shared" },
      second: { value: "shared" },
      circular: { value: "circular", self: "[Circular]" },
    },
  );
});

test("log detail serialization reads only its bounded field budget", () => {
  let reads = 0;
  const detail = {};
  for (let index = 0; index < 64; index += 1)
    Object.defineProperty(detail, `field_${index}`, {
      enumerable: true,
      get() {
        reads += 1;
        return "x".repeat(1024);
      },
    });

  const serialized = serializeBoundedLogDetailJson(detail);

  assert.doesNotThrow(() => JSON.parse(serialized));
  assert.ok(serialized.length <= 8192);
  assert.ok(reads <= 32);
});

test("monthly traffic stats are on-demand cached without touching D1", async () => {
  const zoneId = `monthly-zone-${Date.now()}`;
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfZoneId: zoneId,
      cfApiToken: "monthly-token",
      scheduleUtcOffsetMinutes: 480,
    },
  });
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: `monthly-traffic-${zoneId}`,
  };
  const d1 = new globalThis.Proxy(
    {},
    {
      get() {
        throw new Error("monthly traffic must not access D1");
      },
    },
  );
  const cacheEntries = new Map();
  const edgeCache = {
    async match(request) {
      return cacheEntries.get(request.url)?.clone() || null;
    },
    async put(request, response) {
      cacheEntries.set(request.url, response.clone());
    },
  };
  let graphqlRequestCount = 0;
  const fetch = async (input, init = {}) => {
    assert.equal(String(input), "https://api.cloudflare.com/client/v4/graphql");
    graphqlRequestCount += 1;
    const body = JSON.parse(String(init.body || "{}"));
    assert.match(body.query, /httpRequestsAdaptiveGroups/);
    assert.match(body.query, /edgeResponseBytes/);
    return new Response(
      JSON.stringify({
        data: {
          viewer: {
            zones: [
              {
                series: [
                  { sum: { edgeResponseBytes: 1024 } },
                  { sum: { edgeResponseBytes: 2048 } },
                ],
              },
            ],
          },
        },
      }),
      { headers: { "Content-Type": "application/json" } },
    );
  };
  const backgroundTasks = [];
  const ctx = {
    waitUntil(task) {
      backgroundTasks.push(Promise.resolve(task));
    },
  };

  invalidateRuntimeConfigCache();
  getExecutionBindingCacheState(env).DashboardMonthlyTrafficCache.clear();
  await withWorkerGlobals({ fetch, caches: { default: edgeCache } }, async () => {
    const firstResponse = await adminActions.getMonthlyTrafficStats(
      {},
      {
        env,
        ctx,
        kv,
        db: d1,
      },
    );
    const firstPayload = await firstResponse.json();
    assert.equal(firstPayload.cfAnalyticsLoaded, true);
    assert.equal(firstPayload.period, "month");
    assert.ok(graphqlRequestCount >= 1);
    assert.equal(firstPayload.totalBytes, graphqlRequestCount * 3072);
    const liveRequestCount = graphqlRequestCount;
    await Promise.all(backgroundTasks.splice(0));

    const memoryResponse = await adminActions.getMonthlyTrafficStats(
      {},
      {
        env,
        ctx,
        kv,
        db: d1,
      },
    );
    assert.equal((await memoryResponse.json()).cacheStatus, "cache");
    assert.equal(graphqlRequestCount, liveRequestCount);

    getExecutionBindingCacheState(env).DashboardMonthlyTrafficCache.clear();
    const edgeResponse = await adminActions.getMonthlyTrafficStats(
      {},
      {
        env,
        ctx,
        kv,
        db: d1,
      },
    );
    assert.equal((await edgeResponse.json()).cacheStatus, "cache");
    assert.equal(graphqlRequestCount, liveRequestCount);
  });
});

test("monthly traffic splits GraphQL windows to one day while preserving edge response bytes", async () => {
  const dayMs = 24 * 60 * 60 * 1000;
  const monthWindow = {
    monthKey: "2026-07",
    periodLabel: "2026年7月",
    startTs: Date.parse("2026-07-01T00:00:00.000Z"),
    endTs: Date.parse("2026-07-03T12:00:00.000Z"),
  };
  const ranges = [];
  const fetch = async (input, init = {}) => {
    assert.equal(String(input), "https://api.cloudflare.com/client/v4/graphql");
    const parsedBody = JSON.parse(String(init.body || "{}"));
    const startIso = parsedBody.variables?.startIso || "";
    const endIso = parsedBody.variables?.endIso || "";
    assert.ok(startIso);
    assert.ok(endIso);
    const startTs = Date.parse(startIso);
    const endTs = Date.parse(endIso);
    assert.ok(endTs - startTs < dayMs);
    ranges.push({ startTs, endTs });
    return new Response(
      JSON.stringify({
        data: {
          viewer: {
            zones: [{ series: [{ sum: { edgeResponseBytes: 1024 } }] }],
          },
        },
      }),
      { headers: { "Content-Type": "application/json" } },
    );
  };

  await withWorkerGlobals({ fetch }, async () => {
    const payload = await kernel.buildDashboardMonthlyTrafficPayload(
      {},
      {
        config: {
          cfZoneId: "monthly-zone",
          cfApiToken: "monthly-token",
          scheduleUtcOffsetMinutes: 0,
        },
        monthWindow,
        nowMs: monthWindow.endTs,
      },
    );
    assert.equal(payload.totalBytes, 3 * 1024);
    assert.equal(payload.traffic, "3 KB");
  });
  assert.equal(ranges.length, 3);
  assert.deepEqual(
    ranges.map((range) => range.startTs),
    [monthWindow.startTs, monthWindow.startTs + dayMs, monthWindow.startTs + 2 * dayMs],
  );
});

test("monthly traffic falls back to the KV day archive when Cloudflare drops out-of-retention days", async () => {
  const zoneId = "archive-zone";
  const dayMs = 24 * 60 * 60 * 1000;
  const nowMsValue = Date.parse("2026-07-15T12:00:00.000Z");
  const cutoffTs = nowMsValue - 7 * dayMs;
  const monthWindow = {
    monthKey: "2026-07",
    periodLabel: "2026年7月",
    startTs: Date.parse("2026-07-01T00:00:00.000Z"),
    endTs: nowMsValue,
  };
  const archivedBytes = 100;
  const archivedDays = [];
  for (let startTs = monthWindow.startTs; startTs < cutoffTs; startTs += dayMs) {
    archivedDays.push(new Date(startTs).toISOString().slice(0, 10));
  }
  assert.equal(archivedDays.length, 8);
  const initialValues = {};
  for (const dateKey of archivedDays) {
    initialValues[`sys:cf_daily_traffic:${zoneId}:${dateKey}`] = { bytes: archivedBytes };
  }
  const { kv, putKeys } = createInMemoryKvStore(initialValues);
  let cfRequestCount = 0;
  const fetch = async (input, init = {}) => {
    cfRequestCount += 1;
    const parsedBody = JSON.parse(String(init.body || "{}"));
    const startIso = parsedBody.variables?.startIso || "";
    assert.ok(startIso);
    if (Date.parse(startIso) < cutoffTs) {
      return new Response(JSON.stringify({ errors: [{ message: "cf_graphql_error" }] }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(
      JSON.stringify({
        data: { viewer: { zones: [{ series: [{ sum: { edgeResponseBytes: 3072 } }] }] } },
      }),
      { headers: { "Content-Type": "application/json" } },
    );
  };
  await withWorkerGlobals({ fetch }, async () => {
    const payload = await kernel.buildDashboardMonthlyTrafficPayload(
      { ENI_KV: kv },
      {
        config: {
          cfZoneId: zoneId,
          cfApiToken: "archive-token",
          scheduleUtcOffsetMinutes: 0,
        },
        monthWindow,
        nowMs: nowMsValue,
      },
    );
    assert.equal(payload.cfAnalyticsLoaded, true);
    assert.equal(payload.totalBytes, archivedDays.length * archivedBytes + 7 * 3072);
    assert.equal(payload.warning, "");
    assert.match(payload.trafficSourceText, /本地归档 8 天/);
  });
  assert.equal(cfRequestCount, 15);
  assert.ok(putKeys.length >= 1);
});

test("monthly traffic reports a partial total when no CF or archive data exists", async () => {
  const zoneId = "partial-zone";
  const dayMs = 24 * 60 * 60 * 1000;
  const nowMsValue = Date.parse("2026-07-15T12:00:00.000Z");
  const cutoffTs = nowMsValue - 7 * dayMs;
  const { kv } = createInMemoryKvStore();
  const fetch = async (input, init = {}) => {
    const parsedBody = JSON.parse(String(init.body || "{}"));
    const startIso = parsedBody.variables?.startIso || "";
    if (Date.parse(startIso) < cutoffTs) {
      return new Response(JSON.stringify({ errors: [{ message: "cf_graphql_error" }] }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(
      JSON.stringify({
        data: { viewer: { zones: [{ series: [{ sum: { edgeResponseBytes: 1024 } }] }] } },
      }),
      { headers: { "Content-Type": "application/json" } },
    );
  };
  await withWorkerGlobals({ fetch }, async () => {
    const payload = await kernel.buildDashboardMonthlyTrafficPayload(
      { ENI_KV: kv },
      {
        config: {
          cfZoneId: zoneId,
          cfApiToken: "partial-token",
          scheduleUtcOffsetMinutes: 0,
        },
        monthWindow: {
          monthKey: "2026-07",
          periodLabel: "2026年7月",
          startTs: Date.parse("2026-07-01T00:00:00.000Z"),
          endTs: nowMsValue,
        },
        nowMs: nowMsValue,
      },
    );
    assert.equal(payload.cfAnalyticsLoaded, true);
    assert.equal(payload.totalBytes, 7 * 1024);
    assert.match(payload.warning, /本地归档缺失 8 天/);
    assert.match(payload.cfAnalyticsStatus, /部分日期缺失/);
  });
});

test("scheduled CF traffic archive snapshots the last complete days into KV", async () => {
  const zoneId = "snapshot-zone";
  const { kv, putKeys, storedValues } = createInMemoryKvStore();
  const nowMsValue = Date.parse("2026-07-15T12:00:00.000Z");
  const fetch = async () =>
    new Response(
      JSON.stringify({
        data: { viewer: { zones: [{ series: [{ sum: { edgeResponseBytes: 2048 } }] }] } },
      }),
      { headers: { "Content-Type": "application/json" } },
    );
  await withWorkerGlobals({ fetch }, async () => {
    const result = await kernel.snapshotCfDailyTrafficArchive(
      { ENI_KV: kv },
      {
        config: {
          cfZoneId: zoneId,
          cfApiToken: "snapshot-token",
          scheduleUtcOffsetMinutes: 0,
        },
        nowMs: nowMsValue,
      },
    );
    assert.equal(result.status, "success");
    assert.equal(result.storedCount, 6);
  });
  assert.deepEqual(putKeys.slice().sort(), [
    `sys:cf_daily_traffic:${zoneId}:2026-07-09`,
    `sys:cf_daily_traffic:${zoneId}:2026-07-10`,
    `sys:cf_daily_traffic:${zoneId}:2026-07-11`,
    `sys:cf_daily_traffic:${zoneId}:2026-07-12`,
    `sys:cf_daily_traffic:${zoneId}:2026-07-13`,
    `sys:cf_daily_traffic:${zoneId}:2026-07-14`,
  ]);
  assert.equal(
    JSON.parse(storedValues.get(`sys:cf_daily_traffic:${zoneId}:2026-07-14`)).bytes,
    2048,
  );
});

test("remote shell error responses are no-store and never expose saved secrets", async () => {
  let cacheReadCount = 0;
  let cacheWriteCount = 0;
  const edgeCache = {
    async match() {
      cacheReadCount += 1;
      return null;
    },
    async put() {
      cacheWriteCount += 1;
    },
  };
  const env = { ADMIN_PATH: "/admin" };
  const initHealth = { ok: true, missing: [] };
  const config = {
    cfApiToken: "cf-api-token-must-not-leak",
    tgBotToken: "telegram-token-must-not-leak",
    tgChatId: "chat-id-must-not-leak",
    indexUrl: "https://example.test/releases/v1/index.html",
  };
  const statusOptions = {
    reason: "remote_shell_render_failed: upstream unavailable",
    remoteShellIndexUrl: config.indexUrl,
  };

  await withWorkerGlobals({ caches: { default: edgeCache } }, async () => {
    const response = await renderAdminRemoteShellErrorPage(
      new Request("https://worker.test/admin"),
      env,
      null,
      initHealth,
      statusOptions,
      config,
    );
    const html = await response.text();

    assert.equal(response.headers.get("Cache-Control"), "no-store, max-age=0");
    assert.match(html, /href="\/admin\?setup=1"/);
    assert.doesNotMatch(html, /saveConfig|currentConfig|cfApiToken|tgBotToken/);
    assert.doesNotMatch(
      html,
      /cf-api-token-must-not-leak|telegram-token-must-not-leak|chat-id-must-not-leak/,
    );

    const headResponse = await renderAdminRemoteShellErrorPage(
      new Request("https://worker.test/admin", { method: "HEAD" }),
      env,
      null,
      initHealth,
      statusOptions,
      config,
    );
    assert.equal(headResponse.headers.get("Cache-Control"), "no-store, max-age=0");
    assert.equal(await headResponse.text(), "");
  });

  assert.equal(cacheReadCount, 0);
  assert.equal(cacheWriteCount, 0);
});

test("stable admin shell cache-hit status writes are throttled per D1 binding", async () => {
  const db = {
    prepare() {
      throw new Error("unexpected D1 query");
    },
  };
  const env = { DB: db, ADMIN_PATH: "/admin" };
  const originalPatchOpsStatus = kernel.patchOpsStatus;
  const writes = [];
  kernel.patchOpsStatus = async (_envOrStore, patch) => {
    writes.push(patch);
    return patch;
  };
  const baseStatus = {
    shellState: {
      remoteShellConfigured: true,
      embeddedFallbackAvailable: true,
      finalUiHtmlRetired: true,
      remoteShellIndexUrl: "https://example.test/releases/v1/index.html",
    },
    initHealth: { ok: true, missing: [] },
    mode: "remote",
    sourceType: "remote_cache",
    routeState: "remote_active",
    remoteCacheState: "hit",
    lastFetchStatus: "cached",
    reason: "served_cached_remote_shell",
    requestPath: "/admin",
    throttleStableWrites: true,
  };

  try {
    await patchAdminShellRuntimeStatus(env, baseStatus);
    await patchAdminShellRuntimeStatus(env, baseStatus);
    assert.equal(writes.length, 1);
    assert.deepEqual(Object.keys(isolateState.AdminShellStatusWriteState.get(db) || {}).sort(), [
      "fingerprint",
      "writtenAt",
    ]);

    await patchAdminShellRuntimeStatus(env, {
      ...baseStatus,
      remoteCacheState: "stale_hit",
      revalidateDue: true,
      reason: "served_cached_remote_shell_and_scheduled_revalidate",
    });
    assert.equal(writes.length, 2);

    await patchAdminShellRuntimeStatus(env, {
      ...baseStatus,
      throttleStableWrites: false,
    });
    assert.equal(writes.length, 3);
  } finally {
    kernel.patchOpsStatus = originalPatchOpsStatus;
  }
});

test("error content contains only the manual setup link", () => {
  const html = buildAdminRemoteShellErrorContent(
    { adminPath: "/console", loginPath: "/console/login" },
    { remoteShellIndexUrl: "https://example.test/index.html" },
    {},
    { reason: "upstream unavailable" },
  );

  assert.match(html, /href="\/console\?setup=1"/);
  assert.doesNotMatch(html, /<script|saveConfig|currentConfig/);
});

test("setup query accepts only 1 and true", () => {
  assert.equal(isAdminIndexSetupForced(new Request("https://worker.test/admin?setup=1")), true);
  assert.equal(isAdminIndexSetupForced(new Request("https://worker.test/admin?setup=true")), true);
  assert.equal(isAdminIndexSetupForced(new Request("https://worker.test/admin?setup=TRUE")), true);
  assert.equal(isAdminIndexSetupForced(new Request("https://worker.test/admin?setup=0")), false);
  assert.equal(
    isAdminIndexSetupForced(new Request("https://worker.test/admin?setup=false")),
    false,
  );
  assert.equal(isAdminIndexSetupForced(new Request("https://worker.test/admin")), false);
});

test("admin login page emits valid submit interception script", async () => {
  const response = await renderAdminLoginPage(
    new Request("https://worker.test/console/login"),
    {
      ADMIN_PATH: "/console/",
      ADMIN_PASS: "test-password",
      JWT_SECRET: "test-secret",
    },
    { ok: true, missing: [] },
  );

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store, max-age=0");
  const html = await response.text();
  const loginScript =
    html.match(/<script>\s*(const ADMIN_LOGIN_RUNTIME[\s\S]*?)<\/script>/)?.[1] || "";
  assert.ok(loginScript, "login submit script must be present");
  assert.match(loginScript, /\.replace\(\/\\\/\+\$\/, ""\)/);
  assert.match(loginScript, /payload\?\.remain/);
  assert.match(loginScript, /还可尝试/);
  assert.match(loginScript, /\bfetch\(/);
  assert.doesNotMatch(loginScript, /\bfetchRequest\(/);
  assert.doesNotThrow(() => new Function(loginScript));
});

test("admin login preserves leading and trailing password whitespace", async () => {
  const response = await workerHandler.fetch(
    new Request("https://worker.test/console/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "  exact password  " }),
    }),
    {
      ADMIN_PATH: "/console",
      ADMIN_PASS: "  exact password  ",
      JWT_SECRET: "test-secret",
    },
    { waitUntil() {} },
  );

  assert.equal(response.status, 200);
  assert.equal((await response.json()).ok, true);
  assert.match(response.headers.get("Set-Cookie") || "", /auth_token=/);
});

test("admin warm route is exact and follows the configured admin path", () => {
  assert.equal(isAdminWarmRoute("/admin/__warm", "/admin"), true);
  assert.equal(isAdminWarmRoute("/console/__warm/", "/console"), true);
  assert.equal(isAdminWarmRoute("/admin", "/admin"), false);
  assert.equal(isAdminWarmRoute("/admin/__warm/asset", "/admin"), false);
});

test("manual setup renders GET and HEAD as no-store with the recovery reason", async () => {
  const statusPatches = [];
  const originalPatchOpsStatus = kernel.patchOpsStatus;
  kernel.patchOpsStatus = async (_env, patch) => {
    statusPatches.push(patch);
    return patch;
  };

  try {
    const getResponse = await renderAdminPage(
      new Request("https://worker.test/console?setup=1"),
      { ADMIN_PATH: "/console" },
      null,
      { ok: true, missing: [] },
      { indexUrl: "https://example.test/releases/v1/index.html" },
    );
    assert.equal(getResponse.status, 200);
    assert.equal(getResponse.headers.get("Cache-Control"), "no-store, max-age=0");
    const setupHtml = await getResponse.text();
    assert.match(setupHtml, /class="admin-gate-shell"/);
    assert.match(setupHtml, /id="admin-gate-local-file"/);
    assert.match(setupHtml, /action: "uploadAdminIndex"/);
    assert.doesNotMatch(
      setupHtml,
      /GitHub Release|getGithubReleaseSourceOptions|saveConfig|currentConfig|INDEX_URL/,
    );
    const gateScript =
      setupHtml.match(/<script>\s*(const ADMIN_INDEX_GATE_RUNTIME[\s\S]*?)<\/script>/)?.[1] || "";
    assert.ok(gateScript, "setup gate script must be present");
    assert.match(gateScript, /\bfetch\(/);
    assert.doesNotMatch(gateScript, /\bfetchRequest\(/);
    assert.doesNotThrow(() => new Function(gateScript));

    const headResponse = await renderAdminPage(
      new Request("https://worker.test/console?setup=true", { method: "HEAD" }),
      { ADMIN_PATH: "/console" },
      null,
      { ok: true, missing: [] },
      { indexUrl: "https://example.test/releases/v1/index.html" },
    );
    assert.equal(headResponse.status, 200);
    assert.equal(headResponse.headers.get("Cache-Control"), "no-store, max-age=0");
    assert.equal(await headResponse.text(), "");
  } finally {
    kernel.patchOpsStatus = originalPatchOpsStatus;
  }

  assert.deepEqual(
    statusPatches.map((patch) => patch.adminShell.reason),
    ["manual_setup_requested", "manual_setup_requested"],
  );
});

test("bundled frontend assets render when no uploaded admin index is configured", async () => {
  const assetRequests = [];
  // 真实内置壳的头里有 3 个 CDN pin；这里放同样的 3 个 URL，验证改写与投递。
  const bundledHtml = adminShellDocument({
    head: `<title>Bundled UI</title>${BUNDLED_VENDOR_PINS.map((url) => `<script src="${url}"></script>`).join("")}`,
    body: '<div id="app" data-source="bundled"></div>',
  });
  const env = {
    ADMIN_PATH: "/console",
    ASSETS: {
      async fetch(request) {
        assetRequests.push(request);
        return new Response(bundledHtml, {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            ETag: '"bundled-v1"',
          },
        });
      },
    },
  };

  const getResponse = await renderAdminPage(
    new Request("https://worker.test/console"),
    env,
    null,
    { ok: true, missing: [] },
    {},
  );
  const renderedHtml = await getResponse.text();
  assert.equal(getResponse.status, 200);
  assert.equal(getResponse.headers.get("Cache-Control"), "private, no-cache, max-age=0");
  assert.match(renderedHtml, /data-source="bundled"/);
  assert.match(renderedHtml, /"adminPath":"\/console"/);
  assert.match(renderedHtml, /"mode":"embedded"/);
  assert.match(renderedHtml, /"bundledShellAvailable":true/);
  assert.equal(new URL(assetRequests[0].url).pathname, "/index.html");
  assert.equal(assetRequests[0].method, "GET");

  const headResponse = await renderAdminPage(
    new Request("https://worker.test/console", { method: "HEAD" }),
    env,
    null,
    { ok: true, missing: [] },
    {},
  );
  assert.equal(headResponse.status, 200);
  assert.equal(await headResponse.text(), "");

  // 内置壳的 3 个首屏脚本必须改写成 bundled revision 的同源 vendor 路径，
  // 否则浏览器连不上 cdn.jsdelivr.net 时 Vue 直接缺失，整页白屏。
  const bundledRevision = adminShell.ADMIN_BUNDLED_INDEX_ASSET_REVISION;
  const vendorPrefix = `/console/__release/${bundledRevision}/vendor/`;
  for (const pin of BUNDLED_VENDOR_PINS) {
    assert.ok(bundledHtml.includes(pin), `测试壳缺少 CDN pin：${pin}`);
    const assetKey = `${hashStableText(pin)}.js`;
    assert.ok(
      renderedHtml.includes(`${vendorPrefix}${assetKey}`),
      `内置壳没有把 ${pin} 改写成 ${vendorPrefix}${assetKey}`,
    );
  }
  assert.equal((renderedHtml.match(/https:\/\/cdn\.jsdelivr\.net/g) || []).length, 0);

  // 改写到同源路径后必须有真实投递：直接从 ASSETS 的 vendor/ 读，不走 KV / edge 缓存。
  const assetKey = `${hashStableText(BUNDLED_VENDOR_PINS[0])}.js`;
  const vendorResponse = await renderAdminReleaseVendorAsset(
    new Request(`https://worker.test${vendorPrefix}${assetKey}`),
    {
      ...env,
      ASSETS: {
        async fetch(request) {
          assetRequests.push(request);
          if (new URL(request.url).pathname === `/vendor/${assetKey}`)
            return new Response("var bundledVendorLoaded=1;", {
              headers: { "Content-Type": "application/javascript; charset=utf-8" },
            });
          return new Response("missing", { status: 404 });
        },
      },
    },
    null,
    { releaseTag: bundledRevision, assetKey },
    {},
  );
  assert.equal(vendorResponse.status, 200);
  assert.match(vendorResponse.headers.get("Content-Type") || "", /javascript/);
  assert.equal(
    vendorResponse.headers.get("Cache-Control"),
    adminShell.ADMIN_RELEASE_VENDOR_CACHE_CONTROL,
  );
  assert.match(await vendorResponse.text(), /bundledVendorLoaded/);

  // 未知 / 越权的 assetKey 一律 404，不落到 ASSETS 之外。
  for (const badKey of ["../index.html", "not-a-key.txt", ""]) {
    const notFound = await renderAdminReleaseVendorAsset(
      new Request(`https://worker.test${vendorPrefix}${badKey}`),
      env,
      null,
      { releaseTag: bundledRevision, assetKey: badKey },
      {},
    );
    assert.equal(notFound.status, 404, `assetKey ${JSON.stringify(badKey)} 必须 404`);
  }
});

test("bundled shell page cache reuses the rendered response until ASSETS validators change", async () => {
  // 缓存键是 ASSETS 绑定，所以每次测试用新的 env，避免和上一条用例串味。
  const shellBody = adminShellDocument({
    head: `<title>Bundled UI</title>${BUNDLED_VENDOR_PINS.map((url) => `<script src="${url}"></script>`).join("")}`,
    body: '<div id="app">cached</div>',
  });
  let assetFetches = 0;
  let currentEtag = '"bundled-v1"';
  const env = {
    ADMIN_PATH: "/console",
    ASSETS: {
      async fetch() {
        assetFetches += 1;
        return new Response(shellBody, {
          headers: { "Content-Type": "text/html; charset=utf-8", ETag: currentEtag },
        });
      },
    },
  };
  const initHealth = { ok: true, missing: [] };

  const first = await renderAdminPage(
    new Request("https://worker.test/console"),
    env,
    null,
    initHealth,
    {},
  );
  const firstHtml = await first.text();
  assert.equal(assetFetches, 1);

  // 同一 ETag：复用渲染结果，不再解析/改写 900 KB 壳。
  const second = await renderAdminPage(
    new Request("https://worker.test/console"),
    env,
    null,
    initHealth,
    {},
  );
  assert.equal(await second.text(), firstHtml);
  assert.equal(assetFetches, 2);

  // 命中缓存时条件请求仍然返回 304，验证器来自缓存下来的头。
  const etag = second.headers.get("ETag");
  assert.ok(etag, "cached shell must keep its ETag");
  const conditional = await renderAdminPage(
    new Request("https://worker.test/console", { headers: { "If-None-Match": etag } }),
    env,
    null,
    initHealth,
    {},
  );
  assert.equal(conditional.status, 304);
  assert.equal(await conditional.text(), "");

  // 资产换了验证器就必须重算，不能把旧壳当新壳发出去。
  currentEtag = '"bundled-v2"';
  const third = await renderAdminPage(
    new Request("https://worker.test/console"),
    env,
    null,
    initHealth,
    {},
  );
  assert.notEqual(third.headers.get("ETag"), etag);
  assert.equal(assetFetches, 4);
});

test("bundled shell page cache keeps one entry per request origin", async () => {
  // sourceUrl 进入 ETag 与 X-Admin-Shell-Source-Hash，所以 HOST 与 LEGACY_HOST
  // 各有一份渲染结果。缓存若只留一条，交替访问会互相击穿，每次全量重渲染 900 KB。
  const buildShellBody = (marker) =>
    adminShellDocument({
      head: `<title>Bundled UI</title>${BUNDLED_VENDOR_PINS.map((url) => `<script src="${url}"></script>`).join("")}`,
      body: `<div id="app">${marker}</div>`,
    });
  // ETag 保持不变、正文换内容：命中缓存必须继续发旧正文，重渲染才会看到新标记。
  // 这样断言的是「有没有真的复用渲染结果」，而不是 ETag 是否稳定。
  let assetBody = buildShellBody("gen1");
  let assetFetches = 0;
  const env = {
    ADMIN_PATH: "/console",
    ASSETS: {
      async fetch() {
        assetFetches += 1;
        return new Response(assetBody, {
          headers: { "Content-Type": "text/html; charset=utf-8", ETag: '"origin-v1"' },
        });
      },
    },
  };
  const initHealth = { ok: true, missing: [] };
  const render = (origin) =>
    renderAdminPage(new Request(`${origin}/console`), env, null, initHealth, {});

  const primary = await render("https://primary.test");
  const primaryHtml = await primary.text();
  const primaryEtag = primary.headers.get("ETag");
  assert.match(primaryHtml, /gen1/);

  assetBody = buildShellBody("gen2");
  const legacy = await render("https://legacy.test");
  const legacyHtml = await legacy.text();
  const legacyEtag = legacy.headers.get("ETag");
  assert.match(legacyHtml, /gen2/);
  assert.notEqual(primaryEtag, legacyEtag);

  // 交替回到两个源：各自命中缓存，正文停在首次渲染的那一份。
  // 只留一条缓存时，两个源会互相挤掉，每次都按当前 assetBody 重渲染（gen2）。
  for (const [origin, expectedHtml, expectedEtag] of [
    ["https://primary.test", primaryHtml, primaryEtag],
    ["https://legacy.test", legacyHtml, legacyEtag],
    ["https://primary.test", primaryHtml, primaryEtag],
    ["https://legacy.test", legacyHtml, legacyEtag],
  ]) {
    const response = await render(origin);
    assert.equal(response.headers.get("ETag"), expectedEtag, `${origin} 的 ETag 应保持稳定`);
    assert.equal(await response.text(), expectedHtml, `${origin} 应复用首次渲染的正文`);
  }
  assert.match(primaryHtml, /gen1/, "primary 必须仍是最初渲染的壳");
  assert.equal(assetFetches, 6);
});

test("bundled shell page does not block on the admin shell status write", async () => {
  // D1 单次写比渲染整份壳还贵。状态写必须只登记 waitUntil，
  // 否则命中页面缓存后剩下的唯一开销就是这次写，页面会被拖慢几十毫秒。
  const shellBody = adminShellDocument({
    head: `<title>Bundled UI</title>${BUNDLED_VENDOR_PINS.map((url) => `<script src="${url}"></script>`).join("")}`,
    body: '<div id="app">non blocking</div>',
  });
  const env = {
    ADMIN_PATH: "/console",
    ASSETS: {
      async fetch() {
        return new Response(shellBody, {
          headers: { "Content-Type": "text/html; charset=utf-8", ETag: '"block-v1"' },
        });
      },
    },
  };
  const initHealth = { ok: true, missing: [] };
  const originalPatchOpsStatus = kernel.patchOpsStatus;
  let releaseWrite = null;
  let writeStarted = 0;
  kernel.patchOpsStatus = async () => {
    writeStarted += 1;
    // 模拟慢 D1：页面必须在这条链完成之前就返回。给个上限，让「阻塞实现」直接失败而不是挂住。
    await Promise.race([
      new Promise((resolve) => {
        releaseWrite = resolve;
      }),
      new Promise((resolve) => setTimeout(resolve, 50)),
    ]);
    return {};
  };

  try {
    const waitUntilTasks = [];
    const ctx = {
      waitUntil: (task) => waitUntilTasks.push(task),
      passThroughOnException() {},
    };
    const response = await renderAdminPage(
      new Request("https://worker.test/console"),
      env,
      ctx,
      initHealth,
      {},
    );
    const html = await response.text();

    assert.equal(response.status, 200);
    assert.match(html, /non blocking/);
    assert.equal(waitUntilTasks.length, 1, "状态写应交给 waitUntil");
    assert.equal(writeStarted, 1, "状态写应已启动，只是没被等待");

    // 放行后台写，确认它最终会完成（waitUntil 里的 promise 不会挂住）。
    if (releaseWrite) releaseWrite();
    await Promise.allSettled(waitUntilTasks);
  } finally {
    kernel.patchOpsStatus = originalPatchOpsStatus;
  }
});

test("Tailwind compatibility prelude is targeted and idempotent", () => {
  const legacyShell =
    '<!doctype html><html><head><script src="https://cdn.tailwindcss.com"></script><script nonce="abc">tailwind.config={darkMode:\'class\'}</script></head><body><div id="app"></div></body></html>';
  const migratedShell = ensureAdminRemoteTailwindConfigGlobal(legacyShell);
  const prelude =
    '<script id="admin-tailwind-prelude">window.tailwind=window.tailwind||{};</script>';

  assert.equal(countOccurrences(migratedShell, prelude), 1);
  assert.ok(migratedShell.indexOf(prelude) < migratedShell.indexOf("tailwind.config"));

  const currentShell = `<!doctype html><html><head>${prelude}<script>tailwind.config={}</script></head><body><div id="app"></div></body></html>`;
  assert.equal(ensureAdminRemoteTailwindConfigGlobal(currentShell), currentShell);

  const shellWithoutTailwindConfig =
    '<!doctype html><html><head><script src="/app.js"></script></head><body><div id="app"></div></body></html>';
  assert.equal(
    ensureAdminRemoteTailwindConfigGlobal(shellWithoutTailwindConfig),
    shellWithoutTailwindConfig,
  );
  assert.equal(ensureAdminRemoteTailwindConfigGlobal(migratedShell), migratedShell);
});

test("Tailwind compatibility distinguishes real attributes from data attributes", () => {
  const prelude =
    '<script id="admin-tailwind-prelude">window.tailwind=window.tailwind||{};</script>';
  const dataAttributeShell =
    '<!doctype html><html><head><script data-id="admin-tailwind-prelude"></script><script data-src="legacy.js">tailwind.config={}</script></head><body><div id="app"></div></body></html>';
  const migratedShell = ensureAdminRemoteTailwindConfigGlobal(dataAttributeShell);

  assert.equal(countOccurrences(migratedShell, prelude), 1);
  assert.ok(migratedShell.indexOf(prelude) < migratedShell.indexOf("tailwind.config"));

  const existingSingleQuotedPrelude =
    "<script id = 'admin-tailwind-prelude'>window.tailwind={};</script><script>tailwind.config={}</script>";
  assert.equal(
    ensureAdminRemoteTailwindConfigGlobal(existingSingleQuotedPrelude),
    existingSingleQuotedPrelude,
  );

  const quotedAttributeShell =
    '<script title=" id=\'admin-tailwind-prelude\' "></script><script title=" src=legacy.js ">tailwind.config={}</script>';
  assert.equal(
    countOccurrences(ensureAdminRemoteTailwindConfigGlobal(quotedAttributeShell), prelude),
    1,
  );
});

test("remote shell cache identity separates legacy, transform, and full bootstrap variants", () => {
  const request = new Request("https://worker.test/admin?ignored=1");
  const sourceUrl = "https://example.test/releases/v1/index.html";
  const bootstrapA = {
    adminPath: "/admin",
    contract: { primaryViews: ["dashboard", "settings"] },
    initHealth: { ok: true, detail: { revision: "a" } },
  };
  const bootstrapB = {
    ...bootstrapA,
    initHealth: { ok: true, detail: { revision: "b" } },
  };

  const legacyUrl = new URL(buildAdminRemoteShellLegacyCacheKeyRequest(request, sourceUrl).url);
  const currentAUrl = new URL(
    buildAdminRemoteShellCacheKeyRequest(request, sourceUrl, bootstrapA).url,
  );
  const currentBUrl = new URL(
    buildAdminRemoteShellCacheKeyRequest(request, sourceUrl, bootstrapB).url,
  );

  assert.equal(legacyUrl.searchParams.has("transform"), false);
  assert.equal(legacyUrl.searchParams.has("bootstrap"), false);
  assert.ok(currentAUrl.searchParams.get("transform"));
  assert.ok(currentAUrl.searchParams.get("bootstrap"));
  assert.notEqual(currentAUrl.href, legacyUrl.href);
  assert.notEqual(currentAUrl.href, currentBUrl.href);
  assert.equal(currentAUrl.pathname, "/admin");
});

test("legacy stale cache migrates to the current key before one failing SWR task", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const legacyHtml =
    '<!doctype html><html><head><script id="admin-bootstrap" type="application/json">{"old":true}</script><script>tailwind.config={}</script></head><body><div id="app"></div></body></html>';
  const legacyResponse = buildAdminRemoteShellStoredResponse(legacyHtml, {
    variantEtag: "legacy-browser-etag",
    lastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
    originEtag: "legacy-upstream-etag",
    originLastModified: "Tue, 30 Jun 2026 12:00:00 GMT",
    sourceUrl: remoteShellIndexUrl,
    cachedAt: 1,
  });
  const events = [];
  const storedWrites = [];
  const storedResponses = new Map();
  const backgroundTasks = [];
  const reportedWarnings = [];
  const edgeCache = {
    async match(request) {
      const url = new URL(request.url);
      events.push(`match:${url.searchParams.has("transform") ? "current" : "legacy"}`);
      return url.searchParams.has("transform") ? null : legacyResponse.clone();
    },
    async put(request, response) {
      const url = new URL(request.url);
      events.push(`put:${url.searchParams.has("transform") ? "current" : "legacy"}`);
      storedResponses.set(url.href, response.clone());
      storedWrites.push({
        url,
        cachedAt: response.headers.get("X-Admin-Shell-Cached-At"),
        html: await response.clone().text(),
      });
    },
  };
  const ctx = {
    waitUntil(task) {
      backgroundTasks.push(Promise.resolve(task));
    },
  };
  const quietConsole = Object.assign(Object.create(console), {
    warn(...args) {
      reportedWarnings.push(args);
    },
  });

  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
      console: quietConsole,
      fetch: async () => {
        events.push("revalidate");
        throw new Error("revalidation unavailable");
      },
    },
    async () => {
      const response = await renderRemoteAdminPage(
        new Request("https://worker.test/admin"),
        adminEnv,
        ctx,
        { ok: true, missing: [] },
        remoteShellIndexUrl,
        { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
      );
      const html = await response.text();

      assert.equal(response.status, 200);
      assert.match(html, /id="admin-tailwind-prelude"/);
      assert.doesNotMatch(html, /\{"old":true\}/);
      assert.equal(storedWrites.length, 1);
      assert.equal(backgroundTasks.length, 1);
      await Promise.all(backgroundTasks);
    },
  );

  assert.deepEqual(events, [
    "match:current",
    "match:legacy",
    "match:current",
    "put:current",
    "revalidate",
  ]);
  assert.equal(storedWrites.length, 1);
  assert.ok(storedWrites[0].url.searchParams.get("transform"));
  assert.ok(storedWrites[0].url.searchParams.get("bootstrap"));
  assert.equal(storedWrites[0].cachedAt, "1");
  assert.match(storedWrites[0].html, /id="admin-tailwind-prelude"/);
  assert.equal(storedResponses.has(storedWrites[0].url.href), true);
  assert.equal(reportedWarnings.length, 1);
});

test("concurrent legacy migrations run independently without cross-request promise chains", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const legacyHtml = adminShellDocument({
    head: "<script>tailwind.config={}</script>",
    body: '<div id="app">legacy-marker</div>',
  });
  const legacyResponse = buildAdminRemoteShellStoredResponse(legacyHtml, {
    variantEtag: "legacy-etag",
    lastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
    originEtag: "legacy-upstream-etag",
    originLastModified: "Tue, 30 Jun 2026 12:00:00 GMT",
    sourceUrl: remoteShellIndexUrl,
    cachedAt: 1,
  });
  const backgroundTasks = [];
  let currentMatchCount = 0;
  let legacyMatchCount = 0;
  let staleWriteCount = 0;
  let freshWriteCount = 0;
  let revalidationFetchCount = 0;
  let currentStoredResponse = null;
  const edgeCache = {
    async match(request) {
      const currentKey = new URL(request.url).searchParams.has("transform");
      if (currentKey) {
        currentMatchCount += 1;
        return null;
      }
      legacyMatchCount += 1;
      return legacyResponse.clone();
    },
    async put(_request, response) {
      const html = await response.clone().text();
      if (html.includes("legacy-marker")) staleWriteCount += 1;
      else if (html.includes("fresh-marker")) freshWriteCount += 1;
      else throw new Error("unexpected remote shell cache write");
      currentStoredResponse = response.clone();
    },
  };
  const ctx = {
    waitUntil(task) {
      backgroundTasks.push(Promise.resolve(task));
    },
  };

  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
      fetch: async () => {
        revalidationFetchCount += 1;
        return new Response(adminShellDocument({ body: '<div id="app">fresh-marker</div>' }), {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            ETag: '"fresh-upstream-etag"',
            "Last-Modified": "Thu, 02 Jul 2026 12:00:00 GMT",
          },
        });
      },
    },
    async () => {
      const render = () =>
        renderRemoteAdminPage(
          new Request("https://worker.test/admin"),
          adminEnv,
          ctx,
          { ok: true, missing: [] },
          remoteShellIndexUrl,
          { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
        );
      const responses = await Promise.all([render(), render()]);
      const responseBodies = await Promise.all(responses.map((response) => response.text()));
      assert.equal(responseBodies.length, 2);
      for (const responseBody of responseBodies) assert.match(responseBody, /legacy-marker/);
      await Promise.all(backgroundTasks);
    },
  );

  assert.equal(currentMatchCount, 4);
  assert.equal(legacyMatchCount, 2);
  assert.equal(staleWriteCount, 2);
  assert.equal(freshWriteCount, 2);
  assert.equal(revalidationFetchCount, 2);
  assert.match(await currentStoredResponse.text(), /fresh-marker/);
});

test("legacy migration proceeds independently after current-cache eviction", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const staleResponse = buildAdminRemoteShellStoredResponse(
    adminShellDocument({ body: '<div id="app">stale-marker</div>' }),
    {
      variantEtag: "stale-etag",
      sourceUrl: remoteShellIndexUrl,
      cachedAt: 1,
    },
  );
  const legacyResponse = buildAdminRemoteShellStoredResponse(
    adminShellDocument({ body: '<div id="app">legacy-marker</div>' }),
    {
      variantEtag: "legacy-etag",
      sourceUrl: remoteShellIndexUrl,
      cachedAt: 1,
    },
  );
  const revalidationFetchStarted = createDeferred();
  const allowFreshFetch = createDeferred();
  const legacyMatchObserved = createDeferred();
  const backgroundTasks = [];
  let currentStoredResponse = staleResponse.clone();
  let revalidationFetchCount = 0;
  let legacyMatchCount = 0;
  let staleWriteCount = 0;
  let freshWriteCount = 0;
  const edgeCache = {
    async match(request) {
      if (new URL(request.url).searchParams.has("transform")) {
        return currentStoredResponse ? currentStoredResponse.clone() : null;
      }
      legacyMatchCount += 1;
      legacyMatchObserved.resolve();
      return legacyResponse.clone();
    },
    async put(_request, response) {
      const html = await response.clone().text();
      if (html.includes("fresh-marker")) {
        freshWriteCount += 1;
        currentStoredResponse = response.clone();
        return;
      }
      if (html.includes("legacy-marker")) {
        staleWriteCount += 1;
        currentStoredResponse = response.clone();
        return;
      }
      throw new Error("unexpected remote shell cache write");
    },
  };
  const ctx = {
    waitUntil(task) {
      backgroundTasks.push(Promise.resolve(task));
    },
  };
  const render = () =>
    renderRemoteAdminPage(
      new Request("https://worker.test/admin"),
      adminEnv,
      ctx,
      { ok: true, missing: [] },
      remoteShellIndexUrl,
      { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
    );

  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
      fetch: async () => {
        revalidationFetchCount += 1;
        revalidationFetchStarted.resolve();
        await allowFreshFetch.promise;
        return new Response(adminShellDocument({ body: '<div id="app">fresh-marker</div>' }), {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      },
    },
    async () => {
      const firstResponse = await render();
      assert.match(await firstResponse.text(), /stale-marker/);
      await revalidationFetchStarted.promise;

      currentStoredResponse = null;
      const secondResponse = await render();
      await legacyMatchObserved.promise;
      assert.match(await secondResponse.text(), /legacy-marker/);
      allowFreshFetch.resolve();
      await Promise.all(backgroundTasks);
    },
  );

  assert.equal(revalidationFetchCount, 2);
  assert.equal(legacyMatchCount, 1);
  assert.equal(staleWriteCount, 1);
  assert.equal(freshWriteCount, 2);
  assert.match(await currentStoredResponse.text(), /fresh-marker/);
});

test("304 refresh preserves representation and upstream validators", async () => {
  const previousHtml =
    '<!doctype html><html><head><script id="admin-tailwind-prelude">window.tailwind=window.tailwind||{};</script></head><body><div id="app"></div></body></html>';
  const previousResponse = buildAdminRemoteShellStoredResponse(previousHtml, {
    variantEtag: "browser-representation-v1",
    lastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
    originEtag: "upstream-v1",
    originLastModified: "Tue, 30 Jun 2026 12:00:00 GMT",
    sourceUrl: "https://example.test/index.html",
    cachedAt: 1,
  });
  const previousHeaders = new Headers(previousResponse.headers);
  let sentHeaders = null;

  await withWorkerGlobals(
    {
      fetch: async (_url, init) => {
        sentHeaders = new Headers(init?.headers);
        return new Response(null, {
          status: 304,
          headers: {
            ETag: '"different-upstream-etag"',
            "Last-Modified": "Thu, 02 Jul 2026 12:00:00 GMT",
          },
        });
      },
    },
    async () => {
      const payload = await fetchAdminRemoteShellStoredResponse(
        "https://example.test/index.html",
        { adminPath: "/admin" },
        { ok: true, missing: [] },
        previousResponse,
      );
      const refreshedResponse = payload.storedResponse;

      assert.equal(await refreshedResponse.clone().text(), previousHtml);
      assert.equal(refreshedResponse.headers.get("ETag"), previousHeaders.get("ETag"));
      assert.equal(
        refreshedResponse.headers.get("Last-Modified"),
        previousHeaders.get("Last-Modified"),
      );
      assert.equal(
        refreshedResponse.headers.get("X-Admin-Shell-Source-Etag"),
        previousHeaders.get("X-Admin-Shell-Source-Etag"),
      );
      assert.equal(
        refreshedResponse.headers.get("X-Admin-Shell-Source-Last-Modified"),
        previousHeaders.get("X-Admin-Shell-Source-Last-Modified"),
      );
      assert.notEqual(
        refreshedResponse.headers.get("X-Admin-Shell-Cached-At"),
        previousHeaders.get("X-Admin-Shell-Cached-At"),
      );
    },
  );

  assert.equal(sentHeaders.get("If-None-Match"), "upstream-v1");
  assert.equal(sentHeaders.get("If-Modified-Since"), "Tue, 30 Jun 2026 12:00:00 GMT");
});

test("cached remote shell route returns a stable conditional 304", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const cachedResponse = buildAdminRemoteShellStoredResponse(
    adminShellDocument({ body: '<div id="app">cached</div>' }),
    {
      variantEtag: "route-representation-etag",
      lastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
      originEtag: "route-upstream-etag",
      originLastModified: "Tue, 30 Jun 2026 12:00:00 GMT",
      sourceUrl: remoteShellIndexUrl,
      cachedAt: Date.now(),
    },
  );
  let cacheReadCount = 0;
  let fetchCount = 0;

  await withWorkerGlobals(
    {
      caches: {
        default: {
          async match() {
            cacheReadCount += 1;
            return cachedResponse.clone();
          },
        },
      },
      fetch: async () => {
        fetchCount += 1;
        throw new Error("fresh cache must not revalidate");
      },
    },
    async () => {
      const response = await renderRemoteAdminPage(
        new Request("https://worker.test/admin", {
          headers: { "If-None-Match": '"route-representation-etag"' },
        }),
        adminEnv,
        null,
        { ok: true, missing: [] },
        remoteShellIndexUrl,
        { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
      );

      assert.equal(response.status, 304);
      assert.equal(response.headers.get("ETag"), '"route-representation-etag"');
      assert.equal(response.headers.get("Last-Modified"), null);
      assert.equal(await response.text(), "");
    },
  );

  assert.equal(cacheReadCount, 1);
  assert.equal(fetchCount, 0);
});

test("remote shell does not reuse source Last-Modified for transformed representations", async () => {
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const cachedResponse = buildAdminRemoteShellStoredResponse(
    adminShellDocument({ body: '<div id="app">new-bootstrap</div>' }),
    {
      variantEtag: "new-representation-etag",
      lastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
      originLastModified: "Wed, 01 Jul 2026 12:00:00 GMT",
      sourceUrl: remoteShellIndexUrl,
      cachedAt: Date.now(),
    },
  );

  await withWorkerGlobals(
    {
      caches: {
        default: {
          async match() {
            return cachedResponse.clone();
          },
        },
      },
    },
    async () => {
      const response = await renderRemoteAdminPage(
        new Request("https://worker.test/admin", {
          headers: { "If-Modified-Since": "Wed, 01 Jul 2026 12:00:00 GMT" },
        }),
        { ADMIN_PATH: "/admin" },
        null,
        { ok: true, missing: [] },
        remoteShellIndexUrl,
        { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
      );

      assert.equal(response.status, 200);
      assert.equal(response.headers.get("Last-Modified"), null);
      assert.match(await response.text(), /new-bootstrap/);
    },
  );
});

test("concurrent remote shell cold loads do not share cross-request promises", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const fetchGate = createDeferred();
  let upstreamFetchCount = 0;
  let cacheWriteCount = 0;
  const originalPatchOpsStatus = kernel.patchOpsStatus;
  kernel.patchOpsStatus = async () => null;

  try {
    await withWorkerGlobals(
      {
        caches: {
          default: {
            async match() {
              return null;
            },
            async put() {
              cacheWriteCount += 1;
            },
          },
        },
        fetch: async () => {
          upstreamFetchCount += 1;
          await fetchGate.promise;
          return new Response(adminShellDocument({ body: '<div id="app"></div>' }), {
            headers: { "Content-Type": "text/html", ETag: '"v1"' },
          });
        },
      },
      async () => {
        const requests = Array.from({ length: 6 }, () =>
          renderRemoteAdminPage(
            new Request("https://worker.test/admin"),
            adminEnv,
            null,
            { ok: true, missing: [] },
            remoteShellIndexUrl,
            { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
          ),
        );
        await Promise.resolve();
        fetchGate.resolve();
        const responses = await Promise.all(requests);
        assert.deepEqual(
          responses.map((response) => response.status),
          [200, 200, 200, 200, 200, 200],
        );
      },
    );
  } finally {
    kernel.patchOpsStatus = originalPatchOpsStatus;
  }

  assert.equal(upstreamFetchCount, 6);
  assert.equal(cacheWriteCount, 6);
});

test("cached remote shell responses are materialized before leaving their loader", async () => {
  const adminEnv = { ADMIN_PATH: "/admin" };
  const remoteShellIndexUrl = "https://example.test/releases/v1/index.html";
  const matchedResponse = buildAdminRemoteShellStoredResponse(
    adminShellDocument({ body: '<div id="app">cached-shell</div>' }),
    { variantEtag: "cached-etag", sourceUrl: remoteShellIndexUrl },
  );
  // A cache-matched Response belongs to the request that matched it. Reusing it from another
  // request handler is an I/O error in the Workers runtime, so the loader must not hand it out.
  Object.defineProperty(matchedResponse, "clone", {
    value() {
      throw new Error("Cannot perform I/O on behalf of a different request");
    },
  });
  let cacheWriteCount = 0;
  const originalPatchOpsStatus = kernel.patchOpsStatus;
  kernel.patchOpsStatus = async () => null;
  try {
    await withWorkerGlobals(
      {
        caches: {
          default: {
            async match() {
              return matchedResponse;
            },
            async put() {
              cacheWriteCount += 1;
            },
          },
        },
      },
      async () => {
        const response = await renderRemoteAdminPage(
          new Request("https://worker.test/admin"),
          adminEnv,
          { waitUntil() {} },
          { ok: true, missing: [] },
          remoteShellIndexUrl,
          { indexUrl: remoteShellIndexUrl, releaseTag: "v1.0.0" },
        );
        assert.equal(response.status, 200);
        assert.match(await response.text(), /cached-shell/);
      },
    );
  } finally {
    kernel.patchOpsStatus = originalPatchOpsStatus;
  }
  assert.equal(cacheWriteCount, 0);
});

test("vendor warmup preserves order and limits concurrency", async () => {
  let activeCount = 0;
  let peakActiveCount = 0;
  const releaseNext = [];
  const entries = Array.from({ length: 8 }, (_, index) => ({ assetKey: `asset-${index}` }));
  const warmTask = warmAdminReleaseVendorEntries(entries, async (entry) => {
    activeCount += 1;
    peakActiveCount = Math.max(peakActiveCount, activeCount);
    await new Promise((resolve) => releaseNext.push(resolve));
    activeCount -= 1;
    return entry.assetKey;
  });

  await Promise.resolve();
  assert.equal(activeCount, 3);
  while (releaseNext.length > 0) {
    releaseNext.shift()();
    await Promise.resolve();
  }
  const responses = await warmTask;

  assert.equal(peakActiveCount, 3);
  assert.deepEqual(
    responses,
    entries.map((entry) => entry.assetKey),
  );
});

test("admin warm subrequests are unconditional and treat cached 304 responses as success", () => {
  const request = buildAdminWarmSubrequest(new URL("https://worker.test/admin"));
  assert.equal(request.method, "HEAD");
  assert.equal(request.cache, "no-store");
  assert.equal(request.headers.get("If-None-Match"), null);
  assert.equal(request.headers.get("If-Modified-Since"), null);
  assert.equal(request.headers.get("Range"), null);
  assert.equal(isAdminWarmResponseSuccessful(new Response(null, { status: 200 })), true);
  assert.equal(isAdminWarmResponseSuccessful(new Response(null, { status: 304 })), true);
  assert.equal(isAdminWarmResponseSuccessful(new Response(null, { status: 502 })), false);
});

test("metadata cache keys partition identities without exposing credentials", async () => {
  const anonymousRequest = new Request("https://worker.test/nodes/alpha/Images/Primary?tag=v1");
  const firstIdentityRequest = new Request(
    "https://worker.test/nodes/alpha/Images/Primary?api_key=secret-a&UserId=user-a&tag=v1",
    {
      headers: {
        "X-Emby-Token": "header-secret-a",
        Cookie: "auth_token=admin-cookie; emby_session=session-a",
      },
    },
  );
  const secondIdentityRequest = new Request(
    "https://worker.test/nodes/alpha/Images/Primary?api_key=secret-b&UserId=user-b&tag=v1",
    {
      headers: { "X-Emby-Token": "header-secret-b" },
    },
  );
  const [anonymousPartition, firstPartition, secondPartition] = await Promise.all([
    buildWorkerMetadataCacheIdentityPartition(anonymousRequest),
    buildWorkerMetadataCacheIdentityPartition(firstIdentityRequest),
    buildWorkerMetadataCacheIdentityPartition(secondIdentityRequest),
  ]);

  assert.equal(anonymousPartition, PUBLIC_METADATA_IDENTITY_PARTITION);
  assert.match(firstPartition, /^[a-f0-9]{16}$/);
  assert.match(secondPartition, /^[a-f0-9]{16}$/);
  assert.notEqual(firstPartition, secondPartition);
  assert.equal(hasWorkerMetadataPrivateIdentity(anonymousRequest), false);
  assert.equal(hasWorkerMetadataPrivateIdentity(firstIdentityRequest), true);

  const policyRevision = buildWorkerMetadataCachePolicyRevision("/Items/1/Images/Primary", {
    imageCacheMaxAge: 3600,
    prewarmCacheTtl: 120,
  });
  const firstKey = buildCanonicalWorkerMetadataCacheKey(
    new URL(firstIdentityRequest.url),
    "alpha",
    "node-key",
    "/Items/1/Images/Primary",
    {
      search: new URL(firstIdentityRequest.url).search,
      nodeCacheRevision: "node-r1",
      entryMode: "kv_route",
      identityPartition: firstPartition,
      cachePolicyRevision: policyRevision,
    },
  );
  const secondKey = buildCanonicalWorkerMetadataCacheKey(
    new URL(secondIdentityRequest.url),
    "alpha",
    "node-key",
    "/Items/1/Images/Primary",
    {
      search: new URL(secondIdentityRequest.url).search,
      nodeCacheRevision: "node-r1",
      entryMode: "kv_route",
      identityPartition: secondPartition,
      cachePolicyRevision: policyRevision,
    },
  );

  assert.ok(firstKey instanceof Request);
  assert.ok(secondKey instanceof Request);
  assert.notEqual(firstKey.url, secondKey.url);
  assert.doesNotMatch(firstKey.url, /secret-a|header-secret-a|session-a|user-a/);
  assert.equal(
    buildCanonicalWorkerMetadataCacheKey(
      firstIdentityRequest.url,
      "alpha",
      "node-key",
      "/Items/1/Images/Primary",
    ),
    null,
  );
});

test("metadata prewarm partitions each target's sensitive query", async () => {
  const sourceRequest = new Request("https://worker.test/alpha/Items", {
    headers: {
      "X-Emby-Token": "shared-header-secret",
      Cookie: "emby_session=shared-session",
    },
  });
  const [firstPartition, secondPartition] = await Promise.all([
    buildWorkerMetadataPrewarmIdentityPartition(
      sourceRequest,
      new URL("https://origin.test/Items/1/Images/Primary?api_key=target-secret-a&tag=v1"),
    ),
    buildWorkerMetadataPrewarmIdentityPartition(
      sourceRequest,
      new URL("https://origin.test/Items/1/Images/Primary?api_key=target-secret-b&tag=v1"),
    ),
  ]);

  assert.match(firstPartition, /^[a-f0-9]{16}$/);
  assert.notEqual(firstPartition, secondPartition);
  assert.doesNotMatch(firstPartition, /target-secret|shared-header-secret|shared-session/);
});

test("metadata prewarm single-flight has four slots and always releases failed entries", async () => {
  const tasks = new Map();
  const gate = createDeferred();
  let started = 0;
  const flights = Array.from({ length: 4 }, (_, index) =>
    proxyService.runMetadataPrewarmSingleFlight(
      new Request(`https://cache.test/asset-${index}`),
      async () => {
        started += 1;
        await gate.promise;
        return { cached: true, bytes: 1 };
      },
      tasks,
    ),
  );
  await Promise.resolve();
  assert.equal(started, 4);
  assert.equal(tasks.size, 4);

  const rejectedForCapacity = await proxyService.runMetadataPrewarmSingleFlight(
    new Request("https://cache.test/asset-5"),
    async () => ({ cached: true, bytes: 1 }),
    tasks,
  );
  assert.equal(rejectedForCapacity.skipped, true);
  const joined = proxyService.runMetadataPrewarmSingleFlight(
    new Request("https://cache.test/asset-0"),
    async () => assert.fail("same final cache key must join the active task"),
    tasks,
  );

  gate.resolve();
  const joinedResult = await joined;
  await Promise.all(flights);
  assert.equal(joinedResult.joined, true);
  assert.equal(tasks.size, 0);

  await assert.rejects(
    proxyService.runMetadataPrewarmSingleFlight(
      new Request("https://cache.test/failure"),
      async () => {
        throw new Error("prewarm failed");
      },
      tasks,
    ),
    /prewarm failed/,
  );
  assert.equal(tasks.size, 0);
  assert.equal("MetadataPrewarmTasks" in isolateState, false);
});

test("metadata prewarm byte guards cancel declared and streaming overages", async () => {
  let declaredCancelled = false;
  const declaredResponse = new Response(
    new ReadableStream({
      cancel() {
        declaredCancelled = true;
      },
    }),
    { headers: { "Content-Length": "9" } },
  );
  assert.equal(proxyService.buildBudgetedPrewarmResponse(declaredResponse, 8), null);
  await Promise.resolve();
  assert.equal(declaredCancelled, true);

  let streamingCancelled = false;
  const streamingResponse = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(5));
        controller.enqueue(new Uint8Array(5));
      },
      cancel() {
        streamingCancelled = true;
      },
    }),
  );
  const bounded = proxyService.buildBudgetedPrewarmResponse(streamingResponse, 8);
  await assert.rejects(bounded.response.arrayBuffer(), /metadata_prewarm_budget_exceeded/);
  assert.equal(streamingCancelled, true);
  assert.equal(bounded.getBytes(), 5);
  assert.equal(
    sanitizeRuntimeConfig({ prewarmPrefetchBytes: 64 * 1024 * 1024 }).prewarmPrefetchBytes,
    8 * 1024 * 1024,
  );
});

test("metadata cache policy revisions change with TTL and asset kind", () => {
  const imageHour = buildWorkerMetadataCachePolicyRevision("/Items/1/Images/Primary", {
    imageCacheMaxAge: 3600,
    prewarmCacheTtl: 120,
  });
  const imageDisabled = buildWorkerMetadataCachePolicyRevision("/Items/1/Images/Primary", {
    imageCacheMaxAge: 0,
    prewarmCacheTtl: 120,
  });
  const manifest = buildWorkerMetadataCachePolicyRevision("/Videos/1/main.m3u8", {
    imageCacheMaxAge: 3600,
    prewarmCacheTtl: 120,
  });

  assert.notEqual(imageHour, imageDisabled);
  assert.notEqual(imageHour, manifest);
});

test("managed response idle timeouts cover manifests and segments only", () => {
  assert.equal(proxyService.resolveResponseStreamIdleTimeoutMs({ isManifest: true }), 12_000);
  assert.equal(proxyService.resolveResponseStreamIdleTimeoutMs({ isSegment: true }), 15_000);
  assert.equal(proxyService.resolveResponseStreamIdleTimeoutMs({}), 0);
  const upstreamState = { response: new Response("body") };
  assert.equal(
    proxyService.shouldManageProxyResponseBody(
      { requestMethod: "GET", requestTraits: { isManifest: true } },
      upstreamState,
    ),
    true,
  );
  assert.equal(
    proxyService.shouldManageProxyResponseBody(
      { requestMethod: "GET", requestTraits: { isSegment: true } },
      upstreamState,
    ),
    true,
  );
  assert.equal(
    proxyService.shouldManageProxyResponseBody(
      { requestMethod: "GET", requestTraits: {} },
      upstreamState,
    ),
    false,
  );
});

test("metadata cache lookups preserve supported request conditions and bypass If-Range", () => {
  const cacheKey = new Request("https://worker-cache.test/item?identity=abc");
  const sourceRequest = new Request("https://worker.test/item", {
    headers: {
      Range: "bytes=10-19",
      "If-None-Match": '"etag-v1"',
      "If-Modified-Since": "Sun, 12 Jul 2026 00:00:00 GMT",
    },
  });
  const lookupRequest = buildWorkerMetadataCacheLookupRequest(cacheKey, sourceRequest);

  assert.ok(lookupRequest instanceof Request);
  assert.equal(lookupRequest.url, cacheKey.url);
  assert.equal(lookupRequest.headers.get("Range"), "bytes=10-19");
  assert.equal(lookupRequest.headers.get("If-None-Match"), '"etag-v1"');
  assert.equal(lookupRequest.headers.get("If-Modified-Since"), "Sun, 12 Jul 2026 00:00:00 GMT");
  assert.equal(
    buildWorkerMetadataCacheLookupRequest(
      cacheKey,
      new Request("https://worker.test/item", {
        headers: { "If-Range": '"etag-v1"', Range: "bytes=10-19" },
      }),
    ),
    null,
  );
});

test("private metadata responses stay browser-private and upstream fetch bypasses shared cache", async () => {
  const privateRequest = new Request("https://worker.test/Items/1/Images/Primary", {
    headers: { "X-Emby-Token": "secret-token" },
  });
  const publicRequest = new Request("https://worker.test/Items/1/Images/Primary");
  const requestTraits = {
    isImage: true,
    isStaticFile: false,
    isSubtitle: false,
    isManifest: false,
    isMetadataCacheable: true,
    isBigStream: false,
    isSmartStrmMedia: false,
    isSegment: false,
  };
  const privateHeaders = proxyService.buildProxyResponseHeaders(
    new Response("image"),
    privateRequest,
    {},
    "*",
    requestTraits,
    { imageCacheMaxAge: 3600 },
  );
  const publicHeaders = proxyService.buildProxyResponseHeaders(
    new Response("image"),
    publicRequest,
    {},
    "*",
    requestTraits,
    { imageCacheMaxAge: 3600 },
  );
  assert.equal(privateHeaders.get("Cache-Control"), "private, max-age=3600");
  assert.equal(publicHeaders.get("Cache-Control"), "public, max-age=3600");

  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      request: privateRequest,
      requestMethod: "GET",
      requestTraits,
      protocolFallback: true,
    },
    {
      newHeaders: new Headers(privateRequest.headers),
      adminCustomHeaders: new Set(),
      preparedBody: null,
      preparedBodyMode: "none",
    },
  );
  const fetchOptions = await buildFetchOptions(
    new URL("https://origin.test/Items/1/Images/Primary"),
  );
  assert.equal(fetchOptions.headers.get("Accept-Encoding"), "identity");
  assert.equal(fetchOptions.cache, "no-store");
  assert.equal(Object.hasOwn(fetchOptions, "cf"), false);
});

test("only image 404/410 responses receive a short client cache lifetime", () => {
  const imageTraits = { isImage: true };
  const otherTraits = { isImage: false };
  const headersFor = (
    status,
    requestTraits = imageTraits,
    requestUrl = "https://worker.test/image",
  ) =>
    proxyService
      .buildProxyResponseHeaders(
        new Response("error", { status }),
        new Request(requestUrl),
        {},
        "*",
        requestTraits,
        { imageCacheMaxAge: 3600 },
      )
      .get("Cache-Control");

  assert.equal(headersFor(404), `public, max-age=${IMAGE_MISS_CACHE_TTL_SEC}`);
  assert.equal(headersFor(410), `public, max-age=${IMAGE_MISS_CACHE_TTL_SEC}`);
  assert.equal(headersFor(403), "no-store");
  assert.equal(headersFor(500), "no-store");
  assert.equal(headersFor(404, otherTraits), "no-store");
  assert.equal(
    headersFor(404, imageTraits, "https://worker.test/image?api_key=secret"),
    `private, max-age=${IMAGE_MISS_CACHE_TTL_SEC}`,
  );
});

test("single-flight deduplicates equal keys only within a caller-supplied request map", async () => {
  const tasks = new Map();
  const sharedGate = createDeferred();
  let sharedLoadCount = 0;
  const first = runSingleFlight(
    "test:shared",
    async () => {
      sharedLoadCount += 1;
      return sharedGate.promise;
    },
    tasks,
  );
  const second = runSingleFlight(
    "test:shared",
    async () => {
      sharedLoadCount += 1;
      return "unexpected";
    },
    tasks,
  );
  await Promise.resolve();
  assert.equal(sharedLoadCount, 1);
  sharedGate.resolve("shared-result");
  assert.deepEqual(await Promise.all([first, second]), ["shared-result", "shared-result"]);

  let unscopedCount = 0;
  const unscopedGate = createDeferred();
  const unscopedFirst = runSingleFlight("test:unscoped", async () => {
    unscopedCount += 1;
    return unscopedGate.promise;
  });
  const unscopedSecond = runSingleFlight("test:unscoped", async () => {
    unscopedCount += 1;
    return "independent";
  });
  await Promise.resolve();
  assert.equal(unscopedCount, 2);
  unscopedGate.resolve("first");
  assert.deepEqual(await Promise.all([unscopedFirst, unscopedSecond]), ["first", "independent"]);
  assert.equal("SingleFlightTasks" in isolateState, false);

  const runningKeys = [];
  const [left, right] = await Promise.all([
    runSingleFlight(
      "test:left",
      async () => {
        runningKeys.push("left");
        await Promise.resolve();
        return "left";
      },
      tasks,
    ),
    runSingleFlight(
      "test:right",
      async () => {
        runningKeys.push("right");
        await Promise.resolve();
        return "right";
      },
      tasks,
    ),
  ]);
  assert.deepEqual(new Set(runningKeys), new Set(["left", "right"]));
  assert.deepEqual([left, right], ["left", "right"]);
});

test("single-flight rejection clears the key for a later retry", async () => {
  const tasks = new Map();
  let loadCount = 0;
  await assert.rejects(
    runSingleFlight(
      "test:retry",
      async () => {
        loadCount += 1;
        throw new Error("first attempt failed");
      },
      tasks,
    ),
    /first attempt failed/,
  );
  assert.equal(tasks.has("test:retry"), false);

  const retriedValue = await runSingleFlight(
    "test:retry",
    async () => {
      loadCount += 1;
      return "recovered";
    },
    tasks,
  );
  assert.equal(retriedValue, "recovered");
  assert.equal(loadCount, 2);
  assert.equal(tasks.has("test:retry"), false);
});

test("media auth normalization targets the documented Emby and Jellyfin schemes", () => {
  const jellyfinTokenOnly = proxyService.normalizeMediaAuthHeaders(
    new Headers({ "X-Emby-Token": "token-jellyfin", "X-Emby-Device-Id": "device-1" }),
    "jellyfin",
  );
  assert.equal(jellyfinTokenOnly.get("Authorization"), 'MediaBrowser Token="token-jellyfin"');
  assert.equal(jellyfinTokenOnly.has("X-Emby-Authorization"), false);
  assert.equal(jellyfinTokenOnly.has("X-MediaBrowser-Authorization"), false);
  assert.equal(jellyfinTokenOnly.get("X-Emby-Token"), "token-jellyfin");

  const jellyfinRewrite = proxyService.normalizeMediaAuthHeaders(
    new Headers({
      Authorization: 'Emby Client="c", Device="d", DeviceId="i", Version="1", Token="t"',
      "X-Emby-Authorization": 'Emby Client="c", Device="d", DeviceId="i", Version="1", Token="t"',
    }),
    "jellyfin",
  );
  assert.equal(
    jellyfinRewrite.get("Authorization"),
    'MediaBrowser Client="c", Device="d", DeviceId="i", Version="1", Token="t"',
  );
  assert.equal(jellyfinRewrite.has("X-Emby-Authorization"), false);
  assert.equal(jellyfinRewrite.has("X-MediaBrowser-Authorization"), false);

  const embyTokenOnly = proxyService.normalizeMediaAuthHeaders(
    new Headers({ "X-Emby-Token": "token-emby" }),
    "emby",
  );
  assert.equal(embyTokenOnly.get("Authorization"), 'Emby Token="token-emby"');
  assert.equal(embyTokenOnly.get("X-Emby-Authorization"), 'Emby Token="token-emby"');

  const jellyfinBearer = proxyService.normalizeMediaAuthHeaders(
    new Headers({ Authorization: "Bearer bearer-token" }),
    "jellyfin",
  );
  assert.equal(jellyfinBearer.get("Authorization"), 'MediaBrowser Token="bearer-token"');

  const autoTokenOnly = new Headers({ "X-Emby-Token": "token-auto" });
  proxyService.normalizeMediaAuthHeaders(autoTokenOnly, "auto");
  assert.equal(autoTokenOnly.get("Authorization"), 'MediaBrowser Token="token-auto"');
  assert.equal(autoTokenOnly.get("X-Emby-Token"), "token-auto");

  const passthrough = new Headers({ "X-Emby-Token": "token-passthrough" });
  proxyService.normalizeMediaAuthHeaders(passthrough, "passthrough");
  assert.equal(passthrough.has("Authorization"), false);
  assert.equal(passthrough.get("X-Emby-Token"), "token-passthrough");
});

test("media auth normalization synthesizes authorization from a query token", () => {
  const autoQuery = new Headers();
  proxyService.normalizeMediaAuthHeaders(autoQuery, "auto", "query-token");
  assert.equal(autoQuery.get("Authorization"), 'MediaBrowser Token="query-token"');

  const embyQuery = new Headers();
  proxyService.normalizeMediaAuthHeaders(embyQuery, "emby", "query-token");
  assert.equal(embyQuery.get("Authorization"), 'Emby Token="query-token"');

  const passthroughQuery = new Headers();
  proxyService.normalizeMediaAuthHeaders(passthroughQuery, "passthrough", "query-token");
  assert.equal(passthroughQuery.has("Authorization"), false);

  const headerWins = new Headers({ "X-Emby-Token": "header-token" });
  proxyService.normalizeMediaAuthHeaders(headerWins, "auto", "query-token");
  assert.equal(headerWins.get("Authorization"), 'MediaBrowser Token="header-token"');
});

test("media auth normalization merges a separate token into a device-only authorization header", () => {
  const merged = new Headers({
    "X-Emby-Authorization": 'MediaBrowser Client="c", Device="d", DeviceId="i", Version="1"',
    "X-Emby-Token": "merged-token",
  });
  proxyService.normalizeMediaAuthHeaders(merged, "auto");
  assert.equal(
    merged.get("Authorization"),
    'MediaBrowser Client="c", Device="d", DeviceId="i", Version="1", Token="merged-token"',
  );
  assert.equal(
    merged.get("X-Emby-Authorization"),
    'MediaBrowser Client="c", Device="d", DeviceId="i", Version="1", Token="merged-token"',
  );

  // Authorization 已带 Token 时不被覆盖。
  const kept = new Headers({
    Authorization: 'MediaBrowser Token="header-token", Client="c"',
    "X-Emby-Token": "other-token",
  });
  proxyService.normalizeMediaAuthHeaders(kept, "auto");
  assert.equal(kept.get("Authorization"), 'MediaBrowser Token="header-token", Client="c"');

  // 查询参数里的 token 同样会被合并。
  const queryMerged = new Headers({ Authorization: 'MediaBrowser Client="c"' });
  proxyService.normalizeMediaAuthHeaders(queryMerged, "auto", "query-token");
  assert.equal(queryMerged.get("Authorization"), 'MediaBrowser Client="c", Token="query-token"');
});

test("direct media redirects append the Jellyfin ApiKey query name only for Jellyfin nodes", () => {
  const policy = { auth: { token: "redirect-token", deviceId: "redirect-device" } };
  const jellyfinUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream"),
    policy,
    "jellyfin",
  );
  assert.equal(jellyfinUrl.searchParams.get("ApiKey"), "redirect-token");
  assert.equal(jellyfinUrl.searchParams.get("api_key"), null);
  assert.equal(jellyfinUrl.searchParams.get("DeviceId"), "redirect-device");

  const embyUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream"),
    policy,
    "emby",
  );
  assert.equal(embyUrl.searchParams.get("api_key"), "redirect-token");
  assert.equal(embyUrl.searchParams.get("ApiKey"), null);

  const preAuthedUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream?api_key=preset"),
    policy,
    "jellyfin",
  );
  assert.equal(preAuthedUrl.searchParams.get("api_key"), "preset");
  assert.equal(preAuthedUrl.searchParams.get("ApiKey"), "redirect-token");

  const embyPreAuthedUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream?ApiKey=preset"),
    policy,
    "emby",
  );
  assert.equal(embyPreAuthedUrl.searchParams.get("ApiKey"), "preset");
  assert.equal(embyPreAuthedUrl.searchParams.get("api_key"), "redirect-token");
});

test("proxy request state synthesizes Jellyfin authorization from token headers", async () => {
  const request = new Request("https://worker.test/Videos/1/stream", {
    headers: { "X-Emby-Token": "transport-token", "X-Emby-Device-Id": "transport-device" },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "jellyfin" },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(transport.newHeaders.get("Authorization"), 'MediaBrowser Token="transport-token"');
  assert.equal(transport.newHeaders.has("X-Emby-Authorization"), false);
  assert.equal(transport.newHeaders.has("X-MediaBrowser-Authorization"), false);
  assert.equal(transport.newHeaders.get("X-Emby-Token"), "transport-token");
});

test("proxy request state synthesizes authorization from a query token", async () => {
  const request = new Request("https://worker.test/Videos/1/stream?api_key=query-secret");
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto" },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(transport.newHeaders.get("Authorization"), 'MediaBrowser Token="query-secret"');
  assert.equal(
    transport.newHeaders.get("X-Emby-Authorization"),
    'MediaBrowser Token="query-secret"',
  );
});

test("proxy request state ignores query tokens that are unsafe for request headers", async () => {
  const request = new Request("https://worker.test/Videos/1/stream?api_key=a%0D%0Ab");
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto" },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  // CR/LF 的查询值不是合法 token：既不合成 Authorization，也不应抛异常。
  assert.equal(transport.newHeaders.has("Authorization"), false);
});

test("proxy request state rejects undocumented media auth aliases and query header names", async () => {
  const queryHeaderNameRequest = new Request(
    "https://worker.test/Videos/1/stream?X-Emby-Token=q1&X-MediaBrowser-Token=q2",
  );
  const queryHeaderTransport = await proxyService.buildProxyRequestState(
    queryHeaderNameRequest,
    { mediaAuthMode: "auto" },
    "/Videos/1/stream",
    new URL(queryHeaderNameRequest.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(queryHeaderTransport.newHeaders.has("Authorization"), false);

  const undocumentedHeaderRequest = new Request("https://worker.test/Videos/1/stream", {
    headers: {
      "X-Emby-Auth-Token": "legacy-1",
      "X-MediaBrowser-Auth-Token": "legacy-2",
    },
  });
  const undocumentedTransport = await proxyService.buildProxyRequestState(
    undocumentedHeaderRequest,
    { mediaAuthMode: "auto" },
    "/Videos/1/stream",
    new URL(undocumentedHeaderRequest.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(undocumentedTransport.newHeaders.has("Authorization"), false);
  assert.equal(undocumentedTransport.clientRedirectAuthPolicy.canDirect, false);

  const mbAuthPassthroughRequest = new Request("https://worker.test/Videos/1/stream", {
    headers: { "X-MediaBrowser-Authorization": 'MediaBrowser Client="c"' },
  });
  const mbAuthTransport = await proxyService.buildProxyRequestState(
    mbAuthPassthroughRequest,
    { mediaAuthMode: "passthrough" },
    "/Videos/1/stream",
    new URL(mbAuthPassthroughRequest.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(mbAuthTransport.clientRedirectAuthPolicy.canDirect, false);

  const mbAuthWithTokenRequest = new Request("https://worker.test/Videos/1/stream", {
    headers: {
      "X-MediaBrowser-Authorization": 'MediaBrowser Token="mb-tok"',
      "X-MediaBrowser-Device-Id": "mb-dev",
    },
  });
  const mbAuthWithTokenTransport = await proxyService.buildProxyRequestState(
    mbAuthWithTokenRequest,
    { mediaAuthMode: "passthrough" },
    "/Videos/1/stream",
    new URL(mbAuthWithTokenRequest.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(mbAuthWithTokenTransport.clientRedirectAuthPolicy.canDirect, true);
  assert.equal(mbAuthWithTokenTransport.clientRedirectAuthPolicy.auth.token, "mb-tok");
  assert.equal(mbAuthWithTokenTransport.clientRedirectAuthPolicy.auth.deviceId, "mb-dev");

  const passthroughQueryRequest = new Request(
    "https://worker.test/Videos/1/stream?api_key=query-only&DeviceId=q-dev",
  );
  const passthroughQueryTransport = await proxyService.buildProxyRequestState(
    passthroughQueryRequest,
    { mediaAuthMode: "passthrough" },
    "/Videos/1/stream",
    new URL(passthroughQueryRequest.url),
    "203.0.113.1",
    {},
    false,
    [],
    {},
  );
  assert.equal(passthroughQueryTransport.clientRedirectAuthPolicy.canDirect, true);
  assert.equal(passthroughQueryTransport.clientRedirectAuthPolicy.auth.token, "query-only");
  assert.equal(passthroughQueryTransport.clientRedirectAuthPolicy.auth.deviceId, "q-dev");
});

test("TMDB provider id search converts to a title and year request", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        fetched.push({ url: String(url), headers: new Headers(init.headers) });
        return new Response(JSON.stringify({ title: "Blade Runner", release_date: "1982-06-25" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/node/secret/Items?AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie&Recursive=true",
      );
      const converted = await convertTmdbRequestFromUrl(source, {
        TMDB_API_READ_TOKEN: "read-token",
      });
      assert.ok(converted instanceof URL, "expected a converted URL");
      assert.equal(converted.searchParams.has("AnyProviderIdEquals"), false);
      assert.equal(converted.searchParams.get("SearchTerm"), "Blade Runner");
      assert.equal(converted.searchParams.get("Years"), "1982");
      assert.equal(converted.searchParams.get("IncludeItemTypes"), "Movie");
      assert.equal(fetched.length, 1);
      assert.equal(fetched[0].url, "https://api.themoviedb.org/3/movie/78?language=zh-CN");
      assert.equal(fetched[0].headers.get("Authorization"), "Bearer read-token");
    },
  );
});

test("TMDB provider id search uses the api key and only converts provider URLs", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        fetched.push(String(url));
        return new Response(JSON.stringify({ name: "Some Show", first_air_date: "2008-01-20" }), {
          status: 200,
        });
      },
    },
    async () => {
      const seriesUrl = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.1396&IncludeItemTypes=Series",
      );
      const converted = await convertTmdbRequestFromUrl(seriesUrl, { TMDB_API_KEY: "env-api-key" });
      assert.equal(converted.searchParams.get("SearchTerm"), "Some Show");
      assert.equal(converted.searchParams.get("Years"), "2008");
      assert.equal(
        fetched[0],
        "https://api.themoviedb.org/3/tv/1396?language=zh-CN&api_key=env-api-key",
      );

      const plainUrl = new URL("https://worker.test/Items?IncludeItemTypes=Movie");
      assert.equal(
        await convertTmdbRequestFromUrl(plainUrl, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
    },
  );
  assert.equal(fetched.length, 1);
});

test("TMDB provider id search keeps the original URL when the lookup is rejected", async () => {
  isolateState.TmdbLookupCache.clear();
  await withWorkerGlobals(
    {
      fetch: async () => new Response("blocked", { status: 429 }),
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie",
      );
      assert.equal(
        await convertTmdbRequestFromUrl(source, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
    },
  );
});

test("TMDB provider id search does not guess the media type when it is ambiguous", async () => {
  isolateState.TmdbLookupCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ title: "Wrong Title", release_date: "1999-01-01" }), {
          status: 200,
        });
      },
    },
    async () => {
      // movie id 与 tv id 是两套命名空间：混合类型时猜错会返回另一部作品。
      const mixed = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie,Series",
      );
      assert.equal(
        await convertTmdbRequestFromUrl(mixed, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
      const untyped = new URL("https://worker.test/Items?AnyProviderIdEquals=tmdb.78");
      assert.equal(
        await convertTmdbRequestFromUrl(untyped, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
    },
  );
  assert.equal(fetchCount, 0);
});

test("TMDB conversions show up in the access log detail", () => {
  const detail = proxyService.buildStructuredLogDetail(
    {
      requestTraits: {},
      requestUrl: new URL("https://worker.test/alpha/Items"),
      tmdbConversion: { mediaType: "tv", cache: "hit", fallbackUsed: true },
    },
    { statusCode: 200 },
    {},
  );
  assert.deepEqual(detail.tmdbConversion, {
    mediaType: "tv",
    cache: "hit",
    fallback: "original_title",
  });
  const empty = proxyService.buildStructuredLogDetail(
    { requestTraits: {}, requestUrl: new URL("https://worker.test/alpha/Items") },
    { statusCode: 200 },
    {},
  );
  assert.equal(empty.tmdbConversion, null);
});

test("node TMDB aggregation rewrites proxied requests only when the node switch is on", async () => {
  isolateState.TmdbLookupCache.clear();
  const requested = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requested.push(String(url));
        return new Response(
          JSON.stringify({
            title: "Blade Runner",
            release_date: "1982-06-25",
            original_title: "Blade Runner",
          }),
          { status: 200 },
        );
      },
    },
    async () => {
      const runtimeConfig = { pingCacheMinutes: 0, tmdbApiReadToken: "config-token" };
      const env = {};
      const build = (query, method = "GET") =>
        new Request(`https://worker.test/alpha/Items?${query}`, { method });

      const onExecution = await proxyService.prepareExecutionContext(
        build("AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie&Recursive=true"),
        { target: "https://origin.test", tmdbAggregationEnabled: true },
        "/Items",
        "alpha",
        "",
        env,
        { waitUntil() {} },
        { runtimeConfig },
      );
      assert.equal(onExecution.requestUrl.searchParams.get("SearchTerm"), "Blade Runner");
      assert.equal(onExecution.requestUrl.searchParams.has("AnyProviderIdEquals"), false);
      assert.deepEqual(onExecution.tmdbConversion, {
        mediaType: "movie",
        cache: "miss",
        fallbackTitle: "",
      });

      const offExecution = await proxyService.prepareExecutionContext(
        build("AnyProviderIdEquals=tmdb.79&IncludeItemTypes=Movie"),
        { target: "https://origin.test" },
        "/Items",
        "alpha",
        "",
        env,
        { waitUntil() {} },
        { runtimeConfig },
      );
      assert.equal(offExecution.requestUrl.searchParams.get("AnyProviderIdEquals"), "tmdb.79");
      assert.equal(offExecution.tmdbConversion, null);

      const postExecution = await proxyService.prepareExecutionContext(
        build("AnyProviderIdEquals=tmdb.80&IncludeItemTypes=Movie", "POST"),
        { target: "https://origin.test", tmdbAggregationEnabled: true },
        "/Items",
        "alpha",
        "",
        env,
        { waitUntil() {} },
        { runtimeConfig },
      );
      assert.equal(postExecution.tmdbConversion, null);
    },
  );
  assert.equal(requested.length, 1, "只有开启开关的 GET 请求会查 TMDB");
});

test("TMDB lookup honours its own timeout instead of stalling the request", async () => {
  const tmdbEnv = { TMDB_API_READ_TOKEN: "read-token" };
  const tmdbEnvState = getExecutionBindingCacheState(tmdbEnv);
  tmdbEnvState.TmdbLookupCache.clear();
  const timers = [];
  await withWorkerGlobals(
    {
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => reject(init.signal.reason));
        }),
      setTimeout: (handler) => {
        timers.push(handler);
        return timers.length;
      },
      clearTimeout: () => {},
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.321&IncludeItemTypes=Movie",
      );
      const pending = convertTmdbRequestFromUrl(source, tmdbEnv);
      for (let i = 0; i < 20 && timers.length === 0; i += 1) await Promise.resolve();
      assert.equal(timers.length, 1, "查询必须在自己的定时器里超时");
      timers[0]();
      assert.equal(await pending, null);
    },
  );
  const failedEntry = [...tmdbEnvState.TmdbLookupCache.values()][0];
  assert.equal(failedEntry?.failed, true, "超时也要写短期负缓存");
});

test("TMDB failures are short-cached and retried after the negative TTL", async () => {
  isolateState.TmdbLookupCache.clear();
  let now = 1_700_000_000_000;
  let fetchCount = 0;
  class FakeDate extends Date {
    static now() {
      return now;
    }
  }
  await withWorkerGlobals(
    {
      Date: FakeDate,
      fetch: async () => {
        fetchCount += 1;
        return new Response("blocked", { status: 429 });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.404&IncludeItemTypes=Movie",
      );
      const credentials = { TMDB_API_READ_TOKEN: "read-token" };
      assert.equal(await convertTmdbRequestFromUrl(source, credentials), null);
      assert.equal(await convertTmdbRequestFromUrl(source, credentials), null);
      assert.equal(fetchCount, 1, "负缓存期内不再打 TMDB");
      now += 61_000;
      assert.equal(await convertTmdbRequestFromUrl(source, credentials), null);
      assert.equal(fetchCount, 2, "负缓存过期后应重试");
    },
  );
});

test("TMDB lookup cache stays bounded", async () => {
  const tmdbEnv = { TMDB_API_READ_TOKEN: "read-token" };
  const tmdbEnvState = getExecutionBindingCacheState(tmdbEnv);
  tmdbEnvState.TmdbLookupCache.clear();
  const expiresAt = Date.now() + 60_000;
  for (let index = 0; index < 4100; index += 1) {
    tmdbEnvState.TmdbLookupCache.set(`seed:${index}`, { title: "seed", year: "", expiresAt });
  }
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(JSON.stringify({ title: "Blade Runner", release_date: "1982-06-25" }), {
          status: 200,
        }),
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.55&IncludeItemTypes=Movie",
      );
      assert.ok(await convertTmdbRequestFromUrl(source, tmdbEnv));
    },
  );
  assert.equal(tmdbEnvState.TmdbLookupCache.size, 4096);
  assert.equal(tmdbEnvState.TmdbLookupCache.has("seed:0"), false);
});

test("TMDB empty search results retry with the original title", async () => {
  const calls = [];
  const retryBodies = [
    { TotalRecordCount: 1, Items: [{ Name: "Hit" }] },
    { TotalRecordCount: 0, Items: [] },
  ];
  await withWorkerGlobals(
    {
      fetch: async (url, init) => {
        calls.push({ url: String(url), method: init?.method });
        const body = retryBodies.shift() || { TotalRecordCount: 0, Items: [] };
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const buildState = () => ({
        response: new Response(JSON.stringify({ TotalRecordCount: 0, Items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
        finalUrl: new URL(
          "https://origin.test/emby/Items?SearchTerm=%E9%93%B6%E7%BF%BC%E6%9D%80%E6%89%8B&Years=1982&IncludeItemTypes=Movie",
        ),
      });
      const buildFetchOptions = async () => ({ method: "GET" });
      const execution = {
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 0,
      };
      const state = buildState();
      const next = await proxyService.applyTmdbEmptyResultFallback(
        execution,
        state,
        buildFetchOptions,
      );
      assert.equal(execution.tmdbConversion.fallbackUsed, true);
      assert.notEqual(next.response, state.response);
      assert.equal(next.finalUrl.searchParams.get("SearchTerm"), "Blade Runner");
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, next.finalUrl.toString());

      // 兜底也空：保留第一次的响应，不把空结果再换一遍。
      const retryEmptyExecution = {
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 0,
      };
      const emptyState = buildState();
      const emptyNext = await proxyService.applyTmdbEmptyResultFallback(
        retryEmptyExecution,
        emptyState,
        buildFetchOptions,
      );
      assert.equal(emptyNext, emptyState);
      assert.equal(retryEmptyExecution.tmdbConversion.fallbackUsed, void 0);
    },
  );
});

test("TMDB empty-result fallback never buffers a body over the size cap", async () => {
  const calls = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init) => {
        calls.push({ url: String(url), method: init?.method });
        return new Response(JSON.stringify({ TotalRecordCount: 1, Items: [{ Name: "Hit" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const buildExecution = () => ({
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 0,
      });
      const finalUrl = new URL(
        "https://origin.test/emby/Items?SearchTerm=%E9%93%B6%E7%BF%BC%E6%9D%80%E6%89%8B&IncludeItemTypes=Movie",
      );
      const buildFetchOptions = async () => ({ method: "GET" });
      const empty = { TotalRecordCount: 0, Items: [] };

      // 1) 声明长度就超上限：连流都不读。
      const declaredExecution = buildExecution();
      const declaredState = {
        response: new Response(JSON.stringify(empty), {
          status: 200,
          headers: { "Content-Type": "application/json", "Content-Length": "999999" },
        }),
        finalUrl,
      };
      assert.equal(
        await proxyService.applyTmdbEmptyResultFallback(
          declaredExecution,
          declaredState,
          buildFetchOptions,
        ),
        declaredState,
      );
      assert.equal(declaredExecution.tmdbConversion.fallbackUsed, void 0);
      assert.equal(calls.length, 0, "超上限时不应发起兜底查询");

      // 2) 没有 content-length，但流超过上限：读到上限就放弃，不把整份缓冲下来。
      const streamedExecution = buildExecution();
      const streamedState = {
        response: new Response(
          new ReadableStream({
            start(controller) {
              for (let index = 0; index < 8; index += 1) {
                controller.enqueue(new Uint8Array(64 * 1024).fill(0x20));
              }
              controller.close();
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
        finalUrl,
      };
      assert.equal(
        await proxyService.applyTmdbEmptyResultFallback(
          streamedExecution,
          streamedState,
          buildFetchOptions,
        ),
        streamedState,
      );
      assert.equal(streamedExecution.tmdbConversion.fallbackUsed, void 0);
      assert.equal(calls.length, 0, "超上限时不应发起兜底查询");
    },
  );
});

test("TMDB fallback retry follows client cancellation", async () => {
  const warnings = [];
  const client = new AbortController();
  const calls = [];
  await withWorkerGlobals(
    {
      console: { ...console, warn: (...args) => warnings.push(args) },
      fetch: async (url, init = {}) => {
        calls.push({ url: String(url), aborted: init.signal?.aborted === true });
        client.abort();
        await new Promise((resolve) => setTimeout(resolve, 5));
        if (init.signal?.aborted)
          throw Object.assign(new Error("The operation was aborted"), { name: "AbortError" });
        return new Response(JSON.stringify({ TotalRecordCount: 1, Items: [{ Name: "Hit" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const state = {
        response: new Response(JSON.stringify({ TotalRecordCount: 0, Items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
        finalUrl: new URL("https://origin.test/emby/Items?SearchTerm=x&IncludeItemTypes=Movie"),
      };
      const execution = {
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 8000,
        request: { signal: client.signal },
      };
      const next = await proxyService.applyTmdbEmptyResultFallback(execution, state, async () => ({
        method: "GET",
      }));
      assert.equal(calls.length, 1);
      assert.equal(calls[0].aborted, false);
      // 客户端断开后这次兜底查询随之中止，回落到第一次的响应，而不是把迟到的结果交给客户端。
      assert.equal(next, state);
      assert.equal(execution.tmdbConversion.fallbackUsed, void 0);
    },
  );
});

test("TMDB fallback retry releases the upstream body it refuses", async () => {
  let retryBodyCancelled = false;
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(
          new ReadableStream({
            cancel() {
              retryBodyCancelled = true;
            },
          }),
          { status: 500, headers: { "Content-Type": "application/json" } },
        ),
    },
    async () => {
      const state = {
        response: new Response(JSON.stringify({ TotalRecordCount: 0, Items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
        finalUrl: new URL("https://origin.test/emby/Items?SearchTerm=x&IncludeItemTypes=Movie"),
      };
      const execution = {
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 8000,
      };
      const next = await proxyService.applyTmdbEmptyResultFallback(execution, state, async () => ({
        method: "GET",
      }));
      assert.equal(next, state);
      assert.equal(
        retryBodyCancelled,
        true,
        "a rejected fallback response must not keep its upstream body open",
      );
    },
  );
});

test("TMDB fallback retry replaces releaseFetchController and stays bound to execution lifecycle", async () => {
  const client = new AbortController();
  const lifecycle = createProxyRequestLifecycle(client.signal);
  let retrySignal = null;
  let originalReleased = 0;
  let originalBodyCancelled = 0;
  await withWorkerGlobals(
    {
      fetch: async (_url, init = {}) => {
        retrySignal = init.signal || null;
        return new Response(JSON.stringify({ TotalRecordCount: 1, Items: [{ Name: "Hit" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const response = new Response(JSON.stringify({ TotalRecordCount: 0, Items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
      const originalClone = response.clone.bind(response);
      response.clone = () => {
        const cloned = originalClone();
        const postCloneBody = response.body;
        const originalCancel = postCloneBody.cancel.bind(postCloneBody);
        postCloneBody.cancel = (...args) => {
          originalBodyCancelled += 1;
          return originalCancel(...args);
        };
        return cloned;
      };
      const state = {
        response,
        finalUrl: new URL("https://origin.test/emby/Items?SearchTerm=x&IncludeItemTypes=Movie"),
        releaseFetchController() {
          originalReleased += 1;
        },
      };
      const execution = {
        tmdbConversion: { fallbackTitle: "Blade Runner" },
        requestMethod: "GET",
        upstreamTimeoutMs: 8000,
        request: { signal: client.signal },
        requestLifecycle: lifecycle,
      };
      const next = await proxyService.applyTmdbEmptyResultFallback(execution, state, async () => ({
        method: "GET",
      }));
      assert.equal(originalBodyCancelled, 1);
      assert.equal(originalReleased, 1);
      assert.notEqual(next.releaseFetchController, state.releaseFetchController);
      assert.ok(retrySignal, "retry fetch must carry an abort signal");
      assert.equal(retrySignal.aborted, false);
      client.abort();
      assert.equal(
        retrySignal.aborted,
        true,
        "client abort after fallback selection must abort the retry fetch",
      );
      next.releaseFetchController();
      lifecycle.dispose();
    },
  );
});

test("concurrent TMDB lookups for one id share a single request", async () => {
  isolateState.TmdbLookupCache.clear();
  let fetchCount = 0;
  let release = () => {};
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        await gate;
        return new Response(JSON.stringify({ title: "Blade Runner", release_date: "1982-06-25" }), {
          status: 200,
        });
      },
    },
    async () => {
      const buildUrl = () =>
        new URL("https://worker.test/Items?AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie");
      const credentials = { TMDB_API_READ_TOKEN: "read-token" };
      // 冷缓存下同一 id 的一批请求同时到达：缓存写入在 await 之后，没有单飞就会各打一次。
      const pending = [
        convertTmdbRequestFromUrl(buildUrl(), credentials),
        convertTmdbRequestFromUrl(buildUrl(), credentials),
        convertTmdbRequestFromUrl(buildUrl(), credentials),
      ];
      for (let index = 0; index < 20; index += 1) await Promise.resolve();
      release();
      const converted = await Promise.all(pending);
      assert.equal(fetchCount, 3, "冷并发不跨请求共享 Promise，避免前请求结束导致 1101");
      await convertTmdbRequestFromUrl(buildUrl(), credentials);
      assert.equal(fetchCount, 3, "结果写入纯数据缓存后后续请求直接命中");
      for (const url of converted) {
        assert.equal(url.searchParams.get("SearchTerm"), "Blade Runner");
        assert.equal(url.searchParams.get("Years"), "1982");
      }
    },
  );
});

test("TMDB language falls back to zh-CN when the configured value is invalid", async () => {
  isolateState.TmdbLookupCache.clear();
  const requested = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        requested.push(String(url));
        return new Response(JSON.stringify({ title: `Title ${requested.length}` }), {
          status: 200,
        });
      },
    },
    async () => {
      const invalid = await convertTmdbRequestFromUrl(
        new URL("https://worker.test/Items?AnyProviderIdEquals=tmdb.11&IncludeItemTypes=Movie"),
        { TMDB_API_READ_TOKEN: "read-token" },
        { tmdbLanguage: "中文" },
      );
      assert.ok(invalid);
      assert.equal(new URL(requested[0]).searchParams.get("language"), "zh-CN");

      const explicit = await convertTmdbRequestFromUrl(
        new URL("https://worker.test/Items?AnyProviderIdEquals=tmdb.12&IncludeItemTypes=Movie"),
        { TMDB_API_READ_TOKEN: "read-token" },
        { tmdbLanguage: "en-US" },
      );
      assert.ok(explicit);
      assert.equal(new URL(requested[1]).searchParams.get("language"), "en-US");
    },
  );
});

test("credential probes report TMDB and Cloudflare rejections", async () => {
  const probes = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        const target = String(url);
        probes.push({ target, headers: new Headers(init.headers) });
        if (target.includes("api.themoviedb.org"))
          return new Response("denied", { status: 401, headers: { "Content-Type": "text/plain" } });
        return new Response(JSON.stringify({ success: true, result: { status: "active" } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const missing = await adminActions.testTmdbCredential({});
      assert.equal(missing.status, 400);

      const rejected = await adminActions.testTmdbCredential({ readToken: "bad-token" });
      assert.equal(rejected.status, 502);
      const rejectedBody = await rejected.json();
      assert.equal(rejectedBody.error.code, "TMDB_REJECTED");
      assert.equal(probes[0].headers.get("Authorization"), "Bearer bad-token");

      const keyed = await adminActions.testTmdbCredential({
        apiKey: "v3-key",
        language: "en-US",
      });
      assert.equal(keyed.status, 502);
      const keyedUrl = new URL(probes[1].target);
      assert.equal(keyedUrl.searchParams.get("api_key"), "v3-key");
      assert.equal(keyedUrl.searchParams.get("language"), "en-US");
      assert.equal(probes[1].headers.has("Authorization"), false);

      const cfMissing = await adminActions.testCloudflareApiToken({});
      assert.equal(cfMissing.status, 400);

      const cfOk = await adminActions.testCloudflareApiToken({ apiToken: "cf-token" });
      assert.equal(cfOk.status, 200);
      const cfBody = await cfOk.json();
      assert.equal(cfBody.success, true);
      assert.equal(cfBody.status, "active");
      assert.ok(probes[2].target.endsWith("/client/v4/user/tokens/verify"));
    },
  );
});

test("Cloudflare token probe keeps a rejected token a 4xx instead of a network error", async () => {
  // 真实响应：HTTP 400 + errors[0] {code:6003,message:"Invalid request headers"}。
  // 折叠成 502 NETWORK_ERROR 会让面板把「令牌填错」显示成网络/部署故障。
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 6003, message: "Invalid request headers" }],
          }),
          { status: 400, headers: { "Content-Type": "application/json" } },
        ),
    },
    async () => {
      const response = await adminActions.testCloudflareApiToken({ apiToken: "bad-token" });
      assert.equal(response.status, 400);
      const body = await response.json();
      assert.equal(body.error.code, "CF_TOKEN_REJECTED");
      assert.match(body.error.message, /HTTP 400/);
      assert.match(body.error.message, /6003: Invalid request headers/);
      assert.equal(body.error.details.upstreamStatus, 400);
    },
  );
});

test("manual D1 tidy reports a stale plan token as 409 instead of 500", async () => {
  // 计划令牌校验发生在任何 D1 访问之前：用会抛错的 db 证明这里没走到数据库。
  const db = {
    prepare() {
      throw new Error("D1 must not be touched before the plan token is verified");
    },
  };
  const response = await adminActions.tidyD1Data(
    {},
    { env: { DB: db, JWT_SECRET: "test-secret" }, ctx: null, kv: null, db },
  );
  assert.equal(response.status, 409);
  const body = await response.json();
  assert.equal(body.error.code, "TIDY_PLAN_INVALID");
});

test("TMDB provider id search does nothing without a configured credential", async () => {
  isolateState.TmdbLookupCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response("{}", { status: 200 });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.78&IncludeItemTypes=Movie",
      );
      assert.equal(await convertTmdbRequestFromUrl(source, {}), null);
    },
  );
  assert.equal(fetchCount, 0);
});

test("TMDB provider id search memoizes a successful lookup", async () => {
  const tmdbEnv = { TMDB_API_READ_TOKEN: "read-token" };
  getExecutionBindingCacheState(tmdbEnv).TmdbLookupCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ title: "Cached Movie", release_date: "1999-01-01" }), {
          status: 200,
        });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.501&IncludeItemTypes=Movie",
      );
      const first = await convertTmdbRequestFromUrl(source, tmdbEnv);
      const second = await convertTmdbRequestFromUrl(source, tmdbEnv);
      assert.equal(first.searchParams.get("SearchTerm"), "Cached Movie");
      assert.equal(first.searchParams.get("Years"), "1999");
      assert.equal(second.searchParams.get("SearchTerm"), "Cached Movie");
      assert.equal(fetchCount, 1);
    },
  );
});

test("TMDB provider id search prefers runtime config credentials over env", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        fetched.push({ url: String(url), headers: new Headers(init.headers) });
        return new Response(JSON.stringify({ title: "Config Movie", release_date: "2001-02-03" }), {
          status: 200,
        });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.603&IncludeItemTypes=Movie",
      );
      const converted = await convertTmdbRequestFromUrl(
        source,
        { TMDB_API_READ_TOKEN: "env-token" },
        { tmdbApiReadToken: "config-token" },
      );
      assert.equal(converted.searchParams.get("SearchTerm"), "Config Movie");
      assert.equal(fetched.length, 1);
      assert.equal(fetched[0].headers.get("Authorization"), "Bearer config-token");
      assert.equal(fetched[0].url, "https://api.themoviedb.org/3/movie/603?language=zh-CN");
    },
  );
});

test("TMDB provider id search treats config credentials as a group over env", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        fetched.push({ url: String(url), headers: new Headers(init.headers) });
        return new Response(JSON.stringify({ title: "Group Movie", release_date: "1990-05-06" }), {
          status: 200,
        });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.701&IncludeItemTypes=Movie",
      );
      const converted = await convertTmdbRequestFromUrl(
        source,
        { TMDB_API_READ_TOKEN: "env-token" },
        { tmdbApiV3Key: "config-v3-key" },
      );
      assert.equal(converted.searchParams.get("SearchTerm"), "Group Movie");
      assert.equal(fetched.length, 1);
      assert.equal(
        fetched[0].url,
        "https://api.themoviedb.org/3/movie/701?language=zh-CN&api_key=config-v3-key",
      );
      assert.equal(fetched[0].headers.get("Authorization"), null);
    },
  );
});

test("TMDB lookup warns once when account-settings credentials shadow env credentials", async () => {
  const tmdbEnv = { TMDB_API_READ_TOKEN: "env-token" };
  const tmdbEnvState = getExecutionBindingCacheState(tmdbEnv);
  tmdbEnvState.TmdbLookupCache.clear();
  tmdbEnvState.TmdbCredentialOverrideWarned = false;
  const warnings = [];
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ title: "Shadowed" }), { status: 200 });
      },
      console: { ...console, warn: (...args) => warnings.push(args) },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.905&IncludeItemTypes=Movie",
      );
      const converted = await convertTmdbRequestFromUrl(source, tmdbEnv, {
        tmdbApiV3Key: "config-v3-key",
      });
      assert.equal(converted.searchParams.get("SearchTerm"), "Shadowed");
      await convertTmdbRequestFromUrl(source, tmdbEnv, { tmdbApiV3Key: "config-v3-key" });
    },
  );
  assert.equal(fetchCount, 1, "the repeated lookup must be served from cache");
  assert.equal(warnings.length, 1, "the shadowed env credential must be reported exactly once");
  assert.match(String(warnings[0][0]), /tmdb\.credentials_override/);
});

test("TMDB provider id search falls back to env credentials when config is empty", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        fetched.push({ url: String(url), headers: new Headers(init.headers) });
        return new Response(JSON.stringify({ title: "Env Movie", release_date: "1991-07-08" }), {
          status: 200,
        });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.702&IncludeItemTypes=Movie",
      );
      const converted = await convertTmdbRequestFromUrl(
        source,
        { TMDB_API_READ_TOKEN: "env-token" },
        { tmdbApiReadToken: "", tmdbApiV3Key: "" },
      );
      assert.equal(converted.searchParams.get("SearchTerm"), "Env Movie");
      assert.equal(fetched[0].headers.get("Authorization"), "Bearer env-token");
    },
  );
});

test("TMDB provider id search short-caches a rejected lookup", async () => {
  const tmdbEnv = { TMDB_API_READ_TOKEN: "read-token" };
  getExecutionBindingCacheState(tmdbEnv).TmdbLookupCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response("gone", { status: 404 });
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.703&IncludeItemTypes=Movie",
      );
      assert.equal(await convertTmdbRequestFromUrl(source, tmdbEnv), null);
      assert.equal(await convertTmdbRequestFromUrl(source, tmdbEnv), null);
      assert.equal(fetchCount, 1);
    },
  );
});

test("TMDB provider id search honors a configured metadata language", async () => {
  isolateState.TmdbLookupCache.clear();
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        fetched.push(String(url));
        return new Response(
          JSON.stringify({ title: "English Movie", release_date: "1988-01-01" }),
          { status: 200 },
        );
      },
    },
    async () => {
      const source = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.801&IncludeItemTypes=Movie",
      );
      await convertTmdbRequestFromUrl(
        source,
        { TMDB_API_READ_TOKEN: "read-token", TMDB_LANGUAGE: "fr-FR" },
        { tmdbLanguage: "en-US" },
      );
      assert.equal(fetched[0], "https://api.themoviedb.org/3/movie/801?language=en-US");
      // the language is part of the cache key, so switching language triggers a fresh lookup
      const source2 = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.801&IncludeItemTypes=Movie",
      );
      await convertTmdbRequestFromUrl(source2, {
        TMDB_API_READ_TOKEN: "read-token",
        TMDB_LANGUAGE: "fr-FR",
      });
      assert.equal(fetched[1], "https://api.themoviedb.org/3/movie/801?language=fr-FR");
    },
  );
});

test("TMDB provider id search skips episode and season lookups", async () => {
  isolateState.TmdbLookupCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response("{}", { status: 200 });
      },
    },
    async () => {
      const episodeUrl = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.901&IncludeItemTypes=Episode",
      );
      const seasonUrl = new URL(
        "https://worker.test/Items?AnyProviderIdEquals=tmdb.902&IncludeItemTypes=Season",
      );
      assert.equal(
        await convertTmdbRequestFromUrl(episodeUrl, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
      assert.equal(
        await convertTmdbRequestFromUrl(seasonUrl, { TMDB_API_READ_TOKEN: "read-token" }),
        null,
      );
      assert.equal(fetchCount, 0);
    },
  );
});

test("medb list counts replace the emos node /emby/Items/Counts response", async () => {
  const medbEnv = {};
  getExecutionBindingCacheState(medbEnv).MedbItemsCountsCache.clear();
  const fetched = [];
  const counts = { movie: 12, series: 3, episode: 45, tv: 9 };
  const expectedCounts = { MovieCount: 12, SeriesCount: 3, EpisodeCount: 45 };
  const fetchCounts = async (url, init = {}) => {
    fetched.push({ url: String(url), accept: new Headers(init.headers).get("accept") });
    return new Response(JSON.stringify({ items: [{ counts }] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  const node = {
    activeLineId: "line-1",
    lines: [{ id: "line-1", target: "https://video.emos.best" }],
  };
  await withWorkerGlobals({ fetch: fetchCounts }, async () => {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const response = await serveMedbItemsCounts(
        new Request("https://worker.test/emos/emby/Items/Counts", { method: "GET" }),
        medbEnv,
        node,
        "emos",
        "/emby/Items/Counts",
      );
      assert.equal(response.status, 200);
      assert.match(response.headers.get("Content-Type") || "", /application\/json/);
      assert.deepEqual(await response.json(), expectedCounts);
    }
  });
  assert.deepEqual(fetched, [
    { url: "https://medb.lat/media/list/index?page_size=1", accept: "application/json" },
  ]);
});

test("medb counts stay out of unrelated nodes, paths, and methods", async () => {
  isolateState.MedbItemsCountsCache.clear();
  let fetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ items: [{ counts: { movie: 1 } }] }), {
          status: 200,
        });
      },
    },
    async () => {
      const emosNode = {
        activeLineId: "line-1",
        lines: [{ id: "line-1", target: "https://video.emos.best" }],
      };
      const otherNode = {
        activeLineId: "line-1",
        lines: [{ id: "line-1", target: "https://other.example" }],
      };
      const build = (path, method = "GET") => new Request(`https://worker.test${path}`, { method });
      assert.equal(
        await serveMedbItemsCounts(
          build("/emby/Items/Counts"),
          {},
          otherNode,
          "other",
          "/emby/Items/Counts",
        ),
        null,
      );
      assert.equal(
        await serveMedbItemsCounts(
          build("/emby/System/Info"),
          {},
          emosNode,
          "emos",
          "/emby/System/Info",
        ),
        null,
      );
      assert.equal(
        await serveMedbItemsCounts(
          build("/emby/Items/Counts", "POST"),
          {},
          emosNode,
          "emos",
          "/emby/Items/Counts",
        ),
        null,
      );
    },
  );
  assert.equal(fetchCount, 0);
});

test("node normalization keeps the TMDB aggregation flag as a strict boolean", () => {
  const enabled = kernel.normalizeNode("alpha", {
    target: "https://origin.test",
    tmdbAggregationEnabled: true,
  }).data;
  assert.equal(enabled.tmdbAggregationEnabled, true);
  for (const input of ["yes", 1, false, undefined]) {
    const coerced = kernel.normalizeNode("alpha", {
      target: "https://origin.test",
      tmdbAggregationEnabled: input,
    }).data;
    assert.equal(
      coerced.tmdbAggregationEnabled,
      false,
      `输入 ${JSON.stringify(input)} 必须落成 false`,
    );
  }
  const summary = kernel.normalizeNodeSummaryPayload("alpha", {
    target: "https://origin.test",
    tmdbAggregationEnabled: true,
  });
  assert.equal(summary.tmdbAggregationEnabled, true);
  assert.equal("tmdbAggregationEnabled" in summary, true, "兼容字段不能被删掉");
});

test("blocked cross-origin image redirects fall back to a client-visible redirect", async () => {
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        fetched.push(String(url));
        if (fetched.length === 1) {
          return new Response(null, {
            status: 302,
            headers: { Location: "https://cdn.other.test/images/cover.jpg" },
          });
        }
        return new Response("blocked", { status: 403 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Items/1/Images/Primary");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/Items/1/Images/Primary",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 302);
      assert.equal(response.headers.get("Location"), "https://cdn.other.test/images/cover.jpg");
    },
  );
  assert.equal(fetched[0], "https://origin.test/Items/1/Images/Primary");
  assert.equal(fetched[1], "https://cdn.other.test/images/cover.jpg");
});

test("redirectable query auth is appended to a client-visible image redirect", async () => {
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        fetched.push(String(url));
        if (fetched.length === 1)
          return new Response(null, {
            status: 302,
            headers: { Location: "https://cdn.other.test/images/cover.jpg" },
          });
        return new Response("blocked", { status: 403 });
      },
    },
    async () => {
      const request = new Request(
        "https://worker.test/node/secret/Items/1/Images/Primary?api_key=query-token",
      );
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/Items/1/Images/Primary",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 302);
      const location = new URL(String(response.headers.get("Location")));
      assert.equal(location.origin, "https://cdn.other.test");
      assert.equal(location.pathname, "/images/cover.jpg");
      assert.equal(location.searchParams.get("ApiKey"), "query-token");
      assert.equal(location.searchParams.get("api_key"), "query-token");
    },
  );
});

test("upstream 403 reaches the client instead of a speculative fallback status", async () => {
  const apiCalls = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        apiCalls.push(String(url));
        return new Response(JSON.stringify({ error: "Forbidden" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Items/1");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/Items/1",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 403);
      assert.equal(response.headers.get("X-Proxy-Mime-Guard"), null);
      assert.equal(await response.text(), JSON.stringify({ error: "Forbidden" }));
    },
  );
  assert.deepEqual(apiCalls, ["https://origin.test/Items/1"]);

  const mediaCalls = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init) => {
        mediaCalls.push(`${String(url)} ${String(init?.method || "GET")}`);
        if (mediaCalls.length === 1) return new Response("forbidden", { status: 403 });
        return new Response("unavailable", { status: 503 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Videos/1/stream");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/Videos/1/stream",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 403);
      assert.equal(await response.text(), "forbidden");
    },
  );
  assert.deepEqual(mediaCalls, [
    "https://origin.test/Videos/1/stream GET",
    "https://origin.test/Videos/1/stream GET",
  ]);
});

test("403 protocol fallback stays available for the redirect-loop state shape", async () => {
  // 重定向 loop 重建 state 时只带 stripAuthOnProtocolFallback，不带 execution。
  const redirectState = {
    isRetry: false,
    protocolFallback: true,
    allowAutomaticRetry: true,
    preparedBodyMode: null,
    stripAuthOnProtocolFallback: true,
  };
  assert.equal(
    proxyService.shouldRetryWithProtocolFallback(
      new Response("forbidden", { status: 403 }),
      redirectState,
    ),
    true,
  );
  assert.equal(
    proxyService.shouldRetryWithProtocolFallback(new Response("forbidden", { status: 403 }), {
      ...redirectState,
      stripAuthOnProtocolFallback: false,
    }),
    false,
    "requests that cannot strip auth must not trigger a protocol fallback retry",
  );

  const originalPerformFetchWithTimeout = proxyService.performFetchWithTimeout;
  let fetchCount = 0;
  proxyService.performFetchWithTimeout = async () => {
    fetchCount += 1;
    return {
      response: new Response(fetchCount === 1 ? "forbidden" : "ok", {
        status: fetchCount === 1 ? 403 : 200,
      }),
      finalUrl: new URL("https://origin.test/Videos/1/stream"),
      releaseFetchController() {},
    };
  };
  try {
    const result = await proxyService.fetchAbsoluteWithRetryLoop({
      absoluteUrl: new URL("https://origin.test/Videos/1/stream"),
      buildFetchOptions: {},
      fetchOptions: { method: "GET", bodyMode: "none", body: null },
      retryableStatuses: new Set([500, 502, 503, 504]),
      maxExtraAttempts: 0,
      ...redirectState,
    });
    assert.equal(fetchCount, 2, "a post-redirect 403 must still trigger a protocol fallback retry");
    assert.equal(result.response.status, 200);
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetchWithTimeout;
  }
});

test("protocol fallback keeps the retry fetch linked after the original is released", async () => {
  const client = new AbortController();
  const lifecycle = createProxyRequestLifecycle(client.signal);
  const first = new AbortController();
  const second = new AbortController();
  const releaseFirst = lifecycle.setActiveFetchController(first);
  const upstream = {
    response: new Response("forbidden", { status: 403 }),
    releaseFetchController: releaseFirst,
  };
  try {
    const result = await proxyService.resolveProtocolFallbackRetry(
      upstream,
      upstream.response,
      async () => ({
        response: new Response("ok"),
        releaseFetchController: lifecycle.setActiveFetchController(second),
      }),
    );
    releaseFirst();
    client.abort();
    assert.equal(lifecycle.getAbortReason(), "client_aborted");
    assert.equal(first.signal.aborted, false, "the abandoned fetch must remain detached");
    assert.equal(second.signal.aborted, true, "the active retry must receive client cancellation");
    result.releaseFetchController();
    result.releaseFetchController();
  } finally {
    lifecycle.dispose();
  }
});

test("request lifecycle aborts every concurrently registered upstream fetch", () => {
  const client = new AbortController();
  const lifecycle = createProxyRequestLifecycle(client.signal);
  const primary = new AbortController();
  const retry = new AbortController();
  const releasePrimary = lifecycle.setActiveFetchController(primary);
  const releaseRetry = lifecycle.setActiveFetchController(retry);
  client.abort();
  assert.equal(lifecycle.getAbortReason(), "client_aborted");
  // 单槽位登记时先注册的那次 fetch 会被摘掉 abort 关联；两次都在飞的请求都必须跟客户端取消走。
  assert.equal(
    primary.signal.aborted,
    true,
    "an overlapping fetch must follow client cancellation",
  );
  assert.equal(retry.signal.aborted, true);
  releasePrimary();
  releasePrimary();
  releaseRetry();
  assert.equal(lifecycle.isAborted(), true);
  lifecycle.dispose();
});

test("failed protocol fallback surfaces the original response and records the retry outcome", async () => {
  const warnings = [];
  let retryBodyCancelled = false;
  let originalReleased = false;
  await withWorkerGlobals(
    { console: { ...console, warn: (...args) => warnings.push(args) } },
    async () => {
      const upstream = {
        response: new Response("forbidden", { status: 403 }),
        finalUrl: new URL("https://origin.test/Videos/1/stream"),
        releaseFetchController() {
          originalReleased = true;
        },
      };
      const result = await proxyService.resolveProtocolFallbackRetry(
        upstream,
        upstream.response,
        async () => ({
          response: new Response(
            new ReadableStream({
              cancel() {
                retryBodyCancelled = true;
              },
            }),
            { status: 503 },
          ),
          finalUrl: new URL("https://origin.test/Videos/1/stream"),
          releaseFetchController() {},
        }),
      );
      assert.equal(result.response, upstream.response);
      assert.equal(result.response.status, 403);
      assert.equal(
        result.protocolFallbackRetry,
        false,
        "a failed fallback must not be reported as a protocol fallback response",
      );
      assert.equal(
        result.protocolFallbackRetryFailed,
        true,
        "the failed fallback attempt must still be recorded for diagnostics",
      );
      assert.equal(retryBodyCancelled, true, "the abandoned retry response body must be cancelled");
      assert.equal(
        originalReleased,
        false,
        "the surfaced original response must stay releasable downstream",
      );
    },
  );
  const fallbackWarnings = warnings.filter((args) =>
    String(args[0]).includes("proxy.protocol_fallback_retry_failed"),
  );
  assert.equal(fallbackWarnings.length, 1, "the failed retry must be reported exactly once");
  assert.deepEqual(fallbackWarnings[0][1], {
    upstreamStatus: 403,
    protocolFallbackRetryStatus: 503,
  });
});

test("API MIME guard preserves an upstream HTML error status", async () => {
  const upstreamState = {
    response: new Response("<!doctype html><html><body>Access denied</body></html>", {
      status: 403,
      statusText: "Forbidden",
      headers: { "Content-Type": "text/html; charset=utf-8" },
    }),
  };
  const result = await proxyService.guardApiResponseMime(
    {
      request: new Request("https://worker.test/alpha/Users", {
        headers: { Accept: "application/json" },
      }),
      requestMethod: "GET",
      requestTraits: { isApiRequest: true },
    },
    upstreamState,
  );

  assert.equal(result.response.status, 403);
  assert.equal(result.response.statusText, "Forbidden");
  assert.equal(result.response.headers.get("X-Proxy-Mime-Guard"), "html-document");
  assert.deepEqual(await result.response.json(), {
    error: "Forbidden",
    code: 403,
    message: "Upstream API returned an HTML document instead of API data.",
    details: { upstreamStatus: 403, contentType: "text/html" },
  });

  const successHtml = await proxyService.guardApiResponseMime(
    {
      request: new Request("https://worker.test/alpha/Users", {
        headers: { Accept: "application/json" },
      }),
      requestMethod: "GET",
      requestTraits: { isApiRequest: true },
    },
    {
      response: new Response("<!doctype html><html><body>Frontend</body></html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      }),
    },
  );
  assert.equal(successHtml.response.status, 502);
  assert.equal(successHtml.response.statusText, "Bad Gateway");
});

test("failover 403 is returned directly without a protocol fallback retry", async () => {
  const primaryTarget = createTargetRecord("https://origin-a.test");
  const failoverTarget = createTargetRecord("https://origin-b.test");
  const originalPerformUpstreamFetch = proxyService.performUpstreamFetch;
  const originalFailoverWait = proxyService.maybeRunForegroundFailoverWait;
  let upstreamFetches = 0;
  proxyService.performUpstreamFetch = async (targetRecord) => {
    upstreamFetches += 1;
    return {
      response: new Response("unavailable", { status: 503 }),
      finalUrl: new URL("https://origin.test/Videos/1/stream"),
      targetRecord,
      releaseFetchController() {},
    };
  };
  proxyService.maybeRunForegroundFailoverWait = async () => ({
    upstream: {
      response: new Response("forbidden-by-failover", { status: 403 }),
      finalUrl: new URL("https://origin-b.test/Videos/1/stream"),
      targetRecord: failoverTarget,
      releaseFetchController() {},
    },
  });
  try {
    const result = await proxyService.fetchUpstreamWithRetryLoop({
      retryTargetRecords: [primaryTarget, failoverTarget],
      proxyPath: "/Videos/1/stream",
      requestUrl: new URL("https://worker.test/node/secret/Videos/1/stream"),
      buildFetchOptions: {},
      maxExtraAttempts: 1,
      isRetry: false,
      allowAutomaticRetry: true,
      retryableStatuses: new Set([500, 502, 503, 504]),
      protocolFallback: true,
      preparedBodyMode: null,
      execution: {
        requestMethod: "GET",
        requestTraits: { canStripAuthOnProtocolFallback: true },
        failoverContext: null,
        failoverForegroundWaitUsed: false,
      },
    });
    assert.equal(result.response.status, 403);
    assert.equal(result.protocolFallbackRetry, false);
    assert.equal(await result.response.text(), "forbidden-by-failover");
    assert.equal(upstreamFetches, 1, "failover must not trigger a protocol fallback retry");
  } finally {
    proxyService.performUpstreamFetch = originalPerformUpstreamFetch;
    proxyService.maybeRunForegroundFailoverWait = originalFailoverWait;
  }
});

test("client If-Range survives same-target retries but is dropped for another target", async () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
    headers: { Range: "bytes=1024-2047", "If-Range": '"origin-a-etag"' },
  });
  const requestTraits = {
    isBigStream: true,
    rangeHeader: "bytes=1024-2047",
    ifRangeHeader: '"origin-a-etag"',
  };
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    { request, requestMethod: "GET", requestTraits, protocolFallback: false },
    {
      newHeaders: new Headers(request.headers),
      adminCustomHeaders: new Set(),
      preparedBody: null,
      preparedBodyMode: "none",
    },
  );

  const sameTarget = await buildFetchOptions(new URL("https://origin-a.test/Videos/1/stream"));
  assert.equal(sameTarget.headers.get("If-Range"), '"origin-a-etag"');

  // 换 target 后客户端的校验器来自另一台主机，必须丢弃，否则上游会因校验器失配回 200 全量。
  const otherTarget = await buildFetchOptions(new URL("https://origin-b.test/Videos/1/stream"), {
    stripRangeValidator: true,
  });
  assert.equal(otherTarget.headers.get("If-Range"), null);
  assert.equal(otherTarget.headers.get("Range"), "bytes=1024-2047");
});

test("cross-target retry asks for the range without the client validator", async () => {
  const primaryTarget = createTargetRecord("https://origin-a.test");
  const failoverTarget = createTargetRecord("https://origin-b.test");
  const originalPerformUpstreamFetch = proxyService.performUpstreamFetch;
  const originalFailoverWait = proxyService.maybeRunForegroundFailoverWait;
  const attempts = [];
  proxyService.performUpstreamFetch = async (
    targetRecord,
    proxyPath,
    requestUrl,
    buildFetchOptions,
    options = {},
  ) => {
    attempts.push({
      target: targetRecord,
      stripRangeValidator: options.stripRangeValidator === true,
    });
    const status = attempts.length === 1 ? 503 : 206;
    return {
      response: new Response("partial", {
        status,
        headers: { "Content-Range": "bytes 1024-2047/4096" },
      }),
      finalUrl: new URL("https://origin.test/Videos/1/stream"),
      targetRecord,
      releaseFetchController() {},
    };
  };
  proxyService.maybeRunForegroundFailoverWait = async () => null;
  try {
    const result = await proxyService.fetchUpstreamWithRetryLoop({
      retryTargetRecords: [primaryTarget, failoverTarget],
      proxyPath: "/Videos/1/stream",
      requestUrl: new URL("https://worker.test/node/secret/Videos/1/stream"),
      buildFetchOptions: {},
      maxExtraAttempts: 1,
      isRetry: false,
      allowAutomaticRetry: true,
      retryableStatuses: new Set([500, 502, 503, 504]),
      protocolFallback: false,
      preparedBodyMode: null,
      execution: {
        requestMethod: "GET",
        requestTraits: { isBigStream: true, ifRangeHeader: '"origin-a-etag"' },
        failoverContext: null,
        failoverForegroundWaitUsed: false,
      },
    });
    assert.equal(result.response.status, 206);
    assert.deepEqual(
      attempts.map((attempt) => attempt.stripRangeValidator),
      [false, true],
      "entry target keeps the validator, the failover target must not",
    );
  } finally {
    proxyService.performUpstreamFetch = originalPerformUpstreamFetch;
    proxyService.maybeRunForegroundFailoverWait = originalFailoverWait;
  }
});

test("fetchUpstreamWithRetryLoop resolves lastFinalUrl lazily on error and passes finalUrlText on segment fast path", async () => {
  const primaryTarget = createTargetRecord("https://origin-a.test");
  const originalPerformUpstreamFetch = proxyService.performUpstreamFetch;
  const originalPerformFetchWithTimeout = proxyService.performFetchWithTimeout;
  const receivedOptions = [];
  try {
    proxyService.performFetchWithTimeout = async (finalUrl, _buildFetchOptions, options = {}) => {
      receivedOptions.push({ finalUrl: finalUrl.toString(), finalUrlText: options.finalUrlText });
      return {
        response: new Response("ok", { status: 200 }),
        finalUrl,
        releaseFetchController() {},
      };
    };
    const fastResult = await proxyService.performUpstreamFetch(
      primaryTarget,
      "/Videos/1/hls1/main/0.ts",
      new URL("https://worker.test/alpha/Videos/1/hls1/main/0.ts?token=1"),
      async () => ({ method: "GET" }),
      { useFastSegmentBuilder: true },
    );
    assert.equal(fastResult.response.status, 200);
    assert.equal(
      receivedOptions[0].finalUrlText,
      "https://origin-a.test/Videos/1/hls1/main/0.ts?token=1",
    );
    assert.equal(receivedOptions[0].finalUrl, receivedOptions[0].finalUrlText);

    proxyService.performUpstreamFetch = async () => {
      throw new Error("boom");
    };
    await assert.rejects(
      proxyService.fetchUpstreamWithRetryLoop({
        retryTargetRecords: [primaryTarget],
        proxyPath: "/Videos/1/hls1/main/0.ts",
        requestUrl: new URL("https://worker.test/alpha/Videos/1/hls1/main/0.ts?token=2"),
        buildFetchOptions: async () => ({ method: "GET" }),
        maxExtraAttempts: 0,
        isRetry: false,
        allowAutomaticRetry: false,
        retryableStatuses: new Set([503]),
        protocolFallback: false,
        preparedBodyMode: "none",
        segmentFastPathEnabled: true,
        execution: { requestMethod: "GET", requestTraits: { isSegment: true } },
      }),
      (error) => {
        assert.equal(
          error.lastFinalUrl?.toString(),
          "https://origin-a.test/Videos/1/hls1/main/0.ts?token=2",
        );
        return true;
      },
    );
  } finally {
    proxyService.performUpstreamFetch = originalPerformUpstreamFetch;
    proxyService.performFetchWithTimeout = originalPerformFetchWithTimeout;
  }
});

test("partial content never reaches a shared cache", () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/Subtitles/2/Stream.srt", {
    headers: { Range: "bytes=0-511" },
  });
  const requestTraits = {
    isImage: false,
    isStaticFile: false,
    isSubtitle: true,
    isManifest: false,
    isMetadataCacheable: true,
    isBigStream: false,
    isSmartStrmMedia: false,
    isSegment: false,
  };
  const headers = proxyService.buildProxyResponseHeaders(
    new Response("partial", {
      status: 206,
      headers: { "Content-Range": "bytes 0-511/4096" },
    }),
    request,
    {},
    "*",
    requestTraits,
    { imageCacheMaxAge: 3600 },
  );
  assert.equal(headers.get("Cache-Control"), "no-store");
  assert.equal(headers.get("Content-Range"), "bytes 0-511/4096");
});

test("entry direct range probe reuses one HEAD across segmented range requests", async () => {
  isolateState.EntryDirectRangeProbeCache.clear();
  const originalPerformFetch = proxyService.performFetchWithTimeout;
  const originalRecordLog = proxyService.recordEntryDirectRangeProbeAccessLog;
  let probeCount = 0;
  proxyService.performFetchWithTimeout = async () => {
    probeCount += 1;
    return {
      response: new Response(null, {
        status: 302,
        headers: { Location: "https://cdn.test/signed/stream?token=abc" },
      }),
      finalUrl: null,
      releaseFetchController() {},
    };
  };
  proxyService.recordEntryDirectRangeProbeAccessLog = () => {};
  const buildExecution = () => ({
    request: new Request("https://worker.test/node/secret/Videos/1/stream?api_key=k", {
      headers: { Range: "bytes=0-1023" },
    }),
    requestMethod: "GET",
    requestTraits: { isBigStream: true, rangeHeader: "bytes=0-1023" },
    nodeName: "node-a",
    nodeKey: "secret",
    nodeDerivedCacheRevision: "rev-1",
    entryMode: "path",
    linkVariant: "main",
    dynamicCors: {},
    finalOrigin: "*",
    enableH3: false,
    forceH1: false,
    imageCacheMaxAge: 3600,
    upstreamTimeoutMs: 8000,
    entryRoutingDecision: { dataPlaneMode: "entry_direct", reason: "entry_direct_media" },
  });
  try {
    const firstResponse = await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution(),
      new URL("https://origin-a.test"),
      () => ({ method: "HEAD" }),
      { reason: "entry_direct_media" },
    );
    const secondResponse = await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution(),
      new URL("https://origin-a.test"),
      () => ({ method: "HEAD" }),
      { reason: "entry_direct_media" },
    );
    assert.equal(probeCount, 1, "the second range request must reuse the cached probe");
    assert.equal(firstResponse.status, 302);
    assert.equal(secondResponse.status, 302);
    assert.equal(secondResponse.headers.get("Location"), firstResponse.headers.get("Location"));
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetch;
    proxyService.recordEntryDirectRangeProbeAccessLog = originalRecordLog;
    isolateState.EntryDirectRangeProbeCache.clear();
  }
});

test("entry direct range probe caches a non-redirecting upstream instead of re-probing", async () => {
  isolateState.EntryDirectRangeProbeCache.clear();
  const originalPerformFetch = proxyService.performFetchWithTimeout;
  let probeCount = 0;
  proxyService.performFetchWithTimeout = async () => {
    probeCount += 1;
    return {
      response: new Response(null, { status: 200, headers: { "Content-Length": "4096" } }),
      finalUrl: null,
      releaseFetchController() {},
    };
  };
  const buildExecution = () => ({
    request: new Request("https://worker.test/node/secret/Videos/1/stream?api_key=k", {
      headers: { Range: "bytes=0-1023" },
    }),
    requestMethod: "GET",
    requestTraits: { isBigStream: true, rangeHeader: "bytes=0-1023" },
    nodeName: "node-b",
    nodeKey: "secret",
    nodeDerivedCacheRevision: "rev-1",
    entryMode: "path",
    linkVariant: "main",
    dynamicCors: {},
    finalOrigin: "*",
    enableH3: false,
    forceH1: false,
    imageCacheMaxAge: 3600,
    upstreamTimeoutMs: 8000,
  });
  try {
    assert.equal(
      await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
        buildExecution(),
        new URL("https://origin-a.test"),
        () => ({ method: "HEAD" }),
        { reason: "entry_direct_media" },
      ),
      null,
    );
    assert.equal(
      await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
        buildExecution(),
        new URL("https://origin-a.test"),
        () => ({ method: "HEAD" }),
        { reason: "entry_direct_media" },
      ),
      null,
    );
    assert.equal(probeCount, 1, "a non-redirecting upstream must not be re-probed");
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetch;
    isolateState.EntryDirectRangeProbeCache.clear();
  }
});

test("concurrent entry-direct range probes share one HEAD", async () => {
  isolateState.EntryDirectRangeProbeCache.clear();
  const originalPerformFetch = proxyService.performFetchWithTimeout;
  const originalRecordLog = proxyService.recordEntryDirectRangeProbeAccessLog;
  let probeCount = 0;
  let releaseProbe = () => {};
  const probeGate = new Promise((resolve) => {
    releaseProbe = resolve;
  });
  proxyService.performFetchWithTimeout = async () => {
    probeCount += 1;
    await probeGate;
    return {
      response: new Response(null, {
        status: 302,
        headers: { Location: "https://cdn.test/signed/stream?token=abc" },
      }),
      finalUrl: null,
      releaseFetchController() {},
    };
  };
  proxyService.recordEntryDirectRangeProbeAccessLog = () => {};
  const buildExecution = () => ({
    request: new Request("https://worker.test/node/secret/Videos/1/stream?api_key=k", {
      headers: { Range: "bytes=0-1023" },
    }),
    requestMethod: "GET",
    requestTraits: { isBigStream: true, rangeHeader: "bytes=0-1023" },
    nodeName: "node-concurrent",
    nodeKey: "secret",
    nodeDerivedCacheRevision: "rev-1",
    entryMode: "path",
    linkVariant: "main",
    dynamicCors: {},
    finalOrigin: "*",
    enableH3: false,
    forceH1: false,
    imageCacheMaxAge: 3600,
    upstreamTimeoutMs: 8000,
  });
  try {
    const pending = [0, 1, 2].map(() =>
      proxyService.maybeProbeEntryDirectRangeRedirectResponse(
        buildExecution(),
        new URL("https://origin-a.test"),
        () => ({ method: "HEAD" }),
        { reason: "entry_direct_media" },
      ),
    );
    releaseProbe();
    const responses = await Promise.all(pending);
    assert.equal(
      probeCount,
      3,
      "cold concurrent probes run independently without cross-request promise sharing",
    );
    assert.deepEqual(
      responses.map((response) => response?.status),
      [302, 302, 302],
    );
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetch;
    proxyService.recordEntryDirectRangeProbeAccessLog = originalRecordLog;
    isolateState.EntryDirectRangeProbeCache.clear();
  }
});

test("runtime route context normalizes hostnames once and defers CORS headers", async () => {
  const request = new Request("https://Node.Media.Example.COM./Videos/1/stream", {
    headers: { Origin: "https://client.test" },
  });
  const NativeHeaders = Headers;
  let headersConstructionCount = 0;

  await withWorkerGlobals(
    {
      Headers: class CountingHeaders extends NativeHeaders {
        constructor(init) {
          super(init);
          headersConstructionCount += 1;
        }
      },
    },
    async () => {
      const routeContext = routeTesting.buildFetchRouteContext(request, {
        HOST: "Media.Example.COM.",
        LEGACY_HOST: "Legacy.Example.COM.",
        ADMIN_PASS: "test-password",
        JWT_SECRET: "test-secret",
      });

      assert.equal(routeContext.requestHost, "node.media.example.com");
      assert.equal(routeContext.configuredHost, "media.example.com");
      assert.equal(routeContext.configuredLegacyHost, "legacy.example.com");
      assert.equal(Object.hasOwn(routeContext, "requestHostLower"), false);
      assert.equal(Object.hasOwn(routeContext, "dynamicCors"), false);
      assert.equal(headersConstructionCount, 0);

      const response = routeTesting.buildRouteCorsResponse(request, {}, "Not Found", 404);
      assert.equal(response.status, 404);
      assert.equal(response.headers.get("Access-Control-Allow-Origin"), "https://client.test");
      assert.equal(response.headers.get("Vary"), "Origin");
      assert.equal(headersConstructionCount, 1);
    },
  );
});

test("proxy access rules reuse one parsed CORS profile per runtime config object", () => {
  const runtimeConfig = {
    corsOrigins: " https://client-a.test, https://client-b.test,https://client-a.test ",
  };
  const firstProfile = buildProxyAccessRuleProfile(runtimeConfig);
  const secondProfile = buildProxyAccessRuleProfile(runtimeConfig);

  assert.equal(secondProfile, firstProfile);
  assert.deepEqual(firstProfile.corsOrigins, ["https://client-a.test", "https://client-b.test"]);
  assert.equal(
    proxyService.resolveCorsOrigin(
      runtimeConfig,
      new Request("https://worker.test", {
        headers: { Origin: "https://client-b.test" },
      }),
    ),
    "https://client-b.test",
  );

  runtimeConfig.corsOrigins = "https://client-c.test";
  const updatedProfile = buildProxyAccessRuleProfile(runtimeConfig);
  assert.notEqual(updatedProfile, firstProfile);
  assert.deepEqual(updatedProfile.corsOrigins, ["https://client-c.test"]);
});

test("playback-critical route detection preserves encoded and link-variant paths", () => {
  const playbackRoutes = [
    ["node", "Videos", "1", "stream"],
    ["node", "__proxy-a", "Videos", "1", "stream.m3u8"],
    ["node", "__PROXY-B", "Items", "1", "download"],
    ["node", "Videos", "1", "stream%2Em3u8"],
    ["legacy", "node", "Videos", "1", "stream"],
  ];
  const nonPlaybackRoutes = [
    ["node", "webhooks", "events"],
    ["node", "Items", "1"],
    ["node", "__proxy-a", "api", "system", "info"],
  ];

  for (const segments of playbackRoutes) {
    assert.equal(
      routeTesting.isPlaybackCriticalRouteContext({ segments }),
      true,
      segments.join("/"),
    );
  }
  for (const segments of nonPlaybackRoutes) {
    assert.equal(
      routeTesting.isPlaybackCriticalRouteContext({ segments }),
      false,
      segments.join("/"),
    );
  }
});

// 同一条政策上界（isEmbyWebProxyPath 内的 4 层）同时是 CPU 放大器闸门。
test("policy: Emby Web decode cap keeps pathological percent nesting linear", () => {
  const pathological = `/%${"25".repeat(8000)}web/index.html`;
  const startedAt = process.hrtime.bigint();
  const isWeb = isEmbyWebProxyPath(pathological);
  const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
  assert.equal(isWeb, false);
  // 未封上界时该路径是 O(n²)（本机秒级），封顶后单次调用应稳定在毫秒级
  assert.ok(elapsedMs < 100, `bounded decode took ${elapsedMs.toFixed(1)}ms`);
});

test("metadata prewarm skips cloning and parsing when poster depth cannot produce targets", async () => {
  const waitUntilTasks = [];
  const ctx = {
    waitUntil(task) {
      waitUntilTasks.push(task);
    },
  };
  const traits = { enablePrewarm: true, prewarmDepth: "poster" };
  const schedule = (proxyPath) =>
    proxyService.scheduleMetadataPrewarmResponse(
      new Request(`https://worker.test/alpha${proxyPath}`),
      new Response(JSON.stringify({ Items: [{ Id: "item-1", ImageTags: { Primary: "tag" } }] }), {
        headers: { "Content-Type": "application/json" },
      }),
      traits,
      new URL("https://origin.test"),
      () => ({ method: "GET", headers: new Headers() }),
      "alpha",
      "",
      new URL(`https://worker.test/alpha${proxyPath}`),
      ctx,
      { proxyPath, prewarmCacheTtl: 60, imageCacheMaxAge: 86400 },
    );

  schedule("/Users/u1/Items?Limit=100");
  schedule("/Shows/9/Episodes");
  assert.equal(waitUntilTasks.length, 0);

  schedule("/Items/1");
  assert.equal(waitUntilTasks.length, 1);
  await Promise.all(waitUntilTasks);
});

test("policy: Emby Web proxy blocks the exact subtree and up to 4 encoding layers", async () => {
  const webPaths = [
    "/web",
    "/web/",
    "/WEB/index.html",
    "/web/app.js",
    "/web/image.png",
    "/web%2Findex.html",
    "/web%5Cindex.html",
    "/%57eb/index.html",
    "/%2557eb%252Findex.html",
    "/%252557eb/index.html",
    "/web%25252Findex.html",
    "/foo/%2e%2e/web/index.html",
    "/web%2Findex%ZZ.html",
    "/%77eb/%ZZ/app.js",
  ];
  const nonWebPaths = [
    "/websocket",
    "/websocket/events",
    "/webhooks",
    "/webhooks/events",
    "/web-api",
    "/webby",
    "/api/web",
    "/Items",
    "/Videos/1/stream",
  ];
  for (const proxyPath of webPaths) assert.equal(isEmbyWebProxyPath(proxyPath), true, proxyPath);
  for (const proxyPath of nonWebPaths)
    assert.equal(isEmbyWebProxyPath(proxyPath), false, proxyPath);

  // 政策边界，不是解码实现细节：1-4 层编码的 /web 必须拦截；≥5 层按普通代理路径处理。
  // 上界同时封住 %25 逐层剥离的 O(n²)（鉴权前可被深层编码 URL 放大）。
  // ≥5 层判定与源站一致：Emby 自身只做有限次 URL 解码，不会把 5 层编码路由到 /web。
  // 若要改动上界，属于安全政策变更，需同步 isEmbyWebProxyPath 的注释与安全评审。
  const encodeTimes = (times) => {
    let encoded = "/web/index.html";
    for (let pass = 0; pass < times; pass += 1) encoded = encodeURIComponent(encoded);
    return `/${encoded}`;
  };
  for (let pass = 1; pass <= 4; pass += 1)
    assert.equal(isEmbyWebProxyPath(encodeTimes(pass)), true, `nested-${pass}`);
  assert.equal(isEmbyWebProxyPath(encodeTimes(5)), false);

  let upstreamFetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        upstreamFetchCount += 1;
        return new Response("unexpected upstream response");
      },
    },
    async () => {
      for (const proxyPath of webPaths) {
        const request = new Request("https://worker.test/node/secret?backup=1", {
          headers: {
            Cookie: "emby_web_bypass=1",
            Origin: "https://client.test",
          },
        });
        const response = await proxyService.handle(
          request,
          null,
          proxyPath,
          "node",
          "secret",
          {},
          null,
          { runtimeConfig: { pingCacheMinutes: 0 } },
        );
        assert.equal(response.status, 404, proxyPath);
        assert.equal(response.headers.get("Cache-Control"), "no-store, max-age=0");
        assert.equal(response.headers.get("Location"), null);
        assert.equal(response.headers.get("Set-Cookie"), null);
        assert.equal(response.headers.get("Vary"), "Origin");
        assert.equal(await response.text(), "Not Found");
      }

      for (const method of ["HEAD", "OPTIONS", "POST"]) {
        const request = new Request("https://worker.test/node/secret?backup=1", {
          method,
          headers: { Cookie: "emby_web_bypass=1" },
        });
        const response = await proxyService.handle(
          request,
          null,
          "/web",
          "node",
          "secret",
          {},
          null,
          {
            runtimeConfig: { pingCacheMinutes: 0 },
          },
        );
        assert.equal(response.status, 404, method);
        assert.equal(await response.text(), method === "HEAD" ? "" : "Not Found");
      }
    },
  );
  assert.equal(upstreamFetchCount, 0);

  const encodedWebRelayTarget = Buffer.from("https://origin.test/web/index.html", "utf8").toString(
    "base64url",
  );
  let relayFetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async () => {
        relayFetchCount += 1;
        return new Response("unexpected relay response");
      },
    },
    async () => {
      for (const relayVisiblePath of ["/web/index.html", "/Items/1"]) {
        const proxyPath = `/__playback-relay${relayVisiblePath}`;
        const request = new Request(
          `https://worker.test/node/secret${proxyPath}?__pb_target=${encodeURIComponent(encodedWebRelayTarget)}`,
        );
        const response = await proxyService.handle(
          request,
          { target: "https://origin.test" },
          proxyPath,
          "node",
          "secret",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
        assert.equal(response.status, 404, relayVisiblePath);
        assert.equal(await response.text(), "Not Found");
      }
    },
  );
  assert.equal(relayFetchCount, 0);

  let redirectFetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        redirectFetchCount += 1;
        assert.equal(
          new URL(url).pathname,
          redirectFetchCount === 1 ? "/emby/" : "/web/index.html",
        );
        if (redirectFetchCount === 1)
          return new Response(null, { status: 302, headers: { Location: "/web/index.html" } });
        return new Response("unexpected web response");
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test/emby" },
        "/",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 404);
      assert.match(response.headers.get("Cache-Control") || "", /^no-store/);
      assert.equal(await response.text(), "Not Found");
    },
  );
  assert.equal(redirectFetchCount, 1);

  let playbackFallbackFetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        playbackFallbackFetchCount += 1;
        assert.equal(new URL(url).pathname, "/Videos/1/stream");
        return new Response(null, { status: 302, headers: { Location: "/web/index.html" } });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Videos/1/stream");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/Videos/1/stream",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 404);
      assert.equal(response.headers.get("Location"), null);
      assert.equal(await response.text(), "Not Found");
    },
  );
  assert.equal(playbackFallbackFetchCount, 1);

  let rangeProbeFetchCount = 0;
  let rangeProbeBodyCancelCount = 0;
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        rangeProbeFetchCount += 1;
        assert.equal(new URL(url).pathname, "/Videos/1/stream");
        assert.equal(init.method, "HEAD");
        const body = new ReadableStream({
          cancel() {
            rangeProbeBodyCancelCount += 1;
          },
        });
        return new Response(body, { status: 302, headers: { Location: "/web/index.html" } });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
        headers: { Range: "bytes=0-1023" },
      });
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test", mainVideoStreamMode: "direct" },
        "/Videos/1/stream",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 404);
      assert.equal(response.headers.get("Location"), null);
      assert.equal(await response.text(), "Not Found");
    },
  );
  assert.equal(rangeProbeFetchCount, 1);
  assert.equal(rangeProbeBodyCancelCount, 1);

  let allowedRedirectFetchCount = 0;
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        allowedRedirectFetchCount += 1;
        const pathname = new URL(url).pathname;
        if (allowedRedirectFetchCount === 1) {
          assert.equal(pathname, "/");
          return new Response(null, { status: 302, headers: { Location: "/webhooks/events" } });
        }
        assert.equal(pathname, "/webhooks/events");
        return new Response("allowed non-web redirect");
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/");
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 200);
      assert.equal(await response.text(), "allowed non-web redirect");
    },
  );
  assert.equal(allowedRedirectFetchCount, 2);
});

test("runtime config refresh runs independently per call and caches by namespace", async () => {
  invalidateRuntimeConfigCache();
  const loadGate = createDeferred();
  const loadStarted = createDeferred();
  let configReadCount = 0;
  let configWriteCount = 0;
  const kv = {
    async get(key) {
      assert.equal(key, kernel.CONFIG_KEY);
      configReadCount += 1;
      loadStarted.resolve();
      await loadGate.promise;
      return { pingCacheMinutes: 321, enableH2: true };
    },
    async put() {
      configWriteCount += 1;
    },
  };
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "runtime-config-single-flight" };

  const firstLoad = getRuntimeConfig(env);
  const secondLoad = getRuntimeConfig(env);
  await loadStarted.promise;
  loadGate.resolve();

  const [firstConfig, secondConfig] = await Promise.all([firstLoad, secondLoad]);
  assert.equal(firstConfig.pingCacheMinutes, 321);
  assert.equal(secondConfig.pingCacheMinutes, 321);
  assert.equal(configReadCount, 2);
  assert.equal(await getRuntimeConfig(env), secondConfig);
  assert.equal(configReadCount, 2);
  assert.equal(configWriteCount, 0);
  invalidateRuntimeConfigCache();
});

test("runtime config invalidation prevents an older load from restoring stale cache", async () => {
  invalidateRuntimeConfigCache();
  const oldLoadGate = createDeferred();
  const oldLoadStarted = createDeferred();
  let configReadCount = 0;
  const kv = {
    async get() {
      configReadCount += 1;
      if (configReadCount === 1) {
        oldLoadStarted.resolve();
        await oldLoadGate.promise;
        return { pingCacheMinutes: 100 };
      }
      return { pingCacheMinutes: 200 };
    },
    async put() {},
  };
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "runtime-config-invalidation" };

  const oldLoad = getRuntimeConfig(env);
  await oldLoadStarted.promise;
  assert.equal(configReadCount, 1);
  invalidateRuntimeConfigCache();
  const freshConfig = await getRuntimeConfig(env);
  assert.equal(freshConfig.pingCacheMinutes, 200);

  oldLoadGate.resolve();
  const oldConfig = await oldLoad;
  assert.equal(oldConfig.pingCacheMinutes, 100);
  assert.equal(getRuntimeConfigCacheState(env).ConfigCache.data.pingCacheMinutes, 200);
  assert.equal(configReadCount, 2);
  invalidateRuntimeConfigCache();
});

test("runtime config caches are isolated by KV binding without an explicit namespace", async () => {
  invalidateRuntimeConfigCache();
  let firstReads = 0;
  let secondReads = 0;
  const firstEnv = {
    ENI_KV: {
      async get() {
        firstReads += 1;
        return { pingCacheMinutes: 111 };
      },
    },
  };
  const secondEnv = {
    ENI_KV: {
      async get() {
        secondReads += 1;
        return { pingCacheMinutes: 222 };
      },
    },
  };

  assert.equal((await getRuntimeConfig(firstEnv)).pingCacheMinutes, 111);
  assert.equal((await getRuntimeConfig(secondEnv)).pingCacheMinutes, 222);
  assert.equal((await getRuntimeConfig(firstEnv)).pingCacheMinutes, 111);
  assert.equal((await getRuntimeConfig(secondEnv)).pingCacheMinutes, 222);
  assert.equal(firstReads, 1);
  assert.equal(secondReads, 1);

  invalidateRuntimeConfigCache(firstEnv);
  assert.equal((await getRuntimeConfig(firstEnv)).pingCacheMinutes, 111);
  assert.equal((await getRuntimeConfig(secondEnv)).pingCacheMinutes, 222);
  assert.equal(firstReads, 2);
  assert.equal(secondReads, 1);
  invalidateRuntimeConfigCache();
});

test("runtime config namespaces remain isolated within one KV binding", async () => {
  invalidateRuntimeConfigCache();
  let reads = 0;
  const kv = {
    async get() {
      reads += 1;
      return { pingCacheMinutes: reads === 1 ? 101 : 202 };
    },
  };
  const firstEnv = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "first" };
  const secondEnv = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "second" };

  assert.equal((await getRuntimeConfig(firstEnv)).pingCacheMinutes, 101);
  assert.equal((await getRuntimeConfig(secondEnv)).pingCacheMinutes, 202);
  assert.equal((await getRuntimeConfig(firstEnv)).pingCacheMinutes, 101);
  assert.equal((await getRuntimeConfig(secondEnv)).pingCacheMinutes, 202);
  assert.equal(reads, 2);
  invalidateRuntimeConfigCache();
});

test("KV mutation runner does not block later requests behind an unsettled mutation", async () => {
  resetRuntimeBindingStates();
  const sharedBinding = {};
  const otherBinding = {};
  const firstStarted = createDeferred();
  const releaseFirst = createDeferred();
  const events = [];

  const first = runKvDataMutation(async () => {
    events.push("first:start");
    firstStarted.resolve();
    await releaseFirst.promise;
    events.push("first:end");
  }, sharedBinding);
  const second = runKvDataMutation(async () => {
    events.push("second:start");
    events.push("second:end");
  }, sharedBinding);
  const other = runKvDataMutation(async () => {
    events.push("other:start");
    events.push("other:end");
  }, otherBinding);

  await firstStarted.promise;
  await Promise.all([second, other]);
  assert.deepEqual(events, [
    "first:start",
    "second:start",
    "second:end",
    "other:start",
    "other:end",
  ]);
  releaseFirst.resolve();
  await first;
  assert.deepEqual(events, [
    "first:start",
    "second:start",
    "second:end",
    "other:start",
    "other:end",
    "first:end",
  ]);
  resetRuntimeBindingStates();
});

test("runtime config writes roll back when metadata persistence fails", async () => {
  invalidateRuntimeConfigCache();
  const storedValues = new Map([[kernel.CONFIG_KEY, JSON.stringify({ pingCacheMinutes: 10 })]]);
  let metadataFailurePending = true;
  const kv = {
    async get(key, options = {}) {
      const value = storedValues.get(key);
      if (value === undefined) return null;
      return options.type === "json" ? JSON.parse(value) : value;
    },
    async put(key, value) {
      if (key === kernel.CONFIG_META_KEY && metadataFailurePending) {
        metadataFailurePending = false;
        throw new Error("metadata maintenance failed");
      }
      storedValues.set(key, String(value));
    },
    async delete(key) {
      storedValues.delete(key);
    },
  };
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "runtime-config-prime" };
  await getRuntimeConfig(env);

  await assert.rejects(
    kernel.persistRuntimeConfig({ pingCacheMinutes: 20 }, { env, kv }),
    /metadata maintenance failed/,
  );

  assert.equal(JSON.parse(storedValues.get(kernel.CONFIG_KEY)).pingCacheMinutes, 10);
  assert.equal(storedValues.has(kernel.CONFIG_SNAPSHOTS_KEY), false);
  assert.equal(storedValues.has(kernel.CONFIG_SNAPSHOTS_META_KEY), false);
  invalidateRuntimeConfigCache();
  assert.equal((await getRuntimeConfig(env)).pingCacheMinutes, 10);
  invalidateRuntimeConfigCache();
});

test("host-prefix CNAME targets normalize at config and node boundaries", async () => {
  const { kv } = createInMemoryKvStore({ [kernel.CONFIG_KEY]: {} });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "host-prefix-normalize" };
  const config = await kernel.persistRuntimeConfig(
    {
      defaultHostPrefixCnameTarget: "  Global.Target.Example.  ",
    },
    { env, kv },
  );
  assert.equal(config.defaultHostPrefixCnameTarget, "global.target.example");

  const hostPrefixNode = kernel.normalizeNode("alpha", {
    target: "https://origin.test",
    entryMode: "host_prefix",
    hostPrefixCnameTarget: "  Node.Target.Example.  ",
  }).data;
  assert.equal(hostPrefixNode.hostPrefixCnameTarget, "node.target.example");

  const kvRouteNode = kernel.normalizeNode("alpha", {
    target: "https://origin.test",
    entryMode: "kv_route",
    hostPrefixCnameTarget: "node.target.example",
  }).data;
  assert.equal(kvRouteNode.hostPrefixCnameTarget, "");
});

test("invalid global host-prefix CNAME targets are rejected before persistence", async () => {
  const { kv } = createInMemoryKvStore({ [kernel.CONFIG_KEY]: {} });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "host-prefix-invalid" };
  const invalidTargets = [
    "https://target.example",
    "target.example:443",
    "target.example/path",
    "*.target.example",
    "target example",
    "192.0.2.1",
  ];

  for (const defaultHostPrefixCnameTarget of invalidTargets) {
    await assert.rejects(
      kernel.persistRuntimeConfig({ defaultHostPrefixCnameTarget }, { env, kv }),
      (error) =>
        error?.code === "HOST_PREFIX_CNAME_TARGET_INVALID" &&
        error?.details?.field === "defaultHostPrefixCnameTarget",
    );
  }
});

test("host-prefix node write entrypoints reject incomplete DNS configuration before mutation", async () => {
  const entrypoints = [
    {
      name: "save",
      invoke(config, context) {
        return adminActions.saveOrImport(
          {
            name: "alpha",
            target: "https://origin.test",
            entryMode: "host_prefix",
          },
          { ...context, action: "save" },
        );
      },
    },
    {
      name: "node-import",
      invoke(config, context) {
        return adminActions.saveOrImport(
          {
            nodes: [{ name: "alpha", target: "https://origin.test", entryMode: "host_prefix" }],
          },
          { ...context, action: "import" },
        );
      },
    },
    {
      name: "full-import",
      invoke(config, context) {
        return adminActions.importFull(
          {
            config,
            nodes: [{ name: "alpha", target: "https://origin.test", entryMode: "host_prefix" }],
          },
          context,
        );
      },
    },
  ];
  const requiredConfig = { cfZoneId: "zone-id", cfApiToken: "api-token" };

  for (const entrypoint of entrypoints) {
    for (const missingField of ["HOST", "cfZoneId", "cfApiToken"]) {
      const config = { ...requiredConfig };
      if (missingField !== "HOST") delete config[missingField];
      const { kv, storedValues, putKeys, deleteKeys } = createInMemoryKvStore({
        [kernel.CONFIG_KEY]: config,
      });
      const env = {
        ENI_KV: kv,
        ...(missingField === "HOST" ? {} : { HOST: "proxy.example" }),
        __CONFIG_CACHE_NAMESPACE: `host-prefix-required-${entrypoint.name}-${missingField}`,
      };
      invalidateRuntimeConfigCache();

      try {
        await assert.rejects(
          entrypoint.invoke(config, { env, ctx: null, kv }),
          (error) =>
            error?.code === "HOST_PREFIX_DNS_CONFIG_REQUIRED" &&
            error?.status === 400 &&
            error?.details?.missingFields?.includes(missingField),
        );
        assert.equal(storedValues.has(`${kernel.PREFIX}alpha`), false);
        assert.deepEqual(putKeys, []);
        assert.deepEqual(deleteKeys, []);
      } finally {
        invalidateRuntimeConfigCache();
      }
    }
  }
});

test("node imports reject an oversized batch atomically before KV mutation", async () => {
  const { kv, storedValues, putKeys, deleteKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {},
    [`${kernel.PREFIX}existing`]: {
      target: "https://existing.test",
      lines: [{ id: "line-1", target: "https://existing.test" }],
    },
  });
  const response = await adminActions.saveOrImport(
    {
      nodes: [
        {
          name: "valid",
          target: "https://valid.test",
          lines: [{ id: "line-1", target: "https://valid.test" }],
        },
        {
          name: "oversized",
          target: "https://origin.test",
          lines: [{ id: "line-1", target: "https://origin.test" }],
          remark: "界".repeat(1400),
        },
      ],
    },
    { action: "import", env: { ENI_KV: kv }, ctx: null, kv },
  );
  const payload = await response.json();

  assert.equal(response.status, 400);
  assert.equal(payload.error.code, "NODE_RESOURCE_LIMIT_EXCEEDED");
  assert.equal(payload.error.details.nodeName, "oversized");
  assert.equal(payload.error.details.field, "remark");
  assert.ok(payload.error.details.actual > payload.error.details.limit);
  assert.equal(storedValues.has(`${kernel.PREFIX}valid`), false);
  assert.equal(storedValues.has(`${kernel.PREFIX}oversized`), false);
  assert.deepEqual(putKeys, []);
  assert.deepEqual(deleteKeys, []);
});

test("host-prefix node writes reject malformed HOST without reflecting its value", async () => {
  const invalidHosts = [
    "https://proxy.example/",
    "user@proxy.example",
    "proxy.example:443",
    "proxy.example/path",
    "proxy.example?query=1",
    "proxy.example#fragment",
    "*.proxy.example",
    "proxy_example",
    "proxy..example",
    "192.0.2.1",
  ];

  for (const [index, HOST] of invalidHosts.entries()) {
    const { kv, storedValues, putKeys } = createInMemoryKvStore({
      [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
    });
    const env = {
      ENI_KV: kv,
      HOST,
      __CONFIG_CACHE_NAMESPACE: `host-prefix-invalid-host-${index}`,
    };
    invalidateRuntimeConfigCache();

    try {
      await assert.rejects(
        adminActions.saveOrImport(
          {
            name: "alpha",
            target: "https://origin.test",
            entryMode: "host_prefix",
          },
          { action: "save", env, ctx: null, kv },
        ),
        (error) =>
          error?.code === "HOST_PREFIX_HOST_INVALID" &&
          error?.status === 400 &&
          error?.details?.field === "HOST" &&
          !Object.values(error.details).includes(HOST),
      );
      assert.equal(storedValues.has(`${kernel.PREFIX}alpha`), false);
      assert.deepEqual(putKeys, []);
    } finally {
      invalidateRuntimeConfigCache();
    }
  }
});

test("enabling host-prefix proxy rejects malformed HOST before config persistence", async () => {
  const { kv, storedValues, putKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      enableHostPrefixProxy: false,
      cfZoneId: "zone-id",
      cfApiToken: "api-token",
    },
  });
  const env = {
    ENI_KV: kv,
    HOST: "https://proxy.example/",
    __CONFIG_CACHE_NAMESPACE: "host-prefix-invalid-host-config-enable",
  };
  invalidateRuntimeConfigCache();

  try {
    await assert.rejects(
      kernel.persistRuntimeConfig(
        {
          enableHostPrefixProxy: true,
          cfZoneId: "zone-id",
          cfApiToken: "api-token",
        },
        { env, kv },
      ),
      (error) =>
        error?.code === "HOST_PREFIX_HOST_INVALID" &&
        error?.status === 400 &&
        error?.details?.field === "HOST",
    );
    assert.equal(JSON.parse(storedValues.get(kernel.CONFIG_KEY)).enableHostPrefixProxy, false);
    assert.deepEqual(putKeys, []);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("host-prefix HOST canonicalization accepts case whitespace and one trailing dot", async () => {
  const { kv, storedValues } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
  });
  const env = {
    ENI_KV: kv,
    HOST: " Proxy.Example. ",
    __CONFIG_CACHE_NAMESPACE: "host-prefix-host-canonicalization",
  };
  const dns = createCloudflareDnsFetch();
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals({ fetch: dns.fetch }, () =>
      adminActions.saveOrImport(
        {
          name: "alpha",
          target: "https://origin.test",
          entryMode: "host_prefix",
        },
        { action: "save", env, ctx: null, kv },
      ),
    );
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).entryMode, "host_prefix");
    assert.deepEqual(getComparableDnsRecords(dns.records), [
      {
        name: "alpha.proxy.example",
        type: "CNAME",
        content: "proxy.example",
        ttl: 1,
        proxied: false,
      },
    ]);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("partial host-prefix updates require readiness while downgrade remains available", async () => {
  const { kv, storedValues } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
    [`${kernel.PREFIX}alpha`]: { target: "https://old-origin.test", entryMode: "host_prefix" },
  });
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "host-prefix-partial-update",
  };
  invalidateRuntimeConfigCache();

  try {
    await assert.rejects(
      adminActions.saveOrImport(
        {
          name: "alpha",
          originalName: "alpha",
          target: "https://new-origin.test",
        },
        { action: "save", env, ctx: null, kv },
      ),
      (error) =>
        error?.code === "HOST_PREFIX_DNS_CONFIG_REQUIRED" &&
        error?.details?.missingFields?.includes("HOST"),
    );
    assert.equal(
      JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).target,
      "https://old-origin.test",
    );

    const response = await adminActions.saveOrImport(
      {
        name: "alpha",
        originalName: "alpha",
        target: "https://new-origin.test",
        entryMode: "kv_route",
      },
      { action: "save", env, ctx: null, kv },
    );
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).entryMode, "kv_route");
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("host-prefix shortcut node mutations require DNS readiness", async () => {
  const { kv, storedValues, putKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
    [`${kernel.PREFIX}alpha`]: {
      target: "https://origin.test",
      entryMode: "host_prefix",
      mainVideoStreamMode: "inherit",
    },
  });
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "host-prefix-shortcut-readiness",
  };
  invalidateRuntimeConfigCache();

  try {
    await assert.rejects(
      adminActions.saveMainVideoStreamPolicyShortcuts(
        { selectedNodeNames: ["alpha"] },
        { env, ctx: null, kv },
      ),
      (error) =>
        error?.code === "HOST_PREFIX_DNS_CONFIG_REQUIRED" &&
        error?.details?.missingFields?.includes("HOST"),
    );
    assert.equal(
      JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).mainVideoStreamMode,
      "inherit",
    );
    assert.deepEqual(putKeys, []);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("full import validates host-prefix nodes with secrets merged from current config", async () => {
  const currentConfig = { cfZoneId: "zone-id", cfApiToken: "api-token", pingCacheMinutes: 10 };
  const { kv, storedValues } = createInMemoryKvStore({ [kernel.CONFIG_KEY]: currentConfig });
  const env = {
    ENI_KV: kv,
    HOST: "proxy.example",
    __CONFIG_CACHE_NAMESPACE: "host-prefix-full-import-merged-secrets",
  };
  const dns = createCloudflareDnsFetch();
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals({ fetch: dns.fetch }, () =>
      adminActions.importFull(
        {
          config: { cfZoneId: "zone-id", pingCacheMinutes: 20 },
          nodes: [{ name: "alpha", target: "https://origin.test", entryMode: "host_prefix" }],
        },
        { env, ctx: null, kv },
      ),
    );
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(storedValues.get(kernel.CONFIG_KEY)).cfApiToken, "api-token");
    assert.equal(JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).entryMode, "host_prefix");
    assert.equal(getComparableDnsRecords(dns.records)[0]?.name, "alpha.proxy.example");
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("host-prefix CNAME target priority is node then global then HOST", () => {
  const hostRoot = "proxy.example";
  const inheritedNode = { target: "https://origin.test", entryMode: "host_prefix" };
  const overriddenNode = {
    ...inheritedNode,
    hostPrefixCnameTarget: "node.target.example",
  };

  const nodeOverridePlan = kernel.buildHostPrefixDnsSyncPlan(
    "",
    null,
    "alpha",
    overriddenNode,
    hostRoot,
    { nextConfig: { defaultHostPrefixCnameTarget: "global.target.example" } },
  );
  assert.equal(nodeOverridePlan.nextCnameTarget, "node.target.example");

  const globalDefaultPlan = kernel.buildHostPrefixDnsSyncPlan(
    "",
    null,
    "alpha",
    inheritedNode,
    hostRoot,
    { nextConfig: { defaultHostPrefixCnameTarget: "global.target.example" } },
  );
  assert.equal(globalDefaultPlan.nextCnameTarget, "global.target.example");

  const hostFallbackPlan = kernel.buildHostPrefixDnsSyncPlan(
    "",
    null,
    "alpha",
    inheritedNode,
    hostRoot,
  );
  assert.equal(hostFallbackPlan.nextCnameTarget, hostRoot);
});

test("host-prefix DNS plans carry forward and rollback CNAME targets", () => {
  const node = { target: "https://origin.test", entryMode: "host_prefix" };
  const plan = kernel.buildHostPrefixDnsSyncPlan("alpha", node, "alpha", node, "proxy.example", {
    previousConfig: { defaultHostPrefixCnameTarget: "old.target.example" },
    nextConfig: { defaultHostPrefixCnameTarget: "new.target.example" },
  });

  assert.equal(plan.previousDnsHost, "alpha.proxy.example");
  assert.equal(plan.nextDnsHost, "alpha.proxy.example");
  assert.equal(plan.previousCnameTarget, "old.target.example");
  assert.equal(plan.nextCnameTarget, "new.target.example");
  assert.deepEqual(plan.steps, [
    {
      type: "upsert",
      host: "alpha.proxy.example",
      cnameTarget: "new.target.example",
    },
  ]);
  assert.deepEqual(plan.rollbackSteps, [
    {
      type: "upsert",
      host: "alpha.proxy.example",
      cnameTarget: "old.target.example",
    },
  ]);
});

test("node summaries retain host-prefix CNAME overrides without changing proxy cache revision", () => {
  const baseNode = {
    target: "https://origin.test",
    entryMode: "host_prefix",
  };
  const firstSummary = kernel.buildNodeSummary("alpha", {
    ...baseNode,
    hostPrefixCnameTarget: "First.Target.Example.",
  }).summary;
  const secondSummary = kernel.buildNodeSummary("alpha", {
    ...baseNode,
    hostPrefixCnameTarget: "second.target.example",
  }).summary;

  assert.equal(firstSummary.hostPrefixCnameTarget, "first.target.example");
  assert.equal(secondSummary.hostPrefixCnameTarget, "second.target.example");
  assert.equal(firstSummary.cacheRevision, secondSummary.cacheRevision);
});

test("global host-prefix CNAME changes sync only nodes that inherit the default", async () => {
  const previousConfig = {
    defaultHostPrefixCnameTarget: "old.target.example",
    cfZoneId: "zone-id",
    cfApiToken: "api-token",
  };
  const { kv, storedValues } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: previousConfig,
    [`${kernel.PREFIX}inherited`]: {
      target: "https://inherited-origin.test",
      entryMode: "host_prefix",
    },
    [`${kernel.PREFIX}overridden`]: {
      target: "https://overridden-origin.test",
      entryMode: "host_prefix",
      hostPrefixCnameTarget: "node.target.example",
    },
    [`${kernel.PREFIX}path-node`]: {
      target: "https://path-origin.test",
      entryMode: "kv_route",
    },
  });
  const env = {
    ENI_KV: kv,
    HOST: "proxy.example",
    __CONFIG_CACHE_NAMESPACE: "cname-global-sync-success",
  };
  const dnsPlans = [];
  const originalPersistHostPrefixDnsSyncPlan = kernel.persistHostPrefixDnsSyncPlan;
  kernel.persistHostPrefixDnsSyncPlan = async (plan) => {
    dnsPlans.push(structuredClone(plan));
    return { changed: true };
  };
  invalidateRuntimeConfigCache();

  try {
    const savedConfig = await kernel.persistRuntimeConfig(
      {
        ...previousConfig,
        defaultHostPrefixCnameTarget: "new.target.example",
      },
      { env, kv },
    );

    assert.equal(savedConfig.defaultHostPrefixCnameTarget, "new.target.example");
    assert.deepEqual(
      dnsPlans.map((plan) => plan.steps),
      [
        [
          {
            type: "upsert",
            host: "inherited.proxy.example",
            cnameTarget: "new.target.example",
          },
        ],
      ],
    );
    assert.equal(
      JSON.parse(storedValues.get(kernel.CONFIG_KEY)).defaultHostPrefixCnameTarget,
      "new.target.example",
    );
  } finally {
    kernel.persistHostPrefixDnsSyncPlan = originalPersistHostPrefixDnsSyncPlan;
    invalidateRuntimeConfigCache();
  }
});

test("global host-prefix CNAME sync rolls back earlier DNS updates before config persistence", async () => {
  const previousConfig = {
    defaultHostPrefixCnameTarget: "old.target.example",
    cfZoneId: "zone-id",
    cfApiToken: "api-token",
  };
  const { kv, storedValues, putKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: previousConfig,
    [`${kernel.PREFIX}alpha`]: {
      target: "https://alpha-origin.test",
      entryMode: "host_prefix",
    },
    [`${kernel.PREFIX}beta`]: {
      target: "https://beta-origin.test",
      entryMode: "host_prefix",
    },
  });
  const env = {
    ENI_KV: kv,
    HOST: "proxy.example",
    __CONFIG_CACHE_NAMESPACE: "cname-global-sync-rollback",
  };
  const dnsSteps = [];
  let forwardPlanCount = 0;
  const originalPersistHostPrefixDnsSyncPlan = kernel.persistHostPrefixDnsSyncPlan;
  kernel.persistHostPrefixDnsSyncPlan = async (plan) => {
    const steps = structuredClone(plan.steps || []);
    dnsSteps.push(steps);
    if (steps[0]?.cnameTarget === "new.target.example") {
      forwardPlanCount += 1;
      if (forwardPlanCount === 2) throw new Error("beta_dns_update_failed");
    }
    return { changed: true };
  };
  invalidateRuntimeConfigCache();

  try {
    await assert.rejects(
      kernel.persistRuntimeConfig(
        {
          ...previousConfig,
          defaultHostPrefixCnameTarget: "new.target.example",
        },
        { env, kv },
      ),
      (error) =>
        error?.message === "beta_dns_update_failed" &&
        error?.details?.hostPrefixDnsSyncedCount === 1 &&
        error?.details?.failedHostPrefixDnsHost === "beta.proxy.example" &&
        error?.details?.rollbackAttempted === true &&
        error?.details?.rollbackSucceeded === true,
    );

    assert.deepEqual(dnsSteps, [
      [
        {
          type: "upsert",
          host: "alpha.proxy.example",
          cnameTarget: "new.target.example",
        },
      ],
      [
        {
          type: "upsert",
          host: "beta.proxy.example",
          cnameTarget: "new.target.example",
        },
      ],
      [
        {
          type: "upsert",
          host: "beta.proxy.example",
          cnameTarget: "old.target.example",
        },
      ],
      [
        {
          type: "upsert",
          host: "alpha.proxy.example",
          cnameTarget: "old.target.example",
        },
      ],
    ]);
    assert.equal(
      JSON.parse(storedValues.get(kernel.CONFIG_KEY)).defaultHostPrefixCnameTarget,
      "old.target.example",
    );
    assert.equal(storedValues.has(kernel.CONFIG_SNAPSHOTS_KEY), false);
    assert.equal(putKeys.includes(kernel.CONFIG_KEY), false);
    assert.equal(putKeys.includes(kernel.CONFIG_SNAPSHOTS_KEY), false);
  } finally {
    kernel.persistHostPrefixDnsSyncPlan = originalPersistHostPrefixDnsSyncPlan;
    invalidateRuntimeConfigCache();
  }
});

test("CNAME sync restores the complete host snapshot after a partial delete failure", async () => {
  const initialRecords = [
    {
      id: "a-1",
      name: "alpha.proxy.example",
      type: "A",
      content: "192.0.2.10",
      ttl: 120,
      proxied: false,
    },
    {
      id: "aaaa-1",
      name: "alpha.proxy.example",
      type: "AAAA",
      content: "2001:db8::10",
      ttl: 300,
      proxied: false,
    },
  ];
  const dns = createCloudflareDnsFetch(initialRecords, {
    failMutationAt: 2,
    failureMessage: "second_delete_failed",
  });
  const { kv } = createInMemoryKvStore();

  await withWorkerGlobals({ fetch: dns.fetch }, async () => {
    await assert.rejects(
      kernel.upsertHostPrefixDnsRecord("alpha.proxy.example", {
        env: { HOST: "proxy.example" },
        kv,
        config: { cfZoneId: "zone-id", cfApiToken: "api-token" },
        cnameTarget: "target.example",
      }),
      (error) =>
        error?.message === "second_delete_failed" &&
        error?.details?.rollbackAttempted === true &&
        error?.details?.rollbackSucceeded === true,
    );
  });

  assert.deepEqual(
    getComparableDnsRecords(dns.records),
    getComparableDnsRecords(new Map(initialRecords.map((record) => [record.id, record]))),
  );
});

test("CNAME sync restores DNS when strict history persistence fails", async () => {
  const initialRecords = [
    {
      id: "cname-1",
      name: "alpha.proxy.example",
      type: "CNAME",
      content: "old.target.example",
      ttl: 60,
      proxied: false,
    },
  ];
  const dns = createCloudflareDnsFetch(initialRecords);
  const historyKey = kernel.getDnsRecordHistoryKey(
    "zone-id",
    kernel.getDnsHostHistoryRecordId("alpha.proxy.example"),
  );
  const { kv } = createInMemoryKvStore({
    [historyKey]: [{ type: "CNAME", content: "old.target.example" }],
  });
  const originalPut = kv.put;
  kv.put = async (key, value) => {
    if (key === historyKey) throw new Error("history_write_failed");
    return await originalPut(key, value);
  };

  await withWorkerGlobals({ fetch: dns.fetch }, async () => {
    await assert.rejects(
      kernel.upsertHostPrefixDnsRecord("alpha.proxy.example", {
        env: { HOST: "proxy.example" },
        kv,
        config: { cfZoneId: "zone-id", cfApiToken: "api-token" },
        cnameTarget: "new.target.example",
      }),
      (error) =>
        error?.message === "history_write_failed" &&
        error?.details?.rollbackAttempted === true &&
        error?.details?.rollbackSucceeded === true,
    );
  });

  assert.deepEqual(
    getComparableDnsRecords(dns.records),
    getComparableDnsRecords(new Map(initialRecords.map((record) => [record.id, record]))),
  );
});

test("CNAME history mutation fails closed when the existing history cannot be read", async () => {
  const initialRecords = [
    {
      id: "cname-1",
      name: "alpha.proxy.example",
      type: "CNAME",
      content: "old.target.example",
      ttl: 60,
      proxied: false,
    },
  ];
  const dns = createCloudflareDnsFetch(initialRecords);
  const historyKey = kernel.getDnsRecordHistoryKey(
    "zone-id",
    kernel.getDnsHostHistoryRecordId("alpha.proxy.example"),
  );
  const { kv, putKeys } = createInMemoryKvStore();
  const originalGet = kv.get;
  kv.get = async (key, options) => {
    if (key === historyKey) throw new Error("history_read_failed");
    return await originalGet(key, options);
  };

  await withWorkerGlobals({ fetch: dns.fetch }, async () => {
    await assert.rejects(
      kernel.upsertHostPrefixDnsRecord("alpha.proxy.example", {
        env: { HOST: "proxy.example" },
        kv,
        config: { cfZoneId: "zone-id", cfApiToken: "api-token" },
        cnameTarget: "new.target.example",
      }),
      (error) =>
        error?.message === "history_read_failed" && error?.details?.rollbackSucceeded === true,
    );
  });

  assert.equal(putKeys.includes(historyKey), false);
  assert.deepEqual(
    getComparableDnsRecords(dns.records),
    getComparableDnsRecords(new Map(initialRecords.map((record) => [record.id, record]))),
  );
});

test("single-record DNS update restores the previous record when history persistence fails", async () => {
  const initialRecords = [
    {
      id: "cname-1",
      name: "alpha.proxy.example",
      type: "CNAME",
      content: "old.target.example",
      ttl: 60,
      proxied: false,
    },
  ];
  const dns = createCloudflareDnsFetch(initialRecords);
  const historyKey = kernel.getDnsRecordHistoryKey(
    "zone-id",
    kernel.getDnsHostHistoryRecordId("alpha.proxy.example"),
  );
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
    [historyKey]: [{ type: "CNAME", content: "old.target.example" }],
  });
  const originalPut = kv.put;
  kv.put = async (key, value) => {
    if (key === historyKey) throw new Error("history_write_failed");
    return await originalPut(key, value);
  };
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "single-dns-update-history-rollback" };
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals({ fetch: dns.fetch }, () =>
      adminActions.updateDnsRecord(
        {
          recordId: "cname-1",
          host: "alpha.proxy.example",
          type: "CNAME",
          content: "new.target.example",
        },
        {
          env,
          kv,
          request: new Request("https://proxy.example/admin", {
            headers: { "X-Admin-Confirm": "updateDnsRecord" },
          }),
        },
      ),
    );
    const payload = await response.json();

    assert.equal(response.status, 400);
    assert.equal(payload.error.code, "CF_DNS_UPDATE_FAILED");
    assert.equal(payload.error.details.reason, "history_write_failed");
    assert.equal(payload.error.details.rollbackAttempted, true);
    assert.equal(payload.error.details.rollbackSucceeded, true);
    assert.equal(payload.error.details.rollbackError, "");
    assert.deepEqual(
      getComparableDnsRecords(dns.records),
      getComparableDnsRecords(new Map(initialRecords.map((record) => [record.id, record]))),
    );
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("single-record DNS update reports a failed history compensation", async () => {
  const initialRecords = [
    {
      id: "cname-1",
      name: "alpha.proxy.example",
      type: "CNAME",
      content: "old.target.example",
      ttl: 60,
      proxied: false,
    },
  ];
  const dns = createCloudflareDnsFetch(initialRecords, {
    failMutationAt: 2,
    failureMessage: "dns_rollback_failed",
  });
  const historyKey = kernel.getDnsRecordHistoryKey(
    "zone-id",
    kernel.getDnsHostHistoryRecordId("alpha.proxy.example"),
  );
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
    [historyKey]: [{ type: "CNAME", content: "old.target.example" }],
  });
  const originalPut = kv.put;
  kv.put = async (key, value) => {
    if (key === historyKey) throw new Error("history_write_failed");
    return await originalPut(key, value);
  };
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "single-dns-update-history-rollback-failure",
  };
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals({ fetch: dns.fetch }, () =>
      adminActions.updateDnsRecord(
        {
          recordId: "cname-1",
          host: "alpha.proxy.example",
          type: "CNAME",
          content: "new.target.example",
        },
        {
          env,
          kv,
          request: new Request("https://proxy.example/admin", {
            headers: { "X-Admin-Confirm": "updateDnsRecord" },
          }),
        },
      ),
    );
    const payload = await response.json();

    assert.equal(response.status, 400);
    assert.equal(payload.error.details.reason, "history_write_failed");
    assert.equal(payload.error.details.rollbackAttempted, true);
    assert.equal(payload.error.details.rollbackSucceeded, false);
    assert.equal(payload.error.details.rollbackError, "dns_rollback_failed");
    assert.equal(dns.records.get("cname-1").content, "new.target.example");
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("single-record DNS create deletes the new record when history persistence fails", async () => {
  const dns = createCloudflareDnsFetch([]);
  const historyKey = kernel.getDnsRecordHistoryKey(
    "zone-id",
    kernel.getDnsHostHistoryRecordId("alpha.proxy.example"),
  );
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { cfZoneId: "zone-id", cfApiToken: "api-token" },
  });
  const originalPut = kv.put;
  kv.put = async (key, value) => {
    if (key === historyKey) throw new Error("history_write_failed");
    return await originalPut(key, value);
  };
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "single-dns-create-history-rollback" };
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals({ fetch: dns.fetch }, () =>
      adminActions.updateDnsRecord(
        {
          host: "alpha.proxy.example",
          type: "CNAME",
          content: "new.target.example",
        },
        {
          env,
          kv,
          request: new Request("https://proxy.example/admin", {
            headers: { "X-Admin-Confirm": "createDnsRecord" },
          }),
        },
      ),
    );
    const payload = await response.json();

    assert.equal(response.status, 400);
    assert.equal(payload.error.details.rollbackAttempted, true);
    assert.equal(payload.error.details.rollbackSucceeded, true);
    assert.equal(dns.records.size, 0);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("node rollback restores KV even when DNS compensation fails", async () => {
  const { kv, storedValues } = createInMemoryKvStore({
    [`${kernel.PREFIX}alpha`]: { target: "https://new-origin.test", entryMode: "host_prefix" },
  });
  const mutation = {
    previousName: "alpha",
    previousNode: { target: "https://old-origin.test", entryMode: "host_prefix" },
    nextName: "alpha",
    nextNode: { target: "https://new-origin.test", entryMode: "host_prefix" },
    nodeChanged: true,
    dnsPlan: {
      changed: true,
      rollbackSteps: [
        { type: "upsert", host: "alpha.proxy.example", cnameTarget: "old.target.example" },
      ],
    },
  };
  const originalPersistHostPrefixDnsSyncPlan = kernel.persistHostPrefixDnsSyncPlan;
  kernel.persistHostPrefixDnsSyncPlan = async () => {
    throw new Error("dns_rollback_failed");
  };
  try {
    await assert.rejects(
      kernel.rollbackPreparedNodeMutations([mutation], {
        kv,
        config: { cfZoneId: "zone-id", cfApiToken: "api-token" },
      }),
      /dns:dns_rollback_failed/,
    );
  } finally {
    kernel.persistHostPrefixDnsSyncPlan = originalPersistHostPrefixDnsSyncPlan;
  }

  assert.equal(
    JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)).target,
    "https://old-origin.test",
  );
});

test("active rename mutation rolls back a partial KV write", async () => {
  const previousNode = { target: "https://old-origin.test", entryMode: "kv_route" };
  const nextNode = { target: "https://new-origin.test", entryMode: "kv_route" };
  const { kv, storedValues } = createInMemoryKvStore({
    [`${kernel.PREFIX}alpha`]: previousNode,
  });
  const originalDelete = kv.delete;
  let deleteFailurePending = true;
  kv.delete = async (key) => {
    if (key === `${kernel.PREFIX}alpha` && deleteFailurePending) {
      deleteFailurePending = false;
      throw new Error("rename_delete_failed");
    }
    return await originalDelete(key);
  };

  await assert.rejects(
    kernel.applyPreparedNodeMutations(
      [
        {
          previousName: "alpha",
          previousNode,
          nextName: "beta",
          nextNode,
          nodeChanged: true,
          dnsPlan: null,
        },
      ],
      { kv },
    ),
    (error) =>
      error?.message === "rename_delete_failed" &&
      error?.details?.rollbackAttempted === true &&
      error?.details?.rollbackSucceeded === true,
  );

  assert.deepEqual(JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`)), previousNode);
  assert.equal(storedValues.has(`${kernel.PREFIX}beta`), false);
});

test("full import restores inherited host-prefix DNS after a node index rebuild failure", async () => {
  const previousConfig = {
    cfZoneId: "zone-id",
    cfApiToken: "api-token",
    defaultHostPrefixCnameTarget: "old.target.example",
  };
  const previousNode = {
    target: "https://old-origin.test",
    entryMode: "host_prefix",
  };
  const { kv, storedValues } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: previousConfig,
    [`${kernel.PREFIX}alpha`]: previousNode,
  });
  const dns = createCloudflareDnsFetch([
    {
      id: "cname-1",
      name: "alpha.proxy.example",
      type: "CNAME",
      content: "old.target.example",
      ttl: 1,
      proxied: false,
    },
  ]);
  const env = {
    ENI_KV: kv,
    HOST: "proxy.example",
    __CONFIG_CACHE_NAMESPACE: "full-import-node-rebuild-rollback",
  };
  const originalRebuildNodeIndexesFromKv = kernel.rebuildNodeIndexesFromKv;
  let rebuildCount = 0;
  kernel.rebuildNodeIndexesFromKv = async (...args) => {
    rebuildCount += 1;
    if (rebuildCount === 1) throw new Error("node_index_rebuild_failed");
    return await originalRebuildNodeIndexesFromKv.apply(kernel, args);
  };
  invalidateRuntimeConfigCache();

  try {
    await withWorkerGlobals({ fetch: dns.fetch }, async () => {
      await assert.rejects(
        adminActions.importFull(
          {
            config: {
              ...previousConfig,
              defaultHostPrefixCnameTarget: "new.target.example",
            },
            nodes: [
              {
                name: "alpha",
                target: "https://new-origin.test",
                entryMode: "kv_route",
              },
            ],
          },
          { env, ctx: null, kv },
        ),
        (error) =>
          error?.message === "node_index_rebuild_failed" &&
          error?.details?.nodeRollbackError === "" &&
          error?.details?.configRollbackError === "",
      );
    });

    const restoredConfig = JSON.parse(storedValues.get(kernel.CONFIG_KEY));
    const restoredNode = JSON.parse(storedValues.get(`${kernel.PREFIX}alpha`));
    assert.equal(restoredConfig.defaultHostPrefixCnameTarget, "old.target.example");
    assert.equal(restoredNode.entryMode, "host_prefix");
    assert.equal(restoredNode.target, "https://old-origin.test:443");
    assert.deepEqual(getComparableDnsRecords(dns.records), [
      {
        name: "alpha.proxy.example",
        type: "CNAME",
        content: "old.target.example",
        ttl: 1,
        proxied: false,
      },
    ]);
  } finally {
    kernel.rebuildNodeIndexesFromKv = originalRebuildNodeIndexesFromKv;
    invalidateRuntimeConfigCache();
  }
});

test("node revision refresh runs independently and hot node reads stay in memory", async () => {
  isolateState.NodeCache.clear();
  invalidateNodesRevisionCache();
  const revisionGate = createDeferred();
  const revisionReadStarted = createDeferred();
  let revisionReadCount = 0;
  const kv = {
    async get(key) {
      assert.equal(key, kernel.NODES_INDEX_META_KEY);
      revisionReadCount += 1;
      revisionReadStarted.resolve();
      await revisionGate.promise;
      return { revision: "nodes-r1" };
    },
  };
  const nodeState = getNodeBindingCacheState(kv);

  const firstRevision = kernel.getNodesRevision(kv);
  const secondRevision = kernel.getNodesRevision(kv);
  await revisionReadStarted.promise;
  revisionGate.resolve();
  assert.deepEqual(await Promise.all([firstRevision, secondRevision]), ["nodes-r1", "nodes-r1"]);
  assert.equal(revisionReadCount, 2);

  nodeState.NodeCache.set("alpha", {
    data: { target: "https://origin.test" },
    exp: Date.now() + 60000,
    nodesRevision: "nodes-r1",
  });
  const cachedNode = await kernel.getNode("alpha", { ENI_KV: kv }, null);
  assert.equal(cachedNode.target, "https://origin.test");
  assert.equal(revisionReadCount, 2);
  nodeState.NodeCache.clear();
  invalidateNodesRevisionCache(kv);
});

test("nodes revision cache holds for its TTL instead of re-reading KV every second", async () => {
  // TTL 是 KV 读次数的唯一来源：1s 时每个有流量的 isolate 恒定 1 次读/秒。
  assert.ok(
    Config.Defaults.NodesRevisionCacheTtlMs >= 10 * 1000,
    "NodesRevisionCacheTtlMs must stay widened; 1s re-reads KV on every second of traffic",
  );
  let reads = 0;
  const kv = {
    async get() {
      reads += 1;
      return { revision: `nodes-r${reads}` };
    },
  };
  invalidateNodesRevisionCache(kv);
  const realNow = Date.now;
  let clock = realNow();
  Date.now = () => clock;
  try {
    assert.equal(await kernel.getNodesRevision(kv), "nodes-r1");
    clock += Config.Defaults.NodesRevisionCacheTtlMs - 1;
    assert.equal(await kernel.getNodesRevision(kv), "nodes-r1");
    assert.equal(reads, 1);
    clock += 1;
    assert.equal(await kernel.getNodesRevision(kv), "nodes-r2");
    assert.equal(reads, 2);
  } finally {
    Date.now = realNow;
    invalidateNodesRevisionCache(kv);
  }
});

test("oversized legacy nodes remain readable but bypass node and playback hot caches", async () => {
  const oversizedNode = {
    target: "https://origin.test",
    lines: [{ id: "line-1", name: "Primary", target: "https://origin.test" }],
    remark: "界".repeat(1400),
  };
  const { kv, putKeys } = createInMemoryKvStore({
    [`${kernel.PREFIX}alpha`]: oversizedNode,
  });
  const state = getNodeBindingCacheState(kv);
  const waitUntilTasks = [];
  const env = { ENI_KV: kv };
  const ctx = {
    waitUntil(task) {
      waitUntilTasks.push(task);
    },
  };

  const first = await kernel.getNode("alpha", env, ctx);
  const second = await kernel.getNodeForRead("alpha", env);
  assert.equal(first.remark, oversizedNode.remark);
  assert.equal(second.remark, oversizedNode.remark);
  assert.equal(state.NodeCache.has("alpha"), false);
  assert.equal(state.PlaybackRouteHotCache.has("alpha"), false);
  assert.equal(kernel.buildPlaybackRouteHotSnapshot("alpha", first), null);
  assert.equal(putKeys.includes(`${kernel.PREFIX}alpha`), false);
  assert.equal(waitUntilTasks.length, 0);

  const summary = kernel.normalizeNodeSummaryPayload("alpha", {
    ...first,
    lines: Array.from({ length: 40 }, (_, index) => ({
      id: `line-${index}`,
      target: `https://origin-${index}.test`,
    })),
  });
  assert.equal(summary.lines.length, 32);
});

test("node resource limit checks stay per node record across oversized and normal nodes", async () => {
  const oversizedNode = {
    target: "https://origin.test",
    lines: [{ id: "line-1", name: "Primary", target: "https://origin.test" }],
    remark: "界".repeat(1400),
  };
  const normalNode = {
    target: "https://origin.test",
    lines: [{ id: "line-1", name: "Primary", target: "https://origin.test" }],
    remark: "small",
  };
  const { kv } = createInMemoryKvStore({
    [`${kernel.PREFIX}alpha`]: oversizedNode,
    [`${kernel.PREFIX}beta`]: normalNode,
  });
  const state = getNodeBindingCacheState(kv);
  const env = { ENI_KV: kv };
  const ctx = { waitUntil() {} };

  await kernel.getNode("alpha", env, ctx);
  assert.equal(state.NodeCache.has("alpha"), false);

  const beta = await kernel.getNode("beta", env, ctx);
  assert.equal(beta.remark, "small");
  assert.equal(state.NodeCache.has("beta"), true);
  assert.equal(state.NodeCache.get("beta").data, beta);
});

test("node revision read failures are retried instead of negative-cached", async () => {
  invalidateNodesRevisionCache();
  let revisionReadCount = 0;
  const kv = {
    async get(key) {
      assert.equal(key, kernel.NODES_INDEX_META_KEY);
      revisionReadCount += 1;
      if (revisionReadCount === 1) throw new Error("transient revision failure");
      return { revision: "nodes-r2" };
    },
  };
  const nodeState = getNodeBindingCacheState(kv);

  assert.equal(await kernel.getNodesRevision(kv), "");
  assert.equal(nodeState.NodesRevisionCache, null);
  assert.equal(await kernel.getNodesRevision(kv), "nodes-r2");
  assert.equal(revisionReadCount, 2);
  invalidateNodesRevisionCache(kv);
});

test("getNode reads node record and nodes revision in parallel on cache miss", async () => {
  const nodeGate = createDeferred();
  const bothStarted = createDeferred();
  const startedKeys = [];
  const kv = {
    async get(key) {
      startedKeys.push(key);
      if (
        startedKeys.includes(`${kernel.PREFIX}parallel-alpha`) &&
        startedKeys.includes(kernel.NODES_INDEX_META_KEY)
      )
        bothStarted.resolve();
      if (key === `${kernel.PREFIX}parallel-alpha`) {
        await nodeGate.promise;
        return { target: "https://origin.test" };
      }
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r9" };
      return null;
    },
    async put() {},
  };
  invalidateNodesRevisionCache(kv);
  const state = getNodeBindingCacheState(kv);
  state.NodeCache.clear();
  const pendingNode = kernel.getNode("parallel-alpha", { ENI_KV: kv }, { waitUntil() {} });
  await Promise.race([
    bothStarted.promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("expected node and revision reads in parallel")), 500),
    ),
  ]);
  assert.ok(startedKeys.includes(`${kernel.PREFIX}parallel-alpha`));
  assert.ok(startedKeys.includes(kernel.NODES_INDEX_META_KEY));
  nodeGate.resolve();
  const loaded = await pendingNode;
  assert.equal(loaded?.target, "https://origin.test:443");
  assert.equal(state.NodeCache.get("parallel-alpha")?.nodesRevision, "nodes-r9");
  state.NodeCache.clear();
  invalidateNodesRevisionCache(kv);
});

test("node writes prevent older positive and negative reads from refilling memory", async () => {
  for (const [nodeName, storedNode] of [
    ["stale-positive", { target: "https://old-origin.test" }],
    ["stale-negative", null],
  ]) {
    isolateState.NodeCache.clear();
    invalidateNodesRevisionCache();
    const entityReadStarted = createDeferred();
    const entityReadGate = createDeferred();
    const kv = {
      async get(key) {
        if (key === `${kernel.PREFIX}${nodeName}`) {
          entityReadStarted.resolve();
          await entityReadGate.promise;
          return storedNode;
        }
        throw new Error(`unexpected KV read: ${key}`);
      },
    };
    const nodeState = getNodeBindingCacheState(kv);

    const staleRead = kernel.getNode(nodeName, { ENI_KV: kv }, null);
    await entityReadStarted.promise;
    kernel.invalidateNodeCaches(nodeName, { kv, invalidateList: true });
    entityReadGate.resolve();

    assert.equal(await staleRead, null);
    assert.equal(nodeState.NodeCache.has(nodeName), false);
    invalidateNodesRevisionCache(kv);
  }
});

test("evicted node generations cannot revive an older cold read", async () => {
  isolateState.NodeCache.clear();
  isolateState.NodeCacheGenerations.clear();
  const entityReadStarted = createDeferred();
  const entityReadGate = createDeferred();
  const kv = {
    async get(key) {
      if (key === `${kernel.PREFIX}alpha`) {
        entityReadStarted.resolve();
        await entityReadGate.promise;
        return { target: "https://stale-origin.test" };
      }
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r1" };
      throw new Error(`unexpected KV read: ${key}`);
    },
  };
  const database = { ...kernel };
  database.upsertNodeSummaryEntry = async () => null;
  const nodeState = getNodeBindingCacheState(kv);

  const staleRead = database.getNode("alpha", { ENI_KV: kv }, null);
  await entityReadStarted.promise;
  database.invalidateNodeCaches(
    ["alpha", ...Array.from({ length: 5000 }, (_, index) => `generation-churn-${index}`)],
    { kv },
  );
  assert.equal(nodeState.NodeCacheGenerations.has("alpha"), false);
  entityReadGate.resolve();

  assert.equal(await staleRead, null);
  assert.equal(nodeState.NodeCache.has("alpha"), false);
  nodeState.NodeCache.clear();
  nodeState.NodeCacheGenerations.clear();
});

test("unrelated node invalidation does not cancel another node's cold read", async () => {
  const entityReadStarted = createDeferred();
  const entityReadGate = createDeferred();
  const kv = {
    async get(key) {
      if (key === `${kernel.PREFIX}alpha`) {
        entityReadStarted.resolve();
        await entityReadGate.promise;
        return { target: "https://origin.test" };
      }
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r1" };
      throw new Error(`unexpected KV read: ${key}`);
    },
    async put() {},
  };
  const nodeState = getNodeBindingCacheState(kv);
  const nodeOperations = { ...kernel };
  Object.assign(nodeOperations, defineNodeRepositoryMethods({}, nodeOperations));
  nodeOperations.upsertNodeSummaryEntry = async () => null;

  const alphaRead = nodeOperations.getNode("alpha", { ENI_KV: kv }, null);
  await entityReadStarted.promise;
  nodeOperations.invalidateNodeCaches("beta", { kv, invalidateList: true });
  entityReadGate.resolve();

  const alphaNode = await alphaRead;
  assert.equal(new URL(alphaNode.target).hostname, "origin.test");
  assert.equal(nodeState.NodeCache.get("alpha")?.data, alphaNode);
  nodeState.NodeCache.clear();
  nodeState.NodeCacheGenerations.clear();
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("stale node-summary reads cannot refill invalidated list caches", async () => {
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  const summaryReadStarted = createDeferred();
  const summaryReadGate = createDeferred();
  const alphaSummary = kernel.buildNodeSummary("alpha", { target: "https://origin.test" }).summary;
  assert.ok(alphaSummary);
  const kv = {
    async get(key) {
      assert.equal(key, kernel.NODES_SUMMARY_INDEX_KEY);
      summaryReadStarted.resolve();
      await summaryReadGate.promise;
      return [alphaSummary];
    },
  };

  const nodeState = getNodeBindingCacheState(kv);
  const staleRead = kernel.getNodesSummaryIndex(kv, { useCache: false });
  await summaryReadStarted.promise;
  invalidateNodesRevisionCache(kv);
  summaryReadGate.resolve();

  const summaries = await staleRead;
  assert.deepEqual(
    summaries.map((node) => node.name),
    ["alpha"],
  );
  assert.equal(nodeState.NodesListCache, null);
  assert.equal(nodeState.NodesIndexCache, null);
  invalidateNodesRevisionCache(kv);
});

test("node-index mutations do not block behind an unsettled prior write", async () => {
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  const oldWriteStarted = createDeferred();
  const oldWriteGate = createDeferred();
  const storedValues = new Map();
  const putKeys = [];
  let putCount = 0;
  const kv = {
    async put(key, value) {
      putCount += 1;
      putKeys.push(key);
      if (putCount === 1) {
        oldWriteStarted.resolve();
        await oldWriteGate.promise;
      }
      storedValues.set(key, value);
    },
  };
  const database = { ...kernel };
  database.readRevisionMeta = async () => ({
    revision: "nodes-base",
    updatedAt: "2026-07-01T00:00:00.000Z",
    hash: "",
    count: 0,
    indexHash: "",
    fullIndexHash: "",
  });

  const oldMutation = database.persistNodesIndex(["old"], { kv });
  await oldWriteStarted.promise;
  await database.persistNodesIndex(["fresh"], { kv });
  assert.equal(putCount, 3);

  oldWriteGate.resolve();
  await oldMutation;

  const nodeState = getNodeBindingCacheState(kv);
  assert.equal("NodeIndexMutationChain" in nodeState, false);
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("node-summary upserts merge without relying on a mutation chain", async () => {
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  const storedValues = new Map([
    [kernel.NODES_SUMMARY_INDEX_KEY, JSON.stringify([])],
    [
      kernel.NODES_INDEX_META_KEY,
      JSON.stringify(
        kernel.buildNodesIndexMeta([], [], {
          updatedAt: "2026-07-01T00:00:00.000Z",
        }),
      ),
    ],
  ]);
  const kv = {
    async get(key, options = {}) {
      const stored = storedValues.get(key);
      if (options.type === "json" && typeof stored === "string") return JSON.parse(stored);
      return stored ?? null;
    },
    async put(key, value) {
      storedValues.set(key, value);
    },
  };
  const nodeState = getNodeBindingCacheState(kv);

  const alpha = await kernel.upsertNodeSummaryEntry(
    "alpha",
    { target: "https://alpha-origin.test" },
    { kv },
  );
  const beta = await kernel.upsertNodeSummaryEntry(
    "beta",
    { target: "https://beta-origin.test" },
    { kv },
  );

  assert.deepEqual([alpha.name, beta.name], ["alpha", "beta"]);
  const storedNames = JSON.parse(storedValues.get(kernel.NODES_SUMMARY_INDEX_KEY)).map(
    (node) => node.name,
  );
  assert.deepEqual(storedNames, ["alpha", "beta"]);
  assert.deepEqual(
    nodeState.NodesListCache?.data.map((node) => node.name),
    ["alpha", "beta"],
  );
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("node-index rebuilds do not block behind an unsettled prior rebuild", async () => {
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  const firstListStarted = createDeferred();
  const firstListGate = createDeferred();
  const storedValues = new Map([
    [`${kernel.PREFIX}alpha`, JSON.stringify({ target: "https://alpha-origin.test" })],
    [kernel.NODES_SUMMARY_INDEX_KEY, JSON.stringify([])],
    [
      kernel.NODES_INDEX_META_KEY,
      JSON.stringify(
        kernel.buildNodesIndexMeta([], [], {
          updatedAt: "2026-07-01T00:00:00.000Z",
        }),
      ),
    ],
  ]);
  let listCount = 0;
  const kv = {
    async get(key, options = {}) {
      const stored = storedValues.get(key);
      if (options.type === "json" && typeof stored === "string") return JSON.parse(stored);
      return stored ?? null;
    },
    async put(key, value) {
      storedValues.set(key, value);
    },
    async list({ prefix }) {
      listCount += 1;
      const keys = [...storedValues.keys()]
        .filter((key) => key.startsWith(prefix))
        .map((name) => ({ name }));
      if (listCount === 1) {
        firstListStarted.resolve();
        await firstListGate.promise;
      }
      return { keys, list_complete: true };
    },
  };

  const olderRebuild = kernel.rebuildNodeIndexesFromKv(kv);
  await firstListStarted.promise;
  storedValues.set(`${kernel.PREFIX}beta`, JSON.stringify({ target: "https://beta-origin.test" }));
  const fresherState = await kernel.rebuildNodeIndexesFromKv(kv);
  assert.equal(listCount, 2);
  assert.deepEqual(fresherState.index, ["alpha", "beta"]);
  firstListGate.resolve();

  const olderState = await olderRebuild;
  assert.deepEqual(olderState.index, ["alpha"]);
  const storedNames = JSON.parse(storedValues.get(kernel.NODES_SUMMARY_INDEX_KEY)).map(
    (node) => node.name,
  );
  assert.deepEqual(storedNames, ["alpha"]);
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
});

test("node-index writes reject incomplete entity truth-source reads", async () => {
  const runRejectedWrite = async (operation) => {
    isolateState.NodesListCache = null;
    isolateState.NodesIndexCache = null;
    invalidateNodesRevisionCache();
    const writes = [];
    const kv = {
      async get(key) {
        if (key === kernel.NODES_SUMMARY_INDEX_KEY) return null;
        if (key === `${kernel.PREFIX}alpha`) return { target: "https://alpha-origin.test" };
        if (key === `${kernel.PREFIX}beta`) throw new Error("temporary kv read failure");
        return null;
      },
      async put(key, value) {
        writes.push([key, value]);
      },
      async list() {
        return {
          keys: [{ name: `${kernel.PREFIX}alpha` }, { name: `${kernel.PREFIX}beta` }],
          list_complete: true,
        };
      },
    };

    await assert.rejects(operation(kv), (error) => error?.code === "KV_READ_FAILED");
    assert.deepEqual(writes, []);
  };

  await runRejectedWrite((kv) => kernel.rebuildNodeIndexesFromKv(kv));
  await runRejectedWrite((kv) =>
    kernel.upsertNodeSummaryEntry(
      "gamma",
      {
        target: "https://gamma-origin.test",
      },
      { kv },
    ),
  );
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
});

test("stale revision candidates cannot overwrite current node-index metadata", async () => {
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  const storedValues = new Map();
  const kv = {
    async get(key, options = {}) {
      const stored = storedValues.get(key);
      if (options.type === "json" && typeof stored === "string") return JSON.parse(stored);
      return stored ?? null;
    },
    async put(key, value) {
      storedValues.set(key, value);
    },
  };
  const freshSummary = kernel.buildNodeSummary("fresh", {
    target: "https://fresh-origin.test",
  }).summary;
  const staleSummary = kernel.buildNodeSummary("stale", {
    target: "https://stale-origin.test",
  }).summary;
  await kernel.persistNodesSummaryIndex([freshSummary], { kv });
  const freshMeta = JSON.parse(storedValues.get(kernel.NODES_INDEX_META_KEY));

  const ensuredMeta = await kernel.ensureNodesIndexMeta(kv, {
    index: ["stale"],
    nodes: [staleSummary],
  });

  const storedMeta = JSON.parse(storedValues.get(kernel.NODES_INDEX_META_KEY));
  const nodeState = getNodeBindingCacheState(kv);
  assert.equal(ensuredMeta.revision, freshMeta.revision);
  assert.equal(storedMeta.revision, freshMeta.revision);
  assert.equal(nodeState.NodesRevisionCache?.revision, freshMeta.revision);
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("concurrent proxy cold reads complete independently without cross-request promises", async () => {
  isolateState.NodeCache.clear();
  isolateState.NodeCacheGenerations.clear();
  invalidateNodesRevisionCache();
  const entityReadStarted = createDeferred();
  const entityReadGate = createDeferred();
  let entityReadCount = 0;
  const kv = {
    async get(key) {
      if (key === `${kernel.PREFIX}alpha`) {
        entityReadCount += 1;
        entityReadStarted.resolve();
        await entityReadGate.promise;
        return { target: "https://origin.test" };
      }
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r1" };
      throw new Error(`unexpected KV read: ${key}`);
    },
    async put() {},
  };
  const nodeOperations = { ...kernel };
  Object.assign(nodeOperations, defineNodeRepositoryMethods({}, nodeOperations));
  nodeOperations.upsertNodeSummaryEntry = async () => null;

  const coldReads = Array.from({ length: 10 }, () =>
    nodeOperations.getNode("alpha", { ENI_KV: kv }, null),
  );
  await entityReadStarted.promise;
  entityReadGate.resolve();

  const nodes = await Promise.all(coldReads);
  assert.equal(
    nodes.every((node) => new URL(node.target).hostname === "origin.test"),
    true,
  );
  assert.equal(entityReadCount, 10);
  await nodeOperations.getNode("alpha", { ENI_KV: kv }, null);
  assert.equal(entityReadCount, 10);
  isolateState.NodeCache.clear();
  isolateState.NodeCacheGenerations.clear();
  invalidateNodesRevisionCache();
});

test("node entity and summary caches are isolated by KV binding", async () => {
  const createKv = (nodeName, target) => {
    const summary = kernel.buildNodeSummary(nodeName, { target }).summary;
    let entityReads = 0;
    let summaryReads = 0;
    return {
      kv: {
        async get(key) {
          if (key === `${kernel.PREFIX}${nodeName}`) {
            entityReads += 1;
            return { target };
          }
          if (key === kernel.NODES_SUMMARY_INDEX_KEY) {
            summaryReads += 1;
            return [summary];
          }
          if (key === kernel.NODES_INDEX_META_KEY) return { revision: `${nodeName}-revision` };
          return null;
        },
        async put() {},
      },
      reads: () => ({ entityReads, summaryReads }),
    };
  };
  const first = createKv("alpha", "https://first-origin.test");
  const second = createKv("alpha", "https://second-origin.test");
  const nodeOperations = { ...kernel };
  Object.assign(nodeOperations, defineNodeRepositoryMethods({}, nodeOperations));
  nodeOperations.upsertNodeSummaryEntry = async () => null;

  const firstNode = await nodeOperations.getNode("alpha", { ENI_KV: first.kv }, null);
  const secondNode = await nodeOperations.getNode("alpha", { ENI_KV: second.kv }, null);
  assert.equal(new URL(firstNode.target).hostname, "first-origin.test");
  assert.equal(new URL(secondNode.target).hostname, "second-origin.test");
  assert.equal(first.reads().entityReads, 1);
  assert.equal(second.reads().entityReads, 1);

  assert.deepEqual(
    (await nodeOperations.getNodesSummaryIndex(first.kv)).map((node) => node.name),
    ["alpha"],
  );
  assert.deepEqual(
    (await nodeOperations.getNodesSummaryIndex(second.kv)).map((node) => node.name),
    ["alpha"],
  );
  assert.equal(first.reads().summaryReads, 1);
  assert.equal(second.reads().summaryReads, 1);
  assert.notEqual(getNodeBindingCacheState(first.kv), getNodeBindingCacheState(second.kv));
});

test("node cache fallback state never reuses the latest KV binding", () => {
  const kv = {};
  const boundState = getNodeBindingCacheState(kv);
  const fallbackState = getNodeBindingCacheState();
  boundState.NodeCache.set("alpha", { data: { target: "https://origin.test" } });

  assert.notEqual(fallbackState, boundState);
  assert.equal(fallbackState.NodeCache.has("alpha"), false);
});

test("access-log queues remain isolated by D1 binding", () => {
  const firstDb = {};
  const secondDb = {};
  const context = { waitUntil() {} };
  const config = { logEnabled: true, logWriteMode: "all", logWriteDelayMinutes: 5 };
  const firstState = logBindingStates.get(firstDb);
  const secondState = logBindingStates.get(secondDb);
  firstState.LogQueue.length = 0;
  secondState.LogQueue.length = 0;

  testPlatform.fetch.logger.record({ DB: firstDb }, context, {
    runtimeConfig: config,
    nodeName: "first",
    requestPath: "/System/Info",
    requestMethod: "GET",
    statusCode: 500,
  });
  testPlatform.fetch.logger.record({ DB: secondDb }, context, {
    runtimeConfig: config,
    nodeName: "second",
    requestPath: "/System/Ping",
    requestMethod: "GET",
    statusCode: 500,
  });

  assert.equal(firstState.LogQueue.length, 1);
  assert.equal(secondState.LogQueue.length, 1);
  assert.equal(firstState.LogQueue[0].nodeName, "first");
  assert.equal(secondState.LogQueue[0].nodeName, "second");
});

test("log config fallback reads the matching KV binding cache", async () => {
  invalidateRuntimeConfigCache();
  const firstDb = {};
  const secondDb = {};
  const context = { waitUntil() {} };
  const firstEnv = {
    DB: firstDb,
    ENI_KV: {
      async get() {
        return { logEnabled: false };
      },
    },
  };
  const secondEnv = {
    DB: secondDb,
    ENI_KV: {
      async get() {
        return { logEnabled: true, logWriteDelayMinutes: 5 };
      },
    },
  };
  await getRuntimeConfig(firstEnv);
  await getRuntimeConfig(secondEnv);

  const firstState = logBindingStates.get(firstDb);
  const secondState = logBindingStates.get(secondDb);
  firstState.LogQueue.length = 0;
  secondState.LogQueue.length = 0;
  testPlatform.fetch.logger.record(firstEnv, context, {
    nodeName: "first",
    requestPath: "/System/Info",
    requestMethod: "GET",
    statusCode: 500,
  });
  testPlatform.fetch.logger.record(secondEnv, context, {
    nodeName: "second",
    requestPath: "/System/Info",
    requestMethod: "GET",
    statusCode: 500,
  });

  assert.equal(firstState.LogQueue.length, 0);
  assert.equal(secondState.LogQueue.length, 1);
  invalidateRuntimeConfigCache();
  logBindingStates.reset();
});

test("incremental cleanup removes expired playback route snapshots", () => {
  const kv = {};
  const state = getNodeBindingCacheState(kv);
  state.PlaybackRouteHotCache.set("stale", {
    nodeName: "stale",
    expiresAt: Date.now() - 1,
  });
  state.CleanupState.phase = 1;
  state.CleanupState.lastRunAt = 0;

  cachePort.maybeCleanup({ ENI_KV: kv });

  assert.equal(state.PlaybackRouteHotCache.has("stale"), false);
});

test("incremental cleanup keeps schedules isolated by KV binding", () => {
  const firstKv = {};
  const secondKv = {};
  const firstState = getNodeBindingCacheState(firstKv);
  const secondState = getNodeBindingCacheState(secondKv);
  firstState.PlaybackRouteHotCache.set("first", { expiresAt: Date.now() - 1 });
  secondState.PlaybackRouteHotCache.set("second", { expiresAt: Date.now() - 1 });
  for (const state of [firstState, secondState]) {
    state.CleanupState.phase = 1;
    state.CleanupState.lastRunAt = 0;
  }

  cachePort.maybeCleanup({ ENI_KV: firstKv });
  cachePort.maybeCleanup({ ENI_KV: secondKv });

  assert.equal(firstState.PlaybackRouteHotCache.has("first"), false);
  assert.equal(secondState.PlaybackRouteHotCache.has("second"), false);
});

test("proxy node misses use the short-lived node cache", async () => {
  isolateState.NodeCache.clear();
  isolateState.NodesListCache = null;
  isolateState.NodesIndexCache = null;
  invalidateNodesRevisionCache();
  let nodeReadCount = 0;
  const kv = {
    async get(key) {
      if (key === `${kernel.PREFIX}missing`) {
        nodeReadCount += 1;
        return null;
      }
      if (key === kernel.NODES_SUMMARY_INDEX_KEY) return [];
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r1" };
      throw new Error(`unexpected KV read: ${key}`);
    },
  };
  const env = { ENI_KV: kv };
  const nodeState = getNodeBindingCacheState(kv);

  assert.equal(await kernel.getNode("missing", env, null), null);
  assert.equal(await kernel.getNode("missing", env, null), null);
  assert.equal(nodeReadCount, 1);
  assert.equal(nodeState.NodeCache.get("missing")?.data, null);
  nodeState.NodeCache.get("missing").exp = Date.now() - 1;
  assert.equal(await kernel.getNode("missing", env, null), null);
  assert.equal(nodeReadCount, 2);
  nodeState.NodeCache.clear();
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("strict admin node reads bypass the proxy negative cache", async () => {
  let nodeExists = false;
  let nodeReadCount = 0;
  const kv = {
    async get(key) {
      if (key === `${kernel.PREFIX}alpha`) {
        nodeReadCount += 1;
        return nodeExists ? { target: "https://origin.test" } : null;
      }
      if (key === kernel.NODES_SUMMARY_INDEX_KEY) return [];
      if (key === kernel.NODES_INDEX_META_KEY) return { revision: "nodes-r1" };
      throw new Error(`unexpected KV read: ${key}`);
    },
  };
  const env = { ENI_KV: kv };
  const nodeState = getNodeBindingCacheState(kv);

  assert.equal(await kernel.getNode("alpha", env, null), null);
  assert.equal(nodeReadCount, 1);
  assert.equal(nodeState.NodeCache.get("alpha")?.data, null);

  nodeExists = true;
  const node = await kernel.getNodeForRead("alpha", env);
  assert.equal(new URL(node.target).hostname, "origin.test");
  assert.equal(nodeReadCount, 2);

  nodeState.NodeCache.clear();
  nodeState.NodesListCache = null;
  nodeState.NodesIndexCache = null;
  invalidateNodesRevisionCache(kv);
});

test("proxy preparation reuses the runtime config loaded by the entry route", async () => {
  let configReadCount = 0;
  const runtimeConfig = { pingCacheMinutes: 0 };
  const execution = await proxyService.prepareExecutionContext(
    new Request("https://worker.test/alpha/Items"),
    { target: "https://origin.test" },
    "/Items",
    "alpha",
    "",
    {
      ENI_KV: {
        async get() {
          configReadCount += 1;
          return {};
        },
      },
    },
    { waitUntil() {} },
    { runtimeConfig },
  );

  assert.equal(execution.currentConfig, runtimeConfig);
  assert.equal(configReadCount, 0);
});

test("proxy preparation clones request URLs only when playback parameters mutate", async () => {
  const runtimeConfig = { pingCacheMinutes: 0 };
  const node = { target: "https://origin.test" };
  const ctx = { waitUntil() {} };

  const plainUrl = new URL("https://worker.test/alpha/Items?api_key=test");
  const plainExecution = await proxyService.prepareExecutionContext(
    new Request(plainUrl),
    node,
    "/Items",
    "alpha",
    "",
    {},
    ctx,
    { requestUrl: plainUrl, runtimeConfig },
  );
  assert.equal(plainExecution.requestMethod, "GET");
  assert.equal(plainExecution.requestUrl, plainUrl);
  assert.equal(plainUrl.searchParams.get("api_key"), "test");

  const relayTarget = Buffer.from("https://origin.test/Videos/1/stream", "utf8").toString(
    "base64url",
  );
  const relayUrl = new URL(
    `https://worker.test/alpha/__playback-relay/Videos/1/stream?__pb_target=${relayTarget}&api_key=test`,
  );
  const relayExecution = await proxyService.prepareExecutionContext(
    new Request(relayUrl),
    node,
    "/__playback-relay/Videos/1/stream",
    "alpha",
    "",
    {},
    ctx,
    { requestUrl: relayUrl, runtimeConfig },
  );
  assert.notEqual(relayExecution.requestUrl, relayUrl);
  assert.equal(relayExecution.requestUrl.searchParams.has("__pb_target"), false);
  assert.equal(relayUrl.searchParams.get("__pb_target"), relayTarget);
});

test("proxy metadata preparation rekeys identity and cache TTL", async () => {
  const node = { target: "https://origin.test" };
  const ctx = { waitUntil() {} };
  const buildExecution = (token, cacheTtlImages) =>
    proxyService.prepareExecutionContext(
      new Request(
        `https://worker.test/alpha/Items/1/Images/Primary?api_key=${encodeURIComponent(token)}&tag=v1`,
      ),
      node,
      "/Items/1/Images/Primary",
      "alpha",
      "node-key",
      {},
      ctx,
      { runtimeConfig: { pingCacheMinutes: 0, cacheTtlImages } },
    );

  const [firstIdentity, secondIdentity, disabledCache] = await Promise.all([
    buildExecution("secret-a", 30),
    buildExecution("secret-b", 30),
    buildExecution("secret-a", 0),
  ]);

  assert.ok(firstIdentity.metadataCacheKey instanceof Request);
  assert.notEqual(firstIdentity.metadataCacheKey.url, secondIdentity.metadataCacheKey.url);
  assert.notEqual(firstIdentity.metadataCacheKey.url, disabledCache.metadataCacheKey.url);
  assert.doesNotMatch(firstIdentity.metadataCacheKey.url, /secret-a/);
  assert.notEqual(
    firstIdentity.metadataCacheIdentityPartition,
    secondIdentity.metadataCacheIdentityPartition,
  );
  assert.notEqual(
    firstIdentity.metadataCachePolicyRevision,
    disabledCache.metadataCachePolicyRevision,
  );
});

test("canonical OpsStatus read merges partition, root, shadow, and latest updatedAt", async () => {
  const db = { prepare() {} };
  const rootStatus = {
    updatedAt: "2026-07-01T00:00:00.000Z",
    log: {
      status: "root",
      rootOnly: true,
      nested: { fromRoot: true },
      updatedAt: "2026-07-02T00:00:00.000Z",
    },
  };
  const partitionStatus = {
    status: "partition",
    partitionOnly: true,
    nested: { fromPartition: true },
    updatedAt: "2026-07-03T00:00:00.000Z",
  };
  isolateState.OpsStatusShadowCache.set(db, {
    pendingPatch: {
      log: {
        status: "shadow",
        shadowOnly: true,
        nested: { fromShadow: true },
        updatedAt: "2026-07-04T00:00:00.000Z",
      },
    },
  });

  const database = createStatusTestService(db);
  database.getOpsStatusSectionEntries = () => [["log", kernel.OPS_STATUS_SECTION_SCOPES.log]];
  database.getOpsStatusPayloadFromDb = async (_db, scope) => {
    if (scope === kernel.OPS_STATUS_DB_SCOPE_ROOT) return rootStatus;
    if (scope === kernel.OPS_STATUS_SECTION_SCOPES.log) return partitionStatus;
    return null;
  };

  const status = await database.getOpsStatus(db);
  assert.equal(status.log.status, "shadow");
  assert.equal(status.log.rootOnly, true);
  assert.equal(status.log.partitionOnly, true);
  assert.equal(status.log.shadowOnly, true);
  assert.deepEqual(status.log.nested, {
    fromPartition: true,
    fromRoot: true,
    fromShadow: true,
  });
  assert.equal(status.log.updatedAt, "2026-07-04T00:00:00.000Z");
  assert.equal(status.updatedAt, "2026-07-04T00:00:00.000Z");
});

test("full OpsStatus reads the root and each section exactly once", async () => {
  const db = { prepare() {} };
  const readCounts = new Map();
  const database = createStatusTestService(db);
  database.getOpsStatusPayloadFromDb = async (_db, scope) => {
    readCounts.set(scope, (readCounts.get(scope) || 0) + 1);
    return {};
  };

  await database.getOpsStatus(db);
  assert.deepEqual(Object.fromEntries(readCounts), {
    [kernel.OPS_STATUS_DB_SCOPE_ROOT]: 1,
    [kernel.OPS_STATUS_SECTION_SCOPES.log]: 1,
    [kernel.OPS_STATUS_SECTION_SCOPES.scheduled]: 1,
    [kernel.OPS_STATUS_SECTION_SCOPES.dnsIpPool]: 1,
  });
});

test("admin HTML MIME acceptance remains limited to document-capable responses", () => {
  assert.equal(isAcceptedAdminHtmlDocumentContentType("", false), true);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("text/html; charset=utf-8", false), true);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("application/xhtml+xml", false), true);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("text/plain", true), true);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("application/octet-stream", true), true);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("text/plain", false), false);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("application/octet-stream", false), false);
  assert.equal(isAcceptedAdminHtmlDocumentContentType("application/json", true), false);
});

test("fresh remote shell rejects a wrong MIME even when the body is HTML", async () => {
  const html = adminShellDocument({ body: '<div id="app"></div>' });
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "application/json" },
        }),
    },
    async () => {
      await assert.rejects(
        fetchAdminRemoteShellStoredResponse(
          "https://example.test/index.html",
          { adminPath: "/admin" },
          { ok: true, missing: [] },
        ),
        /content-type invalid/,
      );
    },
  );
});

test("fresh remote shell rejects an HTML document without the app root", async () => {
  let html = "";
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
    },
    async () => {
      const invalidDocuments = [
        "<!doctype html><html><body><main>missing app root</main></body></html>",
        '<!doctype html><html><body><main data-id="app"></main></body></html>',
        "<!doctype html><html><body><script>const template = '<div id=\"app\"></div>';</script></body></html>",
        '<!doctype html><html><body><!-- <div id="app"></div> --></body></html>',
        '<!doctype html><html><body><div title=" id=app "></div></body></html>',
        "<!doctype html><html><body><div title=\" id='app' \"></div></body></html>",
        '<!doctype html><html><body><div id="App"></div></body></html>',
        '<!doctype html><html><body><template><div id="app"></div></template></body></html>',
      ];
      for (const invalidDocument of invalidDocuments) {
        html = invalidDocument;
        await assert.rejects(
          fetchAdminRemoteShellStoredResponse(
            "https://example.test/index.html",
            { adminPath: "/admin" },
            { ok: true, missing: [] },
          ),
          /missing #app root/,
        );
      }
    },
  );
});

test("fresh remote shell rejects a shell without the runtime enhancement layer", async () => {
  let html = "";
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
    },
    async () => {
      const invalidDocuments = [
        '<!doctype html><html><head></head><body><div id="app"></div></body></html>',
        '<!doctype html><html><head><style data-admin-runtime-enhancements="1"></style></head><body><div id="app"></div></body></html>',
        '<!doctype html><html><head><script data-admin-runtime-enhancements="1"></script></head><body><div id="app"></div></body></html>',
        '<!doctype html><html><head></head><body><div id="app"></div><p>data-admin-runtime-enhancements="1"</p></body></html>',
      ];
      for (const invalidDocument of invalidDocuments) {
        html = invalidDocument;
        await assert.rejects(
          fetchAdminRemoteShellStoredResponse(
            "https://example.test/index.html",
            { adminPath: "/admin" },
            { ok: true, missing: [] },
          ),
          /missing runtime enhancements/,
        );
      }

      html = adminShellDocument({ body: '<div id="app"></div>' });
      const payload = await fetchAdminRemoteShellStoredResponse(
        "https://example.test/index.html",
        { adminPath: "/admin" },
        { ok: true, missing: [] },
      );
      assert.equal(payload.storedResponse.status, 200);
    },
  );
});

test("fresh remote shell recognizes only an exact app id attribute", async () => {
  let html = "";
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
    },
    async () => {
      const validDocuments = [
        adminShellDocument({
          body: '<div title=">"></div><main class="root" ID = \'app\'></main>',
        }),
        adminShellDocument({ body: '<div title="<script>"></div><div id="app"></div>' }),
      ];
      for (const validDocument of validDocuments) {
        html = validDocument;
        const payload = await fetchAdminRemoteShellStoredResponse(
          "https://example.test/index.html",
          { adminPath: "/admin" },
          { ok: true, missing: [] },
        );
        assert.equal(payload.storedResponse.status, 200);
      }
    },
  );
});

test("admin shell parsing rejects hidden markup and dynamic imports without recursive scanning", async () => {
  const hiddenAppRootDocuments = [
    '<!doctype html><html><body><!bogus <div id="app">></body></html>',
    '<!doctype html><html><body><![CDATA[<div id="app"></div>]]></body></html>',
  ];
  for (const html of hiddenAppRootDocuments) assert.equal(hasAdminRemoteShellAppRoot(html), false);

  const dynamicImportExpression = 'x++ / import("https://evil.test/runtime.js") / y;';
  assert.deepEqual(collectAdminInlineDynamicImports(dynamicImportExpression), [
    {
      index: dynamicImportExpression.indexOf("import"),
      reference: "import(",
    },
  ]);
  assert.deepEqual(collectAdminInlineDynamicImports("{".repeat(10000) + "}".repeat(10000)), []);
  // 跳点扫描：标识符边界、成员调用、注释空白，以及相邻两次 import() 都不能漏
  assert.deepEqual(collectAdminInlineDynamicImports('myimport("x")'), []);
  assert.deepEqual(collectAdminInlineDynamicImports('imports("x")'), []);
  assert.deepEqual(collectAdminInlineDynamicImports('a.import("x")'), []);
  const spacedImport = 'import  /* c */ ("https://evil.test/a.js")';
  assert.equal(collectAdminInlineDynamicImports(spacedImport).length, 1);
  const adjacentImports = 'import("a");import("b")';
  assert.deepEqual(
    collectAdminInlineDynamicImports(adjacentImports).map((entry) => entry.index),
    [adjacentImports.indexOf("import"), adjacentImports.lastIndexOf("import")],
  );
  assert.ok(
    getAdminRemoteShellAssetPolicyViolations(
      `<!doctype html><html><body><div id="app"></div><script>${dynamicImportExpression}</script></body></html>`,
      "https://example.test/index.html",
    ).some((violation) => violation.includes("inline")),
  );
});

test("admin shell finds closing tags case-insensitively without folding the whole document", () => {
  const upper =
    '<HTML><HEAD><SCRIPT id="boot">var a = 1;</SCRIPT></HEAD><BODY><DIV ID="app"></DIV></BODY></HTML>';
  const upperScript = [...iterateAdminHtmlOpeningTags(upper)].find(
    (tag) => tag.tagName === "script",
  );
  assert.equal(upperScript.contentClosed, true);
  assert.equal(upper.slice(upperScript.contentStart, upperScript.contentEnd), "var a = 1;");

  // 闭合边界必须是空白、/ 或 >：</scripty> 不算闭合
  const tricky = '<div id="app"></div><script>var s = "</scripty>";</script>';
  const trickyScript = [...iterateAdminHtmlOpeningTags(tricky)].find(
    (tag) => tag.tagName === "script",
  );
  assert.equal(trickyScript.contentClosed, true);
  assert.equal(
    tricky.slice(trickyScript.contentStart, trickyScript.contentEnd),
    'var s = "</scripty>";',
  );

  // 未闭合的跳过内容标签吞到文档末尾（原有语义）
  const unclosed = '<div id="app"></div><script>var x = 1;';
  const unclosedScript = [...iterateAdminHtmlOpeningTags(unclosed)].find(
    (tag) => tag.tagName === "script",
  );
  assert.equal(unclosedScript.contentClosed, false);
  assert.equal(unclosedScript.contentEnd, unclosed.length);

  // 标签名仍按小写输出，且 <template>/<title> 同样按跳过内容标签处理
  assert.deepEqual(
    [...iterateAdminHtmlOpeningTags("<template><b>x</b></template><title>T</title>")].map(
      (tag) => tag.tagName,
    ),
    ["template", "title"],
  );
});

test("fresh remote shell keeps the external asset policy boundary", async () => {
  let assetUrl = "";
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(
          adminShellDocument({ body: `<div id="app"></div><script src="${assetUrl}"></script>` }),
          { headers: { "Content-Type": "text/html; charset=utf-8" } },
        ),
    },
    async () => {
      const forbiddenAssetUrls = [
        "/assets/app.js",
        "https://esm.sh/vue@3/dist/vue.runtime.esm-browser.js",
        "https://raw.githubusercontent.com/owner/repo/main/app.js",
        "https://raw.githubusercontent.com./owner/repo/main/app.js",
        "https://github.com/owner/repo/releases/download/v1.0.0/app.js",
        "https://github.com/owner/repo/releases/download/v1.0.0/runtime",
        "https://github.com./owner/repo/releases/download/v1.0.0/runtime",
        "https://esm.sh./vue@3/dist/vue.runtime.esm-browser.js",
      ];
      for (const forbiddenAssetUrl of forbiddenAssetUrls) {
        assetUrl = forbiddenAssetUrl;
        await assert.rejects(
          fetchAdminRemoteShellStoredResponse(
            "https://example.test/index.html",
            { adminPath: "/admin" },
            { ok: true, missing: [] },
          ),
          /asset policy invalid/,
        );
      }
    },
  );
});

test("remote shell rejects importmaps and rewrites semantic assets without extensions", async () => {
  let html = adminShellDocument({
    head: '<script type="importmap">{"imports":{}}</script>',
    body: '<div id="app"></div>',
  });
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
    },
    async () => {
      await assert.rejects(
        fetchAdminRemoteShellStoredResponse(
          "https://example.test/index.html",
          { adminPath: "/admin" },
          { ok: true, missing: [] },
        ),
        /importmap/,
      );

      html = adminShellDocument({
        head: `
      <script src='https://cdn.tailwindcss.com'></script>
      <link rel="modulepreload" href="https://cdn.jsdelivr.net/npm/vue@3/dist/vue.esm-browser.prod.js">
      <link rel="preload" as="style" href="https://cdn.jsdelivr.net/npm/example@1.0.0/theme">
    `,
        body: '<div id="app"></div>',
      });
      const payload = await fetchAdminRemoteShellStoredResponse(
        "https://example.test/index.html",
        { adminPath: "/admin" },
        { ok: true, missing: [] },
        null,
        { adminPath: "/admin", releaseTag: "v1.0.0" },
      );
      const renderedHtml = await payload.storedResponse.text();
      assert.equal(payload.vendorManifest.entries.length, 3);
      assert.doesNotMatch(renderedHtml, /https:\/\/cdn\.tailwindcss\.com/);
      assert.match(renderedHtml, /\/admin\/__release\/v1\.0\.0\/vendor\//);
    },
  );
});

test("local index uploads use the remote shell policy and a content-addressed source", async () => {
  const validHtml = adminShellDocument({
    head: `
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="modulepreload" href="https://cdn.jsdelivr.net/npm/vue@3/dist/vue.esm-browser.prod.js">
  `,
    body: '<div id="app"></div>',
  });
  const record = await buildAdminLocalIndexUploadRecord(validHtml, "C:\\exports\\index.html");
  assert.match(
    record.sourceUrl,
    /^https:\/\/admin-local-index\.invalid\/[a-f0-9]{64}\/index\.html$/,
  );
  assert.match(record.assetRevision, /^local-[a-f0-9]{64}$/);
  assert.equal(record.fileName, "index.html");
  assert.equal(record.manifest.entries.length, 2);

  await assert.rejects(
    buildAdminLocalIndexUploadRecord(
      adminShellDocument({ body: '<div id="app"></div><script src="/assets/app.js"></script>' }),
    ),
    /asset policy invalid/,
  );
  await assert.rejects(
    buildAdminLocalIndexUploadRecord(
      adminShellDocument({
        head: '<script type="importmap">{}</script>',
        body: '<div id="app"></div>',
      }),
    ),
    /asset policy invalid/,
  );
  await assert.rejects(
    buildAdminLocalIndexUploadRecord(
      adminShellDocument({
        body: '<div id="app"></div><script>void import("https://evil.test/runtime.js")</script>',
      }),
    ),
    /动态 import/,
  );
});

test("admin index resolution ignores Release fields and environment INDEX_URL", () => {
  const resolved = buildResolvedAdminIndexState(
    { INDEX_URL: "https://example.test/index.html" },
    {
      releaseRepo: "axuitomo/CF-EMBY-PROXY-UI",
      releaseBranch: "main",
      releaseTag: "v1.0.0",
      indexUrl: "https://example.test/index.html",
    },
  );
  assert.equal(resolved.indexUrl, "");
  assert.equal(resolved.indexUrlSource, "unset");
  assert.equal(resolved.hasGithubRelease, false);
  assert.equal(resolved.gateState, "setup_required");
});

test("Worker and HTML update requires both uploaded files", async () => {
  const { kv } = createInMemoryKvStore({ [kernel.CONFIG_KEY]: {} });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "worker-html-files-required" };
  invalidateRuntimeConfigCache();
  const validHtml = adminShellDocument({ body: '<div id="app"></div>' });
  const cases = [
    {
      workerFileName: "worker.js",
      workerScriptContent: "export default { fetch() { return new Response('ok'); } }",
    },
    {
      indexFileName: "index.html",
      indexHtml: validHtml,
    },
  ];

  for (const data of cases) {
    const response = await adminActions.updateWorkerAndAdminIndex(data, {
      env,
      kv,
      ctx: null,
      request: new Request("https://worker.test/admin"),
    });
    const payload = await response.json();
    assert.equal(response.status, 400);
    assert.equal(payload.error.code, "WORKER_HTML_FILES_REQUIRED");
  }
});

test("Worker and HTML update refuses a zone-level script that is not bound to the current host", async () => {
  const { kv, putKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfAccountId: "account-id",
      cfZoneId: "zone-id",
      cfApiToken: "api-token",
    },
  });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "worker-html-current-host-required" };
  const requestedUrls = [];
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals(
      {
        fetch: async (input) => {
          const url = String(input);
          requestedUrls.push(url);
          if (url.includes("/workers/domains")) {
            return Response.json({
              success: true,
              result: [{ hostname: "sibling.example", service: "sibling-worker" }],
            });
          }
          if (url.includes("/workers/routes")) {
            return Response.json({
              success: true,
              result: [{ pattern: "sibling.example/*", script: "sibling-worker" }],
              result_info: { total_pages: 1 },
            });
          }
          throw new Error(`unexpected Cloudflare request: ${url}`);
        },
      },
      () =>
        adminActions.updateWorkerAndAdminIndex(
          {
            workerFileName: "worker.js",
            workerScriptContent: "export default { fetch() { return new Response('current'); } }",
            indexFileName: "index.html",
            indexHtml: adminShellDocument({ body: '<div id="app"></div>' }),
          },
          {
            env,
            kv,
            ctx: null,
            request: new Request("https://current.example/admin"),
          },
        ),
    );
    const payload = await response.json();

    assert.equal(response.status, 400);
    assert.equal(payload.error.code, "WORKER_PLACEMENT_SCRIPT_UNRESOLVED");
    assert.equal(
      requestedUrls.some(
        (url) =>
          /workers\/domains\?(?:[^#]*&)?zone_id=zone-id(?:&|$)/.test(url) &&
          !url.includes("hostname=current.example"),
      ),
      false,
    );
    assert.equal(
      requestedUrls.some((url) => url.includes("/workers/scripts/")),
      false,
    );
    assert.deepEqual(putKeys, []);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("Worker and HTML update uploads only the script bound to the current host", async () => {
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfAccountId: "account-id",
      cfZoneId: "zone-id",
      cfApiToken: "api-token",
    },
  });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "worker-html-current-host-only" };
  const scriptUploads = [];
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals(
      {
        fetch: async (input, init = {}) => {
          const url = String(input);
          if (url.includes("/workers/domains")) {
            return Response.json({
              success: true,
              result: [
                { hostname: "sibling.example", service: "sibling-worker" },
                { hostname: "current.example", service: "current-worker" },
              ],
            });
          }
          if (url.includes("/workers/scripts/")) {
            scriptUploads.push({ url, method: init.method });
            return Response.json({ success: true, result: {} });
          }
          throw new Error(`unexpected Cloudflare request: ${url}`);
        },
      },
      () =>
        adminActions.updateWorkerAndAdminIndex(
          {
            workerFileName: "worker.js",
            workerScriptContent: "export default { fetch() { return new Response('current'); } }",
            indexFileName: "index.html",
            indexHtml: adminShellDocument({ body: '<div id="app"></div>' }),
          },
          {
            env,
            kv,
            ctx: null,
            request: new Request("https://current.example/admin"),
          },
        ),
    );
    const payload = await response.json();

    assert.equal(response.status, 200);
    assert.equal(payload.scriptName, "current-worker");
    assert.deepEqual(scriptUploads, [
      {
        url: "https://api.cloudflare.com/client/v4/accounts/account-id/workers/scripts/current-worker/content",
        method: "PUT",
      },
    ]);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("Worker and HTML update accepts uploads whose files are not named worker.js / index.html", async () => {
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfAccountId: "account-id",
      cfZoneId: "zone-id",
      cfApiToken: "api-token",
    },
  });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "worker-html-any-file-name" };
  const uploads = [];
  invalidateRuntimeConfigCache();

  try {
    const response = await withWorkerGlobals(
      {
        fetch: async (input, init = {}) => {
          const url = String(input);
          if (url.includes("/workers/domains")) {
            return Response.json({
              success: true,
              result: [{ hostname: "current.example", service: "current-worker" }],
            });
          }
          if (url.includes("/workers/scripts/")) {
            const files = init.body.get("files");
            const metadata = init.body.get("metadata");
            uploads.push({
              url,
              fileName: files?.name,
              mainModule: JSON.parse(await metadata.text()).main_module,
            });
            return Response.json({ success: true, result: {} });
          }
          throw new Error(`unexpected Cloudflare request: ${url}`);
        },
      },
      () =>
        adminActions.updateWorkerAndAdminIndex(
          {
            workerFileName: "my-release-#3.js",
            workerScriptContent: "export default { fetch() { return new Response('ok'); } }",
            indexFileName: "admin-shell-v2.html",
            indexHtml: adminShellDocument({ body: '<div id="app"></div>' }),
          },
          {
            env,
            kv,
            ctx: null,
            request: new Request("https://current.example/admin"),
          },
        ),
    );
    const payload = await response.json();

    assert.equal(response.status, 200);
    assert.equal(payload.worker.fileName, "my-release-#3.js");
    assert.equal(payload.html.fileName, "admin-shell-v2.html");
    assert.deepEqual(uploads, [
      {
        url: "https://api.cloudflare.com/client/v4/accounts/account-id/workers/scripts/current-worker/content",
        fileName: "my-release-#3.js",
        mainModule: "my-release-#3.js",
      },
    ]);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("Worker upload detects minified ESM bundles as module and binds body_part uploads to filename", async () => {
  assert.equal(detectCloudflareWorkerScriptUploadSyntax("var a=1;export{a as default};"), "module");
  assert.equal(
    detectCloudflareWorkerScriptUploadSyntax('import{x}from"./dep.js";self.x=x;'),
    "module",
  );
  assert.equal(
    detectCloudflareWorkerScriptUploadSyntax(
      "addEventListener('fetch', e => e.respondWith(new Response('ok')));",
    ),
    "service-worker",
  );

  const builtWorker = await readFile(new URL("../worker.js", import.meta.url), "utf8");
  assert.equal(detectCloudflareWorkerScriptUploadSyntax(builtWorker), "module");
  assert.equal(/(^|\n)\s*export\s+/m.test(builtWorker), true);

  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfAccountId: "account-id",
      cfZoneId: "zone-id",
      cfApiToken: "api-token",
    },
  });
  const env = { ENI_KV: kv, __CONFIG_CACHE_NAMESPACE: "worker-html-minified-esm-and-sw" };
  const uploads = [];
  invalidateRuntimeConfigCache();

  try {
    for (const workerScriptContent of [
      "function f(){return new Response('esm')}export{f as default};",
      "addEventListener('fetch', e => e.respondWith(new Response('sw')));",
    ]) {
      const response = await withWorkerGlobals(
        {
          fetch: async (input, init = {}) => {
            const url = String(input);
            if (url.includes("/workers/domains")) {
              return Response.json({
                success: true,
                result: [{ hostname: "current.example", service: "current-worker" }],
              });
            }
            if (url.includes("/workers/scripts/")) {
              const metadata = JSON.parse(await init.body.get("metadata").text());
              const partName = metadata.main_module ? "files" : metadata.body_part;
              const uploadedPart = init.body.get(partName);
              uploads.push({
                metadata,
                partName,
                fileName: uploadedPart?.name,
                contentType: uploadedPart?.type,
              });
              return Response.json({ success: true, result: {} });
            }
            throw new Error(`unexpected Cloudflare request: ${url}`);
          },
        },
        () =>
          adminActions.updateWorkerAndAdminIndex(
            {
              workerFileName: "worker.js",
              workerScriptContent,
              indexFileName: "index.html",
              indexHtml: adminShellDocument({ body: '<div id="app"></div>' }),
            },
            {
              env,
              kv,
              ctx: null,
              request: new Request("https://current.example/admin"),
            },
          ),
      );
      assert.equal(response.status, 200);
    }

    assert.deepEqual(uploads, [
      {
        metadata: { main_module: "worker.js" },
        partName: "files",
        fileName: "worker.js",
        contentType: "application/javascript+module",
      },
      {
        metadata: { body_part: "worker.js" },
        partName: "worker.js",
        fileName: "worker.js",
        contentType: "application/javascript",
      },
    ]);
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("local index source persists in KV and renders through the same-origin vendor path", async () => {
  const { kv } = createInMemoryKvStore({ "sys:theme": {} });
  const env = { ADMIN_PATH: "/admin", ENI_KV: kv };
  const html = adminShellDocument({
    head: '<script src="https://cdn.example.test/app.js"></script>',
    body: '<div id="app"></div>',
  });
  const record = await buildAdminLocalIndexUploadRecord(html, "index.html");
  const persisted = await kernel.persistAdminIndexUpload(record, { env, kv });
  const resolved = buildResolvedAdminIndexState({}, persisted.config);
  assert.equal(resolved.indexUrlSource, "local_upload");
  assert.equal(resolved.localUploadRevision, record.revision);
  assert.equal((await kernel.getAdminIndexUploadRecord(kv, record.revision)).html, html);

  const response = await renderAdminPage(
    new Request("https://worker.test/admin"),
    env,
    null,
    { ok: true, missing: [] },
    persisted.config,
  );
  const rendered = await response.text();
  assert.equal(response.status, 200);
  assert.doesNotMatch(rendered, /https:\/\/cdn\.example\.test\/app\.js/);
  assert.match(rendered, new RegExp(`/admin/__release/${record.assetRevision}/vendor/`));

  await withWorkerGlobals(
    {
      fetch: async (url) => {
        assert.equal(url, "https://cdn.example.test/app.js");
        return new Response("window.localVendorLoaded=true;", {
          headers: { "Content-Type": "application/javascript" },
        });
      },
    },
    async () => {
      const vendorResponse = await renderAdminReleaseVendorAsset(
        new Request(
          `https://worker.test/admin/__release/${record.assetRevision}/vendor/${record.manifest.entries[0].assetKey}`,
        ),
        env,
        null,
        { releaseTag: record.assetRevision, assetKey: record.manifest.entries[0].assetKey },
        persisted.config,
      );
      assert.equal(vendorResponse.status, 200);
      assert.match(await vendorResponse.text(), /localVendorLoaded/);
    },
  );
});

test("vendor assets strip the third-party sourceMappingURL comment", async () => {
  const { kv } = createInMemoryKvStore({ "sys:theme": {} });
  const env = { ADMIN_PATH: "/admin", ENI_KV: kv };
  const html = adminShellDocument({
    head: '<script src="https://cdn.example.test/lucide.min.js"></script><link rel="stylesheet" href="https://cdn.example.test/app.css">',
    body: '<div id="app"></div>',
  });
  const record = await buildAdminLocalIndexUploadRecord(html, "index.html");
  const persisted = await kernel.persistAdminIndexUpload(record, { env, kv });
  const entries = record.manifest.entries;
  const jsEntry = entries.find((entry) => entry.upstreamUrl.endsWith(".js"));
  const cssEntry = entries.find((entry) => entry.upstreamUrl.endsWith(".css"));
  assert.ok(jsEntry && cssEntry);

  const upstreamBodies = {
    "https://cdn.example.test/lucide.min.js":
      "window.lucide={};\n//# sourceMappingURL=lucide.min.js.map\n",
    "https://cdn.example.test/app.css": "body{margin:0}\n/*# sourceMappingURL=app.css.map */\n",
  };
  const bodies = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        const body = upstreamBodies[String(url)];
        assert.ok(body, `unexpected vendor fetch ${url}`);
        return new Response(body, {
          headers: {
            "Content-Type": String(url).endsWith(".css") ? "text/css" : "application/javascript",
          },
        });
      },
    },
    async () => {
      for (const entry of [jsEntry, cssEntry]) {
        const response = await renderAdminReleaseVendorAsset(
          new Request(
            `https://worker.test/admin/__release/${record.assetRevision}/vendor/${entry.assetKey}`,
          ),
          env,
          null,
          { releaseTag: record.assetRevision, assetKey: entry.assetKey },
          persisted.config,
        );
        assert.equal(response.status, 200);
        bodies.push(await response.text());
      }
    },
  );
  assert.deepEqual(bodies, ["window.lucide={};\n", "body{margin:0}\n"]);
});

test("local index upload replaces a corrupted record under the same revision", async () => {
  const html = adminShellDocument({ body: '<div id="app"></div>' });
  const record = await buildAdminLocalIndexUploadRecord(html, "index.html");
  const uploadKey = kernel.buildAdminIndexUploadKey(record.revision);
  const corruptedRecord = {
    ...record,
    html: adminShellDocument({ body: '<div id="app">corrupted</div>' }),
  };
  const { kv, storedValues, putKeys } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {},
    [uploadKey]: corruptedRecord,
  });
  const env = {
    ADMIN_PATH: "/admin",
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "local-index-corrupt-record",
  };
  invalidateRuntimeConfigCache();

  const persisted = await kernel.persistAdminIndexUpload(record, { env, kv });

  assert.equal(persisted.record.html, html);
  assert.equal(JSON.parse(storedValues.get(uploadKey)).html, html);
  assert.ok(putKeys.includes(uploadKey));
  assert.equal((await kernel.getAdminIndexUploadRecord(kv, record.revision)).html, html);
});

test("fresh remote shell enforces the byte limit after reading the body", async () => {
  const html = `<!doctype html><html><body><div id="app">${"x".repeat(2 * 1024 * 1024)}</div></body></html>`;
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(html, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        }),
    },
    async () => {
      await assert.rejects(
        fetchAdminRemoteShellStoredResponse(
          "https://example.test/index.html",
          { adminPath: "/admin" },
          { ok: true, missing: [] },
        ),
        /payload invalid: \d+ bytes/,
      );
    },
  );
});

test("jsDelivr GitHub mutable-ref classifier distinguishes branches from immutable refs", () => {
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo/app.js"),
    true,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net./gh/owner/repo/app.js"),
    true,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo@main/app.js"),
    true,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo@latest/app.js"),
    true,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo@1.2/app.js"),
    true,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo@abcdef0/app.js"),
    false,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/gh/owner/repo@v1.2.3-beta.1/app.js"),
    false,
  );
  assert.equal(
    isMutableJsdelivrGithubAssetUrl("https://cdn.jsdelivr.net/npm/vue@latest/dist/vue.js"),
    false,
  );
});

test("mutable vendor assets bypass asset cache and return no-store", async () => {
  const upstreamUrl = "https://cdn.jsdelivr.net./gh/owner/repo/app.js";
  const indexRecord = await buildAdminLocalIndexUploadRecord(
    adminShellDocument({
      head: `<script src="${upstreamUrl}"></script>`,
      body: '<div id="app"></div>',
    }),
    "index.html",
  );
  const manifestEntry = indexRecord.manifest.entries[0];
  const { kv } = createInMemoryKvStore({
    [kernel.buildAdminIndexUploadKey(indexRecord.revision)]: indexRecord,
  });
  const env = { ENI_KV: kv };
  const cacheReads = [];
  const cacheWrites = [];
  const edgeCache = {
    async match(request) {
      const url = new URL(request.url);
      cacheReads.push(url.hostname);
      if (url.hostname === "admin-release-vendor-manifest.invalid") {
        return new Response(
          JSON.stringify({
            ...indexRecord.manifest,
            entries: [manifestEntry],
          }),
        );
      }
      return null;
    },
    async put(request) {
      cacheWrites.push(new URL(request.url).hostname);
    },
  };

  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
      fetch: async (url) => {
        assert.equal(url, upstreamUrl);
        return new Response("window.mutableAssetLoaded=true;", {
          headers: { "Content-Type": "application/javascript" },
        });
      },
    },
    async () => {
      const response = await renderAdminReleaseVendorAsset(
        new Request(
          `https://worker.test/admin/__release/${indexRecord.assetRevision}/vendor/${manifestEntry.assetKey}`,
        ),
        env,
        null,
        { releaseTag: indexRecord.assetRevision, assetKey: manifestEntry.assetKey },
        {},
      );
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("Cache-Control"), "no-store, max-age=0");
      assert.match(await response.text(), /mutableAssetLoaded/);
    },
  );

  assert.deepEqual(cacheReads, ["admin-release-vendor-manifest.invalid"]);
  assert.deepEqual(cacheWrites, []);
});

test("immutable vendor assets use asset cache and immutable browser policy", async () => {
  const upstreamUrl = "https://cdn.jsdelivr.net/gh/owner/repo@v1.2.3/app.js";
  const indexRecord = await buildAdminLocalIndexUploadRecord(
    adminShellDocument({
      head: `<script src="${upstreamUrl}"></script>`,
      body: '<div id="app"></div>',
    }),
    "index.html",
  );
  const manifestEntry = indexRecord.manifest.entries[0];
  const { kv } = createInMemoryKvStore({
    [kernel.buildAdminIndexUploadKey(indexRecord.revision)]: indexRecord,
  });
  const env = { ENI_KV: kv };
  const cacheReads = [];
  const cacheWrites = [];
  const edgeCache = {
    async match(request) {
      const url = new URL(request.url);
      cacheReads.push(url.hostname);
      if (url.hostname === "admin-release-vendor-manifest.invalid") {
        return new Response(
          JSON.stringify({
            ...indexRecord.manifest,
            entries: [manifestEntry],
          }),
        );
      }
      return null;
    },
    async put(request) {
      cacheWrites.push(new URL(request.url).hostname);
    },
  };

  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
      fetch: async (url) => {
        assert.equal(url, upstreamUrl);
        return new Response("window.immutableAssetLoaded=true;", {
          headers: { "Content-Type": "application/javascript" },
        });
      },
    },
    async () => {
      const response = await renderAdminReleaseVendorAsset(
        new Request(
          `https://worker.test/admin/__release/${indexRecord.assetRevision}/vendor/${manifestEntry.assetKey}`,
        ),
        env,
        null,
        { releaseTag: indexRecord.assetRevision, assetKey: manifestEntry.assetKey },
        {},
      );
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("Cache-Control"), "public, max-age=31536000, immutable");
      assert.match(await response.text(), /immutableAssetLoaded/);
    },
  );

  assert.deepEqual(cacheReads, [
    "admin-release-vendor-manifest.invalid",
    "admin-release-vendor-cache.invalid",
  ]);
  assert.deepEqual(cacheWrites, ["admin-release-vendor-cache.invalid"]);
});

test("isolate cache defaults preserve bounded proxy headroom", () => {
  assert.ok(Config.Defaults.NodeCacheMax <= 512);
  assert.ok(Config.Defaults.PlaybackRouteHotCacheMax <= 256);
  assert.ok(Config.Defaults.PlaybackInfoCacheMax <= 64);
  assert.ok(Config.Defaults.PlaybackInfoCacheTotalMaxBytes <= 4 * 1024 * 1024);
  assert.ok(Config.Defaults.VideoProgressForwardSessionMax <= 128);
  assert.ok(Config.Defaults.BufferedRetryBodyMaxBytes <= 256 * 1024);
  assert.ok(Config.Defaults.LogQueueMax <= 512);
  assert.ok(Config.Defaults.LogDedupeMax <= 2048);
  assert.ok(Config.Defaults.LogFlushCountThreshold >= 100);
  assert.ok(Config.Defaults.OpsStatusReadCacheTtlMs <= 15 * 1000);
});

test("API MIME guard replaces an upstream frontend document with structured JSON", async () => {
  const upstreamState = {
    response: new Response("<!doctype html><title>Frontend</title>", {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": "42",
        "Content-Encoding": "gzip",
        ETag: "frontend-shell",
      },
    }),
  };
  const result = await proxyService.guardApiResponseMime(
    {
      request: new Request("https://worker.test/alpha/System/Info", {
        headers: { Accept: "application/json" },
      }),
      requestMethod: "GET",
      requestTraits: { isApiRequest: true },
    },
    upstreamState,
  );

  assert.notEqual(result, upstreamState);
  assert.equal(result.response.status, 502);
  assert.equal(result.response.headers.get("Content-Type"), "application/json; charset=utf-8");
  assert.equal(result.response.headers.get("Cache-Control"), "no-store");
  assert.equal(result.response.headers.get("X-Proxy-Mime-Guard"), "html-document");
  assert.equal(result.response.headers.get("Content-Length"), null);
  assert.equal(result.response.headers.get("Content-Encoding"), null);
  assert.equal(result.response.headers.get("ETag"), null);
  assert.deepEqual(await result.response.json(), {
    error: "Bad Gateway",
    code: 502,
    message: "Upstream API returned an HTML document instead of API data.",
    details: {
      upstreamStatus: 200,
      contentType: "text/html",
    },
  });
});

test("API MIME guard preserves explicit root navigation and legitimate non-HTML API responses", async () => {
  const htmlState = {
    response: new Response("<!doctype html><title>Emby</title>", {
      headers: { "Content-Type": "text/html" },
    }),
  };
  const documentExecution = {
    request: new Request("https://worker.test/alpha/", {
      headers: { Accept: "text/html,application/xhtml+xml" },
    }),
    requestMethod: "GET",
    proxyPath: "/",
    requestTraits: { isApiRequest: true },
  };
  assert.equal(await proxyService.guardApiResponseMime(documentExecution, htmlState), htmlState);
  for (const accept of ["*/*", "text/*;q=0.5"]) {
    assert.equal(
      await proxyService.guardApiResponseMime(
        {
          ...documentExecution,
          request: new Request("https://worker.test/alpha/", { headers: { Accept: accept } }),
        },
        htmlState,
      ),
      htmlState,
    );
  }
  const explicitlyRejectedHtml = await proxyService.guardApiResponseMime(
    {
      ...documentExecution,
      request: new Request("https://worker.test/alpha/", {
        headers: { Accept: "*/*;q=1, text/html;q=0" },
      }),
    },
    htmlState,
  );
  assert.equal(explicitlyRejectedHtml.response.status, 502);
  assert.equal(explicitlyRejectedHtml.response.headers.get("X-Proxy-Mime-Guard"), "html-document");

  const textState = {
    response: new Response("Emby Server", { headers: { "Content-Type": "text/plain" } }),
  };
  const apiExecution = {
    request: new Request("https://worker.test/alpha/System/Ping", {
      headers: { Accept: "application/json" },
    }),
    requestMethod: "GET",
    requestTraits: { isApiRequest: true },
  };
  assert.equal(await proxyService.guardApiResponseMime(apiExecution, textState), textState);

  const staticState = {
    response: new Response("<!doctype html><title>Asset</title>", {
      headers: { "Content-Type": "text/html" },
    }),
  };
  assert.equal(
    await proxyService.guardApiResponseMime(
      {
        ...apiExecution,
        requestTraits: { isApiRequest: false, isStaticFile: true },
      },
      staticState,
    ),
    staticState,
  );
});

test("API MIME guard does not sniff generic bodies and does not treat q=0 as document acceptance", async () => {
  for (const contentType of ["text/plain", "application/octet-stream", ""]) {
    const headers = contentType ? { "Content-Type": contentType } : {};
    const body = "\uFEFF<!-- edge fallback --><!doctype html><html><body>Frontend</body></html>";
    const upstreamState = {
      response: new Response(
        contentType
          ? body
          : new ReadableStream({
              start(controller) {
                controller.enqueue(new TextEncoder().encode(body));
                controller.close();
              },
            }),
        { headers },
      ),
    };
    const result = await proxyService.guardApiResponseMime(
      {
        request: new Request("https://worker.test/alpha/", {
          headers: { Accept: "application/json" },
        }),
        requestMethod: "GET",
        proxyPath: "/",
        requestTraits: { isApiRequest: true },
      },
      upstreamState,
    );
    assert.equal(result, upstreamState);
    assert.equal(
      (await result.response.text()).replace(/^\uFEFF/, ""),
      body.replace(/^\uFEFF/, ""),
    );
  }

  for (const contentType of ["text/html", "application/xhtml+xml"]) {
    const result = await proxyService.guardApiResponseMime(
      {
        request: new Request("https://worker.test/alpha/", {
          headers: { Accept: "application/json, text/html;q=0, application/xhtml+xml;q=0" },
        }),
        requestMethod: "GET",
        proxyPath: "/",
        requestTraits: { isApiRequest: true },
      },
      {
        response: new Response("<html><body>Frontend</body></html>", {
          headers: { "Content-Type": contentType },
        }),
      },
    );
    assert.equal(result.response.status, 502);
    assert.equal(result.response.headers.get("X-Proxy-Mime-Guard"), "html-document");
    assert.equal((await result.response.json()).details.contentType, contentType);
  }
});

test("PlaybackInfo contract preserves HEAD and no-content responses", async () => {
  for (const [requestMethod, status] of [
    ["HEAD", 200],
    ["POST", 204],
    ["POST", 205],
  ]) {
    const upstreamState = {
      response: new Response(null, { status, headers: { "Content-Type": "text/plain" } }),
    };
    const result = await proxyService.guardPlaybackInfoResponseContract(
      {
        requestMethod,
        requestTraits: { isPlaybackInfoRequest: true },
      },
      upstreamState,
    );
    assert.equal(result, upstreamState);
  }
});

test("production PlaybackInfo stages stop after contract rejection", async () => {
  const execution = {
    request: new Request("https://worker.test/alpha/Items/1/PlaybackInfo", {
      method: "POST",
      headers: { Accept: "application/json" },
    }),
    requestMethod: "POST",
    requestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
    rawRequestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
    proxyPath: "/Items/1/PlaybackInfo",
    requestTraits: {
      isApiRequest: true,
      isPlaybackInfoRequest: true,
      isPlaybackCriticalRequest: true,
    },
    effectivePlaybackInfoMode: "rewrite",
    playbackInfoRewrite: "",
    playbackInfoCacheEnabled: false,
    playbackInfoCacheState: "skip",
    playbackInfoCacheTtlSec: 0,
    dynamicCors: {},
    finalOrigin: "*",
    nodeName: "alpha",
    nodeKey: "",
    nodeDerivedCacheRevision: "rev-1",
    targetHotCacheState: "miss",
    routingDecisionMode: "default",
  };
  const upstreamState = {
    response: new Response(JSON.stringify("frontend-shell"), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
    finalUrl: new URL("https://origin.test/Items/1/PlaybackInfo"),
    activeTargetBase: new URL("https://origin.test"),
  };
  const originalRewrite = proxyService.maybeRewritePlaybackInfoResponse;
  const originalRecordAccessLog = proxyService.recordAccessLog;
  let rewriteCalled = false;
  let accessLogPayload = null;
  proxyService.maybeRewritePlaybackInfoResponse = async (...args) => {
    rewriteCalled = true;
    return originalRewrite(...args);
  };
  proxyService.recordAccessLog = (_execution, payload) => {
    accessLogPayload = payload;
  };
  try {
    const response = await proxyService.buildSuccessResponse(execution, {}, upstreamState);
    assert.equal(response.status, 502);
    assert.equal(response.headers.get("X-Proxy-Contract-Guard"), "playback-info");
    assert.equal((await response.json()).details.reason, "invalid_root_object");
  } finally {
    proxyService.maybeRewritePlaybackInfoResponse = originalRewrite;
    proxyService.recordAccessLog = originalRecordAccessLog;
  }

  assert.equal(rewriteCalled, false);
  assert.equal(execution.playbackInfoRewrite, "rejected");
  assert.equal(accessLogPayload?.detailJson?.playbackInfoRewrite, "rejected");
  assert.match(
    proxyService.buildPlaybackInfoCacheDiagnosticDetail(execution),
    /PlaybackInfoRewrite=rejected/,
  );
});

test("local invalid-target errors remain text responses", async () => {
  const { invalidResponse } = proxyService.parseTargetRecords({ target: "" }, "*");
  assert.equal(invalidResponse.status, 502);
  assert.equal(await invalidResponse.text(), "Invalid Node Target");
});

// shouldRecordAccessLog 是 Logger.record 前置短路，必须与 record 的实际写入条件一致。
test("access-log pre-gate matches the conditions Logger.record applies", () => {
  const baseExecution = (config, overrides = {}) => ({
    currentConfig: config,
    requestMethod: "GET",
    proxyPath: "/Items/1/Images/Primary",
    requestTraits: { isImage: true },
    ...overrides,
  });
  const imageConfig = { logEnabled: true, logWriteMode: "all", logWriteImagePoster: false };
  assert.equal(
    proxyService.shouldRecordAccessLog(baseExecution(imageConfig), { statusCode: 200 }),
    false,
  );
  assert.equal(
    proxyService.shouldRecordAccessLog(
      baseExecution({ ...imageConfig, logWriteImagePoster: true }),
      { statusCode: 200 },
    ),
    true,
  );

  const metadataConfig = { logEnabled: true, logWriteMode: "all", logWriteMediaMetadata: false };
  const metadataExecution = baseExecution(metadataConfig, {
    proxyPath: "/Items/1",
  });
  assert.equal(proxyService.shouldRecordAccessLog(metadataExecution, { statusCode: 200 }), false);
  assert.equal(
    proxyService.shouldRecordAccessLog(
      baseExecution({ ...metadataConfig, logWriteMediaMetadata: true }, { proxyPath: "/Items/1" }),
      { statusCode: 200 },
    ),
    true,
  );

  const errorOnlyConfig = { logEnabled: true, logWriteMode: "error" };
  const streamExecution = baseExecution(errorOnlyConfig, { proxyPath: "/Videos/1/stream" });
  assert.equal(
    proxyService.shouldRecordAccessLog(streamExecution, { statusCode: 200 }),
    false,
    "error-only mode must drop successful requests",
  );
  assert.equal(proxyService.shouldRecordAccessLog(streamExecution, { statusCode: 500 }), true);
  assert.equal(
    proxyService.shouldRecordAccessLog(
      streamExecution,
      { statusCode: 200 },
      { statusFinal: false },
    ),
    true,
    "managed stream bodies may still end up logging an error",
  );

  assert.equal(
    proxyService.shouldRecordAccessLog(
      baseExecution(imageConfig, { requestMethod: "OPTIONS" }),
      {},
    ),
    false,
  );

  // 未知配置（测试或早期路径没带 currentConfig）时保持构建，行为不变
  assert.equal(
    proxyService.shouldRecordAccessLog(baseExecution(undefined), { statusCode: 200 }),
    true,
  );
});

// 门禁是 record 的复制品，两者必须同进同退：对同一组输入，门禁说 true 时
// record 必须真的入队，门禁说 false 时 record 必须什么都不写。
test("access-log pre-gate agrees with what Logger.record actually queues", () => {
  const cases = [
    {
      name: "image poster filtered by default",
      config: { logEnabled: true, logWriteMode: "all" },
      proxyPath: "/Items/1/Images/Primary",
      statusCode: 200,
    },
    {
      name: "image poster allowed explicitly",
      config: { logEnabled: true, logWriteMode: "all", logWriteImagePoster: true },
      proxyPath: "/Items/1/Images/Primary",
      statusCode: 200,
    },
    {
      name: "media metadata filtered by default",
      config: { logEnabled: true, logWriteMode: "all" },
      proxyPath: "/Items/1",
      statusCode: 200,
    },
    {
      name: "media metadata allowed explicitly",
      config: { logEnabled: true, logWriteMode: "all", logWriteMediaMetadata: true },
      proxyPath: "/Items/1",
      statusCode: 200,
    },
    {
      name: "error-only mode drops a success",
      config: { logEnabled: true, logWriteMode: "error" },
      proxyPath: "/Videos/1/stream",
      statusCode: 200,
    },
    {
      name: "error-only mode keeps a failure",
      config: { logEnabled: true, logWriteMode: "error" },
      proxyPath: "/Videos/1/stream",
      statusCode: 503,
    },
    {
      name: "default config keeps a stream success",
      config: { logEnabled: true, logWriteMode: "all" },
      proxyPath: "/Videos/1/stream",
      statusCode: 206,
    },
    {
      name: "OPTIONS is never logged",
      config: { logEnabled: true, logWriteMode: "all" },
      proxyPath: "/Items/1",
      requestMethod: "OPTIONS",
      statusCode: 204,
    },
  ];

  for (const item of cases) {
    const requestMethod = item.requestMethod || "GET";
    const category = "api";
    const db = {};
    const state = logBindingStates.get(db);
    state.LogQueue.length = 0;
    state.LogDedupe.clear();
    testPlatform.fetch.logger.record(
      { DB: db },
      { waitUntil() {} },
      {
        runtimeConfig: item.config,
        nodeName: "alpha",
        requestPath: item.proxyPath,
        requestMethod,
        statusCode: item.statusCode,
        category,
      },
    );
    const queued = state.LogQueue.length > 0;
    state.LogQueue.length = 0;
    state.LogDedupe.clear();

    const gate = proxyService.shouldRecordAccessLog(
      { currentConfig: item.config, requestMethod, proxyPath: item.proxyPath },
      { statusCode: item.statusCode, category },
    );
    assert.equal(gate, queued, `${item.name}: gate=${gate} but record queued=${queued}`);
  }
});

test("filtered access logs skip diagnostic construction in buildSuccessResponse", async () => {
  const buildExecution = (config) => ({
    request: new Request("https://worker.test/alpha/Items/1/Images/Primary"),
    requestMethod: "GET",
    requestUrl: new URL("https://worker.test/alpha/Items/1/Images/Primary"),
    rawRequestUrl: new URL("https://worker.test/alpha/Items/1/Images/Primary"),
    proxyPath: "/Items/1/Images/Primary",
    requestTraits: { isImage: true, isMetadataCacheable: true },
    dynamicCors: {},
    finalOrigin: "*",
    nodeName: "alpha",
    nodeKey: "",
    currentConfig: config,
    startTime: Date.now(),
  });
  const upstreamState = () => ({
    response: new Response("image-bytes", {
      status: 200,
      headers: { "Content-Type": "image/png" },
    }),
    finalUrl: new URL("https://origin.test/Items/1/Images/Primary"),
    activeTargetBase: new URL("https://origin.test"),
  });

  const originalRecordAccessLog = proxyService.recordAccessLog;
  const originalBuildStructuredLogDetail = proxyService.buildStructuredLogDetail;
  let detailBuildCount = 0;
  let loggedCount = 0;
  proxyService.buildStructuredLogDetail = (...args) => {
    detailBuildCount += 1;
    return originalBuildStructuredLogDetail(...args);
  };
  proxyService.recordAccessLog = () => {
    loggedCount += 1;
  };
  try {
    await proxyService.buildSuccessResponse(
      buildExecution({ logEnabled: true, logWriteMode: "all", logWriteImagePoster: false }),
      {},
      upstreamState(),
    );
    assert.equal(detailBuildCount, 0, "filtered image/poster logs must not build detailJson");
    assert.equal(loggedCount, 0);

    await proxyService.buildSuccessResponse(
      buildExecution({ logEnabled: true, logWriteMode: "all", logWriteImagePoster: true }),
      {},
      upstreamState(),
    );
    assert.ok(detailBuildCount > 0, "enabled image/poster logs still build detailJson");
    assert.equal(loggedCount, 1);
  } finally {
    proxyService.recordAccessLog = originalRecordAccessLog;
    proxyService.buildStructuredLogDetail = originalBuildStructuredLogDetail;
  }
});

test("cache-hit and throttle paths build detailJson only when the log is written", async () => {
  const originalRecordAccessLog = proxyService.recordAccessLog;
  const originalBuildStructuredLogDetail = proxyService.buildStructuredLogDetail;
  let detailBuildCount = 0;
  let loggedCount = 0;
  proxyService.buildStructuredLogDetail = (...args) => {
    detailBuildCount += 1;
    return originalBuildStructuredLogDetail(...args);
  };
  proxyService.recordAccessLog = () => {
    loggedCount += 1;
  };

  const cachedResponse = () =>
    new Response("cached", { status: 200, headers: { "Content-Type": "image/png" } });
  const cacheExecution = (config) => ({
    request: new Request("https://worker.test/alpha/Items/1/Images/Primary"),
    requestMethod: "GET",
    proxyPath: "/Items/1/Images/Primary",
    requestTraits: { isImage: true, isMetadataCacheable: true },
    metadataCacheKey: new Request("https://worker-cache.test/item?identity=abc"),
    metadataCache: {
      async match() {
        return cachedResponse();
      },
    },
    dynamicCors: {},
    finalOrigin: "*",
    currentConfig: config,
  });
  const throttleExecution = (config) => ({
    requestMethod: "POST",
    proxyPath: "/Sessions/Playing/Progress",
    requestTraits: { isPlaybackSessionControlRequest: true },
    finalOrigin: "*",
    progressForwardMode: "throttle",
    videoProgressForwardIntervalSec: 10,
    currentConfig: config,
  });

  try {
    await proxyService.tryServeMetadataCache(
      cacheExecution({ logEnabled: true, logWriteMode: "all", logWriteImagePoster: false }),
    );
    proxyService.buildPlaybackProgressThrottleResponse(
      throttleExecution({ logEnabled: true, logWriteMode: "error" }),
    );
    assert.equal(
      detailBuildCount,
      0,
      "filtered cache hit and 204 throttle must not build detailJson",
    );
    assert.equal(loggedCount, 0);

    await proxyService.tryServeMetadataCache(
      cacheExecution({ logEnabled: true, logWriteMode: "all", logWriteImagePoster: true }),
    );
    proxyService.buildPlaybackProgressThrottleResponse(
      throttleExecution({ logEnabled: true, logWriteMode: "all" }),
    );
    assert.equal(detailBuildCount, 2, "enabled cache hit and throttle still build detailJson");
    assert.equal(loggedCount, 2);
  } finally {
    proxyService.recordAccessLog = originalRecordAccessLog;
    proxyService.buildStructuredLogDetail = originalBuildStructuredLogDetail;
  }
});

// statusFinal:false 的唯一理由：流式响应体的 200 可能在流结束后变成错误，
// 错误日志不能因为前置门禁而丢掉。
test("managed stream errors still log under error-only mode", async () => {
  const listeners = new Set();
  const lifecycle = {
    abortReason: "",
    onAbort(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    getAbortReason() {
      return this.abortReason;
    },
    abort(reason) {
      this.abortReason = reason;
      for (const listener of Array.from(listeners)) listener(reason);
    },
    dispose() {},
  };
  const execution = {
    requestMethod: "GET",
    request: new Request("https://worker.test/alpha/Videos/1/stream"),
    requestUrl: new URL("https://worker.test/alpha/Videos/1/stream"),
    proxyPath: "/Videos/1/stream",
    requestTraits: { isBigStream: true },
    upstreamTimeoutMs: 0,
    currentConfig: { logEnabled: true, logWriteMode: "error" },
    requestLifecycle: lifecycle,
  };
  const upstreamState = {
    response: new Response(new ReadableStream({ start() {} }), { status: 200 }),
    finalUrl: new URL("https://origin.test/Videos/1/stream"),
    activeTargetBase: new URL("https://origin.test"),
  };
  const payloads = [];
  const originalRecordAccessLog = proxyService.recordAccessLog;
  proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
  try {
    proxyService.buildManagedProxyResponseBody(execution, upstreamState, null);
    lifecycle.abort("upstream_reset");
    await new Promise((resolve) => setImmediate(resolve));
  } finally {
    proxyService.recordAccessLog = originalRecordAccessLog;
  }
  assert.equal(payloads.length, 1, "a stream abort must still be logged in error-only mode");
  assert.equal(payloads[0].statusCode, 502);
  assert.equal(payloads[0].category, "error");
});

function buildManagedStreamTestExecution(requestLifecycle, proxyPath) {
  return {
    requestMethod: "GET",
    request: new Request(`https://worker.test/alpha${proxyPath}`),
    requestUrl: new URL(`https://worker.test/alpha${proxyPath}`),
    proxyPath,
    requestTraits: { isSegment: true },
    upstreamTimeoutMs: 0,
    currentConfig: { logEnabled: true, logWriteMode: "all" },
    requestLifecycle,
  };
}

// 计时只覆盖等待上游数据的窗口：分片已经躺在队列里等客户端来取时不能算上游空闲。
test("managed stream does not abort while a chunk waits for the consumer", async () => {
  const lifecycle = createProxyRequestLifecycle();
  let upstreamCancelled = false;
  const upstreamState = {
    response: new Response(
      new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array([1, 2, 3]));
        },
        cancel() {
          upstreamCancelled = true;
        },
      }),
      { status: 200 },
    ),
    finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
    activeTargetBase: new URL("https://origin.test"),
  };
  const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
  const payloads = [];
  const originalRecordAccessLog = proxyService.recordAccessLog;
  const originalResolveIdleTimeout = proxyService.resolveResponseStreamIdleTimeoutMs;
  proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
  proxyService.resolveResponseStreamIdleTimeoutMs = () => 20;
  try {
    // 队列填满后客户端一直不来取：计时器若还在跑，20ms 后就会把这条流 abort 成 504。
    const body = proxyService.buildManagedProxyResponseBody(execution, upstreamState, null);
    await new Promise((resolve) => setTimeout(resolve, 80));
    assert.equal(upstreamCancelled, false, "buffered chunks must not abort the upstream stream");
    assert.deepEqual(
      payloads.map((payload) => payload.statusCode),
      [],
    );
    await body.cancel("test_done");
  } finally {
    proxyService.recordAccessLog = originalRecordAccessLog;
    proxyService.resolveResponseStreamIdleTimeoutMs = originalResolveIdleTimeout;
  }
});

test("managed stream pauses without prefetching and resumes after the idle threshold", async () => {
  const lifecycle = createProxyRequestLifecycle();
  let source;
  let cancelled = false;
  const upstreamState = {
    response: new Response(
      new ReadableStream({
        start(controller) {
          source = controller;
          controller.enqueue(new Uint8Array([1]));
        },
        cancel() {
          cancelled = true;
        },
      }),
    ),
    finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
  };
  const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
  const payloads = [];
  const originalLog = proxyService.recordAccessLog;
  const originalTimeout = proxyService.resolveResponseStreamIdleTimeoutMs;
  proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
  proxyService.resolveResponseStreamIdleTimeoutMs = () => 20;
  try {
    const reader = proxyService
      .buildManagedProxyResponseBody(execution, upstreamState, null)
      .getReader();
    assert.deepEqual((await reader.read()).value, new Uint8Array([1]));
    await new Promise((resolve) => setTimeout(resolve, 80));
    assert.equal(lifecycle.isAborted(), false);
    assert.equal(cancelled, false);
    assert.equal(payloads.length, 0);
    source.enqueue(new Uint8Array([2]));
    source.close();
    assert.deepEqual((await reader.read()).value, new Uint8Array([2]));
    assert.equal((await reader.read()).done, true);
    assert.deepEqual(
      payloads.map((payload) => payload.statusCode),
      [200],
    );
  } finally {
    lifecycle.abort("test_done");
    proxyService.recordAccessLog = originalLog;
    proxyService.resolveResponseStreamIdleTimeoutMs = originalTimeout;
  }
});

for (const phase of [
  "before construction",
  "before reading",
  "waiting for upstream",
  "after a chunk",
]) {
  test(`managed stream terminates on client abort ${phase}`, { timeout: 1000 }, async () => {
    const client = new AbortController();
    const lifecycle = createProxyRequestLifecycle(client.signal);
    let cancelled = 0;
    let released = 0;
    const upstreamState = {
      response: new Response(
        new ReadableStream({
          start(controller) {
            if (phase === "after a chunk") {
              controller.enqueue(new Uint8Array([1]));
              controller.enqueue(new Uint8Array([2]));
            }
          },
          cancel() {
            cancelled += 1;
          },
        }),
      ),
      finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
      releaseFetchController() {
        released += 1;
      },
    };
    const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
    const payloads = [];
    const originalLog = proxyService.recordAccessLog;
    proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
    try {
      if (phase === "before construction") client.abort();
      const reader = proxyService
        .buildManagedProxyResponseBody(execution, upstreamState, null)
        .getReader();
      if (phase === "after a chunk") {
        await reader.read();
        await new Promise((resolve) => setImmediate(resolve));
      }
      const rejectedRead = assert.rejects(reader.read(), { code: "CLIENT_ABORTED" });
      if (phase === "waiting for upstream") await new Promise((resolve) => setImmediate(resolve));
      client.abort();
      await rejectedRead;
      await assert.rejects(reader.read(), { code: "CLIENT_ABORTED" });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(cancelled, 1);
      assert.equal(released, 1);
      assert.deepEqual(
        payloads.map((payload) => payload.statusCode),
        [499],
      );
    } finally {
      lifecycle.dispose();
      proxyService.recordAccessLog = originalLog;
    }
  });
}

for (const cancellation of ["client", "consumer"]) {
  for (const behavior of ["pending", "throw", "reject"]) {
    test(
      `managed stream releases resources when ${cancellation} cancellation is ${behavior}`,
      { timeout: 1000 },
      async () => {
        const client = new AbortController();
        const lifecycle = createProxyRequestLifecycle(client.signal);
        let released = 0;
        let cancelled = 0;
        const upstreamState = {
          response: new Response(
            new ReadableStream({
              cancel() {
                cancelled += 1;
                if (behavior === "pending") return new Promise(() => {});
                if (behavior === "throw") throw new Error("cancel failed");
                return Promise.reject(new Error("cancel failed"));
              },
            }),
          ),
          finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
          releaseFetchController() {
            released += 1;
          },
        };
        const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
        const payloads = [];
        const originalLog = proxyService.recordAccessLog;
        proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
        try {
          const reader = proxyService
            .buildManagedProxyResponseBody(execution, upstreamState, null)
            .getReader();
          const read = reader.read();
          const outcome =
            cancellation === "client"
              ? assert.rejects(read, { code: "CLIENT_ABORTED" })
              : (async () => {
                  const { done } = await read;
                  assert.equal(done, true);
                })();
          await new Promise((resolve) => setImmediate(resolve));
          if (cancellation === "client") client.abort();
          else await reader.cancel();
          await outcome;
          client.abort();
          await new Promise((resolve) => setImmediate(resolve));
          assert.equal(upstreamState.response.body.locked, false);
          assert.equal(cancelled, 1);
          assert.equal(released, 1);
          assert.deepEqual(
            payloads.map((payload) => payload.statusCode),
            [499],
          );
        } finally {
          lifecycle.dispose();
          proxyService.recordAccessLog = originalLog;
        }
      },
    );
  }
}

// 上游真的不再给数据时，idle 超时仍然要生效。
test("managed stream still aborts when upstream stops sending", async () => {
  const lifecycle = createProxyRequestLifecycle();
  let upstreamCancelled = false;
  const upstreamState = {
    response: new Response(
      new ReadableStream({
        pull() {},
        cancel() {
          upstreamCancelled = true;
        },
      }),
      { status: 200 },
    ),
    finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
    activeTargetBase: new URL("https://origin.test"),
  };
  const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
  const payloads = [];
  const originalRecordAccessLog = proxyService.recordAccessLog;
  const originalResolveIdleTimeout = proxyService.resolveResponseStreamIdleTimeoutMs;
  proxyService.recordAccessLog = (_execution, payload) => payloads.push(payload);
  proxyService.resolveResponseStreamIdleTimeoutMs = () => 20;
  try {
    const body = proxyService.buildManagedProxyResponseBody(execution, upstreamState, null);
    const reader = body.getReader();
    await assert.rejects(reader.read(), { code: "STREAM_IDLE_TIMEOUT" });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(upstreamCancelled, true);
    assert.deepEqual(
      payloads.map((payload) => payload.statusCode),
      [504],
    );
    assert.match(String(payloads[0].errorDetail), /stream_idle_timeout_20ms/);
  } finally {
    proxyService.recordAccessLog = originalRecordAccessLog;
    proxyService.resolveResponseStreamIdleTimeoutMs = originalResolveIdleTimeout;
  }
});

test("managed stream reuses a single idle timer across consecutive chunks", async () => {
  const lifecycle = createProxyRequestLifecycle();
  const chunks = [1, 2, 3, 4, 5].map((value) => new Uint8Array([value]));
  let sent = 0;
  const upstreamState = {
    response: new Response(
      new ReadableStream({
        pull(controller) {
          controller.enqueue(chunks[sent]);
          sent += 1;
          if (sent === chunks.length) controller.close();
        },
      }),
      { status: 200 },
    ),
    finalUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts"),
    activeTargetBase: new URL("https://origin.test"),
  };
  const execution = buildManagedStreamTestExecution(lifecycle, "/Videos/1/hls1/main/0.ts");
  const originalResolveIdleTimeout = proxyService.resolveResponseStreamIdleTimeoutMs;
  const originalSetTimeout = globalThis.setTimeout;
  const originalClearTimeout = globalThis.clearTimeout;
  let setCalls = 0;
  let clearCalls = 0;
  proxyService.resolveResponseStreamIdleTimeoutMs = () => 5000;
  globalThis.setTimeout = (...args) => {
    setCalls += 1;
    return originalSetTimeout(...args);
  };
  globalThis.clearTimeout = (...args) => {
    clearCalls += 1;
    return originalClearTimeout(...args);
  };
  try {
    const reader = proxyService
      .buildManagedProxyResponseBody(execution, upstreamState, null)
      .getReader();
    const received = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received.push(value[0]);
    }
    assert.deepEqual(received, [1, 2, 3, 4, 5]);
    assert.equal(setCalls, 1, "consecutive chunks must share a single idle timer");
    assert.equal(clearCalls, 1, "the shared idle timer is cleared once on finalize");
  } finally {
    globalThis.setTimeout = originalSetTimeout;
    globalThis.clearTimeout = originalClearTimeout;
    proxyService.resolveResponseStreamIdleTimeoutMs = originalResolveIdleTimeout;
    lifecycle.dispose();
  }
});

// 传进 storeMetadataCache 的是 response.clone()，不落盘的每条分支都必须取消。
function buildTrackedCacheResponse(headers = {}) {
  let cancelled = false;
  const response = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("#EXTM3U\n"));
        controller.close();
      },
      cancel() {
        cancelled = true;
      },
    }),
    { status: 200, headers: { "Content-Type": "application/x-mpegurl", ...headers } },
  );
  return { response, wasCancelled: () => cancelled };
}

function createTrackedEdgeCache() {
  const stored = [];
  return {
    stored,
    cache: {
      async put(request, response) {
        stored.push(await response.text());
      },
    },
  };
}

const metadataCacheTestKey = () => new Request("https://worker.test/_metadata/Videos/1/main.mpd");
const metadataCacheTestUrl = (search = "") =>
  new URL(`https://origin.test/Videos/1/main.mpd${search}`);
const metadataCacheTestTick = () => new Promise((resolve) => setImmediate(resolve));

test("metadata cache storage cancels the clone it refuses to store", async () => {
  const { cache, stored } = createTrackedEdgeCache();
  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    // .m3u8 一律不写入 Worker 缓存（即便不含 Transcoding）。
    const m3u8 = buildTrackedCacheResponse();
    assert.equal(
      await proxyService.storeMetadataCache(
        new Request("https://worker.test/_metadata/Videos/1/main.m3u8"),
        m3u8.response,
        { isManifest: true },
        { sourceUrl: new URL("https://origin.test/Videos/1/main.m3u8") },
      ),
      false,
    );
    await metadataCacheTestTick();
    assert.equal(m3u8.wasCancelled(), true);

    // 转码播放列表不在 Worker 缓存白名单里。
    const transcoding = buildTrackedCacheResponse();
    assert.equal(
      await proxyService.storeMetadataCache(
        metadataCacheTestKey(),
        transcoding.response,
        { isManifest: true },
        { sourceUrl: metadataCacheTestUrl("?Transcoding=true") },
      ),
      false,
    );
    await metadataCacheTestTick();
    assert.equal(transcoding.wasCancelled(), true);

    // 白名单里的 .mpd 播放列表仍然照常写入，取消逻辑不能误伤命中路径。
    const cacheable = buildTrackedCacheResponse();
    assert.equal(
      await proxyService.storeMetadataCache(
        metadataCacheTestKey(),
        cacheable.response,
        { isManifest: true },
        { sourceUrl: metadataCacheTestUrl() },
      ),
      true,
    );
    await metadataCacheTestTick();
    assert.equal(cacheable.wasCancelled(), false);
    assert.deepEqual(stored, ["#EXTM3U\n"]);
  });
});

test("image 404/410 misses are negatively cached, other failures are not", async () => {
  const stored = [];
  const cache = {
    async put(request, response) {
      stored.push({
        url: request.url,
        status: response.status,
        cacheControl: response.headers.get("Cache-Control"),
      });
    },
  };
  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    const imageMiss = (status) =>
      new Response("missing", { status, headers: { "Content-Type": "image/jpeg" } });
    const imageMissKey = () => new Request("https://worker.test/_metadata/Items/1/Images/Primary");

    assert.equal(
      await proxyService.storeMetadataCache(
        imageMissKey(),
        imageMiss(404),
        { isImage: true },
        { imageCacheMaxAge: 86400 },
      ),
      true,
      "图片 404 必须落负缓存",
    );
    assert.deepEqual(stored, [
      {
        url: "https://worker.test/_metadata/Items/1/Images/Primary",
        status: 404,
        cacheControl: `public, max-age=${IMAGE_MISS_CACHE_TTL_SEC}`,
      },
    ]);

    for (const [status, requestTraits] of [
      [404, { isImage: false }],
      [403, { isImage: true }],
      [500, { isImage: true }],
    ]) {
      assert.equal(
        await proxyService.storeMetadataCache(imageMissKey(), imageMiss(status), requestTraits, {
          imageCacheMaxAge: 86400,
        }),
        false,
        `${status} / ${JSON.stringify(requestTraits)} 不应落缓存`,
      );
    }
    assert.equal(stored.length, 1);
  });
});

// 带编码的 body 只能原样落盘，而缓存命中路径不会跟客户端重新协商 Accept-Encoding。
test("metadata cache storage skips compressed responses", async () => {
  const { cache, stored } = createTrackedEdgeCache();
  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    const encoded = buildTrackedCacheResponse({ "Content-Encoding": "gzip" });
    assert.equal(
      await proxyService.storeMetadataCache(
        metadataCacheTestKey(),
        encoded.response,
        { isManifest: true },
        { sourceUrl: metadataCacheTestUrl() },
      ),
      false,
    );
    await metadataCacheTestTick();
    assert.equal(encoded.wasCancelled(), true);
    assert.deepEqual(stored, []);
  });
});

test("buildSuccessResponse skips response.clone for non-storable metadata cache responses", async () => {
  const { cache } = createTrackedEdgeCache();
  const buildExecution = () => ({
    request: new Request("https://worker.test/alpha/Items/1/Images/Primary"),
    requestMethod: "GET",
    requestUrl: new URL("https://worker.test/alpha/Items/1/Images/Primary"),
    rawRequestUrl: new URL("https://worker.test/alpha/Items/1/Images/Primary"),
    proxyPath: "/Items/1/Images/Primary",
    requestTraits: { isImage: true, isMetadataCacheable: true },
    metadataCacheKey: new Request("https://worker.test/_metadata/Items/1/Images/Primary"),
    ctx: { waitUntil() {} },
    dynamicCors: {},
    finalOrigin: "*",
    nodeName: "alpha",
    nodeKey: "",
    currentConfig: { logEnabled: false },
    startTime: Date.now(),
  });
  const buildState = (headers = {}, extra = {}) => {
    let cloneCalls = 0;
    const response = new Response("img", {
      status: 200,
      headers: { "Content-Type": "image/png", ...headers },
    });
    const originalClone = response.clone.bind(response);
    response.clone = () => {
      cloneCalls += 1;
      return originalClone();
    };
    return {
      cloneCalls: () => cloneCalls,
      upstreamState: {
        response,
        finalUrl: new URL("https://origin.test/Items/1/Images/Primary"),
        activeTargetBase: new URL("https://origin.test"),
        ...extra,
      },
    };
  };

  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    const gzip = buildState({ "Content-Encoding": "gzip" });
    await proxyService.buildSuccessResponse(buildExecution(), {}, gzip.upstreamState);
    assert.equal(gzip.cloneCalls(), 0, "compressed responses must not tee before skipping cache");

    const externalRedirect = buildState({}, { proxiedExternalRedirect: true });
    await proxyService.buildSuccessResponse(buildExecution(), {}, externalRedirect.upstreamState);
    assert.equal(
      externalRedirect.cloneCalls(),
      0,
      "proxied external redirects must not tee before skipping cache",
    );

    const cacheable = buildState();
    await proxyService.buildSuccessResponse(buildExecution(), {}, cacheable.upstreamState);
    assert.equal(cacheable.cloneCalls(), 1, "storable image response still clones once for cache");
  });

  await withWorkerGlobals({ caches: undefined }, async () => {
    const noCache = buildState();
    await proxyService.buildSuccessResponse(buildExecution(), {}, noCache.upstreamState);
    assert.equal(noCache.cloneCalls(), 0, "missing caches.default must not clone response");
  });
});

test("whole TS media routes bypass segment timeouts while HLS segments stay managed", () => {
  for (const path of [
    "/Videos/1/stream.ts",
    "/Videos/1/stream.ts?Static=true",
    "/Videos/1/original.ts",
    "/Audio/1/stream.ts",
    "/Items/1/Download/full.ts",
    "/media/full.ts?Static=true",
    "/media/full.ts?Download=true",
  ]) {
    const url = new URL(`https://worker.test${path}`);
    const traits = proxyService.classifyRequest(new Request(url), url.pathname, url, {});
    assert.equal(traits.isBigStream, true, path);
    assert.equal(traits.isSegment, false, path);
    assert.equal(traits.isApiRequest, false, path);
    assert.equal(proxyService.resolveResponseStreamIdleTimeoutMs(traits), 0, path);
    assert.equal(
      proxyService.shouldManageProxyResponseBody(
        { requestMethod: "GET", requestTraits: traits },
        { response: new Response("media") },
      ),
      false,
      path,
    );
  }
  for (const path of [
    "/Videos/1/hls1/main/0.ts",
    "/Videos/1/hls1/main/0.m4s",
    "/hls/0.ts",
    "/dash/0.m4s",
    "/Videos/1/stream/0.ts",
    "/Videos/1/stream.m3u8/0.ts",
    "/Videos/1/stream.ts/0.ts",
    "/Audio/1/stream/0.ts",
    "/Audio/1/universal/0.m4s",
  ]) {
    for (const query of ["", "?Static=true", "?Download=true", "?Static=true&Download=true"]) {
      const url = new URL(`https://worker.test${path}${query}`);
      const traits = proxyService.classifyRequest(
        new Request(url),
        url.pathname,
        url,
        {},
        {
          directHlsDash: true,
        },
      );
      assert.equal(traits.isSegment, true, url.href);
      assert.equal(traits.isBigStream, false, url.href);
      assert.equal(traits.directHlsDash, true, url.href);
      assert.equal(proxyService.resolveResponseStreamIdleTimeoutMs(traits), 15_000, url.href);
      assert.equal(
        proxyService.shouldManageProxyResponseBody(
          { requestMethod: "GET", requestTraits: traits },
          { response: new Response("segment") },
        ),
        true,
        url.href,
      );
    }
  }
  for (const path of ["/Videos/1/original/0.ts", "/Items/1/Download/nested/0.ts"]) {
    const url = new URL(`https://worker.test${path}`);
    const traits = proxyService.classifyRequest(new Request(url), url.pathname, url, {});
    assert.equal(traits.isSegment, true, path);
    assert.equal(traits.isBigStream, false, path);
  }
});

test("audio byte streams classify as media streams instead of API requests", () => {
  const classify = (proxyPath) =>
    proxyService.classifyRequest(
      new Request(`https://worker.test/alpha${proxyPath}`),
      proxyPath,
      new URL(`https://worker.test/alpha${proxyPath}`),
      {},
    );
  for (const proxyPath of [
    "/Audio/1/stream",
    "/Audio/1/stream.flac",
    "/Audio/1/universal",
    "/audio/1/stream.mp3",
    "/Videos/1/stream.mp3",
  ]) {
    const traits = classify(proxyPath);
    assert.equal(traits.isBigStream, true, `${proxyPath} must be a media stream`);
    assert.equal(traits.isApiRequest, false, `${proxyPath} must not be an API request`);
    assert.equal(traits.canStripAuthOnProtocolFallback, true, proxyPath);
  }
  // 音频元数据与播放信息仍然走 API 分支。
  for (const proxyPath of ["/Audio/1", "/Audio/1/Lyrics", "/Items/1/PlaybackInfo"]) {
    const traits = classify(proxyPath);
    assert.equal(traits.isBigStream, false, proxyPath);
    assert.equal(traits.isApiRequest, true, proxyPath);
  }
});

test("audio stream paths count as playback critical for routing", () => {
  for (const segments of [
    ["alpha", "audio", "1", "stream"],
    ["alpha", "audio", "1", "universal"],
    ["alpha", "audio", "1", "stream.mp3"],
  ])
    assert.equal(
      routeTesting.isPlaybackCriticalRouteContext({ segments }),
      true,
      segments.join("/"),
    );
  for (const segments of [
    ["alpha", "audio", "1"],
    ["alpha", "users", "1"],
  ])
    assert.equal(
      routeTesting.isPlaybackCriticalRouteContext({ segments }),
      false,
      segments.join("/"),
    );
});

test("hop-by-hop response headers are not relayed to the client", () => {
  const request = new Request("https://worker.test/alpha/Videos/1/stream");
  const response = new Response("bytes", {
    headers: {
      "Content-Type": "video/mp4",
      Connection: "keep-alive",
      "Keep-Alive": "timeout=5",
      "Proxy-Connection": "keep-alive",
      TE: "trailers",
      Trailer: "X-Upstream-Trailer",
      "Transfer-Encoding": "chunked",
      "X-Powered-By": "Emby",
    },
  });
  const headers = proxyService.buildProxyResponseHeaders(
    response,
    request,
    {},
    "*",
    { isBigStream: true },
    {},
  );
  for (const hopHeader of [
    "Connection",
    "Keep-Alive",
    "Proxy-Connection",
    "TE",
    "Trailer",
    "Transfer-Encoding",
    "X-Powered-By",
  ])
    assert.equal(headers.get(hopHeader), null, hopHeader);
  assert.equal(headers.get("Content-Type"), "video/mp4");
});

// 101 只能伪造成 response-like 对象：fetch 规范的 Response 构造器不接受 101。
test("websocket handshake keeps its Connection and Upgrade headers", () => {
  const handshake = {
    status: 101,
    statusText: "Switching Protocols",
    headers: new Headers({
      Connection: "Upgrade",
      Upgrade: "websocket",
      "Sec-WebSocket-Accept": "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    }),
  };
  const headers = proxyService.buildProxyResponseHeaders(
    handshake,
    new Request("https://worker.test/alpha/embywebsocket", {
      headers: { Upgrade: "websocket", Connection: "Upgrade" },
    }),
    {},
    "*",
    { isWsUpgrade: true },
    {},
  );
  assert.equal(headers.get("Connection"), "Upgrade");
  assert.equal(headers.get("Upgrade"), "websocket");
  assert.equal(headers.get("Sec-WebSocket-Accept"), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
});

test("upstream error logs respect the same pre-gate", () => {
  const originalBuildStructuredLogDetail = proxyService.buildStructuredLogDetail;
  let detailBuildCount = 0;
  proxyService.buildStructuredLogDetail = (...args) => {
    detailBuildCount += 1;
    return originalBuildStructuredLogDetail(...args);
  };
  const buildExecution = (config) => ({
    request: new Request("https://worker.test/alpha/Items/1/Images/Primary"),
    requestTraits: { isImage: true },
    proxyPath: "/Items/1/Images/Primary",
    requestMethod: "GET",
    requestUrl: new URL("https://worker.test/alpha/Items/1/Images/Primary"),
    finalOrigin: "*",
    defaultOutboundColo: "",
    currentConfig: config,
  });
  const upstreamError = Object.assign(new Error("upstream go away"), { code: "UPSTREAM_FAILED" });
  try {
    const filtered = proxyService.buildErrorResponse(
      buildExecution({ logEnabled: true, logWriteMode: "all" }),
      upstreamError,
    );
    assert.equal(filtered.status, 502);
    assert.equal(detailBuildCount, 0, "filtered image error rows must not build detailJson");

    proxyService.buildErrorResponse(
      buildExecution({ logEnabled: true, logWriteMode: "all", logWriteImagePoster: true }),
      upstreamError,
    );
    assert.equal(detailBuildCount, 1, "enabled image error rows still build detailJson");
  } finally {
    proxyService.buildStructuredLogDetail = originalBuildStructuredLogDetail;
  }
});
test("oversized PlaybackInfo responses are not retained in isolate memory", async () => {
  isolateState.PlaybackInfoResponseCache.clear();
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    playbackInfoCacheKey: "playback-info:oversized",
    requestMethod: "POST",
    playbackInfoCacheTtlSec: 60,
    nodeName: "alpha",
    nodeDerivedCacheRevision: "rev-1",
  };
  const oversizedBody = "x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes + 1);
  const stored = await proxyService.storePlaybackInfoResponseCache(
    execution,
    new Response(oversizedBody, {
      headers: { "Content-Type": "application/json" },
    }),
  );
  assert.equal(stored, false);
  assert.equal(isolateState.PlaybackInfoResponseCache.size, 0);
});

test(
  "oversized PlaybackInfo objects bypass the contract guard instead of failing playback",
  { timeout: 2000 },
  async () => {
    isolateState.PlaybackInfoResponseCache.clear();
    const oversizedBody = JSON.stringify({
      padding: "x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes + 1),
    });
    const response = new Response(oversizedBody, {
      headers: { "Content-Type": "application/json" },
    });
    const upstreamState = { response };
    const execution = {
      requestTraits: { isPlaybackInfoRequest: true },
      effectivePlaybackInfoMode: "rewrite",
      requestMethod: "POST",
      playbackInfoRewrite: "",
    };
    const result = await proxyService.maybeRewritePlaybackInfoResponse(execution, upstreamState);
    assert.equal(result, upstreamState);
    assert.equal(result.response.status, 200);
    assert.equal(execution.playbackInfoRewrite, "skipped_oversized");
    assert.equal(result.response.headers.get("X-Proxy-Contract-Guard"), null);
    assert.equal(await result.response.text(), oversizedBody);
    assert.equal(isolateState.PlaybackInfoResponseCache.size, 0);
  },
);

test("PlaybackInfo body inspection falls back to a bounded default when maxBytes is omitted", async () => {
  const bodyText = JSON.stringify({ MediaSources: [] });
  const valid = await inspectPlaybackInfoResponse(
    new Response(bodyText, { headers: { "Content-Type": "application/json" } }),
  );
  assert.equal(valid.kind, "valid");
  assert.equal(valid.representation.bodyText, bodyText);

  const oversized = await inspectPlaybackInfoResponse(
    new Response("x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes + 1), {
      headers: { "Content-Type": "application/json" },
    }),
  );
  assert.equal(oversized.kind, "invalid");
  assert.equal(oversized.reason, "body_too_large");
});

test("PlaybackInfo cache size gate measures the body instead of trusting declared bytes", () => {
  const store = new PlaybackInfoCacheStore({
    entries: new Map(),
    now: () => 1_000,
    maxEntries: 8,
    maxEntryBytes: 1_024,
    maxTotalBytes: 8_192,
  });
  const bodyText = "x".repeat(1_025);
  const lyingRepresentation = createPlaybackInfoRepresentation({
    response: new Response(bodyText, { headers: { "Content-Type": "application/json" } }),
    bodyText,
    bodyBytes: 1,
    payload: { MediaSources: [] },
  });
  assert.ok(lyingRepresentation);
  assert.equal(store.set("playback-info:lying", lyingRepresentation, { ttlMs: 60_000 }), false);
  assert.equal(store.entries.size, 0);
});

test("PlaybackInfo cache hits reuse the stored payload instead of re-parsing the body", async () => {
  let now = 1_000;
  const entries = new Map();
  const store = new PlaybackInfoCacheStore({
    entries,
    now: () => now,
    maxEntries: 8,
    maxEntryBytes: 256 * 1024,
    maxTotalBytes: 512 * 1024,
  });
  const bodyText = JSON.stringify({ MediaSources: [{ Id: "source-1" }] });
  const inspected = await inspectPlaybackInfoResponse(
    new Response(bodyText, { headers: { "Content-Type": "application/json" } }),
  );
  assert.equal(inspected.kind, "valid");
  assert.equal(store.set("playback-info:hit", inspected.representation, { ttlMs: 60_000 }), true);
  assert.equal(entries.get("playback-info:hit").payload, inspected.representation.payload);

  const originalParse = JSON.parse;
  JSON.parse = () => {
    throw new Error("PlaybackInfo cache hits must not re-parse the cached body");
  };
  let hit = null;
  try {
    hit = store.get("playback-info:hit");
  } finally {
    JSON.parse = originalParse;
  }
  assert.ok(hit, "cache hit must be served");
  assert.equal(hit.representation.payload, inspected.representation.payload);
  assert.equal(hit.representation.bodyText, bodyText);
  assert.equal(hit.representation.bodyBytes, Buffer.byteLength(bodyText));
  assert.equal(
    hit.representation.response.headers.get("Content-Type"),
    "application/json; charset=utf-8",
  );
  assert.equal(await hit.representation.response.text(), bodyText);

  now += 60_001;
  assert.equal(store.get("playback-info:hit"), null);
  assert.equal(entries.size, 0);
});

test("PlaybackInfo passthrough decodes nested object fields and removes invalid entries", async () => {
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    effectivePlaybackInfoMode: "passthrough",
    requestMethod: "POST",
    playbackInfoRewrite: "",
  };
  const upstreamState = {
    response: new Response(
      JSON.stringify({
        PlaySessionId: "session-1",
        MediaSources: JSON.stringify([
          JSON.stringify({
            Id: "encoded-source",
            MediaStreams: [JSON.stringify({ Index: 0, Codec: "h264" }), "invalid-stream"],
            MediaAttachments: JSON.stringify([{ Codec: "srt" }, null]),
            RequiredHttpHeaders: JSON.stringify({ "X-Media-Token": "token" }),
          }),
          {
            Id: "valid-source",
            Path: "/Videos/1/stream",
            MediaStreams: "invalid-streams",
            MediaAttachments: null,
            RequiredHttpHeaders: "invalid-headers",
          },
          null,
          ["array-source"],
        ]),
      }),
      {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": "999",
          ETag: "stale-etag",
          Digest: "sha-256=stale",
          "X-Upstream": "preserved",
        },
      },
    ),
  };

  const result = await proxyService.maybeRewritePlaybackInfoResponse(execution, upstreamState);
  assert.notEqual(result, upstreamState);
  assert.equal(execution.playbackInfoRewrite, "applied");
  assert.deepEqual(await result.response.json(), {
    PlaySessionId: "session-1",
    MediaSources: [
      {
        Id: "encoded-source",
        MediaStreams: [{ Index: 0, Codec: "h264" }],
        MediaAttachments: [{ Codec: "srt" }],
        RequiredHttpHeaders: { "X-Media-Token": "token" },
      },
      {
        Id: "valid-source",
        Path: "/Videos/1/stream",
        MediaStreams: [],
        MediaAttachments: [],
        RequiredHttpHeaders: {},
      },
    ],
  });
  assert.equal(result.response.headers.get("Content-Length"), null);
  assert.equal(result.response.headers.get("ETag"), null);
  assert.equal(result.response.headers.get("Digest"), null);
  assert.equal(result.response.headers.get("X-Upstream"), "preserved");
});

test("PlaybackInfo passthrough replaces an invalid media source container with an empty array", async () => {
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    effectivePlaybackInfoMode: "passthrough",
    requestMethod: "POST",
    playbackInfoRewrite: "",
  };
  const upstreamState = {
    response: new Response(JSON.stringify({ MediaSources: "invalid-sources" }), {
      headers: { "Content-Type": "application/json" },
    }),
  };

  const result = await proxyService.maybeRewritePlaybackInfoResponse(execution, upstreamState);
  assert.deepEqual((await result.response.json()).MediaSources, []);
  assert.equal(execution.playbackInfoRewrite, "applied");
});

test("valid PlaybackInfo passthrough keeps the original response unchanged", async () => {
  const bodyText =
    '{\n  "MediaSources": [{"Id":"valid-source","MediaStreams":[{"Index":0}],"MediaAttachments":[],"RequiredHttpHeaders":{}}],\n  "Marker": "original-bytes"\n}';
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    effectivePlaybackInfoMode: "passthrough",
    requestMethod: "POST",
    playbackInfoRewrite: "",
  };
  const upstreamState = {
    response: new Response(bodyText, {
      headers: { "Content-Type": "application/json", ETag: "preserved-etag" },
    }),
  };

  const result = await proxyService.maybeRewritePlaybackInfoResponse(execution, upstreamState);
  assert.notEqual(result, upstreamState);
  assert.equal(result.response, upstreamState.response);
  assert.equal(result.playbackInfoRepresentation.contract, "playback-info");
  assert.equal(result.playbackInfoRepresentation.response, upstreamState.response);
  assert.equal(Object.isFrozen(result.playbackInfoRepresentation), true);
  assert.equal(execution.playbackInfoRewrite, "passthrough");
  assert.equal(result.response.headers.get("ETag"), "preserved-etag");
  assert.equal(await result.response.text(), bodyText);
});

test("PlaybackInfo rejects unsupported MIME as structured JSON and passes oversized bodies through", async () => {
  const makeExecution = () => ({
    requestTraits: { isPlaybackInfoRequest: true },
    effectivePlaybackInfoMode: "passthrough",
    requestMethod: "POST",
    playbackInfoRewrite: "",
  });
  const textState = {
    response: new Response("upstream text", { headers: { "Content-Type": "text/plain" } }),
  };
  const textExecution = makeExecution();
  const textResult = await proxyService.maybeRewritePlaybackInfoResponse(textExecution, textState);
  assert.equal(textResult.response.status, 502);
  assert.equal(textExecution.playbackInfoRewrite, "rejected");
  assert.equal(textResult.response.headers.get("X-Proxy-Contract-Guard"), "playback-info");
  assert.equal(textResult.response.headers.get("X-Proxy-Mime-Guard"), null);
  assert.equal((await textResult.response.json()).details.reason, "unsupported_content_type");

  const oversizedBody = "x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes + 1);
  const oversizedState = {
    response: new Response(oversizedBody, { headers: { "Content-Type": "application/json" } }),
  };
  const oversizedExecution = makeExecution();
  const oversizedResult = await proxyService.maybeRewritePlaybackInfoResponse(
    oversizedExecution,
    oversizedState,
  );
  assert.equal(oversizedResult, oversizedState);
  assert.equal(oversizedResult.response.status, 200);
  assert.equal(oversizedExecution.playbackInfoRewrite, "skipped_oversized");
  assert.equal(await oversizedResult.response.text(), oversizedBody);
});

test("PlaybackInfo rejects double-encoded and text/plain JSON objects", async () => {
  const makeExecution = () => ({
    requestTraits: { isPlaybackInfoRequest: true },
    effectivePlaybackInfoMode: "passthrough",
    requestMethod: "POST",
    playbackInfoRewrite: "",
  });
  const payload = { PlaySessionId: "session-1", MediaSources: [] };
  for (const [body, contentType, reason] of [
    [JSON.stringify(JSON.stringify(payload)), "application/json", "invalid_root_object"],
    [JSON.stringify(payload), "text/plain", "unsupported_content_type"],
  ]) {
    const result = await proxyService.maybeRewritePlaybackInfoResponse(makeExecution(), {
      response: new Response(body, {
        headers: {
          "Content-Type": contentType,
          "Content-Length": String(body.length),
          ETag: "stale",
        },
      }),
    });
    assert.equal(result.response.status, 502);
    assert.equal(result.response.headers.get("Content-Type"), "application/json; charset=utf-8");
    assert.equal(result.response.headers.get("Content-Length"), null);
    assert.equal(result.response.headers.get("ETag"), null);
    assert.equal(result.response.headers.get("X-Proxy-Contract-Guard"), "playback-info");
    assert.equal((await result.response.json()).details.reason, reason);
  }
});

test("PlaybackInfo rejects arrays, scalars, null, malformed JSON, and JSONP media types", async () => {
  const cases = [
    {
      body: JSON.stringify("frontend"),
      contentType: "application/json",
      reason: "invalid_root_object",
    },
    { body: JSON.stringify([]), contentType: "text/json", reason: "invalid_root_object" },
    {
      body: JSON.stringify(42),
      contentType: "application/problem+json",
      reason: "invalid_root_object",
    },
    { body: "null", contentType: "application/json", reason: "invalid_root_object" },
    { body: "{broken", contentType: "application/json", reason: "invalid_root_object" },
    { body: "{}", contentType: "application/json,text/html", reason: "unsupported_content_type" },
    { body: "callback({})", contentType: "application/jsonp", reason: "unsupported_content_type" },
  ];
  for (const fixture of cases) {
    const execution = {
      requestTraits: { isPlaybackInfoRequest: true },
      effectivePlaybackInfoMode: "passthrough",
      requestMethod: "POST",
      playbackInfoRewrite: "",
    };
    const result = await proxyService.maybeRewritePlaybackInfoResponse(execution, {
      response: new Response(fixture.body, { headers: { "Content-Type": fixture.contentType } }),
    });
    assert.equal(result.response.status, 502);
    assert.equal(result.response.headers.get("Content-Type"), "application/json; charset=utf-8");
    assert.equal(execution.playbackInfoRewrite, "rejected");
    assert.equal((await result.response.json()).details.reason, fixture.reason);
  }
});

test("PlaybackInfo cache store rejects responses without a valid representation", async () => {
  isolateState.PlaybackInfoResponseCache.clear();
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    playbackInfoCacheKey: "playback-info:scalar",
    requestMethod: "POST",
    playbackInfoCacheTtlSec: 60,
    nodeName: "alpha",
    nodeDerivedCacheRevision: "rev-1",
  };
  const response = new Response(JSON.stringify({ MediaSources: [] }), {
    headers: { "Content-Type": "application/json" },
  });
  const forgedRepresentation = Object.freeze({
    contract: "playback-info",
    response,
    bodyText: JSON.stringify({ MediaSources: [] }),
    bodyBytes: 19,
    payload: { MediaSources: [] },
  });
  assert.equal(await proxyService.storePlaybackInfoResponseCache(execution, response), false);
  assert.equal(
    await proxyService.storePlaybackInfoResponseCache(
      execution,
      response,
      null,
      forgedRepresentation,
    ),
    false,
  );
  assert.equal(isolateState.PlaybackInfoResponseCache.size, 0);
});

test("PlaybackInfo cache evicts legacy invalid entries before delivery", async () => {
  isolateState.PlaybackInfoResponseCache.clear();
  const execution = {
    requestTraits: { isPlaybackInfoRequest: true },
    playbackInfoCacheEnabled: true,
    playbackInfoCacheTtlSec: 60,
    requestMethod: "GET",
    nodeName: "alpha",
    nodeDerivedCacheRevision: "rev-1",
    effectivePlaybackInfoMode: "passthrough",
    playbackInfoRewriteUrlMode: "relative",
    proxyPath: "/Items/1/PlaybackInfo",
    requestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
    request: new Request("https://worker.test/alpha/Items/1/PlaybackInfo"),
    dynamicCors: {},
    finalOrigin: "*",
  };
  const cacheKey = proxyService.buildPlaybackInfoCacheKey(execution);
  for (const fixture of [
    { contentType: "application/json", bodyText: JSON.stringify("frontend") },
    { contentType: "application/json", bodyText: "{broken" },
    { contentType: "text/plain", bodyText: "{}" },
    {
      contentType: "application/json",
      bodyText: JSON.stringify({
        padding: "x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes),
      }),
    },
  ]) {
    isolateState.PlaybackInfoResponseCache.set(cacheKey, {
      status: 200,
      statusText: "OK",
      headers: [["Content-Type", fixture.contentType]],
      bodyText: fixture.bodyText,
      expiresAt: Date.now() + 60000,
    });

    assert.equal(await proxyService.tryServePlaybackInfoResponseCache(execution), null);
    assert.equal(execution.playbackInfoCacheState, "miss");
    assert.equal(isolateState.PlaybackInfoResponseCache.has(cacheKey), false);
  }
});

test("PlaybackInfo rewrite reuses its bounded body snapshot for isolate caching", async () => {
  isolateState.PlaybackInfoResponseCache.clear();
  const originalCloneDescriptor = Object.getOwnPropertyDescriptor(Response.prototype, "clone");
  const originalClone = originalCloneDescriptor.value;
  let cloneCount = 0;
  Response.prototype.clone = function countedClone() {
    cloneCount += 1;
    return originalClone.call(this);
  };
  try {
    const execution = {
      requestTraits: { isPlaybackInfoRequest: true },
      effectivePlaybackInfoMode: "rewrite",
      requestMethod: "POST",
      playbackInfoRewrite: "",
      playbackInfoRewriteUrlMode: "relative",
      playbackInfoCacheKey: "playback-info:single-read",
      playbackInfoCacheTtlSec: 60,
      nodeName: "alpha",
      nodeKey: "",
      nodeDerivedCacheRevision: "rev-1",
      proxyPath: "/Items/1/PlaybackInfo",
      requestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
      rawRequestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
      entryMode: "kv_route",
    };
    const upstreamState = {
      response: new Response(
        JSON.stringify({
          MediaSources: [{ Path: "/Videos/1/stream" }],
        }),
        {
          headers: { "Content-Type": "application/json" },
        },
      ),
      activeTargetBase: new URL("https://origin.test"),
      finalUrl: new URL("https://origin.test/Items/1/PlaybackInfo"),
    };

    const guardedState = await proxyService.guardPlaybackInfoResponseContract(
      execution,
      upstreamState,
    );
    const sourcePayload = guardedState.playbackInfoRepresentation.payload;
    const sourcePayloadSnapshot = JSON.stringify(sourcePayload);
    const rewrittenState = await proxyService.maybeRewritePlaybackInfoResponse(
      execution,
      guardedState,
    );
    assert.equal(cloneCount, 1);
    assert.equal(
      JSON.stringify(sourcePayload),
      sourcePayloadSnapshot,
      "rewrite must not mutate the inspected payload",
    );
    assert.notEqual(rewrittenState.playbackInfoRepresentation.payload, sourcePayload);
    assert.ok(rewrittenState.playbackInfoRepresentation.bodyBytes > 0);

    const stored = await proxyService.storePlaybackInfoResponseCache(
      execution,
      rewrittenState.response,
      null,
      rewrittenState.playbackInfoRepresentation,
    );
    assert.equal(stored, true);
    assert.equal(cloneCount, 1, "cache storage must reuse the rewrite snapshot");
    assert.equal(
      isolateState.PlaybackInfoResponseCache.get("playback-info:single-read")?.bodyText,
      rewrittenState.playbackInfoRepresentation.bodyText,
    );
  } finally {
    Object.defineProperty(Response.prototype, "clone", originalCloneDescriptor);
    isolateState.PlaybackInfoResponseCache.clear();
  }
});

test("PlaybackInfo cache evicts oldest entries at its total byte budget", () => {
  isolateState.PlaybackInfoResponseCache.clear();
  const bodyText = JSON.stringify({
    padding: "x".repeat(Config.Defaults.PlaybackInfoCacheEntryMaxBytes - 32),
  });
  const entryBytes = new TextEncoder().encode(bodyText).byteLength;
  const entryCount = Math.floor(Config.Defaults.PlaybackInfoCacheTotalMaxBytes / entryBytes) + 1;
  for (let index = 0; index < entryCount; index += 1) {
    isolateState.PlaybackInfoResponseCache.set(`entry-${index}`, {
      status: 200,
      statusText: "OK",
      headers: [["Content-Type", "application/json"]],
      bodyText,
      bodyBytes: entryBytes,
      expiresAt: Date.now() + 60000,
    });
  }
  proxyService.cleanupPlaybackInfoResponseCache();
  assert.equal(isolateState.PlaybackInfoResponseCache.has("entry-0"), false);
  assert.equal(isolateState.PlaybackInfoResponseCache.has(`entry-${entryCount - 1}`), true);
  const retainedBytes = [...isolateState.PlaybackInfoResponseCache.values()].reduce(
    (total, entry) => total + entry.bodyBytes,
    0,
  );
  assert.ok(retainedBytes <= Config.Defaults.PlaybackInfoCacheTotalMaxBytes);
  isolateState.PlaybackInfoResponseCache.clear();
});

test("unknown-length control requests stay streamed instead of being cloned into memory", async () => {
  const request = new Request("https://worker.test/Sessions/Playing/Progress", {
    method: "POST",
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("{}"));
        controller.close();
      },
    }),
    duplex: "half",
  });
  assert.equal(request.headers.has("Content-Length"), false);
  const transport = await proxyService.buildProxyRequestState(
    request,
    {},
    "/Sessions/Playing/Progress",
    new URL(request.url),
    "203.0.113.1",
    {
      isPlaybackInfoRequest: false,
      isPlaybackSessionControlRequest: true,
      isBigStream: false,
      isSmartStrmMedia: false,
      isSegment: false,
      isManifest: false,
      isWsUpgrade: false,
    },
    false,
    [],
    {},
  );
  assert.equal(transport.preparedBodyMode, "stream");
  const execution = {
    requestMethod: "POST",
    requestUrl: new URL("https://worker.test/Sessions/Playing/Progress?ItemId=query-item"),
    request,
  };
  const parsed = proxyService.parsePlaybackSessionControlPayload(execution, transport);
  assert.equal(parsed.parseError, true);
  assert.equal(parsed.parseMode, "stream");
  assert.equal(parsed.parseErrorReason, "unbuffered_body");
  assert.equal(parsed.query.itemid, "query-item");

  const oversizedRequest = new Request(
    "https://worker.test/Sessions/Playing?ItemId=oversized-query",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(256 * 1024 + 1),
      },
      body: JSON.stringify({ ItemId: "body-item" }),
    },
  );
  const oversizedTransport = await proxyService.buildProxyRequestState(
    oversizedRequest,
    {},
    "/Sessions/Playing",
    new URL(oversizedRequest.url),
    "203.0.113.1",
    {
      isPlaybackInfoRequest: false,
      isPlaybackSessionControlRequest: true,
      isBigStream: false,
      isSmartStrmMedia: false,
      isSegment: false,
      isManifest: false,
      isWsUpgrade: false,
    },
    false,
    [],
    {},
  );
  assert.equal(oversizedTransport.preparedBodyMode, "stream");
  const oversizedParsed = proxyService.parsePlaybackSessionControlPayload(
    {
      requestMethod: "POST",
      requestUrl: new URL(oversizedRequest.url),
      request: oversizedRequest,
    },
    oversizedTransport,
  );
  assert.equal(oversizedParsed.parseErrorReason, "unbuffered_body");
  assert.equal(oversizedParsed.query.itemid, "oversized-query");
});

test("playback progress relay enforces its bounded session table on insertion", () => {
  const relayMap = isolateState.PlaybackProgressRelay;
  relayMap.clear();
  const maxEntries = Config.Defaults.VideoProgressForwardSessionMax;
  const execution = {
    videoProgressForwardIntervalSec: 3,
    nodeName: "alpha",
    nodeDerivedCacheRevision: "rev-1",
    ctx: { waitUntil() {} },
  };
  for (let index = 0; index < maxEntries + 1; index += 1) {
    proxyService.markPlaybackProgressRelayStopped(`session-${index}`, execution);
  }
  assert.equal(relayMap.size, maxEntries);
  assert.equal(relayMap.has("session-0"), false);
  assert.equal(relayMap.has(`session-${maxEntries}`), true);
  relayMap.clear();
});

test("playback relay stores pure scalar state and forwards pause, seek, and stopped events", async () => {
  const relayMap = isolateState.PlaybackProgressRelay;
  relayMap.clear();
  const targetRecord = createTargetRecord("https://origin.example");
  const realNow = Date.now;
  let clock = realNow();
  Date.now = () => clock;
  const makeRequest = (path, body) => {
    const requestUrl = new URL(`https://proxy.test${path}`);
    const preparedBodyText = JSON.stringify(body);
    const isStopped = path.endsWith("/Stopped");
    const execution = {
      nodeName: "server-a",
      requestMethod: "POST",
      requestUrl,
      proxyPath: path,
      clientIp: "203.0.113.10",
      request: new Request(requestUrl, { method: "POST" }),
      requestTraits: {
        isPlaybackSessionControlRequest: true,
        isPlaybackProgressRequest: !isStopped,
        isPlaybackStoppedRequest: isStopped,
      },
      videoProgressForwardEnabled: true,
      videoProgressForwardIntervalSec: 10,
      nodeDerivedCacheRevision: "rev-1",
      finalOrigin: "*",
    };
    const transport = {
      preparedBodyMode: "buffered",
      preparedBodyText,
      preparedBody: new TextEncoder().encode(preparedBodyText),
      newHeaders: new Headers({ "Content-Type": "application/json" }),
    };
    return { execution, transport };
  };
  try {
    const base = {
      SessionId: "s-1",
      PlaySessionId: "p-1",
      ItemId: "movie-1",
    };
    const first = makeRequest("/Sessions/Playing/Progress", {
      ...base,
      IsPaused: false,
      PositionTicks: 10_000_000,
    });
    assert.equal(
      await proxyService.maybeHandlePlaybackProgressRelay(
        first.execution,
        first.transport,
        () => ({}),
        [targetRecord],
      ),
      null,
    );
    assert.equal(first.execution.progressForwardMode, "forward_now");

    const entry = relayMap.get(first.execution.progressForwardSessionKey);
    assert.deepEqual(Object.keys(entry).sort(), [
      "intervalMs",
      "lastForwardAt",
      "lastIsPaused",
      "lastPositionTicks",
      "lastTouchedAt",
      "nodeName",
      "nodeRevision",
      "terminalAt",
      "terminalState",
      "terminalTombstoneUntil",
    ]);

    clock += 2000;
    const throttled = makeRequest("/Sessions/Playing/Progress", {
      ...base,
      IsPaused: false,
      PositionTicks: 30_000_000,
    });
    const throttledResponse = await proxyService.maybeHandlePlaybackProgressRelay(
      throttled.execution,
      throttled.transport,
      () => ({}),
      [targetRecord],
    );
    assert.equal(throttledResponse?.status, 204);
    assert.equal(throttled.execution.progressForwardMode, "throttled_204");

    clock += 1000;
    const paused = makeRequest("/Sessions/Playing/Progress", {
      ...base,
      IsPaused: true,
      PositionTicks: 40_000_000,
    });
    assert.equal(
      await proxyService.maybeHandlePlaybackProgressRelay(
        paused.execution,
        paused.transport,
        () => ({}),
        [targetRecord],
      ),
      null,
    );
    assert.equal(paused.execution.progressForwardMode, "forward_now");

    clock += 1000;
    const seeked = makeRequest("/Sessions/Playing/Progress", {
      ...base,
      IsPaused: true,
      PositionTicks: 900_000_000,
    });
    assert.equal(
      await proxyService.maybeHandlePlaybackProgressRelay(
        seeked.execution,
        seeked.transport,
        () => ({}),
        [targetRecord],
      ),
      null,
    );
    assert.equal(seeked.execution.progressForwardMode, "forward_now");

    const stopped = makeRequest("/Sessions/Playing/Stopped", {
      ...base,
      PositionTicks: 900_000_000,
    });
    assert.equal(
      await proxyService.maybeHandlePlaybackProgressRelay(
        stopped.execution,
        stopped.transport,
        () => ({}),
        [targetRecord],
      ),
      null,
    );
    assert.equal(stopped.execution.progressForwardMode, "stopped_passthrough");
    assert.equal(entry.terminalState, "stopped");
  } finally {
    Date.now = realNow;
    relayMap.clear();
  }
});

test("incremental isolate cleanup covers nonessential proxy-adjacent caches", () => {
  const now = Date.now();
  const staleCases = [
    [5, isolateState.PlaybackInfoResponseCache, "stale-playback", { expiresAt: now - 1 }],
    [
      6,
      isolateState.ProxyFailoverStateCache,
      "stale-failover",
      {
        preferredTargetExpiresAt: now - 1,
        failingTargets: new Map(),
        inFlightProbe: null,
        lastProbeResult: null,
      },
    ],
    [
      7,
      isolateState.PlaybackProgressRelay,
      "stale-progress",
      { lastTouchedAt: now - Config.Defaults.VideoProgressForwardIntervalSec * 20000 - 1 },
    ],
    [8, isolateState.DashboardMonthlyTrafficCache, "stale-month", { staleUntil: now - 1 }],
  ];
  for (const [phase, cache, key, value] of staleCases) {
    cache.clear();
    cache.set(key, value);
    isolateState.CleanupState.phase = phase;
    isolateState.CleanupState.lastRunAt = 0;
    isolateState.CleanupState.iterators = {};
    cachePort.maybeCleanup();
    assert.equal(cache.has(key), false, `cleanup phase ${phase} should remove stale entry`);
  }

  const corruptPlayback = isolateState.PlaybackInfoResponseCache;
  corruptPlayback.clear();
  corruptPlayback.set("corrupt-playback", {
    status: 200,
    statusText: "OK",
    headers: [["Content-Type", "application/json"]],
    bodyText: JSON.stringify("frontend"),
    bodyBytes: 19,
    expiresAt: now + 60000,
  });
  isolateState.CleanupState.phase = 5;
  isolateState.CleanupState.lastRunAt = 0;
  isolateState.CleanupState.iterators = {};
  cachePort.maybeCleanup();
  assert.equal(
    corruptPlayback.has("corrupt-playback"),
    false,
    "cleanup phase 5 should reclaim structurally invalid PlaybackInfo entries",
  );
});

function createD1Recorder() {
  const prepared = [];
  const batches = [];
  const schemaColumns = [
    "id",
    "timestamp",
    "node_name",
    "request_path",
    "request_method",
    "status_code",
    "response_time",
    "client_ip",
    "inbound_colo",
    "outbound_colo",
    "user_agent",
    "referer",
    "category",
    "error_detail",
    "detail_json",
    "created_at",
    "inbound_ip",
    "outbound_ip",
    "ip",
    "ip_type",
    "source_kind",
    "source_label",
    "line_label",
    "remark",
    "updated_at",
    "name",
    "url",
    "source_type",
    "domain",
    "preset_id",
    "builtin_id",
    "enabled",
    "sort_order",
    "ip_limit",
    "last_fetch_at",
    "last_fetch_status",
    "last_fetch_count",
  ];
  const db = {
    prepare(sql) {
      const record = { sql: String(sql), bindings: [] };
      prepared.push(record);
      const statement = {
        __record: record,
        bind(...bindings) {
          record.bindings = bindings;
          return statement;
        },
        async run() {
          return { success: true };
        },
        async all() {
          if (/^PRAGMA table_info/i.test(record.sql.trim())) {
            return { results: schemaColumns.map((name) => ({ name })) };
          }
          return { results: [] };
        },
        async first() {
          return null;
        },
      };
      return statement;
    },
    async batch(statements) {
      batches.push(statements.map((statement) => statement.__record));
      return statements.map(() => ({ success: true }));
    },
  };
  return { db, prepared, batches };
}

test("D1 OpsStatus reads and writes reuse the binding-local hot cache", async () => {
  const recorder = createD1Recorder();
  const scope = kernel.OPS_STATUS_DB_SCOPE_ROOT;

  assert.equal(await kernel.getOpsStatusPayloadFromDb(recorder.db, scope), null);
  assert.equal(await kernel.getOpsStatusPayloadFromDb(recorder.db, scope), null);
  assert.equal(
    recorder.prepared.filter((record) => /^SELECT payload FROM sys_status/i.test(record.sql.trim()))
      .length,
    1,
  );
  assert.equal(
    recorder.prepared.filter((record) =>
      /^CREATE TABLE IF NOT EXISTS sys_status/i.test(record.sql.trim()),
    ).length,
    1,
  );

  await kernel.putOpsStatusPayloadToDb(
    recorder.db,
    scope,
    { log: { status: "ready" } },
    Date.now(),
  );
  assert.deepEqual(await kernel.getOpsStatusPayloadFromDb(recorder.db, scope), {
    log: { status: "ready" },
  });
  const selectCountBeforePatch = recorder.prepared.filter((record) =>
    /^SELECT payload FROM sys_status/i.test(record.sql.trim()),
  ).length;
  await kernel.patchOpsStatus(recorder.db, { log: { lastFlushStatus: "success" } });
  assert.equal(
    recorder.prepared.filter((record) => /^SELECT payload FROM sys_status/i.test(record.sql.trim()))
      .length,
    selectCountBeforePatch,
    "a hot status patch must not reread root or all section scopes",
  );
  assert.equal(
    recorder.prepared.filter((record) => /^INSERT INTO sys_status/i.test(record.sql.trim())).length,
    2,
  );
});

test("Cloudflare runtime stale fallback performs one D1 cache lookup", async () => {
  const cacheOperations = { ...kernel };
  Object.assign(cacheOperations, defineAnalyticsCacheMethods({}, cacheOperations));
  let cacheReadCount = 0;
  cacheOperations.getCfRuntimeCacheEntry = async () => {
    cacheReadCount += 1;
    return {
      payload: { cached: true },
      cachedAt: 1,
      expiresAt: 2,
      updatedAt: 1,
    };
  };
  await assert.rejects(
    cacheOperations.loadCfRuntimeCachePayload(
      {},
      {
        cacheKey: "runtime:test",
        cacheGroup: "test",
        resourceId: "test",
        nowMs: 3,
        loader: async () => {
          throw new Error("refresh_failed");
        },
        allowStale: false,
      },
    ),
    /refresh_failed/,
  );
  assert.equal(cacheReadCount, 1);
});

test("D1 schema initialization caches readiness flags without cross-request promises", async () => {
  const logRecorder = createD1Recorder();
  await Promise.all([
    kernel.ensureLogsBaseSchema(logRecorder.db),
    kernel.ensureLogsBaseSchema(logRecorder.db),
  ]);
  const logsBeforeWarm = logRecorder.prepared.filter((record) =>
    /CREATE TABLE IF NOT EXISTS proxy_logs \(/.test(record.sql),
  ).length;
  assert.ok(logsBeforeWarm >= 1);
  await kernel.ensureLogsBaseSchema(logRecorder.db);
  assert.equal(
    logRecorder.prepared.filter((record) =>
      /CREATE TABLE IF NOT EXISTS proxy_logs \(/.test(record.sql),
    ).length,
    logsBeforeWarm,
  );

  await Promise.all([
    kernel.ensureStatsHourlySchema(logRecorder.db),
    kernel.ensureStatsHourlySchema(logRecorder.db),
  ]);
  const statsBeforeWarm = logRecorder.prepared.filter((record) =>
    /CREATE TABLE IF NOT EXISTS proxy_stats_hourly \(/.test(record.sql),
  ).length;
  assert.ok(statsBeforeWarm >= 1);
  await kernel.ensureStatsHourlySchema(logRecorder.db);
  assert.equal(
    logRecorder.prepared.filter((record) =>
      /CREATE TABLE IF NOT EXISTS proxy_stats_hourly \(/.test(record.sql),
    ).length,
    statsBeforeWarm,
  );
  assert.ok(logRecorder.prepared.some((record) => /idx_proxy_logs_client_time/.test(record.sql)));
  kernel.invalidateD1SchemaReadiness(logRecorder.db, "logs");
  await kernel.ensureLogsBaseSchema(logRecorder.db);
  assert.equal(
    logRecorder.prepared.filter((record) =>
      /CREATE TABLE IF NOT EXISTS proxy_logs \(/.test(record.sql),
    ).length,
    logsBeforeWarm + 1,
  );

  const dnsRecorder = createD1Recorder();
  await Promise.all([
    kernel.ensureDnsIpWorkspaceSchema(dnsRecorder.db),
    kernel.ensureDnsIpWorkspaceSchema(dnsRecorder.db),
  ]);
  const dnsBeforeWarm = dnsRecorder.prepared.filter((record) =>
    /CREATE TABLE IF NOT EXISTS dns_ip_pool_items \(/.test(record.sql),
  ).length;
  assert.ok(dnsBeforeWarm >= 1);
  await kernel.ensureDnsIpWorkspaceSchema(dnsRecorder.db);
  assert.equal(
    dnsRecorder.prepared.filter((record) =>
      /CREATE TABLE IF NOT EXISTS dns_ip_pool_items \(/.test(record.sql),
    ).length,
    dnsBeforeWarm,
  );
  assert.ok(
    dnsRecorder.prepared.some((record) => /idx_dns_ip_pool_items_updated_ip/.test(record.sql)),
  );
  assert.ok(
    dnsRecorder.prepared.some((record) =>
      /idx_dns_ip_probe_cache_colo_ip_expires/.test(record.sql),
    ),
  );
  kernel.invalidateD1SchemaReadiness(dnsRecorder.db, "all");
  await kernel.ensureDnsIpWorkspaceSchema(dnsRecorder.db);
  assert.equal(
    dnsRecorder.prepared.filter((record) =>
      /CREATE TABLE IF NOT EXISTS dns_ip_pool_items \(/.test(record.sql),
    ).length,
    dnsBeforeWarm + 1,
  );

  const workerSource = await readFile(
    new URL("../worker/runtime/application-facades.js", import.meta.url),
    "utf8",
  );
  assert.match(workerSource, /async rebuildD1TableWithShadow/);
  assert.match(workerSource, /D1_SCHEMA_REPAIR_CONFIRMATION_REQUIRED/);
  assert.match(workerSource, /ALTER TABLE \$\{quoteSqlIdentifier\(tableName\)\} ADD COLUMN/);
  assert.match(workerSource, /CREATE INDEX IF NOT EXISTS idx_proxy_logs_category_time/);
  assert.match(workerSource, /CREATE INDEX IF NOT EXISTS idx_dns_ip_pool_items_updated_ip/);
});

test("D1 DNS writes keep stable ids and replace sources atomically", async () => {
  const recorder = createD1Recorder();
  await kernel.upsertDnsIpPoolItems(recorder.db, [
    {
      id: "item-v2",
      ip: "203.0.113.10",
      sourceKind: "manual",
      sourceLabel: "manual",
    },
  ]);
  const itemUpsertSql =
    recorder.prepared.find((record) => /INSERT INTO dns_ip_pool_items/.test(record.sql))?.sql || "";
  assert.doesNotMatch(itemUpsertSql, /id\s*=\s*excluded\.id/);

  await kernel.persistDnsIpPoolSources({ db: recorder.db }, [
    {
      id: "source-1",
      name: "Example source",
      url: "https://example.test/ips.txt",
      sourceType: "url",
      sourceKind: "custom",
      enabled: true,
      sortOrder: 0,
      ipLimit: 5,
    },
  ]);
  const sourceBatch = recorder.batches.at(-1);
  assert.equal(sourceBatch.length, 2);
  assert.match(sourceBatch[0].sql, /^DELETE FROM dns_ip_pool_sources$/);
  assert.match(sourceBatch[1].sql, /^INSERT INTO dns_ip_pool_sources/);

  const bulkItems = Array.from({ length: 250 }, (_, index) => ({
    id: `item-${index}`,
    ip: `10.0.0.${(index % 250) + 1}`,
    sourceKind: "manual",
  }));
  await kernel.upsertDnsIpPoolItems(recorder.db, bulkItems);
  assert.equal(recorder.batches.at(-1).length, 1);
  assert.equal(recorder.batches.at(-1)[0].bindings.length, 1);

  const bulkSources = Array.from({ length: 250 }, (_, index) => ({
    id: `source-${index}`,
    name: `Source ${index}`,
    url: `https://example.test/${index}.txt`,
    sourceType: "url",
    sourceKind: "custom",
    enabled: true,
    sortOrder: index,
    ipLimit: 5,
  }));
  await kernel.persistDnsIpPoolSources({ db: recorder.db }, bulkSources);
  assert.equal(recorder.batches.at(-1).length, 2);
  assert.equal(recorder.batches.at(-1)[1].bindings.length, 1);
});

test("D1 probe cache bulk reads stay within the 100 binding limit", async () => {
  const recorder = createD1Recorder();
  const ips = Array.from({ length: 99 }, (_, index) => `203.0.113.${index + 1}`);
  await kernel.getDnsIpProbeCacheEntries(recorder.db, ips, "SJC");
  const bulkQueries = recorder.prepared.filter((record) =>
    /WHERE entry_colo = \? AND expires_at > \? AND ip IN/.test(record.sql),
  );
  assert.equal(bulkQueries.length, 2);
  assert.ok(bulkQueries.every((record) => record.bindings.length <= 100));
  assert.equal(Math.max(...bulkQueries.map((record) => record.bindings.length)), 100);
});

test("playback session keys are partitioned by node even when Emby session ids match", () => {
  const makeExecution = (nodeName) => ({
    nodeName,
    requestMethod: "POST",
    requestUrl: new URL("https://proxy.test/Sessions/Playing/Progress"),
    proxyPath: "/Sessions/Playing/Progress",
    clientIp: "203.0.113.10",
    request: new Request("https://proxy.test/Sessions/Playing/Progress", { method: "POST" }),
    requestTraits: { isPlaybackProgressRequest: true },
  });
  const transport = {
    preparedBodyMode: "buffered",
    preparedBodyText: JSON.stringify({
      SessionId: "shared-session",
      PlaySessionId: "shared-play",
      ItemId: "movie-1",
    }),
    newHeaders: new Headers({ "Content-Type": "application/json" }),
  };
  const first = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("server-a"),
    transport,
  );
  const second = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("server-b"),
    transport,
  );
  assert.equal(first.sessionKey, "server-a|play:shared-play");
  assert.equal(second.sessionKey, "server-b|play:shared-play");
  assert.notEqual(first.sessionKey, second.sessionKey);
  assert.match(first.sessionIdentityFingerprint, /^[0-9a-f]{16}$/);
  assert.match(first.sessionFingerprint, /^[0-9a-f]{16}$/);
  assert.notEqual(first.sessionFingerprint, second.sessionFingerprint);

  const nextPlayback = proxyService.resolvePlaybackProgressSessionKey(makeExecution("server-a"), {
    ...transport,
    preparedBodyText: JSON.stringify({
      SessionId: "shared-session",
      PlaySessionId: "next-play",
      ItemId: "movie-2",
    }),
  });
  assert.equal(nextPlayback.sessionKey, "server-a|play:next-play");
  assert.notEqual(first.sessionKey, nextPlayback.sessionKey);

  const sessionFallback = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("server-a"),
    {
      ...transport,
      preparedBodyText: JSON.stringify({ SessionId: "shared-session", ItemId: "movie-1" }),
    },
  );
  const nextItemFallback = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("server-a"),
    {
      ...transport,
      preparedBodyText: JSON.stringify({ SessionId: "shared-session", ItemId: "movie-2" }),
    },
  );
  assert.equal(sessionFallback.sessionKey, "server-a|session:shared-session:movie-1");
  assert.notEqual(sessionFallback.sessionKey, nextItemFallback.sessionKey);

  const deviceTransport = {
    preparedBodyMode: "buffered",
    preparedBodyText: JSON.stringify({ DeviceId: "device-strong-value", ItemId: "movie-device" }),
    newHeaders: new Headers({ "Content-Type": "application/json" }),
  };
  const device = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("server-a"),
    deviceTransport,
  );
  assert.equal(device.sessionStrength, "weak");
  assert.match(device.sessionIdentityFingerprint, /^[0-9a-f]{16}$/);
  assert.match(device.sessionFingerprint, /^[0-9a-f]{16}$/);
  assert.doesNotMatch(
    `${device.sessionIdentityFingerprint}:${device.sessionFingerprint}`,
    /device-strong-value|movie-device/,
  );

  const makeFallbackExecution = (proxyPath) => ({
    ...makeExecution("server-a"),
    proxyPath,
    requestUrl: new URL(`https://proxy.test${proxyPath}`),
    request: new Request(`https://proxy.test${proxyPath}`, {
      method: "POST",
      headers: { Authorization: "MediaBrowser Token=private", "X-Emby-Device-Id": "device-1" },
    }),
  });
  const fallbackTransport = {
    preparedBodyMode: "buffered",
    preparedBodyText: JSON.stringify({ ItemId: "movie-1" }),
    newHeaders: new Headers({ "Content-Type": "application/json" }),
  };
  const started = proxyService.resolvePlaybackProgressSessionKey(
    makeFallbackExecution("/Sessions/Playing"),
    fallbackTransport,
  );
  const stopped = proxyService.resolvePlaybackProgressSessionKey(
    makeFallbackExecution("/Sessions/Playing/Stopped"),
    fallbackTransport,
  );
  assert.equal(started.sessionKey, stopped.sessionKey);
  assert.doesNotMatch(started.sessionKey, /private|device-1|movie-1/);
  assert.match(started.sessionIdentityFingerprint, /^[0-9a-f]{16}$/);
  assert.match(started.sessionFingerprint, /^[0-9a-f]{16}$/);
  assert.doesNotMatch(
    `${started.sessionIdentityFingerprint}:${started.sessionFingerprint}`,
    /private|device-1|movie-1/,
  );
});

test("playback progress for a new PlaySessionId is not blocked by the prior stop tombstone", async () => {
  const relayMap = isolateState.PlaybackProgressRelay;
  relayMap.clear();
  const targetRecord = createTargetRecord("https://origin.example");
  const makeExecution = (itemId, playSessionId) => {
    const requestUrl = new URL("https://proxy.test/Sessions/Playing/Progress");
    return {
      nodeName: "server-a",
      requestMethod: "POST",
      requestUrl,
      proxyPath: "/Sessions/Playing/Progress",
      clientIp: "203.0.113.10",
      request: new Request(requestUrl, { method: "POST" }),
      requestTraits: {
        isPlaybackSessionControlRequest: true,
        isPlaybackProgressRequest: true,
      },
      videoProgressForwardEnabled: true,
      videoProgressForwardIntervalSec: 3,
      ctx: { waitUntil() {} },
      nodeDerivedCacheRevision: "rev-1",
      finalOrigin: "*",
      itemId,
      playSessionId,
    };
  };
  const makeTransport = (itemId, playSessionId) => {
    const preparedBodyText = JSON.stringify({
      SessionId: "shared-client-session",
      PlaySessionId: playSessionId,
      ItemId: itemId,
    });
    return {
      preparedBodyMode: "buffered",
      preparedBodyText,
      preparedBody: new TextEncoder().encode(preparedBodyText),
      newHeaders: new Headers({ "Content-Type": "application/json" }),
    };
  };
  const oldInfo = proxyService.resolvePlaybackProgressSessionKey(
    makeExecution("movie-1", "play-1"),
    makeTransport("movie-1", "play-1"),
  );
  proxyService.markPlaybackProgressRelayStopped(oldInfo.sessionKey, {
    videoProgressForwardIntervalSec: 3,
    nodeName: "server-a",
  });

  const nextExecution = makeExecution("movie-2", "play-2");
  const response = await proxyService.maybeHandlePlaybackProgressRelay(
    nextExecution,
    makeTransport("movie-2", "play-2"),
    () => ({}),
    [targetRecord],
  );
  assert.equal(response, null);
  assert.equal(nextExecution.progressForwardMode, "forward_now");
  assert.notEqual(nextExecution.progressForwardSessionKey, oldInfo.sessionKey);
  relayMap.clear();
});

test("log flush lease prevents overlap until TTL expiry even if a prior request stalls", async () => {
  const logger = testPlatform.fetch.logger;
  const originalFlush = logger.flush;
  const realNow = Date.now;
  let clock = realNow();
  Date.now = () => clock;
  const firstGate = createDeferred();
  const waits = [];
  const ctx = {
    waitUntil(task) {
      waits.push(task);
    },
  };
  let flushCalls = 0;
  logger.flush = async () => {
    flushCalls += 1;
    if (flushCalls === 1) await firstGate.promise;
  };
  try {
    const env = { DB: createD1Recorder().db };
    const first = logger.scheduleFlush(env, ctx);
    assert.ok(first);
    assert.equal(logger.scheduleFlush(env, ctx), null);
    assert.equal(flushCalls, 1);

    clock += 15_001;
    const second = logger.scheduleFlush(env, ctx);
    assert.ok(second);
    await second;
    assert.equal(flushCalls, 2);

    firstGate.resolve();
    await first;
    const third = logger.scheduleFlush(env, ctx);
    assert.ok(third);
    await third;
    assert.equal(flushCalls, 3);
  } finally {
    firstGate.resolve();
    Date.now = realNow;
    logger.flush = originalFlush;
  }
});

test("node probes treat redirects as reachable", async () => {
  await withWorkerGlobals(
    {
      fetch: async () =>
        new Response(null, {
          status: 301,
          headers: { Location: "https://origin.example/emby/system/info/public" },
        }),
    },
    async () => {
      const probe = await kernel.pingTarget("https://origin.example/emby", 1000);
      assert.equal(probe.ok, true);
      assert.equal(probe.reason, "redirect");
      assert.equal(probe.statusCode, 301);
    },
  );

  await withWorkerGlobals({ fetch: async () => new Response(null, { status: 503 }) }, async () => {
    const probe = await kernel.pingTarget("https://origin.example/emby", 1000);
    assert.equal(probe.ok, false);
    assert.equal(probe.reason, "http_error");
    assert.equal(probe.statusCode, 503);
  });
});

test("failover probes treat redirects as reachable", async () => {
  const originalProbeRequest = proxyService.performFailoverProbeRequest;
  proxyService.performFailoverProbeRequest = async () => new Response(null, { status: 302 });
  try {
    const result = await proxyService.runFailoverProbeCandidate(
      { failoverContext: { probePath: "/emby/system/ping", probeTimeoutMs: 1000 } },
      createTargetRecord("https://origin.example/emby"),
    );
    assert.equal(result.ok, true);
    assert.equal(result.status, 302);
  } finally {
    proxyService.performFailoverProbeRequest = originalProbeRequest;
  }
});

test("failover eligibility covers PlaybackInfo POST", () => {
  const targetRecords = [
    createTargetRecord("https://origin-a.example"),
    createTargetRecord("https://origin-b.example"),
  ];
  const playbackInfo = proxyService.isFailoverEligible(
    {
      hedgeFailoverEnabled: true,
      requestMethod: "POST",
      requestTraits: { isPlaybackInfoRequest: true },
    },
    targetRecords,
  );
  assert.equal(playbackInfo.eligible, true);

  const sessionControl = proxyService.isFailoverEligible(
    { hedgeFailoverEnabled: true, requestMethod: "POST", requestTraits: {} },
    targetRecords,
  );
  assert.equal(sessionControl.eligible, false);
  assert.equal(sessionControl.reason, "non_idempotent");
  const replayable = proxyService.isFailoverEligible(
    {
      hedgeFailoverEnabled: true,
      requestMethod: "POST",
      requestTraits: { isPlaybackInfoRequest: true },
      request: { body: {}, headers: { get: () => "128" } },
    },
    targetRecords,
  );
  assert.equal(replayable.eligible, true);

  const nonReplayable = proxyService.isFailoverEligible(
    {
      hedgeFailoverEnabled: true,
      requestMethod: "POST",
      requestTraits: { isPlaybackInfoRequest: true },
      request: { body: {}, headers: { get: () => "99999999" } },
    },
    targetRecords,
  );
  assert.equal(nonReplayable.eligible, false);
  assert.equal(nonReplayable.reason, "non_replayable_body");
});

test("PlaybackInfo POST keeps every target for cross-target failover", async () => {
  const body = JSON.stringify({ UserId: "user-1" });
  const request = new Request("https://worker.test/node/Items/1/PlaybackInfo", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Content-Length": String(body.length) },
    body,
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto" },
    "/Items/1/PlaybackInfo",
    new URL(request.url),
    "203.0.113.1",
    { isPlaybackInfoRequest: true },
    false,
    [
      createTargetRecord("https://origin-a.example"),
      createTargetRecord("https://origin-b.example"),
    ],
    {},
  );
  assert.equal(transport.preparedBodyMode, "buffered");
  assert.equal(transport.retryTargetRecords.length, 2);
  assert.equal(transport.allowAutomaticRetry, true);
  assert.equal(transport.allowSameTargetRetry, false);

  const streamedRequest = new Request("https://worker.test/node/Items/1/PlaybackInfo", {
    method: "POST",
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("{}"));
        controller.close();
      },
    }),
    duplex: "half",
  });
  const streamedTransport = await proxyService.buildProxyRequestState(
    streamedRequest,
    { mediaAuthMode: "auto" },
    "/Items/1/PlaybackInfo",
    new URL(streamedRequest.url),
    "203.0.113.1",
    { isPlaybackInfoRequest: true },
    false,
    [
      createTargetRecord("https://origin-a.example"),
      createTargetRecord("https://origin-b.example"),
    ],
    {},
  );
  assert.equal(streamedTransport.preparedBodyMode, "stream");
  assert.equal(streamedTransport.retryTargetRecords.length, 1);
  assert.equal(streamedTransport.allowAutomaticRetry, false);
});

test("cross-origin redirects forward client auth and skip Authorization on presigned URLs", async () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
    headers: {
      Authorization: "MediaBrowser Token=client-secret",
      Cookie: "session=client-cookie",
      "X-Api-Key": "private-api-key",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto", headers: { "X-Emby-Token": "admin-token" } },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    { isBigStream: true },
    false,
    [],
    {},
  );
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      requestMethod: "GET",
      requestTraits: { isBigStream: true },
      protocolFallback: false,
    },
    transport,
  );
  const fetchOptions = await buildFetchOptions(new URL("https://cdn.example/seg.ts"), {
    isExternalRedirect: true,
  });
  assert.equal(fetchOptions.headers.get("Authorization"), "MediaBrowser Token=client-secret");
  assert.equal(
    fetchOptions.headers.get("X-Emby-Authorization"),
    "MediaBrowser Token=client-secret",
  );
  assert.equal(fetchOptions.headers.get("X-Emby-Token"), "admin-token");
  assert.equal(fetchOptions.headers.get("Cookie"), "session=client-cookie");

  const presignedOptions = await buildFetchOptions(
    new URL("https://bucket.s3.amazonaws.com/seg.ts?X-Amz-Signature=deadbeef"),
    { isExternalRedirect: true },
  );
  assert.equal(presignedOptions.headers.has("Authorization"), false);
  assert.equal(presignedOptions.headers.has("X-Emby-Authorization"), false);
  assert.equal(presignedOptions.headers.has("X-Emby-Token"), false);
  assert.equal(presignedOptions.headers.has("Cookie"), false);
  assert.equal(presignedOptions.headers.has("X-Api-Key"), false);

  const expiringSignedOptions = await buildFetchOptions(
    new URL(
      "https://store-emos-2.emosstore.cfd/store/file.mkv?expires=1798362955&user_id=4535&v=260404&token=store-tok",
    ),
    { isExternalRedirect: true },
  );
  // 通用限时签名 URL 首跳保留授权头（兼容前后端分离 Emby/Jellyfin），由 protocolFallback 在 403 时剥离重试。
  assert.equal(
    expiringSignedOptions.headers.get("Authorization"),
    "MediaBrowser Token=client-secret",
  );
  assert.equal(
    expiringSignedOptions.headers.get("X-Emby-Authorization"),
    "MediaBrowser Token=client-secret",
  );
  assert.equal(expiringSignedOptions.headers.get("X-Emby-Token"), "admin-token");

  const sameOriginOptions = await buildFetchOptions(new URL("https://worker.test/seg.ts"), {});
  assert.equal(
    sameOriginOptions.headers.get("Authorization"),
    "MediaBrowser Token=client-secret",
    "same-origin fetches must keep client auth",
  );
});

test("cross-origin redirects merge client and admin cookies while dropping internal auth cookies", async () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
    headers: {
      Authorization: "MediaBrowser Token=client-secret",
      Cookie: "session=client-cookie",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    {
      mediaAuthMode: "auto",
      headers: { Cookie: "node_session=admin-cookie; auth_token=blocked" },
    },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    { isBigStream: true },
    false,
    [],
    {},
  );
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      requestMethod: "GET",
      requestTraits: { isBigStream: true },
      protocolFallback: false,
    },
    transport,
  );
  const fetchOptions = await buildFetchOptions(new URL("https://cdn.example/seg.ts"), {
    isExternalRedirect: true,
  });
  const cookieHeader = String(fetchOptions.headers.get("Cookie") || "");
  assert.match(cookieHeader, /node_session=admin-cookie/);
  assert.match(cookieHeader, /session=client-cookie/);
  assert.doesNotMatch(cookieHeader, /auth_token/);
});

test("cross-origin redirects forward keyword-based client auth headers", async () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
    headers: {
      "X-Api-Key": "client-api-key",
      "X-Auth-Token": "client-auth-token",
      "X-Session-Id": "client-session",
      "X-Emby-Token": "client-emby-token",
      Cookie: "theme=dark",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto", headers: { Cookie: "nodeflag=on" } },
    "/Videos/1/stream",
    new URL(request.url),
    "203.0.113.1",
    { isBigStream: true },
    false,
    [],
    {},
  );
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    { requestMethod: "GET", requestTraits: { isBigStream: true }, protocolFallback: false },
    transport,
  );
  const fetchOptions = await buildFetchOptions(new URL("https://cdn.example/seg.ts"), {
    isExternalRedirect: true,
  });
  assert.equal(fetchOptions.headers.get("x-api-key"), "client-api-key");
  assert.equal(fetchOptions.headers.get("x-auth-token"), "client-auth-token");
  assert.equal(fetchOptions.headers.get("x-session-id"), "client-session");
  assert.equal(fetchOptions.headers.get("x-emby-token"), "client-emby-token");
  assert.match(String(fetchOptions.headers.get("Cookie") || ""), /nodeflag=on/);
  assert.match(String(fetchOptions.headers.get("Cookie") || ""), /theme=dark/);
});

test("playback relay forwards client credentials while isolating admin-configured credentials and stripping presigned URLs", async () => {
  const seen = [];
  const runRelay = async (targetUrl, clientHeaders, nodeOverrides = {}) =>
    withWorkerGlobals(
      {
        fetch: async (url, init = {}) => {
          const headers = new Headers(init.headers);
          seen.push({
            url: String(url),
            cookie: headers.get("Cookie"),
            authorization: headers.get("Authorization"),
            embyAuth: headers.get("X-Emby-Authorization"),
            embyToken: headers.get("X-Emby-Token"),
            apiKey: headers.get("X-Api-Key"),
            userAgent: headers.get("User-Agent"),
          });
          return new Response("ok", { status: 200 });
        },
      },
      async () => {
        const target = Buffer.from(targetUrl, "utf8").toString("base64url");
        const request = new Request(
          `https://worker.test/node/secret/__playback-relay/Videos/1/stream?__pb_target=${target}`,
          { headers: clientHeaders },
        );
        return proxyService.handle(
          request,
          {
            target: "https://origin.test",
            headers: {
              Cookie: "nodeflag=on",
              Authorization: "Bearer admin-token",
              "X-Emby-Token": "admin-emby-tok",
              "X-Api-Key": "node-key",
              "User-Agent": "RelayLineUA/1.0",
            },
            ...nodeOverrides,
          },
          "/__playback-relay/Videos/1/stream",
          "node",
          "secret",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
      },
    );

  // 客户端自带 Cookie / X-Api-Key 正常透传，节点管理员鉴权头与 Cookie 全部隔离（非鉴权头保留）。
  const resp1 = await runRelay("https://relay-line.example/stream", {
    Cookie: "theme=dark",
    "X-Api-Key": "client-key",
  });
  assert.equal(resp1.status, 200);
  assert.equal(seen[0].url, "https://relay-line.example/stream");
  assert.equal(seen[0].cookie, "theme=dark");
  assert.equal(seen[0].apiKey, "client-key");
  assert.equal(seen[0].authorization, null);
  assert.equal(seen[0].embyAuth, null);
  assert.equal(seen[0].embyToken, null);
  assert.equal(seen[0].userAgent, "RelayLineUA/1.0");

  // 客户端与管理员同时携带同名鉴权头时保留客户端值，不让管理员 token 被合成或外泄。
  const resp2 = await runRelay("https://relay-line.example/stream2", {
    Cookie: "theme=dark",
    "X-Emby-Token": "client-emby-tok",
  });
  assert.equal(resp2.status, 200);
  assert.equal(seen[1].authorization, 'MediaBrowser Token="client-emby-tok"');
  assert.equal(seen[1].embyToken, "client-emby-tok");
  assert.equal(seen[1].cookie, "theme=dark");
  assert.equal(seen[1].apiKey, null);

  // 明确云存储预签名 URL 首跳仍剥离全部客户端鉴权头与 Cookie。
  const presignedUrl =
    "https://bucket.tos-cn-beijing.volces.com/v.mp4?X-Tos-Signature=sig123&X-Tos-Credential=ak";
  const resp3 = await runRelay(presignedUrl, {
    Cookie: "theme=dark",
    "X-Emby-Token": "client-emby-tok",
    "X-Api-Key": "client-key",
  });
  assert.equal(resp3.status, 200);
  assert.equal(seen[2].url, presignedUrl);
  assert.equal(seen[2].cookie, null);
  assert.equal(seen[2].authorization, null);
  assert.equal(seen[2].embyToken, null);
  assert.equal(seen[2].apiKey, null);

  // passthrough + direct 节点：管理员 X-Emby-Token 也不得被提取并写入 307 Location。
  const directTarget = "https://relay-line.example/direct.mp4";
  const directResp = await runRelay(
    directTarget,
    {},
    {
      playbackInfoMode: "passthrough",
      mainVideoStreamMode: "direct",
    },
  );
  assert.equal(directResp.status, 307);
  assert.equal(directResp.headers.get("Location"), directTarget);
  assert.equal(seen.length, 3);
});

test("playback relay requests bypass the node metadata cache", async () => {
  const target = Buffer.from("https://attacker.example/evil.jpg", "utf8").toString("base64url");
  const relayUrl = new URL(
    `https://worker.test/node/secret/__playback-relay/Items/1/Images/Primary?__pb_target=${target}`,
  );
  const relayExecution = await proxyService.prepareExecutionContext(
    new Request(relayUrl),
    { target: "https://origin.test" },
    "/__playback-relay/Items/1/Images/Primary",
    "node",
    "secret",
    {},
    { waitUntil() {} },
    { requestUrl: relayUrl, runtimeConfig: {} },
  );
  assert.equal(relayExecution.metadataCacheKey, null);
  assert.equal(relayExecution.metadataCache, null);

  const normalUrl = new URL("https://worker.test/node/secret/Items/1/Images/Primary?tag=v1");
  const normalExecution = await proxyService.prepareExecutionContext(
    new Request(normalUrl),
    { target: "https://origin.test" },
    "/Items/1/Images/Primary",
    "node",
    "secret",
    {},
    { waitUntil() {} },
    { requestUrl: normalUrl, runtimeConfig: {} },
  );
  assert.ok(normalExecution.metadataCacheKey);

  const playbackRelayUrl = new URL(
    `https://worker.test/node/secret/__playback-relay/Items/1/PlaybackInfo?__pb_target=${target}`,
  );
  const playbackRelayExecution = await proxyService.prepareExecutionContext(
    new Request(playbackRelayUrl),
    { target: "https://origin.test" },
    "/__playback-relay/Items/1/PlaybackInfo",
    "node",
    "secret",
    {},
    { waitUntil() {} },
    { requestUrl: playbackRelayUrl, runtimeConfig: {} },
  );
  assert.equal(playbackRelayExecution.playbackInfoCacheEnabled, false);
  assert.equal(playbackRelayExecution.playbackInfoCacheKey, "");
});

test("relay manifests keep the target origin in the path for relative segments", () => {
  const relayUrl = buildPlaybackRelayProxyUrl(
    new URL("https://worker.test/node/secret/"),
    "node",
    "secret",
    new URL("https://cdn.example/live/master.m3u8?token=1"),
    { entryMode: "path" },
  );
  const proxyPath = relayUrl.pathname.slice(relayUrl.pathname.indexOf("/__playback-relay/"));
  assert.match(proxyPath, /^\/__playback-relay\/~[^/]+\/live\/master\.m3u8$/);
  const segmentUrl = new URL(relayUrl.toString());
  segmentUrl.pathname = segmentUrl.pathname.replace(/master\.m3u8$/, "seg1.ts");
  // 浏览器按相对地址解析分片时会丢掉查询串，__pb_target 因此消失。
  segmentUrl.searchParams.delete("__pb_target");
  segmentUrl.searchParams.set("start", "2");
  const segmentPath = segmentUrl.pathname.slice(segmentUrl.pathname.indexOf("/__playback-relay/"));
  const resolved = resolvePlaybackRelayRequest(segmentPath, segmentUrl);
  assert.equal(
    resolved.targetUrl.origin + resolved.targetUrl.pathname,
    "https://cdn.example/live/seg1.ts",
  );
  assert.equal(resolved.targetUrl.searchParams.get("token"), "1");
  assert.equal(resolved.targetUrl.searchParams.get("start"), "2");
  assert.equal(resolved.visibleProxyPath, "/live/seg1.ts");
});

test("relay HLS segments resolve through the path-embedded target", async () => {
  const relayUrl = buildPlaybackRelayProxyUrl(
    new URL("https://worker.test/node/secret/"),
    "node",
    "secret",
    new URL("https://cdn.example/live/master.m3u8?token=1"),
    { entryMode: "path" },
  );
  const segmentUrl = new URL(relayUrl.toString());
  segmentUrl.pathname = segmentUrl.pathname.replace(/master\.m3u8$/, "seg1.ts");
  segmentUrl.searchParams.delete("__pb_target");
  segmentUrl.searchParams.set("start", "2");
  const proxyPath = segmentUrl.pathname.slice(segmentUrl.pathname.indexOf("/__playback-relay/"));
  let fetchedUrl = "";
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        fetchedUrl = String(url);
        return new Response("segment", {
          status: 200,
          headers: { "Content-Type": "video/mp2t" },
        });
      },
    },
    async () => {
      const response = await proxyService.handle(
        new Request(segmentUrl),
        { target: "https://origin.test" },
        proxyPath,
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(segmentUrl), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 200);
    },
  );
  const fetched = new URL(fetchedUrl);
  assert.equal(fetched.origin + fetched.pathname, "https://cdn.example/live/seg1.ts");
  assert.equal(fetched.searchParams.get("token"), "1");
  assert.equal(fetched.searchParams.has("__pb_target"), false);
});

test("cross-origin media redirects carry query auth to the CDN", async () => {
  const fetched = [];
  await withWorkerGlobals(
    {
      fetch: async (url) => {
        const target = new URL(String(url));
        fetched.push(target);
        if (target.hostname === "origin.test")
          return new Response(null, {
            status: 302,
            headers: { Location: "https://cdn.other.test/movie.mp4" },
          });
        return new Response("video", { status: 200, headers: { "Content-Type": "video/mp4" } });
      },
    },
    async () => {
      const run = async (path, headers = {}) => {
        fetched.length = 0;
        const request = new Request(`https://worker.test/node/secret${path}`, { headers });
        const response = await proxyService.handle(
          request,
          { target: "https://origin.test" },
          "/Videos/1/stream",
          "node",
          "secret",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
        assert.equal(response.status, 200);
        return fetched[1];
      };
      const queryTarget = await run("/Videos/1/stream?api_key=query-token");
      assert.equal(queryTarget.searchParams.get("api_key"), "query-token");
      const headerTarget = await run("/Videos/1/stream", { "X-Emby-Token": "header-token" });
      assert.equal(headerTarget.searchParams.get("api_key"), "header-token");
    },
  );
});

test("auto media auth mode carries both token query names", () => {
  const policy = { auth: { token: "auto-token", deviceId: "" } };
  const autoUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream"),
    policy,
    "auto",
  );
  assert.equal(autoUrl.searchParams.get("api_key"), "auto-token");
  assert.equal(autoUrl.searchParams.get("ApiKey"), "auto-token");

  // 已存在的名字保留其值，缺失的名字必须补上：Jellyfin 12 只认 ApiKey，Emby 只认 api_key。
  const presetApiKeyUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream?ApiKey=preset"),
    policy,
    "auto",
  );
  assert.equal(presetApiKeyUrl.searchParams.get("ApiKey"), "preset");
  assert.equal(presetApiKeyUrl.searchParams.get("api_key"), "auto-token");

  const presetApiKeyLowerUrl = proxyService.appendMediaRedirectAuthToUrl(
    new URL("https://node.test/Videos/1/stream?api_key=preset"),
    policy,
    "auto",
  );
  assert.equal(presetApiKeyLowerUrl.searchParams.get("api_key"), "preset");
  assert.equal(presetApiKeyLowerUrl.searchParams.get("ApiKey"), "auto-token");
});

test("auto media auth mode rewrites the Emby scheme for Jellyfin 12", () => {
  const auto = proxyService.normalizeMediaAuthHeaders(
    new Headers({ Authorization: 'Emby Client="c", Token="t"' }),
    "auto",
    "",
  );
  assert.equal(auto.get("Authorization"), 'MediaBrowser Client="c", Token="t"');

  const explicitEmby = proxyService.normalizeMediaAuthHeaders(
    new Headers({ Authorization: 'Emby Client="c", Token="t"' }),
    "emby",
    "",
  );
  assert.equal(explicitEmby.get("Authorization"), 'Emby Client="c", Token="t"');

  const mediaBrowser = proxyService.normalizeMediaAuthHeaders(
    new Headers({ Authorization: 'MediaBrowser Client="c", Token="t"' }),
    "auto",
    "",
  );
  assert.equal(mediaBrowser.get("Authorization"), 'MediaBrowser Client="c", Token="t"');

  const mergedLegacyToken = proxyService.normalizeMediaAuthHeaders(
    new Headers({
      Authorization: 'MediaBrowser Client="c"',
      "X-Emby-Authorization": 'Emby Token="legacy-tok"',
    }),
    "auto",
    "",
  );
  assert.equal(
    mergedLegacyToken.get("Authorization"),
    'MediaBrowser Client="c", Token="legacy-tok"',
  );
});

test("legacy /emby target base maps unprefixed upstream redirects back to the proxy", () => {
  const headers = new Headers({ Location: "/Videos/1/stream" });
  const response = new Response(null, {
    status: 302,
    headers: { Location: "/Videos/1/stream" },
  });
  proxyService.applyProxyRedirectHeaders(
    headers,
    response,
    new URL("https://origin.example/emby"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/emby/Videos/1/stream"),
    {},
  );
  assert.equal(headers.get("Location"), "/node/secret/Videos/1/stream");
});

test("304 responses and non-http Location values are not forwarded as redirects", () => {
  const notModified = new Headers({ Location: "/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    notModified,
    new Response(null, { status: 304, headers: { Location: "/Videos/1/stream" } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    {},
  );
  assert.equal(notModified.get("Location"), "/Videos/1/stream");

  const unsafe = new Headers({ Location: "javascript:alert(1)" });
  proxyService.applyProxyRedirectHeaders(
    unsafe,
    new Response(null, { status: 302, headers: { Location: "javascript:alert(1)" } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/"),
    {},
  );
  assert.equal(unsafe.get("Location"), null);
});

test("external media redirects carry query auth only when direct transport is allowed", () => {
  const response = new Response(null, {
    status: 302,
    headers: { Location: "https://cdn.other.test/Videos/1/stream" },
  });
  const externalRedirectAuth = {
    policy: { auth: { token: "tok", deviceId: "" } },
    mode: "jellyfin",
    canDirect: true,
  };

  const passthrough = new Headers({ Location: "https://cdn.other.test/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    passthrough,
    response,
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    { externalRedirectAuth },
  );
  assert.match(String(passthrough.get("Location")), /[?&]ApiKey=tok/);

  const direct = new Headers({ Location: "https://cdn.other.test/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    direct,
    response,
    new URL("https://origin.example"),
    "node",
    "secret",
    new URL("https://cdn.other.test/Videos/1/stream"),
    new URL("https://cdn.other.test/Videos/1/stream"),
    { externalRedirectAuth },
  );
  assert.match(String(direct.get("Location")), /[?&]ApiKey=tok/);

  const sameOrigin = new Headers({ Location: "https://worker.test/node/secret/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    sameOrigin,
    response,
    new URL("https://origin.example"),
    "node",
    "secret",
    new URL("https://worker.test/node/secret/Videos/1/stream"),
    new URL("https://origin.example/Videos/1/stream"),
    { externalRedirectAuth, workerOrigin: "https://worker.test" },
  );
  assert.equal(
    sameOrigin.get("Location"),
    "https://worker.test/node/secret/Videos/1/stream?ApiKey=tok",
  );

  const relativeSameOrigin = new Headers({ Location: "/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    relativeSameOrigin,
    new Response(null, { status: 302, headers: { Location: "/Videos/1/stream" } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    { externalRedirectAuth, workerOrigin: "https://worker.test" },
  );
  assert.equal(relativeSameOrigin.get("Location"), "/node/secret/Videos/1/stream?ApiKey=tok");

  const presignedUrl = "https://bucket.s3.amazonaws.com/Videos/1/stream?X-Amz-Signature=sig";
  const presigned = new Headers({ Location: presignedUrl });
  proxyService.applyProxyRedirectHeaders(
    presigned,
    new Response(null, { status: 302, headers: { Location: presignedUrl } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    new URL(presignedUrl),
    new URL("https://origin.example/Videos/1/stream"),
    { externalRedirectAuth },
  );
  assert.equal(presigned.get("Location"), presignedUrl);

  const noAuth = new Headers({ Location: "https://cdn.other.test/Videos/1/stream" });
  proxyService.applyProxyRedirectHeaders(
    noAuth,
    response,
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    {},
  );
  assert.equal(noAuth.get("Location"), "https://cdn.other.test/Videos/1/stream");
});

test("direct media auth policy ignores unrelated cookies but keeps auth cookies", async () => {
  const buildPolicy = async (headers) => {
    const request = new Request("https://worker.test/node/secret/Videos/1/stream", { headers });
    const transport = await proxyService.buildProxyRequestState(
      request,
      { mediaAuthMode: "auto" },
      "/Videos/1/stream",
      new URL(request.url),
      "203.0.113.1",
      { isBigStream: true },
      false,
      [],
      {},
    );
    return transport.clientRedirectAuthPolicy;
  };

  const generic = await buildPolicy({ Cookie: "theme=dark; _ga=GA1.2.3", "X-Emby-Token": "tok" });
  assert.equal(generic.canDirect, true);
  assert.deepEqual(generic.cookieAuthHeaders, []);

  const authCookie = await buildPolicy({ Cookie: "emby_session=abc" });
  assert.equal(authCookie.canDirect, false);
  assert.deepEqual(authCookie.cookieAuthHeaders, ["cookie"]);

  const internalOnly = await buildPolicy({ Cookie: "legacy_proxy_ctx=abc; emby_web_bypass=1" });
  assert.equal(internalOnly.canDirect, true);
  const sessionCookie = await buildPolicy({ Cookie: "session=abc; consent=1" });
  assert.equal(sessionCookie.canDirect, false);

  const credentialCookie = await buildPolicy({ Cookie: "jellyfin_credentials=xyz" });
  assert.equal(credentialCookie.canDirect, false);

  const newsletterCookie = await buildPolicy({ Cookie: "newsletter=true" });
  assert.equal(newsletterCookie.canDirect, true);
});

test("playback info rewriting keeps strict base matching without the legacy root fallback", () => {
  const execution = {
    nodeName: "node",
    nodeKey: "secret",
    proxyPath: "/Videos/1/stream",
    requestUrl: new URL("https://worker.test/node/secret/Videos/1/stream"),
    playbackInfoRewriteUrlMode: "",
  };
  const activeTargetBase = new URL("https://origin.example/emby");
  // target 带旧 /emby 根时只有重定向映射会回退；PlaybackInfo 改写必须严格按 base 匹配。
  assert.match(
    proxyService.buildPlaybackInfoProxyUrl(
      execution,
      "https://origin.example/Videos/1/stream",
      activeTargetBase,
      activeTargetBase,
    ),
    /^\/__playback-relay\//,
  );
  assert.equal(
    proxyService.buildPlaybackInfoProxyUrl(
      execution,
      "https://origin.example/emby/Videos/1/stream",
      activeTargetBase,
      activeTargetBase,
    ),
    "/Videos/1/stream",
  );
});

test("cross-origin redirects pass through without 409 and carry tokens on API and media paths", async () => {
  const handle = async (path, headers) =>
    withWorkerGlobals(
      {
        fetch: async () =>
          new Response(null, {
            status: 302,
            headers: { Location: `https://cdn.other.test${path}` },
          }),
      },
      async () => {
        const request = new Request(`https://worker.test/node/secret${path}`, { headers });
        return proxyService.handle(
          request,
          { target: "https://origin.test", mainVideoStreamMode: "proxy" },
          path,
          "node",
          "secret",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
      },
    );

  // 无 token 的 Cookie 鉴权不再 409，跳数用尽后透传 302。
  const cookieOnly = await handle("/Videos/1/stream", { Cookie: "emby_session=abc" });
  assert.equal(cookieOnly.status, 302);
  assert.equal(cookieOnly.headers.get("Location"), "https://cdn.other.test/Videos/1/stream");

  // 有 token 时即使同时带 Cookie 也放行并补查询鉴权。
  const withTokenAndCookie = await handle("/Videos/1/stream", {
    Cookie: "emby_session=abc",
    "X-Emby-Token": "tok",
  });
  assert.equal(withTokenAndCookie.status, 302);
  assert.match(String(withTokenAndCookie.headers.get("Location")), /[?&]ApiKey=tok/);

  // 非媒体 API 跳转同样补全查询鉴权。
  const apiRedirect = await handle("/Items", { "X-Emby-Token": "api-tok" });
  assert.equal(apiRedirect.status, 302);
  assert.match(String(apiRedirect.headers.get("Location")), /[?&]ApiKey=api-tok/);
});

test("entry DIRECT falls back to Worker proxy instead of returning 409 when only Cookie auth is present", async () => {
  const seen = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        seen.push({ url: String(url), cookie: new Headers(init.headers).get("Cookie") });
        return new Response("stream-bytes", { status: 200 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/node/secret/Videos/1/stream", {
        headers: { Cookie: "emby_session=abc" },
      });
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test", mainVideoStreamMode: "direct" },
        "/Videos/1/stream",
        "node",
        "secret",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 200);
      assert.equal(await response.text(), "stream-bytes");
    },
  );
  assert.equal(seen.length, 1);
  assert.equal(seen[0].cookie, "emby_session=abc");
});

test("client-visible redirect Locations drop upstream credentials", () => {
  const raw = "https://user:pass@cdn.other.test/Videos/1/stream";
  const passthrough = new Headers({ Location: raw });
  proxyService.applyProxyRedirectHeaders(
    passthrough,
    new Response(null, { status: 302, headers: { Location: raw } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    {},
  );
  assert.equal(passthrough.get("Location"), "https://cdn.other.test/Videos/1/stream");

  const withAuth = new Headers({ Location: raw });
  proxyService.applyProxyRedirectHeaders(
    withAuth,
    new Response(null, { status: 302, headers: { Location: raw } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    {
      externalRedirectAuth: {
        policy: { auth: { token: "tok", deviceId: "" } },
        mode: "jellyfin",
        canDirect: true,
      },
    },
  );
  const authorizedLocation = String(withAuth.get("Location"));
  assert.doesNotMatch(authorizedLocation, /user:pass/);
  assert.match(authorizedLocation, /[?&]ApiKey=tok/);
});

test("client redirects keep node-base credentials but drop injected ones", () => {
  const base = new URL("https://user:pass@node.test/emby");
  const apply = (location) => {
    const headers = new Headers({ Location: location });
    proxyService.applyProxyRedirectHeaders(
      headers,
      new Response(null, { status: 302, headers: { Location: location } }),
      base,
      "node",
      "secret",
      new URL(location),
      null,
      {},
    );
    return headers.get("Location");
  };

  // 节点基址自带凭据：直连跳转沿用运营方配置的凭据，否则需要 basic 鉴权的节点会 401。
  assert.equal(
    apply("https://user:pass@node.test/Videos/1/stream"),
    "https://user:pass@node.test/Videos/1/stream",
  );
  // 凭据与基址不一致、或目标换到别的主机：一律剥离。
  assert.equal(
    apply("https://attacker:other@node.test/Videos/1/stream"),
    "https://node.test/Videos/1/stream",
  );
  assert.equal(apply("https://user:pass@evil.test/x"), "https://evil.test/x");
});

test("non-followable redirect statuses still strip injected credentials", () => {
  // 300/305 不重写跳转目标（原样下发上游 Location），但 userinfo 照样不能到客户端。
  const apply = (status, location) => {
    const headers = new Headers({ Location: location });
    proxyService.applyProxyRedirectHeaders(
      headers,
      new Response(null, { status, headers: { Location: location } }),
      new URL("https://user:pass@node.test/emby"),
      "node",
      "secret",
      null,
      new URL("https://node.test/emby/Videos/1/stream"),
      {},
    );
    return headers.get("Location");
  };
  for (const status of [300, 305]) {
    assert.equal(
      apply(status, "https://cdnuser:cdnpass@cdn.test/stream?x=1"),
      "https://cdn.test/stream?x=1",
      String(status),
    );
  }
  // 可跟随状态走的是重写分支，行为不变。
  assert.equal(
    apply(302, "https://cdnuser:cdnpass@cdn.test/stream?x=1"),
    "https://cdn.test/stream?x=1",
  );
  // 非可跟随状态本就不重写目标，所以同基址凭据原样保留、不转成代理路径。
  assert.equal(
    apply(300, "https://user:pass@node.test/emby/Videos/2/stream"),
    "https://user:pass@node.test/emby/Videos/2/stream",
  );
});

test("path-like redirect Locations normalize to the same cross-origin target", () => {
  // 这些写法都被 URL 规范解析成同一个绝对跨域 URL：不能因为开头像路径就转成同源代理路径。
  for (const raw of ["//evil.test/x", "/\\evil.test/x", "\\\\evil.test/x", "\t//evil.test/x"]) {
    const headers = new Headers({ Location: raw });
    proxyService.applyProxyRedirectHeaders(
      headers,
      new Response(null, { status: 302, headers: { Location: raw } }),
      new URL("https://origin.example"),
      "node",
      "secret",
      null,
      new URL("https://origin.example/Videos/1/stream"),
      { workerOrigin: "https://worker.test" },
    );
    assert.equal(headers.get("Location"), "https://evil.test/x", raw);
  }

  // 单个反斜杠是相对路径，仍然走同源代理路径。
  const relative = new Headers({ Location: "\\evil.test/x" });
  proxyService.applyProxyRedirectHeaders(
    relative,
    new Response(null, { status: 302, headers: { Location: "\\evil.test/x" } }),
    new URL("https://origin.example"),
    "node",
    "secret",
    null,
    new URL("https://origin.example/Videos/1/stream"),
    { workerOrigin: "https://worker.test" },
  );
  assert.equal(relative.get("Location"), "/node/secret/evil.test/x");
});

test("backslash-normalized cross-origin redirects normalize target without 409", async () => {
  const handle = async (headers) =>
    withWorkerGlobals(
      {
        fetch: async () =>
          new Response(null, {
            status: 302,
            // 看起来像路径，实际会被规范成 https://evil.test/x。
            headers: { Location: "/\\evil.test/x" },
          }),
      },
      async () => {
        const request = new Request("https://worker.test/node/secret/Videos/1/stream", { headers });
        return proxyService.handle(
          request,
          { target: "https://origin.test", mainVideoStreamMode: "proxy" },
          "/Videos/1/stream",
          "node",
          "secret",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
      },
    );

  const response = await handle({ Cookie: "emby_session=abc" });
  assert.equal(response.status, 302);
  assert.equal(response.headers.get("Location"), "https://evil.test/x");
});

test("proxied external image 200 responses allow private browser cache while others stay no-store", () => {
  const imageTraits = { isImage: true };
  const cacheControlFor = (status, contentType, requestTraits = imageTraits, extra = {}) =>
    proxyService
      .buildProxyResponseHeaders(
        new Response("body", { status, headers: { "Content-Type": contentType } }),
        new Request("https://worker.test/emos/emby/Items/1/Images/Primary?api_key=tok"),
        {},
        "*",
        requestTraits,
        { imageCacheMaxAge: 3600, proxiedExternalRedirect: true, ...extra },
      )
      .get("Cache-Control");

  assert.equal(cacheControlFor(200, "image/jpeg"), "private, max-age=3600");
  assert.equal(cacheControlFor(200, "image/webp; charset=utf-8"), "private, max-age=3600");
  assert.equal(cacheControlFor(200, "text/html"), "no-store");
  assert.equal(cacheControlFor(302, "image/jpeg"), "no-store");
  assert.equal(cacheControlFor(200, "image/jpeg", { isImage: false }), "no-store");
});

test("image cross-origin 301/308 fallback preserves query auth tokens except on presigned URLs", async () => {
  const externalImg = "https://static-cdn.example/files/base/library/default.gif";
  const presignedImg =
    "https://bucket.s3.amazonaws.com/files/default.gif?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=sig";
  const runFallback = async (status, targetImg, onSecondFetch) =>
    withWorkerGlobals(
      {
        fetch: async (url) => {
          const href = String(url);
          if (href.startsWith("https://origin.test/"))
            return new Response(null, { status, headers: { Location: targetImg } });
          return onSecondFetch(href);
        },
      },
      async () => {
        const request = new Request(
          "https://worker.test/emos/emby/Items/vb-100/Images/Primary?api_key=secret-tok",
        );
        return proxyService.handle(
          request,
          { target: "https://origin.test/emby", mediaAuthMode: "auto" },
          "/emby/Items/vb-100/Images/Primary",
          "emos",
          "",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
      },
    );

  const onError = await runFallback(301, externalImg, () => {
    throw new Error("blocked");
  });
  assert.equal(onError.status, 301);
  assert.equal(
    onError.headers.get("Location"),
    `${externalImg}?api_key=secret-tok&ApiKey=secret-tok`,
  );

  const on403 = await runFallback(
    308,
    externalImg,
    () => new Response("forbidden", { status: 403 }),
  );
  assert.equal(on403.status, 308);
  assert.equal(
    on403.headers.get("Location"),
    `${externalImg}?api_key=secret-tok&ApiKey=secret-tok`,
  );

  const onPresigned = await runFallback(
    302,
    presignedImg,
    () => new Response("forbidden", { status: 403 }),
  );
  assert.equal(onPresigned.status, 302);
  assert.equal(onPresigned.headers.get("Location"), presignedImg);
});

test("emya/video 308 redirect to expiring signed CDN preserves query, keeps auth on hop 1, and strips on 403 fallback", async () => {
  const signedTarget =
    "https://store-emos-2.emosstore.cfd/store/movie.mkv?expires=1798362955&user_id=4535&v=260404&token=store-tok";
  const runScenario = async (rejectWithAuthHeaders) => {
    const seen = [];
    const response = await withWorkerGlobals(
      {
        fetch: async (url, init = {}) => {
          const href = String(url);
          const headers = new Headers(init.headers);
          seen.push({
            url: href,
            authorization: headers.get("Authorization"),
            embyAuth: headers.get("X-Emby-Authorization"),
            embyToken: headers.get("X-Emby-Token"),
          });
          if (href.startsWith("https://video.emos.best/"))
            return new Response(null, { status: 308, headers: { Location: signedTarget } });
          if (
            rejectWithAuthHeaders &&
            (headers.has("Authorization") || headers.has("X-Emby-Token"))
          )
            return new Response(null, { status: 403 });
          return new Response("stream-ok", { status: 200 });
        },
      },
      async () => {
        const request = new Request(
          "https://worker.test/emos/emby/emya/video?server=emos&media_id=1ro3zw7jjpgl&token=cli-tok&time=1798345655&sign=abc&api_key=cli-tok",
          {
            headers: {
              Range: "bytes=0-",
              "X-Emby-Authorization":
                'Emby Client="Hills Windows", Device="PC", DeviceId="dev-1", Version="1.8.0"',
              "X-Emby-Token": "cli-tok",
            },
          },
        );
        return proxyService.handle(
          request,
          { target: "https://video.emos.best", mediaAuthMode: "auto" },
          "/emby/emya/video",
          "emos",
          "",
          {},
          { waitUntil() {} },
          { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
        );
      },
    );
    return { response, seen };
  };

  // 前后端分离 Emby/Jellyfin 场景：首跳保留干净查询串与授权头，直接 200。
  const separatedBackend = await runScenario(false);
  assert.equal(separatedBackend.response.status, 200);
  assert.equal(await separatedBackend.response.text(), "stream-ok");
  assert.equal(separatedBackend.seen.length, 2);
  assert.equal(separatedBackend.seen[1].url, signedTarget);
  assert.match(String(separatedBackend.seen[1].authorization), /Token="cli-tok"/);
  assert.match(String(separatedBackend.seen[1].embyAuth), /Token="cli-tok"/);
  assert.equal(separatedBackend.seen[1].embyToken, "cli-tok");

  // 严格拒绝授权头的独立签名存储：首跳 403 后自动由 protocolFallback 剥离授权头重试并保持查询串原样。
  const strictCdn = await runScenario(true);
  assert.equal(strictCdn.response.status, 200);
  assert.equal(await strictCdn.response.text(), "stream-ok");
  assert.equal(strictCdn.seen.length, 3);
  assert.equal(strictCdn.seen[1].url, signedTarget);
  assert.equal(strictCdn.seen[2].url, signedTarget);
  assert.equal(strictCdn.seen[2].authorization, null);
  assert.equal(strictCdn.seen[2].embyAuth, null);
  assert.equal(strictCdn.seen[2].embyToken, null);

  for (const url of [
    "https://cdn.example/v.mp4?auth_key=1798362955-0-0-abc",
    "https://cdn.example/v.mp4?wsSecret=abc&wsTime=67abc123",
    "https://cdn.example/v.mp4?deadline=1798362955&sign=abc",
    "https://cdn.example/v.mp4?exp=1798362955&st=xyz",
    "https://cdn.example/v.mp4?expire=1798362955&md5=xyz",
  ]) {
    const out = proxyService.appendMediaRedirectAuthToUrl(
      new URL(url),
      { auth: { token: "cli-tok", deviceId: "dev-1" } },
      "auto",
    );
    assert.equal(out.toString(), url);
  }
});

test("image metadata cache identity collapses HillsLite and HillsPlayer for the same token while isolating different identities", () => {
  const url = "https://worker.test/ok/emby/Items/1/Images/Primary?tag=v1&api_key=tok-a";
  const lite = new Request(url);
  const player = new Request(url, {
    headers: {
      "X-Emby-Authorization":
        'Emby Client="HillsPlayer", Device="PC", DeviceId="d1", Version="1.7"',
    },
  });
  const bearer = new Request("https://worker.test/ok/emby/Items/1/Images/Primary?tag=v1", {
    headers: { Authorization: "Bearer tok-a" },
  });
  const mediaBrowser = new Request("https://worker.test/ok/emby/Items/1/Images/Primary?tag=v1", {
    headers: {
      "X-Emby-Authorization": 'MediaBrowser Client="Web", Device="Chrome", Token="tok-a"',
    },
  });
  const otherUser = new Request(
    "https://worker.test/ok/emby/Items/1/Images/Primary?tag=v1&api_key=tok-b",
  );
  const withCookie = new Request(url, { headers: { Cookie: "emby_session=sess-1" } });
  const basicAuth = new Request("https://worker.test/ok/emby/Items/1/Images/Primary?tag=v1", {
    headers: { Authorization: "Basic dXNlcjpwYXNz" },
  });

  const pLite = buildWorkerMetadataCacheIdentityPartition(lite, { isImage: true });
  assert.equal(pLite, buildWorkerMetadataCacheIdentityPartition(player, { isImage: true }));
  assert.equal(pLite, buildWorkerMetadataCacheIdentityPartition(bearer, { isImage: true }));
  assert.equal(pLite, buildWorkerMetadataCacheIdentityPartition(mediaBrowser, { isImage: true }));
  assert.notEqual(pLite, buildWorkerMetadataCacheIdentityPartition(otherUser, { isImage: true }));
  assert.notEqual(pLite, buildWorkerMetadataCacheIdentityPartition(withCookie, { isImage: true }));
  assert.notEqual(pLite, buildWorkerMetadataCacheIdentityPartition(basicAuth, { isImage: true }));
  // 非图片路径保持原有严格分区
  assert.notEqual(
    buildWorkerMetadataCacheIdentityPartition(lite),
    buildWorkerMetadataCacheIdentityPartition(player),
  );
});

test("emya/video routes are classified as whole media streams instead of API requests", () => {
  for (const path of ["/emby/emya/video", "/emya/video", "/emby/emya/video/"]) {
    const url = new URL(`https://worker.test${path}?server=emos&media_id=abc`);
    const traits = proxyService.classifyRequest(new Request(url), url.pathname, url, {});
    assert.equal(traits.isBigStream, true, path);
    assert.equal(traits.isPlaybackCriticalRequest, true, path);
    assert.equal(traits.isApiRequest, false, path);
    assert.equal(traits.isSegment, false, path);
    assert.equal(isPlaybackCriticalProxyPath(path), true, path);
  }
  const metaUrl = new URL("https://worker.test/emby/emya/video/meta");
  const metaTraits = proxyService.classifyRequest(
    new Request(metaUrl),
    metaUrl.pathname,
    metaUrl,
    {},
  );
  assert.equal(metaTraits.isBigStream, false);
  assert.equal(metaTraits.isApiRequest, true);
  assert.equal(isPlaybackCriticalProxyPath("/emby/emya/video/meta"), false);
});

test("node cache revision ignores display-only remark and tag fields", () => {
  const base = {
    entryMode: "path",
    secret: "s",
    target: "https://origin.test",
    remark: "old remark",
    tag: "主线",
    tags: ["主线"],
  };
  const relabeled = {
    ...base,
    remark: "new remark",
    tag: "备用",
    tags: ["备用", "快速"],
  };
  const changedTarget = {
    ...base,
    target: "https://origin-2.test",
  };
  assert.equal(
    buildNodeDerivedCacheRevision("alpha", base),
    buildNodeDerivedCacheRevision("alpha", relabeled),
  );
  assert.notEqual(
    buildNodeDerivedCacheRevision("alpha", base),
    buildNodeDerivedCacheRevision("alpha", changedTarget),
  );
});

test("upstream image fetches force Accept-Encoding identity while non-images keep client header", async () => {
  const buildHeaders = async (url, isImage) => {
    const request = new Request(url, { headers: { "Accept-Encoding": "gzip, br" } });
    const buildFetchOptions = proxyService.createBuildFetchOptions(
      { request, requestMethod: "GET", requestTraits: { isImage }, protocolFallback: false },
      {
        newHeaders: new Headers(request.headers),
        adminCustomHeaders: new Set(),
        preparedBody: null,
        preparedBodyMode: "none",
      },
    );
    return (await buildFetchOptions(new URL(url))).headers;
  };
  assert.equal(
    (await buildHeaders("https://origin.test/Items/1/Images/Primary", true)).get("Accept-Encoding"),
    "identity",
  );
  assert.equal(
    (await buildHeaders("https://origin.test/Items/1", false)).get("Accept-Encoding"),
    "gzip, br",
  );
});

test("proxy request state does not inject Worker X-Forwarded-Host or X-Forwarded-Proto", async () => {
  const request = new Request("https://worker.test/paul/emby/api/stream/item-1?api_key=tok", {
    headers: {
      "X-Forwarded-Host": "spoofed.example",
      "X-Forwarded-Proto": "http",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto" },
    "/emby/api/stream/item-1",
    new URL(request.url),
    "203.0.113.1",
    { isBigStream: true },
    false,
    [],
    {},
  );
  assert.equal(transport.newHeaders.has("X-Forwarded-Host"), false);
  assert.equal(transport.newHeaders.has("X-Forwarded-Proto"), false);
});

test("self-loop redirect to Worker origin is remapped onto upstream origin instead of looping", async () => {
  const fetchedUrls = [];
  const sentForwardedHosts = [];
  const response = await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        const href = String(url);
        fetchedUrls.push(href);
        sentForwardedHosts.push(new Headers(init.headers).get("X-Forwarded-Host"));
        if (href === "https://origin.test/emby/api/stream/item-1?api_key=tok") {
          return new Response(null, {
            status: 302,
            headers: {
              Location: "https://worker.test/api/cloud/play/openlist?ref=abc&token=xyz",
            },
          });
        }
        if (href === "https://origin.test/api/cloud/play/openlist?ref=abc&token=xyz") {
          return new Response("stream-ok", { status: 200 });
        }
        if (href.startsWith("https://worker.test/")) {
          return new Response("Not Found", { status: 404 });
        }
        return new Response("unexpected", { status: 500 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/paul/emby/api/stream/item-1?api_key=tok");
      return proxyService.handle(
        request,
        { target: "https://origin.test", mainVideoStreamMode: "proxy" },
        "/emby/api/stream/item-1",
        "paul",
        "",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
    },
  );

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "stream-ok");
  assert.deepEqual(sentForwardedHosts, [null, null]);
  assert.deepEqual(fetchedUrls, [
    "https://origin.test/emby/api/stream/item-1?api_key=tok",
    "https://origin.test/api/cloud/play/openlist?ref=abc&token=xyz",
  ]);
});

test("self-loop redirect carrying node prefix remaps onto target base path", async () => {
  const fetchedUrls = [];
  const response = await withWorkerGlobals(
    {
      fetch: async (url) => {
        const href = String(url);
        fetchedUrls.push(href);
        if (href === "https://origin.test/emby/api/stream/item-2?api_key=tok") {
          return new Response(null, {
            status: 302,
            headers: {
              Location: "https://worker.test/paul/Videos/2/stream?api_key=tok",
            },
          });
        }
        if (href === "https://origin.test/emby/Videos/2/stream?api_key=tok") {
          return new Response("prefixed-ok", { status: 200 });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/paul/api/stream/item-2?api_key=tok");
      return proxyService.handle(
        request,
        { target: "https://origin.test/emby", mainVideoStreamMode: "proxy" },
        "/api/stream/item-2",
        "paul",
        "",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
    },
  );

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "prefixed-ok");
  assert.deepEqual(fetchedUrls, [
    "https://origin.test/emby/api/stream/item-2?api_key=tok",
    "https://origin.test/emby/Videos/2/stream?api_key=tok",
  ]);
});

test("compatible /api/stream routes classify as media streams and playback critical paths", () => {
  for (const proxyPath of [
    "/api/stream/fb671a66-088f-4196-87ad-b4a4a9a5fc28",
    "/emby/api/stream/fb671a66-088f-4196-87ad-b4a4a9a5fc28",
  ]) {
    const url = new URL(`https://worker.test/paul${proxyPath}?api_key=tok`);
    const traits = proxyService.classifyRequest(
      new Request(url),
      proxyPath,
      url,
      {},
      { nodeDirectSource: true },
    );
    assert.equal(traits.isBigStream, true, proxyPath);
    assert.equal(traits.isPlaybackCriticalRequest, true, proxyPath);
    assert.equal(traits.isApiRequest, false, proxyPath);
    assert.equal(traits.nodeDirectMedia, true, proxyPath);
    assert.equal(
      routeTesting.isPlaybackCriticalRouteContext({
        segments: ["paul", ...proxyPath.split("/").filter(Boolean)],
      }),
      true,
      proxyPath,
    );
  }

  const segmentUrl = new URL("https://worker.test/paul/api/stream/1/0.ts");
  const segmentTraits = proxyService.classifyRequest(
    new Request(segmentUrl),
    "/api/stream/1/0.ts",
    segmentUrl,
    {},
    { nodeDirectSource: true },
  );
  assert.equal(segmentTraits.isSegment, true);
  assert.equal(segmentTraits.isBigStream, false);

  const openlistUrl = new URL("https://worker.test/paul/api/cloud/play/openlist?ref=1");
  const openlistTraits = proxyService.classifyRequest(
    new Request(openlistUrl),
    "/api/cloud/play/openlist",
    openlistUrl,
    {},
    { nodeDirectSource: true },
  );
  assert.equal(openlistTraits.isBigStream, false);
  assert.equal(openlistTraits.isApiRequest, true);
  assert.equal(
    routeTesting.isPlaybackCriticalRouteContext({
      segments: ["paul", "api", "cloud", "play", "openlist"],
    }),
    false,
  );

  const playbackUrl = proxyService.buildPlaybackInfoProxyUrl(
    {
      nodeName: "paul",
      nodeKey: "",
      proxyPath: "/emby/Items/1/PlaybackInfo",
      requestUrl: new URL("https://worker.test/paul/emby/Items/1/PlaybackInfo"),
      playbackInfoRewriteUrlMode: "",
    },
    "/api/stream/fb671a66?api_key=tok",
    new URL("https://origin.test/emby"),
    new URL("https://origin.test/emby/Items/1/PlaybackInfo"),
  );
  assert.equal(playbackUrl, "/api/stream/fb671a66?api_key=tok");
});

test("compatible /api/stream route supports entry direct offload when enabled", async () => {
  const request = new Request(
    "https://worker.test/paul/emby/api/stream/fb671a66-088f-4196-87ad-b4a4a9a5fc28?api_key=tok",
  );
  const response = await proxyService.handle(
    request,
    { target: "https://origin.test", mainVideoStreamMode: "direct" },
    "/emby/api/stream/fb671a66-088f-4196-87ad-b4a4a9a5fc28",
    "paul",
    "",
    {},
    { waitUntil() {} },
    { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
  );
  assert.equal(response.status, 307);
  assert.equal(
    response.headers.get("Location"),
    "https://origin.test/emby/api/stream/fb671a66-088f-4196-87ad-b4a4a9a5fc28?api_key=tok&ApiKey=tok",
  );
});

test("realClientIpMode missing or empty defaults to inherit and follows global defaultRealClientIpMode", () => {
  assert.equal(normalizeNodeRealClientIpMode(), "inherit");
  assert.equal(normalizeNodeRealClientIpMode(""), "inherit");
  assert.equal(normalizeNodeRealClientIpMode("invalid"), "inherit");
  assert.equal(normalizeNodeRealClientIpMode("none"), "disable");
  assert.equal(normalizeNodeRealClientIpMode("forward"), "forward");

  assert.equal(resolveEffectiveNodeRealClientIpMode({}, {}), "forward");
  assert.equal(
    resolveEffectiveNodeRealClientIpMode({}, { defaultRealClientIpMode: "disable" }),
    "disable",
  );
  assert.equal(
    resolveEffectiveNodeRealClientIpMode(
      { realClientIpMode: "" },
      { defaultRealClientIpMode: "strip" },
    ),
    "strip",
  );
  assert.equal(
    resolveEffectiveNodeRealClientIpMode(
      { realClientIpMode: "forward" },
      { defaultRealClientIpMode: "disable" },
    ),
    "forward",
  );
});

test("realClientIpMode disable and strip sanitize CF geolocation and proxy client IP headers", async () => {
  const mainlandHeaders = {
    "User-Agent": "EmbyClient/1.0",
    "X-Real-IP": "114.114.114.114",
    "X-Forwarded-For": "114.114.114.114",
    Forwarded: "for=114.114.114.114",
    "CF-Connecting-IP": "114.114.114.114",
    "CF-Connecting-IPv6": "240e::1",
    "CF-Connecting-O2O": "1",
    "CF-IPCountry": "CN",
    "CF-IPContinent": "AS",
    "CF-IPCity": "Beijing",
    "CF-IPLatitude": "39.9042",
    "CF-IPLongitude": "116.4074",
    "CF-Region": "Beijing",
    "CF-Region-Code": "BJ",
    "CF-City": "Beijing",
    "CF-Timezone": "Asia/Shanghai",
    "CF-EW-Via": "15",
    "CF-Worker": "spoofed.example",
    "CF-Ray": "8a1234-HKG",
    "CF-Visitor": '{"scheme":"https"}',
    "CDN-Loop": "cloudflare",
    "True-Client-IP": "114.114.114.114",
    "Client-IP": "114.114.114.114",
    "X-Client-IP": "114.114.114.114",
    "X-Real-Client-IP": "114.114.114.114",
    "X-Original-Forwarded-For": "114.114.114.114",
    "X-Forwarded": "114.114.114.114",
    "X-Forwarded-Client-IP": "114.114.114.114",
    "X-Original-IP": "114.114.114.114",
    "X-Originating-IP": "114.114.114.114",
    "X-Remote-IP": "114.114.114.114",
    "X-Remote-Addr": "114.114.114.114",
    "X-Cluster-Client-IP": "114.114.114.114",
    "X-ProxyUser-IP": "114.114.114.114",
    "Fastly-Client-IP": "114.114.114.114",
    "Fly-Client-IP": "114.114.114.114",
    "DO-Connecting-IP": "114.114.114.114",
    "EO-Connecting-IP": "114.114.114.114",
    "Ali-CDN-Real-IP": "114.114.114.114",
    "CDN-Src-IP": "114.114.114.114",
    "Incap-Client-IP": "114.114.114.114",
    Via: "1.1 edge-cn",
  };
  const nodeWithCustomHeaders = {
    mediaAuthMode: "auto",
    headers: {
      "X-Proxy-Secret": "keep-me",
      "CF-Connecting-IP": "114.114.114.114",
      "X-Forwarded-For": "114.114.114.114",
    },
  };
  const makeRequest = () =>
    new Request("https://worker.test/paul/emby/Users/Public?api_key=tok", {
      headers: mainlandHeaders,
    });

  const disabledTransport = await proxyService.buildProxyRequestState(
    makeRequest(),
    nodeWithCustomHeaders,
    "/emby/Users/Public",
    new URL("https://worker.test/paul/emby/Users/Public?api_key=tok"),
    "114.114.114.114",
    {},
    false,
    [],
    { effectiveRealClientIpMode: "disable" },
  );
  for (const headerName of Object.keys(mainlandHeaders)) {
    if (headerName === "User-Agent") continue;
    assert.equal(
      disabledTransport.newHeaders.has(headerName),
      false,
      `disable leaked ${headerName}`,
    );
  }
  assert.equal(disabledTransport.newHeaders.get("User-Agent"), "EmbyClient/1.0");
  assert.equal(disabledTransport.newHeaders.get("X-Proxy-Secret"), "keep-me");

  const strippedTransport = await proxyService.buildProxyRequestState(
    makeRequest(),
    nodeWithCustomHeaders,
    "/emby/Users/Public",
    new URL("https://worker.test/paul/emby/Users/Public?api_key=tok"),
    "114.114.114.114",
    {},
    false,
    [],
    { effectiveRealClientIpMode: "strip" },
  );
  for (const headerName of Object.keys(mainlandHeaders)) {
    if (headerName === "User-Agent" || headerName === "X-Real-IP") continue;
    assert.equal(strippedTransport.newHeaders.has(headerName), false, `strip leaked ${headerName}`);
  }
  assert.equal(strippedTransport.newHeaders.get("X-Real-IP"), "114.114.114.114");
  assert.equal(strippedTransport.newHeaders.get("X-Proxy-Secret"), "keep-me");

  const forwardedTransport = await proxyService.buildProxyRequestState(
    new Request("https://worker.test/paul/emby/Users/Public?api_key=tok", {
      headers: {
        "X-Real-IP": "198.51.100.99",
        "X-Forwarded-For": "198.51.100.99, 10.0.0.1",
        Forwarded: "for=198.51.100.99",
      },
    }),
    { mediaAuthMode: "auto" },
    "/emby/Users/Public",
    new URL("https://worker.test/paul/emby/Users/Public?api_key=tok"),
    "203.0.113.10",
    {},
    false,
    [],
    { effectiveRealClientIpMode: "forward" },
  );
  assert.equal(forwardedTransport.newHeaders.get("X-Real-IP"), "203.0.113.10");
  assert.equal(forwardedTransport.newHeaders.get("X-Forwarded-For"), "203.0.113.10");
  assert.equal(forwardedTransport.newHeaders.has("Forwarded"), false);
});

test("legacy node without realClientIpMode inherits global disable setting end-to-end", async () => {
  let sentHeaders = null;
  const response = await withWorkerGlobals(
    {
      fetch: async (_url, init = {}) => {
        sentHeaders = new Headers(init.headers);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
    async () => {
      const request = new Request("https://worker.test/paul/emby/System/Info/Public", {
        headers: {
          "CF-Connecting-IP": "114.114.114.114",
          "CF-IPCountry": "CN",
          "CF-IPCity": "Shanghai",
          "True-Client-IP": "114.114.114.114",
          "X-Forwarded-For": "114.114.114.114",
          "X-Real-IP": "114.114.114.114",
          Via: "1.1 proxy",
        },
      });
      return proxyService.handle(
        request,
        { target: "https://origin.test" },
        "/emby/System/Info/Public",
        "paul",
        "",
        {},
        { waitUntil() {} },
        {
          requestUrl: new URL(request.url),
          runtimeConfig: {
            pingCacheMinutes: 0,
            defaultRealClientIpMode: "disable",
          },
        },
      );
    },
  );

  assert.equal(response.status, 200);
  assert.ok(sentHeaders);
  for (const name of [
    "X-Real-IP",
    "X-Forwarded-For",
    "CF-Connecting-IP",
    "CF-IPCountry",
    "CF-IPCity",
    "True-Client-IP",
    "Via",
  ]) {
    assert.equal(sentHeaders.has(name), false, `unexpected upstream header ${name}`);
  }
});

test("admin shell and vendor edge cache hits avoid redundant full-HTML KV reads and SHA-256 hashing", async () => {
  const vendorUrl = "https://cdn.jsdelivr.net/npm/vue@3.5.32/dist/vue.runtime.global.prod.js";
  const html = adminShellDocument({
    head: `<script src="${vendorUrl}"></script>`,
    body: '<div id="app"></div>',
  });
  const record = await buildAdminLocalIndexUploadRecord(html, "index.html");
  const uploadKey = kernel.buildAdminIndexUploadKey(record.revision);
  const uploadMetaKey = kernel.buildAdminIndexUploadMetaKey(record.revision);
  const storedMap = new Map([
    [kernel.CONFIG_KEY, JSON.stringify({ indexUrl: record.sourceUrl })],
    [uploadKey, JSON.stringify(record)],
    [
      uploadMetaKey,
      JSON.stringify({
        version: record.version,
        revision: record.revision,
        assetRevision: record.assetRevision,
        sourceUrl: record.sourceUrl,
        fileName: record.fileName,
        uploadedAt: record.uploadedAt,
        bytes: record.bytes,
        manifest: record.manifest,
      }),
    ],
    [kernel.ADMIN_ACTIVE_INDEX_KEY, JSON.stringify(record)],
    [
      kernel.ADMIN_ACTIVE_INDEX_META_KEY,
      JSON.stringify({
        version: record.version,
        revision: record.revision,
        assetRevision: record.assetRevision,
        sourceUrl: record.sourceUrl,
        fileName: record.fileName,
        uploadedAt: record.uploadedAt,
        bytes: record.bytes,
        manifest: record.manifest,
      }),
    ],
  ]);
  const fullBodyReadKeys = [];
  const kv = {
    async get(key, options = {}) {
      if (key === uploadKey || key === kernel.ADMIN_ACTIVE_INDEX_KEY) {
        fullBodyReadKeys.push(key);
      }
      const raw = storedMap.get(key);
      if (raw === undefined) return null;
      return options?.type === "json" ? JSON.parse(raw) : raw;
    },
    async put(key, value) {
      storedMap.set(key, String(value));
    },
    async delete(key) {
      storedMap.delete(key);
    },
    async list() {
      return { keys: [], list_complete: true };
    },
  };
  const edgeStore = new Map();
  const edgeCache = {
    async match(request) {
      const hit = edgeStore.get(new URL(request.url).toString());
      return hit ? hit.clone() : null;
    },
    async put(request, response) {
      edgeStore.set(new URL(request.url).toString(), response.clone());
    },
  };
  const origDigest = crypto.subtle.digest.bind(crypto.subtle);
  let sha256Count = 0;
  crypto.subtle.digest = async (alg, data) => {
    if (String(alg).toUpperCase() === "SHA-256") sha256Count += 1;
    return origDigest(alg, data);
  };
  const env = {
    ENI_KV: kv,
    ADMIN_PATH: "/admin",
    __CONFIG_CACHE_NAMESPACE: "p1-1-cache-first",
  };
  invalidateRuntimeConfigCache();
  try {
    await withWorkerGlobals(
      {
        caches: { default: edgeCache },
        fetch: async (url) => {
          assert.equal(url, vendorUrl);
          return new Response("window.Vue={};", {
            headers: { "Content-Type": "application/javascript" },
          });
        },
      },
      async () => {
        const assetEntry = record.manifest.entries[0];
        const assetPath = `/admin/__release/${record.assetRevision}/vendor/${assetEntry.assetKey}`;
        const firstPage = await renderAdminPage(
          new Request("https://worker.test/admin"),
          env,
          { waitUntil() {} },
          { ok: true, missing: [] },
          { indexUrl: record.sourceUrl },
        );
        assert.equal(firstPage.status, 200);
        const firstAsset = await renderAdminReleaseVendorAsset(
          new Request(`https://worker.test${assetPath}`),
          env,
          { waitUntil() {} },
          { releaseTag: record.assetRevision, assetKey: assetEntry.assetKey },
          { indexUrl: record.sourceUrl },
        );
        assert.equal(firstAsset.status, 200);

        fullBodyReadKeys.length = 0;
        sha256Count = 0;

        const hotPage = await renderAdminPage(
          new Request("https://worker.test/admin"),
          env,
          { waitUntil() {} },
          { ok: true, missing: [] },
          { indexUrl: record.sourceUrl },
        );
        assert.equal(hotPage.status, 200);
        const hotAsset = await renderAdminReleaseVendorAsset(
          new Request(`https://worker.test${assetPath}`),
          env,
          { waitUntil() {} },
          { releaseTag: record.assetRevision, assetKey: assetEntry.assetKey },
          { indexUrl: record.sourceUrl },
        );
        assert.equal(hotAsset.status, 200);
        assert.deepEqual(fullBodyReadKeys, []);
        assert.equal(sha256Count, 0);
      },
    );
  } finally {
    crypto.subtle.digest = origDigest;
    invalidateRuntimeConfigCache();
  }
});

test("bundled ASSETS warm endpoint warms rewritten vendor entries using cached manifest", async () => {
  const vendorUrl = BUNDLED_VENDOR_PINS[0];
  const bundledHtml = adminShellDocument({
    head: `<script src="${vendorUrl}"></script>`,
    body: '<div id="app"></div>',
  });
  const edgeStore = new Map();
  const edgeCache = {
    async match(request) {
      const hit = edgeStore.get(new URL(request.url).toString());
      return hit ? hit.clone() : null;
    },
    async put(request, response) {
      edgeStore.set(new URL(request.url).toString(), response.clone());
    },
  };
  const requestedAssetPaths = [];
  const env = {
    ADMIN_PATH: "/admin",
    ASSETS: {
      async fetch(requestOrUrl) {
        const pathname = new URL(
          requestOrUrl instanceof Request ? requestOrUrl.url : String(requestOrUrl),
        ).pathname;
        if (pathname === "/index.html") {
          return new Response(bundledHtml, {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        if (pathname.startsWith("/vendor/") && pathname.endsWith(".js")) {
          requestedAssetPaths.push(pathname);
          return new Response("window.Vue={};", {
            status: 200,
            headers: { "Content-Type": "application/javascript" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };
  await withWorkerGlobals(
    {
      caches: { default: edgeCache },
    },
    async () => {
      const response = await adminShell.renderAdminWarmResponse(
        new Request("https://worker.test/admin/__warm", { method: "POST" }),
        env,
        { ok: true, missing: [] },
        {},
      );
      assert.equal(response.status, 200);
      const payload = await response.json();
      assert.equal(payload.ok, true);
      assert.equal(payload.warmedAssetCount, 1);
      assert.equal(payload.failedAssetCount, 0);
      assert.equal(requestedAssetPaths.length, 1);
    },
  );
});

test("saveDnsRecords returns full-zone counts and allRecords when includeAllRecords is true", async () => {
  const zoneId = "zone123";
  const allZoneRecords = [
    { id: "r1", type: "A", name: "a.example.test", content: "1.1.1.1", proxied: false, ttl: 1 },
    { id: "r2", type: "A", name: "b.example.test", content: "1.0.0.1", proxied: false, ttl: 1 },
    { id: "r3", type: "TXT", name: "example.test", content: "v=spf1", proxied: false, ttl: 1 },
  ];
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfZoneId: zoneId,
      cfApiToken: "cf-tok-secret",
    },
  });
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "dns-full-zone-return",
  };
  invalidateRuntimeConfigCache();
  let updatedContent = "1.1.1.1";

  try {
    await withWorkerGlobals(
      {
        fetch: async (url, init = {}) => {
          const method = String(init?.method || "GET").toUpperCase();
          const urlText = String(url);
          if (urlText.endsWith(`/zones/${zoneId}`) && method === "GET") {
            return new Response(
              JSON.stringify({ success: true, result: { id: zoneId, name: "example.test" } }),
              { headers: { "Content-Type": "application/json" } },
            );
          }
          if (urlText.includes(`/zones/${zoneId}/dns_records`) && method === "GET") {
            const parsed = new URL(urlText);
            const nameFilter = parsed.searchParams.get("name") || "";
            const rows = allZoneRecords
              .map((row) => (row.id === "r1" ? { ...row, content: updatedContent } : row))
              .filter((row) => (!nameFilter ? true : row.name === nameFilter));
            return new Response(
              JSON.stringify({
                success: true,
                result: rows,
                result_info: { page: 1, total_pages: 1 },
              }),
              { headers: { "Content-Type": "application/json" } },
            );
          }
          if (urlText.includes(`/zones/${zoneId}/dns_records/r1`) && method === "PUT") {
            const body = JSON.parse(String(init.body || "{}"));
            updatedContent = body.content;
            return new Response(
              JSON.stringify({
                success: true,
                result: { ...allZoneRecords[0], content: updatedContent },
              }),
              { headers: { "Content-Type": "application/json" } },
            );
          }
          throw new Error(`Unexpected fetch ${method} ${urlText}`);
        },
      },
      async () => {
        const res = await adminActions.saveDnsRecords(
          {
            host: "a.example.test",
            mode: "a",
            records: [{ type: "A", content: "8.8.8.8" }],
            includeAllRecords: true,
          },
          {
            env,
            kv,
            request: new Request("https://worker.test/admin", {
              method: "POST",
              headers: { "X-Admin-Confirm": "saveDnsRecords" },
            }),
          },
        );
        assert.equal(res.status, 200);
        const payload = await res.json();
        assert.equal(payload.totalRecords, 3);
        assert.equal(payload.editableRecordCount, 2);
        assert.equal(payload.allRecords.length, 2);
        assert.equal(payload.records.length, 1);
        assert.equal(payload.records[0].content, "8.8.8.8");
      },
    );
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("reserved private IPv4 and IPv6 addresses are rejected across IP pool extraction helpers", () => {
  for (const blockedIp of [
    "127.0.0.1",
    "10.0.0.1",
    "192.168.1.5",
    "172.16.5.4",
    "169.254.1.2",
    "100.64.0.1",
    "::1",
    "fc00::1",
    "fd12:3456:789a::1",
    "fe80::1",
  ]) {
    assert.equal(isReservedOrPrivateIpAddress(blockedIp), true, `${blockedIp} must be blocked`);
  }
  for (const publicIp of ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]) {
    assert.equal(isReservedOrPrivateIpAddress(publicIp), false, `${publicIp} should be allowed`);
  }
  const textItems = extractIpListFromText(
    "10.0.0.1 192.168.1.1 ::1 fe80::1 1.1.1.1 2606:4700:4700::1111",
  );
  assert.deepEqual(
    textItems.map((item) => item.ip),
    ["1.1.1.1", "2606:4700:4700::1111"],
  );
  const htmlItems = extractStructuredDnsIpCandidatesFromCarrierHtml(
    "<tr><td>1</td><td>电信</td><td>127.0.0.1</td></tr><tr><td>2</td><td>移动</td><td>fd00::1</td></tr><tr><td>3</td><td>联通</td><td>8.8.8.8</td></tr>",
  );
  assert.deepEqual(
    htmlItems.map((item) => item.ip),
    ["8.8.8.8"],
  );
});

test("purgeCache, testTmdbCredential, and GraphQL analytics pass bounded signals and $variables", async () => {
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: {
      cfZoneId: "zone-abc",
      cfApiToken: "cf-secret-tok",
    },
  });
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "bounded-http-and-graphql",
  };
  invalidateRuntimeConfigCache();
  const capturedCalls = [];

  try {
    await withWorkerGlobals(
      {
        fetch: async (url, init = {}) => {
          capturedCalls.push({ url: String(url), init });
          if (String(url).includes("/purge_cache")) {
            return new Response(JSON.stringify({ success: true }), {
              headers: { "Content-Type": "application/json" },
            });
          }
          if (String(url).includes("api.themoviedb.org")) {
            return new Response(JSON.stringify({ title: "Blade Runner" }), {
              headers: { "Content-Type": "application/json" },
            });
          }
          if (String(url).includes("/graphql")) {
            return new Response(
              JSON.stringify({
                data: {
                  viewer: {
                    accounts: [
                      {
                        workersInvocationsAdaptive: [],
                        kvOperationsAdaptiveGroups: [],
                        kvStorageAdaptiveGroups: [],
                        d1AnalyticsAdaptiveGroups: [],
                        d1QueriesAdaptiveGroups: [],
                        d1StorageAdaptiveGroups: [],
                      },
                    ],
                  },
                },
              }),
              { headers: { "Content-Type": "application/json" } },
            );
          }
          if (String(url).includes("/accounts/")) {
            return new Response(
              JSON.stringify({ success: true, result: { default_usage_model: "bundled" } }),
              {
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          throw new Error(`Unexpected fetch ${url}`);
        },
      },
      async () => {
        const purgeRes = await adminActions.purgeCache(
          {},
          {
            env,
            kv,
            request: new Request("https://worker.test/admin", {
              method: "POST",
              headers: { "X-Admin-Confirm": "purgeCache" },
            }),
          },
        );
        assert.equal(purgeRes.status, 200);
        const purgeCall = capturedCalls.find((c) => c.url.includes("/purge_cache"));
        assert.ok(purgeCall?.init?.signal, "purgeCache must pass AbortSignal timeout");

        const tmdbRes = await adminActions.testTmdbCredential({ readToken: "tmdb-tok" });
        assert.equal(tmdbRes.status, 200);
        const tmdbCall = capturedCalls.find((c) => c.url.includes("api.themoviedb.org"));
        assert.ok(tmdbCall?.init?.signal, "testTmdbCredential must pass AbortSignal timeout");

        await testPlatform.d1
          .getCloudflareRuntimeQuotaStatus(
            { DB: null, ENI_KV: kv },
            {
              forceRefresh: true,
              config: {
                cfAccountId: "acc-1",
                cfApiToken: "cf-secret-tok",
                cfKvNamespaceId: "ns-1",
              },
            },
          )
          .catch(() => null);
        const graphqlCall = capturedCalls.find((c) => c.url.includes("/graphql"));
        assert.ok(graphqlCall, "GraphQL endpoint must be queried");
        const graphqlBody = JSON.parse(String(graphqlCall.init?.body || "{}"));
        assert.equal(typeof graphqlBody.query, "string");
        assert.match(graphqlBody.query, /\$accountTag/);
        assert.equal(graphqlBody.variables?.accountTag, "acc-1");
      },
    );
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("admin CORS rejects untrusted cross-origin preflight and omits wildcard or proxy X-Emby headers", async () => {
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { corsOrigins: "https://proxy-only.example" },
  });
  const env = {
    ADMIN_PATH: "/admin",
    ADMIN_PASS: "pass",
    JWT_SECRET: "secret",
    ADMIN_CORS_ORIGINS: "https://allowed.example",
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "admin-cors-hygiene",
  };
  invalidateRuntimeConfigCache();

  try {
    const blockedOptions = await workerHandler.fetch(
      new Request("https://worker.test/admin", {
        method: "OPTIONS",
        headers: { Origin: "https://evil.example" },
      }),
      env,
      { waitUntil() {} },
    );
    assert.equal(blockedOptions.status, 403);
    assert.equal(blockedOptions.headers.get("Access-Control-Allow-Origin"), null);
    assert.equal(blockedOptions.headers.has("X-Emby-Error"), false);

    // Proxy corsOrigins must NOT grant admin cross-origin access.
    const proxyOriginOptions = await workerHandler.fetch(
      new Request("https://worker.test/admin", {
        method: "OPTIONS",
        headers: { Origin: "https://proxy-only.example" },
      }),
      env,
      { waitUntil() {} },
    );
    assert.equal(proxyOriginOptions.status, 403);

    const allowedOptions = await workerHandler.fetch(
      new Request("https://worker.test/admin", {
        method: "OPTIONS",
        headers: { Origin: "https://allowed.example" },
      }),
      env,
      { waitUntil() {} },
    );
    assert.equal(allowedOptions.status, 204);
    assert.equal(
      allowedOptions.headers.get("Access-Control-Allow-Origin"),
      "https://allowed.example",
    );
    assert.match(allowedOptions.headers.get("Vary") || "", /Origin/);

    const postUnauthorized = await workerHandler.fetch(
      new Request("https://worker.test/admin", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://worker.test",
        },
        body: JSON.stringify({ action: "getStats" }),
      }),
      env,
      { waitUntil() {} },
    );
    assert.equal(postUnauthorized.status, 401);
    assert.notEqual(postUnauthorized.headers.get("Access-Control-Allow-Origin"), "*");
    for (const name of postUnauthorized.headers.keys()) {
      assert.equal(name.toLowerCase().startsWith("x-emby-"), false, `leaked proxy header ${name}`);
    }
  } finally {
    invalidateRuntimeConfigCache();
  }
});

test("template minifier compacts HTML/CSS while keeping login scripts valid", async () => {
  const res = await renderAdminLoginPage(
    new Request("https://worker.test/admin/login"),
    { ADMIN_PATH: "/admin" },
    { ok: true, missing: [] },
  );
  const html = await res.text();
  const minified = minifyInlineHtmlTemplateFragment(html);
  assert.ok(minified.length < html.length, "template minifier must shrink degraded HTML size");
  const scriptMatch = minified.match(/<script>\s*(const ADMIN_LOGIN_RUNTIME[\s\S]*?)<\/script>/);
  assert.ok(scriptMatch?.[1], "minified login HTML must preserve runtime script");
  assert.doesNotThrow(() => new Function(scriptMatch[1]));
});

test("workerHandler routes playback-critical requests through NodeProxyFacade hot snapshot cold miss and hit", async () => {
  const nodeEntity = {
    name: "alpha",
    target: "https://origin.example:443",
    lines: [{ id: "line-1", name: "Primary", target: "https://origin.example:443" }],
    activeLineId: "line-1",
    entryMode: "kv_route",
    secret: "",
    headers: {},
    tags: [],
    tag: "",
    remark: "",
    tagColor: "",
    remarkColor: "",
    displayName: "",
    tmdbAggregationEnabled: false,
    hostPrefixCnameTarget: "",
    playbackInfoMode: "inherit",
    mediaAuthMode: "auto",
    realClientIpMode: "inherit",
    hedgeProbePath: "",
    mainVideoStreamMode: "inherit",
    routingDecisionMode: "inherit",
    schemaVersion: 6,
  };
  const normalizedAlpha = kernel.normalizeNode("alpha", nodeEntity, {
    migrateLegacyFields: false,
  }).data;
  const alphaSummary = kernel.buildNodeSummary("alpha", normalizedAlpha).summary;
  const { kv } = createInMemoryKvStore({
    [kernel.CONFIG_KEY]: { pingCacheMinutes: 0, logEnabled: false },
    [kernel.NODES_INDEX_META_KEY]: kernel.buildNodesIndexMeta(["alpha"], [alphaSummary]),
    [kernel.NODES_SUMMARY_INDEX_KEY]: [alphaSummary],
    [`${kernel.PREFIX}alpha`]: nodeEntity,
  });
  let nodeKvReadCount = 0;
  const baseGet = kv.get.bind(kv);
  kv.get = async (key, options = {}) => {
    if (key === `${kernel.PREFIX}alpha`) nodeKvReadCount += 1;
    return baseGet(key, options);
  };
  const env = {
    ENI_KV: kv,
    __CONFIG_CACHE_NAMESPACE: "node-proxy-playback-hot-snapshot",
  };
  invalidateRuntimeConfigCache();
  getNodeBindingCacheState(kv).NodeCache.clear();
  getNodeBindingCacheState(kv).PlaybackRouteHotCache.clear();

  try {
    await withWorkerGlobals(
      {
        fetch: async (url) => {
          const urlText = String(url);
          if (urlText.includes("PlaybackInfo")) {
            return new Response(
              JSON.stringify({
                MediaSources: [
                  { Id: "ms-1", SupportsDirectPlay: true, SupportsDirectStream: true },
                ],
              }),
              {
                status: 200,
                headers: { "Content-Type": "application/json" },
              },
            );
          }
          if (urlText.includes("/Videos/1/stream")) {
            return new Response("video-bytes", {
              status: 200,
              headers: { "Content-Type": "video/mp4" },
            });
          }
          throw new Error(`Unexpected upstream fetch ${urlText}`);
        },
      },
      async () => {
        // Cold playback-critical request loads node once and primes PlaybackRouteHotCache via primePlaybackRouteHotSnapshot.
        const coldRes = await workerHandler.fetch(
          new Request("https://worker.test/alpha/emby/Items/item-1/PlaybackInfo"),
          env,
          { waitUntil() {} },
        );
        assert.equal(coldRes.status, 200);
        assert.equal(nodeKvReadCount, 1);
        assert.equal(getNodeBindingCacheState(kv).PlaybackRouteHotCache.has("alpha"), true);

        // Drop NodeCache so only PlaybackRouteHotCache remains, proving getVerifiedPlaybackRouteHotSnapshot serves the hot path with 0 extra KV reads.
        getNodeBindingCacheState(kv).NodeCache.clear();
        const hotRes = await workerHandler.fetch(
          new Request("https://worker.test/alpha/emby/Videos/1/stream"),
          env,
          { waitUntil() {} },
        );
        assert.equal(hotRes.status, 200);
        assert.equal(await hotRes.text(), "video-bytes");
        assert.equal(nodeKvReadCount, 1);
      },
    );
  } finally {
    getNodeBindingCacheState(kv).NodeCache.clear();
    getNodeBindingCacheState(kv).PlaybackRouteHotCache.clear();
    invalidateRuntimeConfigCache();
  }
});

test("hashStableText64 matches UTF-8 BigInt FNV-1a 64 and hashPlaybackSessionFingerprint", () => {
  const encoder = new TextEncoder();
  const reference = (input = "") => {
    const bytes = encoder.encode(String(input || ""));
    let hash = 0xcbf29ce484222325n;
    const prime = 0x100000001b3n;
    for (const byte of bytes) {
      hash ^= BigInt(byte);
      hash = BigInt.asUintN(64, hash * prime);
    }
    return hash.toString(16).padStart(16, "0");
  };
  let seed = 0x12345678;
  const nextRand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const samples = ["", "a", "abc", "api_key=secret", "中文测试", "🦄", "x".repeat(512)];
  for (let index = 0; index < 200; index += 1) {
    let sample = "";
    const length = Math.floor(nextRand() * 40);
    for (let cursor = 0; cursor < length; cursor += 1)
      sample += String.fromCharCode(Math.floor(nextRand() * 65536));
    samples.push(sample);
  }
  for (const sample of samples) {
    assert.equal(hashStableText64(sample), reference(sample));
    assert.equal(hashPlaybackSessionFingerprint(sample), hashStableText64(sample));
  }
  assert.match(hashStableText64("abc"), /^[a-f0-9]{16}$/);
});

test("normalizeNodeNameList splits newlines without mangling r/n characters", () => {
  assert.deepEqual(
    normalizeNodeNameList("main-node, backup-node\r\nthird;fourth|fifth，sixth；seventh"),
    ["main-node", "backup-node", "third", "fourth", "fifth", "sixth", "seventh"],
  );
  assert.deepEqual(normalizeNodeNameList("alpha\nMAIN-NODE\nalpha"), ["alpha", "MAIN-NODE"]);
});

test("isForbiddenRuntimeAsset fails closed on malformed percent-encoding", () => {
  assert.equal(isForbiddenRuntimeAsset("https://cdn.jsdelivr.net/gh/foo/bar@%ZZ/a.js"), true);
});

test("PlaybackInfo cache keeps its byte bound while evicting oldest entries", () => {
  const entries = new Map();
  const store = new PlaybackInfoCacheStore({
    entries,
    now: () => 1_000,
    maxEntries: 8,
    maxEntryBytes: 4_096,
    maxTotalBytes: 250,
  });
  const write = (key, padding) => {
    const bodyText = JSON.stringify({ MediaSources: [], pad: "x".repeat(padding) });
    const representation = createPlaybackInfoRepresentation({
      response: new Response(bodyText, { headers: { "Content-Type": "application/json" } }),
      bodyText,
      bodyBytes: Buffer.byteLength(bodyText),
      payload: { MediaSources: [] },
    });
    assert.ok(representation);
    assert.equal(store.set(key, representation, { ttlMs: 60_000 }), true);
  };
  for (const key of ["k1", "k2", "k3", "k4"]) write(key, 60);

  const sumBytes = () => [...entries.values()].reduce((total, entry) => total + entry.bodyBytes, 0);
  assert.equal(store.totalBytes, sumBytes());
  assert.ok(store.totalBytes <= 250, `totalBytes ${store.totalBytes} must stay bounded`);
  assert.ok(entries.size < 4, "the oldest entry must be evicted by the byte bound");
  assert.equal(entries.has("k4"), true, "the newest entry must survive");

  // Replacing an existing key must not double count its bytes.
  write("k4", 60);
  assert.equal(store.totalBytes, sumBytes());
  assert.ok(store.totalBytes <= 250);

  // Lazy expiry in get() must return the accounting to zero.
  store.now = () => 1_000 + 60_001;
  for (const key of entries.keys()) assert.equal(store.get(key), null);
  assert.equal(entries.size, 0);
  assert.equal(store.totalBytes, 0);
});

test("buildPlaybackInfoCacheKey partitions custom private auth headers and keeps keys compact", () => {
  const makeExecution = (headers, bodyText = "") => ({
    requestTraits: { isPlaybackInfoRequest: true },
    playbackInfoCacheEnabled: true,
    playbackInfoCacheTtlSec: 60,
    requestMethod: bodyText ? "POST" : "GET",
    nodeName: "alpha",
    nodeDerivedCacheRevision: "rev-1",
    effectivePlaybackInfoMode: "passthrough",
    playbackInfoRewriteUrlMode: "relative",
    proxyPath: "/Items/1/PlaybackInfo",
    requestUrl: new URL("https://worker.test/alpha/Items/1/PlaybackInfo"),
    request: new Request("https://worker.test/alpha/Items/1/PlaybackInfo", { headers }),
  });
  const keyA = proxyService.buildPlaybackInfoCacheKey(
    makeExecution({ "X-Api-Key": "secret-user-a-token" }),
  );
  const keyB = proxyService.buildPlaybackInfoCacheKey(
    makeExecution({ "X-Api-Key": "secret-user-b-token" }),
  );
  const keyDeviceA = proxyService.buildPlaybackInfoCacheKey(
    makeExecution({ "X-MediaBrowser-Device-Id": "device-a" }),
  );
  const keyDeviceB = proxyService.buildPlaybackInfoCacheKey(
    makeExecution({ "X-MediaBrowser-Device-Id": "device-b" }),
  );
  const largeBody = JSON.stringify({ DeviceProfile: { pad: "x".repeat(65_536) } });
  const keyLarge = proxyService.buildPlaybackInfoCacheKey(
    makeExecution({ Authorization: "Bearer super-secret-token" }),
    { preparedBodyMode: "buffered", preparedBodyText: largeBody },
  );
  assert.notEqual(keyA, keyB);
  assert.notEqual(keyDeviceA, keyDeviceB);
  assert.doesNotMatch(keyA, /secret-user-a-token/);
  assert.doesNotMatch(keyLarge, /super-secret-token|xxxxx/);
  assert.ok(keyLarge.length < 256, `expected compact cache key, got ${keyLarge.length}`);
});

test("buildPlaybackInfoCacheKey normalizes query params, strips secret query tokens, and reuses request objects", async () => {
  const makeExecution = (search, headers = {}) => {
    const requestUrl = new URL(`https://worker.test/alpha/Items/1/PlaybackInfo${search}`);
    return {
      requestTraits: { isPlaybackInfoRequest: true },
      playbackInfoCacheEnabled: true,
      playbackInfoCacheTtlSec: 60,
      requestMethod: "GET",
      nodeName: "alpha",
      nodeDerivedCacheRevision: "rev-1",
      effectivePlaybackInfoMode: "passthrough",
      playbackInfoRewriteUrlMode: "",
      proxyPath: "/Items/1/PlaybackInfo",
      requestUrl,
      request: new Request(requestUrl.toString(), { headers }),
    };
  };

  const keyOrderA = proxyService.buildPlaybackInfoCacheKey(
    makeExecution("?MediaSourceId=ms1&api_key=super-secret-query-token&Foo=bar"),
  );
  const keyOrderB = proxyService.buildPlaybackInfoCacheKey(
    makeExecution("?Foo=bar&api_key=super-secret-query-token&MediaSourceId=ms1"),
  );
  const keyDifferentToken = proxyService.buildPlaybackInfoCacheKey(
    makeExecution("?MediaSourceId=ms1&api_key=other-secret-query-token&Foo=bar"),
  );
  const keyDifferentParam = proxyService.buildPlaybackInfoCacheKey(
    makeExecution("?MediaSourceId=ms2&api_key=super-secret-query-token&Foo=bar"),
  );
  assert.equal(keyOrderA, keyOrderB);
  assert.doesNotMatch(keyOrderA, /super-secret-query-token/);
  assert.notEqual(keyOrderA, keyDifferentToken);
  assert.notEqual(keyOrderA, keyDifferentParam);

  const OriginalRequest = globalThis.Request;
  let constructedRequests = 0;
  globalThis.Request = new Proxy(OriginalRequest, {
    construct(target, args, newTarget) {
      constructedRequests += 1;
      return Reflect.construct(target, args, newTarget);
    },
  });
  try {
    const reusableExecution = makeExecution("?MediaSourceId=ms1");
    constructedRequests = 0;
    proxyService.buildPlaybackInfoAuthSignature(reusableExecution);
    assert.equal(
      constructedRequests,
      0,
      "matching execution.request must be reused so WeakMap memo hits",
    );

    const overriddenExecution = makeExecution("?MediaSourceId=ms1");
    const transportWithHeaders = {
      newHeaders: new Headers({ "X-Emby-Token": "override-token" }),
    };
    const sigBase = proxyService.buildPlaybackInfoAuthSignature(overriddenExecution);
    const sigOverride = proxyService.buildPlaybackInfoAuthSignature(
      overriddenExecution,
      transportWithHeaders,
    );
    assert.notEqual(sigBase, sigOverride);
    assert.ok(constructedRequests >= 1, "overridden transport.newHeaders must still be inspected");
  } finally {
    globalThis.Request = OriginalRequest;
  }

  const originalStore = proxyService.storePlaybackInfoResponseCache;
  let receivedTransport = undefined;
  const fakeTransport = {
    newHeaders: new Headers(),
    preparedBodyMode: "buffered",
    preparedBodyText: '{"MediaSourceId":"ms1"}',
  };
  proxyService.storePlaybackInfoResponseCache = async (_execution, _response, transport) => {
    receivedTransport = transport;
    return false;
  };
  try {
    const execution = {
      ...makeExecution("?MediaSourceId=ms1"),
      requestMethod: "POST",
      dynamicCors: {},
      finalOrigin: "*",
      currentConfig: { logEnabled: false },
      startTime: Date.now(),
    };
    await proxyService.buildSuccessResponse(
      execution,
      {},
      {
        response: new Response(JSON.stringify({ MediaSources: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
        finalUrl: new URL("https://origin.test/Items/1/PlaybackInfo"),
        activeTargetBase: new URL("https://origin.test"),
      },
      fakeTransport,
    );
    assert.equal(receivedTransport, fakeTransport);
  } finally {
    proxyService.storePlaybackInfoResponseCache = originalStore;
  }
});

test("buildProxyRequestState strips spoofed proxy IP headers in full mode while keeping CDN-Loop", async () => {
  const request = new Request("https://worker.test/alpha/Items", {
    headers: {
      "True-Client-IP": "1.2.3.4",
      "Client-IP": "5.6.7.8",
      "CDN-Loop": "cloudflare; loops=1",
    },
  });
  const state = await proxyService.buildProxyRequestState(
    request,
    { headers: {}, realClientIpMode: "forward" },
    "/Items",
    new URL(request.url),
    "203.0.113.10",
    { isWsUpgrade: false, isBigStream: false },
    false,
    [createTargetRecord("https://origin.example")],
    { effectiveRealClientIpMode: "forward" },
  );
  assert.equal(state.newHeaders.get("True-Client-IP"), null);
  assert.equal(state.newHeaders.get("Client-IP"), null);
  assert.equal(state.newHeaders.get("CDN-Loop"), "cloudflare; loops=1");
  assert.equal(state.newHeaders.get("X-Real-IP"), "203.0.113.10");
  assert.equal(state.newHeaders.get("X-Forwarded-For"), "203.0.113.10");
});

test("createDnsRecord rejects recordId and updateDnsRecord enforces matching confirm header", async () => {
  const createResp = await adminActions.createDnsRecord(
    { recordId: "rec-1", host: "a.example.com", type: "A", content: "1.1.1.1" },
    {
      env: {},
      kv: null,
      request: new Request("https://worker.test/admin", {
        method: "POST",
        headers: { "X-Admin-Confirm": "createDnsRecord" },
      }),
    },
  );
  assert.equal(createResp.status, 400);

  const updateResp = await adminActions.updateDnsRecord(
    { recordId: "rec-1", host: "a.example.com", type: "A", content: "1.1.1.1" },
    {
      env: {},
      kv: null,
      request: new Request("https://worker.test/admin", {
        method: "POST",
        headers: { "X-Admin-Confirm": "createDnsRecord" },
      }),
    },
  );
  assert.equal(updateResp.status, 428);
});

test("deleteDnsIpPoolItems fails closed with 503 when D1 is unavailable", async () => {
  const response = await adminActions.deleteDnsIpPoolItems(
    { target: "items", ips: ["1.1.1.1"] },
    { env: {}, kv: null, db: null },
  );
  assert.equal(response.status, 503);
  const body = await response.json();
  assert.equal(body.error?.code, "DB_NOT_CONFIGURED");
});

test("testTelegram rejects malformed tokens and scrubs URL tokens without mangling words", async () => {
  const badResp = await adminActions.testTelegram({
    tgBotToken: "123:abc/getMe?",
    tgChatId: "12345",
  });
  assert.equal(badResp.status, 400);
  const badBody = await badResp.json();
  assert.match(badBody.error?.message || "", /格式无效/);

  const originalFetch = globalThis.fetch;
  const fakeToken = ["123456789", "A".repeat(35)].join(":");
  globalThis.fetch = async () => {
    throw new Error(`both bottom failed https://api.telegram.org/bot${fakeToken}/sendMessage`);
  };
  try {
    const resp = await adminActions.testTelegram({
      tgBotToken: fakeToken,
      tgChatId: "12345",
    });
    assert.equal(resp.status, 400);
    const body = await resp.json();
    assert.doesNotMatch(body.error?.message || "", new RegExp(fakeToken));
    assert.match(
      body.error?.message || "",
      /both bottom failed https:\/\/api\.telegram\.org\/bot\[REDACTED\]\/sendMessage/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("PlaybackInfoCacheStore dropEntry keeps totalBytes consistent after external cleanup", () => {
  const envScope = {};
  const envState = getExecutionBindingCacheState(envScope);
  envState.PlaybackInfoResponseCache.clear();
  const makeRep = (pad) => {
    const bodyText = JSON.stringify({ MediaSources: [], pad: "y".repeat(pad) });
    return createPlaybackInfoRepresentation({
      response: new Response(bodyText, { headers: { "Content-Type": "application/json" } }),
      bodyText,
      bodyBytes: Buffer.byteLength(bodyText),
      payload: { MediaSources: [] },
    });
  };
  const store = new PlaybackInfoCacheStore({
    entries: envState.PlaybackInfoResponseCache,
    now: () => 1_000,
    maxEntries: 8,
    maxEntryBytes: 4_096,
    maxTotalBytes: 250,
  });
  for (const key of ["a", "b", "c"])
    assert.equal(store.set(key, makeRep(40), { ttlMs: 60_000 }), true);
  store.dropEntry("a");
  store.dropEntry("b");
  const expectedAfterDrop = [...envState.PlaybackInfoResponseCache.values()].reduce(
    (sum, item) => sum + item.bodyBytes,
    0,
  );
  assert.equal(store.totalBytes, expectedAfterDrop);
  assert.equal(store.set("d", makeRep(60), { ttlMs: 60_000 }), true);
  assert.equal(envState.PlaybackInfoResponseCache.has("c"), true);
  assert.equal(envState.PlaybackInfoResponseCache.has("d"), true);
});

test("cross-origin redirect hop strips If-Range while preserving Range", async () => {
  const request = new Request("https://worker.test/node/secret/Videos/1/stream.mp4", {
    headers: { Range: "bytes=1024-2047", "If-Range": '"origin-a-etag"' },
  });
  const requestTraits = {
    isBigStream: true,
    rangeHeader: "bytes=1024-2047",
    ifRangeHeader: '"origin-a-etag"',
    canStripAuthOnProtocolFallback: false,
  };
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    { request, requestMethod: "GET", requestTraits, protocolFallback: false },
    {
      newHeaders: new Headers(request.headers),
      adminCustomHeaders: new Set(),
      preparedBody: null,
      preparedBodyMode: "none",
    },
  );
  const originalPerformUpstreamFetch = proxyService.performUpstreamFetch;
  const originalFetchAbsoluteWithRetryLoop = proxyService.fetchAbsoluteWithRetryLoop;
  const captured = [];
  const primaryTarget = createTargetRecord("https://origin-a.test");
  proxyService.performUpstreamFetch = async () => ({
    response: new Response(null, {
      status: 302,
      headers: { Location: "https://cdn-b.test/media/video.mp4" },
    }),
    finalUrl: new URL("https://origin-a.test/Videos/1/stream.mp4"),
    targetRecord: primaryTarget,
    releaseFetchController() {},
  });
  proxyService.fetchAbsoluteWithRetryLoop = async (state) => {
    const built = await state.buildFetchOptions(state.absoluteUrl, state.fetchOptions);
    captured.push({
      url: state.absoluteUrl.toString(),
      range: built.headers.get("Range"),
      ifRange: built.headers.get("If-Range"),
      stripRangeValidator: state.fetchOptions.stripRangeValidator === true,
    });
    return {
      response: new Response("partial", {
        status: 206,
        headers: { "Content-Range": "bytes 1024-2047/4096" },
      }),
      finalUrl: state.absoluteUrl,
      releaseFetchController() {},
    };
  };
  try {
    const result = await proxyService.executeUpstreamFlow(
      {
        request,
        requestUrl: new URL(request.url),
        requestMethod: "GET",
        proxyPath: "/Videos/1/stream.mp4",
        requestTraits,
        node: { target: "https://origin-a.test", mainVideoStreamMode: "proxy" },
        currentConfig: {},
        nodeName: "node-a",
        nodeKey: "secret",
        linkVariant: "main",
        entryMode: "path",
        forceWorkerProxy: true,
        forceWorkerProxyReason: "test",
        routingDecisionMode: "simple",
        protocolFallback: false,
        upstreamTimeoutMs: 8000,
        upstreamRetryAttempts: 0,
        requestLifecycle: null,
        effectiveMediaAuthMode: "auto",
        dynamicCors: {},
      },
      {
        newHeaders: new Headers(request.headers),
        adminCustomHeaders: new Set(),
        preparedBody: null,
        preparedBodyMode: "none",
        retryTargetRecords: [primaryTarget],
        allowAutomaticRetry: false,
        allowSameTargetRetry: false,
      },
      buildFetchOptions,
    );
    assert.equal(result.response.status, 206);
    assert.equal(captured.length, 1);
    assert.equal(captured[0].stripRangeValidator, true);
    assert.equal(captured[0].range, "bytes=1024-2047");
    assert.equal(captured[0].ifRange, null);
  } finally {
    proxyService.performUpstreamFetch = originalPerformUpstreamFetch;
    proxyService.fetchAbsoluteWithRetryLoop = originalFetchAbsoluteWithRetryLoop;
  }
});

test("playbackRelay initial fetch preserves client If-Range validator", async () => {
  const relayTarget = new URL("https://cdn-b.test/media/video.mp4");
  const request = new Request("https://worker.test/node/secret/__playback-relay/media/video.mp4", {
    headers: { Range: "bytes=1024-2047", "If-Range": '"cdn-b-etag"' },
  });
  const requestTraits = {
    isBigStream: true,
    rangeHeader: "bytes=1024-2047",
    ifRangeHeader: '"cdn-b-etag"',
    canStripAuthOnProtocolFallback: false,
  };
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      request,
      requestMethod: "GET",
      requestTraits,
      protocolFallback: false,
      playbackRelayTargetUrl: relayTarget,
    },
    {
      newHeaders: new Headers(request.headers),
      adminCustomHeaders: new Set(),
      preparedBody: null,
      preparedBodyMode: "none",
    },
  );
  const originalFetchAbsoluteWithRetryLoop = proxyService.fetchAbsoluteWithRetryLoop;
  let capturedHeaders = null;
  proxyService.fetchAbsoluteWithRetryLoop = async (state) => {
    capturedHeaders = (await state.buildFetchOptions(state.absoluteUrl, state.fetchOptions))
      .headers;
    return {
      response: new Response("partial", { status: 206 }),
      finalUrl: state.absoluteUrl,
      releaseFetchController() {},
    };
  };
  try {
    await proxyService.executeUpstreamFlow(
      {
        request,
        requestUrl: new URL(request.url),
        requestMethod: "GET",
        proxyPath: "/media/video.mp4",
        playbackRelayTargetUrl: relayTarget,
        requestTraits,
        node: { target: "https://origin-a.test" },
        currentConfig: {},
        nodeName: "node-a",
        nodeKey: "secret",
        linkVariant: "main",
        entryMode: "path",
        forceWorkerProxy: true,
        routingDecisionMode: "simple",
        protocolFallback: false,
        upstreamTimeoutMs: 8000,
        upstreamRetryAttempts: 0,
        requestLifecycle: null,
        effectiveMediaAuthMode: "auto",
        dynamicCors: {},
      },
      {
        newHeaders: new Headers(request.headers),
        adminCustomHeaders: new Set(),
        preparedBody: null,
        preparedBodyMode: "none",
        retryTargetRecords: [],
        allowAutomaticRetry: false,
        allowSameTargetRetry: false,
      },
      buildFetchOptions,
    );
    assert.equal(capturedHeaders.get("Range"), "bytes=1024-2047");
    assert.equal(capturedHeaders.get("If-Range"), '"cdn-b-etag"');
  } finally {
    proxyService.fetchAbsoluteWithRetryLoop = originalFetchAbsoluteWithRetryLoop;
  }
});

test("classifyRequest treats HLS/DASH fMP4 segments as segment and handles lowercase static/download flags", () => {
  for (const urlText of [
    "https://worker.test/Videos/1/hls1/main/0.mp4",
    "https://worker.test/Videos/1/hls1/main/-1.mp4",
    "https://worker.test/Videos/1/dash/segment_1.mp4",
    "https://worker.test/Videos/1/hls1/main/0.fmp4",
    "https://worker.test/Videos/1/dash/video_1.cmfv",
    "https://worker.test/Videos/1/dash/audio_1.cmfa",
  ]) {
    const url = new URL(urlText);
    const traits = proxyService.classifyRequest(
      new Request(url),
      url.pathname,
      url,
      {},
      {
        directHlsDash: true,
      },
    );
    assert.equal(traits.isSegment, true, `${urlText} should be segment`);
    assert.equal(traits.isBigStream, false, `${urlText} should not be bigStream`);
    assert.equal(traits.directHlsDash, true, `${urlText} should match directHlsDash`);
  }

  for (const urlText of [
    "https://worker.test/custom/media.ts?static=true",
    "https://worker.test/custom/media.m4s?download=true",
  ]) {
    const url = new URL(urlText);
    const traits = proxyService.classifyRequest(new Request(url), url.pathname, url, {});
    assert.equal(traits.isSegment, false, `${urlText} should be whole media stream`);
    assert.equal(traits.isBigStream, true, `${urlText} should be bigStream`);
  }

  const hlsWithStatic = new URL("https://worker.test/Videos/1/hls1/main/0.mp4?static=true");
  const hlsStaticTraits = proxyService.classifyRequest(
    new Request(hlsWithStatic),
    hlsWithStatic.pathname,
    hlsWithStatic,
    {},
  );
  assert.equal(hlsStaticTraits.isSegment, true);
  assert.equal(hlsStaticTraits.isBigStream, false);
});

test("CORS response headers expose Accept-Ranges for browser Range clients", () => {
  const headers = getCorsHeadersForResponse(
    {},
    new Request("https://worker.test/Videos/1/stream.mp4", {
      headers: { Origin: "https://player.test" },
    }),
  );
  assert.match(headers["Access-Control-Expose-Headers"], /\bContent-Length\b/);
  assert.match(headers["Access-Control-Expose-Headers"], /\bContent-Range\b/);
  assert.match(headers["Access-Control-Expose-Headers"], /\bAccept-Ranges\b/);
  assert.match(headers["Access-Control-Expose-Headers"], /\bETag\b/);
});

test("entry direct range HEAD probe strips Range/If-Range, skips caching 4xx/5xx, and respects Cache-Control no-store", async () => {
  isolateState.EntryDirectRangeProbeCache.clear();
  const originalPerformFetch = proxyService.performFetchWithTimeout;
  const originalRecordLog = proxyService.recordEntryDirectRangeProbeAccessLog;
  proxyService.recordEntryDirectRangeProbeAccessLog = () => {};
  const capturedHeaders = [];
  let statusToReturn = 405;
  let cacheControlToReturn = "";
  let expiresToReturn = "";
  let probeCount = 0;
  proxyService.performFetchWithTimeout = async (url, buildFetchOptions, options = {}) => {
    probeCount += 1;
    const built = await buildFetchOptions(url, options);
    capturedHeaders.push(built.headers);
    const headers = {};
    if (statusToReturn >= 300 && statusToReturn < 400)
      headers.Location = "https://cdn.test/signed/stream?token=abc";
    if (cacheControlToReturn) headers["Cache-Control"] = cacheControlToReturn;
    if (expiresToReturn) headers.Expires = expiresToReturn;
    return {
      response: new Response(null, { status: statusToReturn, headers }),
      finalUrl: null,
      releaseFetchController() {},
    };
  };
  const buildExecution = (nodeName) => ({
    request: new Request("https://worker.test/node/secret/Videos/1/stream.mp4", {
      headers: { Range: "bytes=0-1023", "If-Range": '"etag-1"' },
    }),
    requestMethod: "GET",
    requestTraits: {
      isBigStream: true,
      rangeHeader: "bytes=0-1023",
      ifRangeHeader: '"etag-1"',
    },
    nodeName,
    nodeKey: "secret",
    nodeDerivedCacheRevision: "rev-1",
    entryMode: "path",
    linkVariant: "main",
    dynamicCors: {},
    finalOrigin: "*",
    enableH3: false,
    forceH1: false,
    imageCacheMaxAge: 3600,
    upstreamTimeoutMs: 8000,
    entryRoutingDecision: { dataPlaneMode: "entry_direct", reason: "entry_direct_media" },
  });
  const baseBuildFetchOptions = async () => ({
    method: "HEAD",
    headers: new Headers({ Range: "bytes=0-1023", "If-Range": '"etag-1"' }),
  });
  try {
    for (const status of [405, 416, 503]) {
      statusToReturn = status;
      const before = probeCount;
      await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
        buildExecution(`node-${status}`),
        new URL("https://origin-a.test"),
        baseBuildFetchOptions,
        { reason: "entry_direct_media" },
      );
      await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
        buildExecution(`node-${status}`),
        new URL("https://origin-a.test"),
        baseBuildFetchOptions,
        { reason: "entry_direct_media" },
      );
      assert.equal(probeCount - before, 2, `status ${status} must not be negative-cached`);
    }
    assert.equal(capturedHeaders[0].get("Range"), null);
    assert.equal(capturedHeaders[0].get("If-Range"), null);

    statusToReturn = 302;
    cacheControlToReturn = "no-store";
    const beforeNoStore = probeCount;
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-nostore"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-nostore"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    assert.equal(probeCount - beforeNoStore, 2, "3xx with Cache-Control: no-store must not cache");

    cacheControlToReturn = "s-maxage=0";
    expiresToReturn = "";
    const beforeSMaxAgeZero = probeCount;
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-smaxage-zero"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-smaxage-zero"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    assert.equal(
      probeCount - beforeSMaxAgeZero,
      2,
      "3xx with Cache-Control: s-maxage=0 must not cache",
    );

    cacheControlToReturn = "";
    expiresToReturn = "Wed, 01 Jan 2020 00:00:00 GMT";
    const beforeExpired = probeCount;
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-expired"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-expired"),
      new URL("https://origin-a.test"),
      baseBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    assert.equal(probeCount - beforeExpired, 2, "3xx with past Expires must not cache");
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetch;
    proxyService.recordEntryDirectRangeProbeAccessLog = originalRecordLog;
    isolateState.EntryDirectRangeProbeCache.clear();
  }
});

test("binary media Range and GET m3u8 fetches force Accept-Encoding identity while non-cached mpd keeps client header", async () => {
  const buildHeaders = async (url, requestTraits, extraHeaders = {}) => {
    const request = new Request(url, {
      headers: { "Accept-Encoding": "gzip, br", ...extraHeaders },
    });
    const buildFetchOptions = proxyService.createBuildFetchOptions(
      { request, requestMethod: "GET", requestTraits, protocolFallback: false },
      {
        newHeaders: new Headers(request.headers),
        adminCustomHeaders: new Set(),
        preparedBody: null,
        preparedBodyMode: "none",
      },
    );
    return (await buildFetchOptions(new URL(url))).headers;
  };
  assert.equal(
    (
      await buildHeaders(
        "https://origin.test/Videos/1/stream.mp4",
        { isBigStream: true, rangeHeader: "bytes=0-1023" },
        { Range: "bytes=0-1023" },
      )
    ).get("Accept-Encoding"),
    "identity",
  );
  assert.equal(
    (
      await buildHeaders(
        "https://origin.test/Videos/1/hls1/main/0.mp4",
        { isSegment: true, rangeHeader: "bytes=0-511" },
        { Range: "bytes=0-511" },
      )
    ).get("Accept-Encoding"),
    "identity",
  );
  assert.equal(
    (await buildHeaders("https://origin.test/Videos/1/master.m3u8", { isManifest: true })).get(
      "Accept-Encoding",
    ),
    "identity",
  );
  assert.equal(
    (await buildHeaders("https://origin.test/Videos/1/custom.mpd", { isManifest: true })).get(
      "Accept-Encoding",
    ),
    "gzip, br",
  );
});

test("RFC 9110 §7.6.1 strips Connection-nominated hop-by-hop headers while preserving 101 Upgrade", async () => {
  const req = new Request("https://proxy.test/node/System/Info", {
    headers: {
      Connection: "keep-alive, X-Client-Hop, X-Another-Hop",
      "Proxy-Connection": "keep-alive",
      "Proxy-Authorization": "Basic req",
      "Proxy-Authenticate": "Basic challenge",
      "X-Client-Hop": "secret",
      "X-Another-Hop": "secret-2",
      "X-Keep-Me": "ok",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    req,
    { target: "https://origin.test", headers: {} },
    "/System/Info",
    new URL(req.url),
    "198.51.100.10",
    { isWsUpgrade: false },
    false,
    [createTargetRecord("https://origin.test")],
  );
  assert.equal(transport.newHeaders.get("Connection"), null);
  assert.equal(transport.newHeaders.get("Proxy-Connection"), null);
  assert.equal(transport.newHeaders.get("Proxy-Authorization"), null);
  assert.equal(transport.newHeaders.get("Proxy-Authenticate"), "Basic challenge");
  assert.equal(transport.newHeaders.get("X-Client-Hop"), null);
  assert.equal(transport.newHeaders.get("X-Another-Hop"), null);
  assert.equal(transport.newHeaders.get("X-Keep-Me"), "ok");

  const normalResp = new Response("ok", {
    status: 200,
    headers: {
      "Alt-Svc": 'h3="origin.real.example:8443"; ma=86400',
      Connection: "X-Upstream-Hop, Upgrade",
      "X-Upstream-Hop": "leak",
      Upgrade: "h2c",
      "Proxy-Authenticate": "Basic",
      "Proxy-Authorization": "Basic abc",
      "X-End-To-End": "stay",
    },
  });
  const normalHeaders = proxyService.buildProxyResponseHeaders(
    normalResp,
    req,
    {},
    "*",
    {},
    {
      enableH3: true,
      forceH1: false,
    },
  );
  assert.equal(normalHeaders.get("Alt-Svc"), null);
  assert.equal(normalHeaders.get("Connection"), null);
  assert.equal(normalHeaders.get("X-Upstream-Hop"), null);
  assert.equal(normalHeaders.get("Upgrade"), null);
  assert.equal(normalHeaders.get("Proxy-Authenticate"), null);
  assert.equal(normalHeaders.get("Proxy-Authorization"), "Basic abc");
  assert.equal(normalHeaders.get("X-End-To-End"), "stay");

  const upgradeHeaders = new Headers({
    Connection: "Upgrade, X-Hop-Only",
    Upgrade: "websocket",
    "X-Hop-Only": "drop",
  });
  const wsHeaders = proxyService.buildProxyResponseHeaders(
    { status: 101, headers: upgradeHeaders },
    req,
    {},
    "*",
    { isWsUpgrade: true },
  );
  assert.equal(wsHeaders.get("Connection"), "Upgrade");
  assert.equal(wsHeaders.get("Upgrade"), "websocket");
  assert.equal(wsHeaders.get("X-Hop-Only"), null);

  const bare101Headers = proxyService.buildProxyResponseHeaders(
    { status: 101, headers: new Headers() },
    req,
    {},
    "*",
    { isWsUpgrade: true },
  );
  assert.equal(bare101Headers.get("Connection"), null);

  const postWsReq = new Request("https://proxy.test/node/embywebsocket", {
    method: "POST",
    headers: { Upgrade: "websocket", Connection: "Upgrade" },
  });
  assert.equal(
    proxyService.classifyRequest(postWsReq, "/embywebsocket", new URL(postWsReq.url), {})
      .isWsUpgrade,
    false,
  );
  const getWsReq = new Request("https://proxy.test/node/embywebsocket", {
    method: "GET",
    headers: { Upgrade: "websocket", Connection: "Upgrade" },
  });
  assert.equal(
    proxyService.classifyRequest(getWsReq, "/embywebsocket", new URL(getWsReq.url), {}).isWsUpgrade,
    true,
  );

  const forceH1Transport = await proxyService.buildProxyRequestState(
    new Request("https://proxy.test/node/System/Info"),
    { target: "https://origin.test", headers: {} },
    "/System/Info",
    new URL("https://proxy.test/node/System/Info"),
    "198.51.100.10",
    { isWsUpgrade: false },
    true,
    [createTargetRecord("https://origin.test")],
  );
  assert.equal(forceH1Transport.newHeaders.get("Connection"), null);

  const fallbackFetchOptions = proxyService.createBuildFetchOptions(
    {
      request: new Request("https://proxy.test/node/Videos/1/stream.mp4"),
      requestMethod: "GET",
      requestTraits: { isBigStream: true },
      protocolFallback: true,
    },
    forceH1Transport,
  );
  const fallbackInit = await fallbackFetchOptions(
    new URL("https://origin.test/Videos/1/stream.mp4"),
    {
      protocolFallbackRetry: true,
      stripAuthOnProtocolFallback: false,
    },
  );
  assert.equal(fallbackInit.headers.get("Connection"), null);
});

test("RFC 9530 removes Content-Digest and Repr-Digest on rewritten and synthetic responses", () => {
  const playbackHeaders = sanitizePlaybackInfoSerializedResponseHeaders(
    new Headers({
      "Content-Type": "application/json",
      "Content-Digest": "sha-256=:abc:",
      "Repr-Digest": "sha-256=:def:",
      Digest: "SHA-256=ghi",
      "Content-MD5": "jkl",
      ETag: '"123"',
    }),
  );
  for (const name of ["Content-Digest", "Repr-Digest", "Digest", "Content-MD5", "ETag"])
    assert.equal(playbackHeaders.get(name), null, `playback should strip ${name}`);

  const errorState = buildProxyErrorState(
    { requestMethod: "GET" },
    {
      response: new Response("<html>err</html>", {
        status: 502,
        headers: {
          "Content-Type": "text/html",
          "Content-Digest": "sha-256=:abc:",
          "Repr-Digest": "sha-256=:def:",
        },
      }),
    },
    { status: 502, message: "bad gateway" },
  );
  assert.equal(errorState.response.headers.get("Content-Digest"), null);
  assert.equal(errorState.response.headers.get("Repr-Digest"), null);

  const redirectHeaders = new Headers({
    "Content-Digest": "sha-256=:abc:",
    "Repr-Digest": "sha-256=:def:",
    Digest: "SHA-256=ghi",
    "Content-MD5": "jkl",
    Location: "https://cdn.example/video.mp4",
  });
  sanitizeSyntheticRedirectHeaders(redirectHeaders);
  for (const name of ["Content-Digest", "Repr-Digest", "Digest", "Content-MD5"])
    assert.equal(redirectHeaders.get(name), null, `synthetic redirect should strip ${name}`);
  assert.equal(redirectHeaders.get("Location"), "https://cdn.example/video.mp4");
});

test("executeUpstreamFlow leaves 304 Not Modified untouched and POST->GET strips representation headers", async () => {
  const originalFetch = proxyService.fetchUpstreamWithRetryLoop;
  const originalAbsoluteFetch = proxyService.fetchAbsoluteWithRetryLoop;
  try {
    proxyService.fetchUpstreamWithRetryLoop = async () => ({
      response: new Response(null, { status: 304, statusText: "Not Modified" }),
      finalUrl: new URL("https://origin.test/Items/1/Images/Primary"),
      targetRecord: createTargetRecord("https://origin.test"),
      releaseFetchController: () => {},
    });
    const execution = {
      request: new Request("https://proxy.test/node/Items/1/Images/Primary"),
      requestMethod: "GET",
      requestUrl: new URL("https://proxy.test/node/Items/1/Images/Primary"),
      proxyPath: "/Items/1/Images/Primary",
      node: { target: "https://origin.test" },
      nodeName: "node",
      nodeKey: "",
      currentConfig: {},
      requestTraits: { isImage: true },
      upstreamTimeoutMs: 5000,
      upstreamRetryAttempts: 0,
      protocolFallback: false,
      routingDecisionMode: "simplified",
    };
    const state = await proxyService.executeUpstreamFlow(
      execution,
      {
        newHeaders: new Headers(),
        preparedBody: null,
        preparedBodyMode: "none",
        retryTargetRecords: [createTargetRecord("https://origin.test")],
        allowAutomaticRetry: true,
        allowSameTargetRetry: true,
      },
      async () => ({}),
    );
    assert.equal(state.response.status, 304);
    assert.notEqual(state.redirectTrace?.terminalMode, "invalid_redirect_target");

    // 302 -> 304：循环正常退出后，收尾也不应把 304 误标成 upstream_redirect_passthrough。
    proxyService.fetchUpstreamWithRetryLoop = async () => ({
      response: new Response(null, {
        status: 302,
        statusText: "Found",
        headers: { Location: "https://origin.test/Items/1/Images/Primary?v=2" },
      }),
      finalUrl: new URL("https://origin.test/Items/1/Images/Primary"),
      targetRecord: createTargetRecord("https://origin.test"),
      releaseFetchController: () => {},
    });
    proxyService.fetchAbsoluteWithRetryLoop = async () => ({
      response: new Response(null, { status: 304, statusText: "Not Modified" }),
      finalUrl: new URL("https://origin.test/Items/1/Images/Primary?v=2"),
      targetRecord: createTargetRecord("https://origin.test"),
      releaseFetchController: () => {},
    });
    const redirectThen304 = await proxyService.executeUpstreamFlow(
      { ...execution },
      {
        newHeaders: new Headers(),
        preparedBody: null,
        preparedBodyMode: "none",
        retryTargetRecords: [createTargetRecord("https://origin.test")],
        allowAutomaticRetry: true,
        allowSameTargetRetry: true,
      },
      async () => ({}),
    );
    assert.equal(redirectThen304.response.status, 304);
    assert.equal(redirectThen304.redirectTrace?.terminalMode, "proxied_follow");
    assert.equal(redirectThen304.redirectTrace?.finalStatus, 304);

    proxyService.fetchUpstreamWithRetryLoop = async () => ({
      response: new Response(null, {
        status: 302,
        statusText: "Found",
        headers: { Location: "https://cdn.test/poster.jpg" },
      }),
      finalUrl: new URL("https://origin.test/Items/1/Images/Primary"),
      targetRecord: createTargetRecord("https://origin.test"),
      releaseFetchController: () => {},
    });
    proxyService.fetchAbsoluteWithRetryLoop = async () => {
      throw new Error("cdn_unreachable");
    };
    const fallbackState = await proxyService.executeUpstreamFlow(
      { ...execution },
      {
        newHeaders: new Headers(),
        preparedBody: null,
        preparedBodyMode: "none",
        retryTargetRecords: [createTargetRecord("https://origin.test")],
        allowAutomaticRetry: true,
        allowSameTargetRetry: true,
      },
      async () => ({}),
    );
    assert.equal(fallbackState.response.status, 302);
    assert.equal(fallbackState.response.statusText, "Found");
  } finally {
    proxyService.fetchUpstreamWithRetryLoop = originalFetch;
    proxyService.fetchAbsoluteWithRetryLoop = originalAbsoluteFetch;
  }

  const postReq = new Request("https://proxy.test/node/Submit", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
      "Content-Language": "en",
      "Content-Location": "/old",
      "Content-Digest": "sha-256=:abc:",
      "Repr-Digest": "sha-256=:def:",
      Digest: "SHA-256=ghi",
      "Content-MD5": "jkl",
      "Content-Length": "42",
    },
  });
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    { request: postReq, requestMethod: "POST", requestTraits: {}, protocolFallback: false },
    {
      newHeaders: new Headers(postReq.headers),
      adminCustomHeaders: new Set(),
      preparedBody: null,
      preparedBodyMode: "none",
    },
  );
  const downgraded = await buildFetchOptions(new URL("https://origin.test/Next"), {
    method: "GET",
    bodyMode: "none",
    body: null,
  });
  for (const name of [
    "Content-Length",
    "Content-Type",
    "Content-Encoding",
    "Content-Language",
    "Content-Location",
    "Content-Digest",
    "Content-MD5",
    "Digest",
    "Repr-Digest",
  ])
    assert.equal(downgraded.headers.get(name), null, `POST->GET should strip ${name}`);
});

test("HEAD error/invalid-target return empty body and OPTIONS varies on ACRH", async () => {
  const errResp = proxyService.buildErrorResponse(
    {
      request: new Request("https://proxy.test/node/System/Info", { method: "HEAD" }),
      requestMethod: "HEAD",
      finalOrigin: "*",
      requestTraits: {},
      currentConfig: { logEnabled: false },
    },
    new Error("boom"),
  );
  assert.equal(errResp.status, 502);
  assert.equal(await errResp.text(), "");

  const { invalidResponse } = proxyService.parseTargetRecords({ target: "" }, "*", {
    requestMethod: "HEAD",
  });
  assert.equal(invalidResponse.status, 502);
  assert.equal(await invalidResponse.text(), "");

  const optReq = new Request("https://proxy.test/node/System/Info", {
    method: "OPTIONS",
    headers: {
      Origin: "https://app.test",
      "Access-Control-Request-Headers": "X-Custom-Token",
    },
  });
  const optResp = proxyService.buildOptionsResponse({
    request: optReq,
    finalOrigin: "https://app.test",
    dynamicCors: getCorsHeadersForResponse({}, optReq, "https://app.test"),
  });
  const varyParts = String(optResp.headers.get("Vary") || "")
    .split(",")
    .map((item) => item.trim().toLowerCase());
  assert.ok(varyParts.includes("access-control-request-headers"));
  assert.ok(varyParts.includes("origin"));
});

test("entry direct range probe lets s-maxage override max-age per RFC 9111 §5.2.2.10", async () => {
  const originalPerformFetch = proxyService.performFetchWithTimeout;
  const originalRecordLog = proxyService.recordEntryDirectRangeProbeAccessLog;
  let probeCount = 0;
  proxyService.recordEntryDirectRangeProbeAccessLog = () => {};
  proxyService.performFetchWithTimeout = async () => {
    probeCount += 1;
    return {
      response: new Response(null, {
        status: 302,
        headers: {
          Location: "https://cdn.example/video.mp4",
          "Cache-Control": "s-maxage=30, max-age=0",
        },
      }),
      releaseFetchController: () => {},
    };
  };
  const buildExecution = (nodeName) => ({
    nodeName,
    nodeKey: "",
    nodeDerivedCacheRevision: "rev",
    entryMode: "kv_route",
    proxyPath: "/Videos/1/stream.mp4",
    requestMethod: "GET",
    requestUrl: new URL(`https://proxy.test/${nodeName}/Videos/1/stream.mp4`),
    request: new Request(`https://proxy.test/${nodeName}/Videos/1/stream.mp4`),
    dynamicCors: {},
    finalOrigin: "*",
    requestTraits: { isBigStream: true, rangeHeader: "bytes=0-1" },
    enableH3: true,
    forceH1: false,
    imageCacheMaxAge: 86400,
    upstreamTimeoutMs: 5000,
    linkVariant: "main",
  });
  const noopBuildFetchOptions = async () => ({ headers: new Headers() });
  try {
    isolateState.EntryDirectRangeProbeCache.clear();
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-smaxage-wins"),
      new URL("https://origin-a.test"),
      noopBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    await proxyService.maybeProbeEntryDirectRangeRedirectResponse(
      buildExecution("node-smaxage-wins"),
      new URL("https://origin-a.test"),
      noopBuildFetchOptions,
      { reason: "entry_direct_media" },
    );
    assert.equal(probeCount, 1, "s-maxage=30 must override max-age=0 for shared probe cache");
  } finally {
    proxyService.performFetchWithTimeout = originalPerformFetch;
    proxyService.recordEntryDirectRangeProbeAccessLog = originalRecordLog;
    isolateState.EntryDirectRangeProbeCache.clear();
  }
});

test("guardApiResponseMime leaves 3xx HTML redirect responses and Location intact", async () => {
  for (const status of [300, 301, 302, 305, 307, 308]) {
    const upstreamState = {
      response: new Response("<html><title>Redirect</title></html>", {
        status,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          Location: "https://cdn.other.test/next",
        },
      }),
    };
    const result = await proxyService.guardApiResponseMime(
      {
        request: new Request("https://worker.test/node/Items", {
          headers: { Accept: "application/json" },
        }),
        requestMethod: "GET",
        proxyPath: "/Items",
        requestTraits: { isApiRequest: true },
      },
      upstreamState,
    );
    assert.equal(result, upstreamState, String(status));
    assert.equal(result.response.status, status);
    assert.equal(result.response.headers.get("Location"), "https://cdn.other.test/next");
  }
});

test("Branding API endpoints are not misclassified as images while Splashscreen stays an image", () => {
  for (const apiPath of [
    "/emby/Branding/Configuration",
    "/Branding/Configuration",
    "/emby/Branding/Css",
  ]) {
    const traits = proxyService.classifyRequest(
      new Request(`https://worker.test/node${apiPath}`),
      apiPath,
      new URL(`https://worker.test/node${apiPath}`),
      {},
    );
    assert.equal(traits.isImage, false, apiPath);
    assert.equal(traits.isApiRequest, true, apiPath);
  }
  const brandingCssFileTraits = proxyService.classifyRequest(
    new Request("https://worker.test/node/emby/Branding/Css.css"),
    "/emby/Branding/Css.css",
    new URL("https://worker.test/node/emby/Branding/Css.css"),
    {},
  );
  assert.equal(brandingCssFileTraits.isImage, false);
  assert.equal(brandingCssFileTraits.isStaticFile, true);
  const splashTraits = proxyService.classifyRequest(
    new Request("https://worker.test/node/emby/Branding/Splashscreen"),
    "/emby/Branding/Splashscreen",
    new URL("https://worker.test/node/emby/Branding/Splashscreen"),
    {},
  );
  assert.equal(splashTraits.isImage, true);
  assert.equal(splashTraits.isApiRequest, false);
});

test("PlaybackInfo rewrite proxies MediaStreams DeliveryUrl without mutating input or ExternalUrls", () => {
  const input = {
    MediaSources: [
      {
        Id: "s1",
        Path: "/Videos/1/stream",
        MediaStreams: [
          {
            Type: "Subtitle",
            DeliveryUrl: "/Videos/1/sub.srt",
          },
          {
            Type: "Subtitle",
            DeliveryUrl: "https://sub-cdn.example/s1.ass",
          },
        ],
      },
    ],
    ExternalUrls: [{ Name: "TMDB", Url: "https://www.themoviedb.org/movie/1" }],
  };
  const result = proxyService.rewritePlaybackInfoPayload(
    {
      proxyPath: "/Items/1/PlaybackInfo",
      requestUrl: new URL("https://worker.test/node/Items/1/PlaybackInfo"),
      rawRequestUrl: new URL("https://worker.test/node/Items/1/PlaybackInfo"),
      nodeName: "node",
      nodeKey: "secret",
      entryMode: "kv_route",
    },
    input,
    new URL("https://upstream.test"),
    new URL("https://upstream.test/Items/1/PlaybackInfo"),
  );
  assert.equal(result.rewriteState, "applied");
  assert.equal(input.MediaSources[0].MediaStreams[0].DeliveryUrl, "/Videos/1/sub.srt");
  assert.equal(result.payload.MediaSources[0].MediaStreams[0].DeliveryUrl, "/Videos/1/sub.srt");
  assert.match(result.payload.MediaSources[0].MediaStreams[1].DeliveryUrl, /^\/__playback-relay\//);
  assert.equal(result.payload.MediaSources[0].SupportsTranscoding, false);
  assert.equal(result.payload.MediaSources[0].TranscodingUrl, "");
  assert.equal(result.payload.ExternalUrls[0].Url, "https://www.themoviedb.org/movie/1");
});

test("cross-origin 403 fallback strips cookies/private headers and keeps client Accept-Encoding", async () => {
  const request = new Request("https://worker.test/node/Videos/1/stream.mp4", {
    headers: {
      Range: "bytes=0-100",
      "Accept-Encoding": "gzip, br",
      Authorization: "MediaBrowser Token=tok",
      "X-Emby-Token": "tok",
      "X-Api-Key": "priv",
      Cookie: "emby_session=sess",
    },
  });
  const transport = await proxyService.buildProxyRequestState(
    request,
    { mediaAuthMode: "auto", headers: {} },
    "/Videos/1/stream.mp4",
    new URL(request.url),
    "203.0.113.1",
    { isBigStream: true, rangeHeader: "bytes=0-100" },
    false,
    [],
    {},
  );
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      requestMethod: "GET",
      requestTraits: { isBigStream: true, rangeHeader: "bytes=0-100" },
      protocolFallback: true,
    },
    transport,
  );
  const hop1 = await buildFetchOptions(
    new URL("https://cdn.example/v.mp4?expires=9999999999&token=s"),
    { isExternalRedirect: true },
  );
  assert.equal(hop1.headers.get("Accept-Encoding"), "identity");
  assert.equal(hop1.headers.get("X-Api-Key"), "priv");
  assert.equal(hop1.headers.get("Cookie"), "emby_session=sess");

  const hop2 = await buildFetchOptions(
    new URL("https://cdn.example/v.mp4?expires=9999999999&token=s"),
    {
      isExternalRedirect: true,
      protocolFallbackRetry: true,
      stripAuthOnProtocolFallback: true,
    },
  );
  assert.equal(hop2.headers.get("Authorization"), null);
  assert.equal(hop2.headers.get("X-Emby-Token"), null);
  assert.equal(hop2.headers.get("X-Api-Key"), null);
  assert.equal(hop2.headers.get("Cookie"), null);
  assert.equal(hop2.headers.get("Accept-Encoding"), "gzip, br");

  assert.equal(
    proxyService.shouldRetryWithProtocolFallback(new Response(null, { status: 403 }), {
      isRetry: true,
      protocolFallbackRetry: false,
      protocolFallback: true,
      allowAutomaticRetry: true,
      preparedBodyMode: "none",
      stripAuthOnProtocolFallback: true,
    }),
    true,
  );
  assert.equal(
    proxyService.shouldRetryWithProtocolFallback(new Response(null, { status: 403 }), {
      isRetry: true,
      protocolFallbackRetry: true,
      protocolFallback: true,
      allowAutomaticRetry: true,
      preparedBodyMode: "none",
      stripAuthOnProtocolFallback: true,
    }),
    false,
  );
});

test("proxy CORS enforces whitelist, credentials, PATCH, and error expose headers", () => {
  const disallowedOrigin = proxyService.resolveCorsOrigin(
    { corsOrigins: "https://allowed.example" },
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://evil.example" },
    }),
  );
  assert.equal(disallowedOrigin, "");

  const disallowedRespHeaders = proxyService.buildProxyResponseHeaders(
    new Response("ok", { headers: { "Access-Control-Allow-Origin": "https://evil.example" } }),
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://evil.example" },
    }),
    {},
    disallowedOrigin,
    {},
  );
  assert.equal(disallowedRespHeaders.get("Access-Control-Allow-Origin"), null);
  assert.equal(disallowedRespHeaders.get("Access-Control-Allow-Credentials"), null);
  assert.match(String(disallowedRespHeaders.get("Vary")), /\bOrigin\b/);

  const allowedOrigin = proxyService.resolveCorsOrigin(
    { corsOrigins: "https://allowed.example" },
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://allowed.example" },
    }),
  );
  const dynamicCors = getCorsHeadersForResponse(
    {},
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://allowed.example" },
    }),
    allowedOrigin,
    { allowCredentials: true },
  );
  assert.equal(dynamicCors["Access-Control-Allow-Origin"], "https://allowed.example");
  assert.equal(dynamicCors["Access-Control-Allow-Credentials"], "true");
  assert.match(dynamicCors["Access-Control-Allow-Methods"], /\bPATCH\b/);
  assert.match(dynamicCors["Access-Control-Expose-Headers"], /\bContent-Disposition\b/);
  assert.match(dynamicCors["Access-Control-Expose-Headers"], /\bX-Emby-Error\b/);

  const wildcardCors = getCorsHeadersForResponse(
    {},
    new Request("https://worker.test/node/System/Info"),
    "*",
  );
  assert.equal(wildcardCors["Access-Control-Allow-Credentials"], undefined);

  const openOrigin = proxyService.resolveCorsOrigin(
    {},
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://any.example" },
    }),
  );
  assert.equal(openOrigin, "https://any.example");
  const openCors = getCorsHeadersForResponse(
    {},
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://any.example" },
    }),
    openOrigin,
  );
  assert.equal(openCors["Access-Control-Allow-Origin"], "https://any.example");
  assert.equal(openCors["Access-Control-Allow-Credentials"], undefined);
  const openRespHeaders = proxyService.buildProxyResponseHeaders(
    new Response("ok", { headers: { "Access-Control-Allow-Credentials": "true" } }),
    new Request("https://worker.test/node/System/Info", {
      headers: { Origin: "https://any.example" },
    }),
    openCors,
    openOrigin,
    {},
  );
  assert.equal(openRespHeaders.get("Access-Control-Allow-Origin"), "https://any.example");
  assert.equal(openRespHeaders.get("Access-Control-Allow-Credentials"), null);
});

test("WebSocket classification requires Connection: upgrade and preserves Sec-WebSocket-* headers", async () => {
  const missingConnReq = new Request("https://proxy.test/node/embywebsocket", {
    method: "GET",
    headers: { Upgrade: "websocket" },
  });
  assert.equal(
    proxyService.classifyRequest(missingConnReq, "/embywebsocket", new URL(missingConnReq.url), {})
      .isWsUpgrade,
    false,
  );

  const validWsReq = new Request("https://proxy.test/node/embywebsocket", {
    method: "GET",
    headers: {
      Upgrade: "websocket",
      Connection: "Upgrade, Sec-WebSocket-Key, X-Hop",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      "X-Hop": "drop-me",
    },
  });
  const wsTraits = proxyService.classifyRequest(
    validWsReq,
    "/embywebsocket",
    new URL(validWsReq.url),
    {},
  );
  assert.equal(wsTraits.isWsUpgrade, true);
  const wsTransport = await proxyService.buildProxyRequestState(
    validWsReq,
    { target: "https://origin.test", headers: {} },
    "/embywebsocket",
    new URL(validWsReq.url),
    "198.51.100.10",
    wsTraits,
    false,
    [createTargetRecord("https://origin.test")],
  );
  assert.equal(wsTransport.newHeaders.get("Upgrade"), "websocket");
  assert.equal(wsTransport.newHeaders.get("Connection"), "Upgrade");
  assert.equal(wsTransport.newHeaders.get("Sec-WebSocket-Key"), "dGhlIHNhbXBsZSBub25jZQ==");
  assert.equal(wsTransport.newHeaders.get("X-Hop"), null);
});

test("storeMetadataCache skips responses carrying Vary: Accept-Encoding", async () => {
  const stored = await proxyService.storeMetadataCache(
    new Request("https://worker.test/node/Subtitles/1.srt"),
    new Response("1\n00:00:00,000 --> 00:00:01,000\nhi\n", {
      status: 200,
      headers: { "Content-Type": "text/plain", Vary: "Origin, Accept-Encoding" },
    }),
    { isSubtitle: true },
    { imageCacheMaxAge: 3600 },
  );
  assert.equal(stored, false);
});

test("classifyRequest decodes percent-encoded M3U8 paths safely, detects adaptive audio segments, and extends LL-HLS idle timeout", () => {
  const encodedUrl = new URL("https://worker.test/alpha/Videos/1/stream%2Em3u8");
  const encodedTraits = proxyService.classifyRequest(
    new Request(encodedUrl),
    "/Videos/1/stream%2Em3u8",
    encodedUrl,
    {},
    { directHlsDash: true },
  );
  assert.equal(encodedTraits.isManifest, true);
  assert.equal(encodedTraits.isApiRequest, false);
  assert.equal(encodedTraits.directHlsDash, true);
  assert.equal(isPlaybackCriticalProxyPath("/Videos/1/stream%2Em3u8"), true);

  // %2F 不得在分类阶段被还原为路径分隔符
  const slashEncodedUrl = new URL("https://worker.test/alpha/Videos/1/foo%2F..%2Fstream.m3u8");
  assert.equal(isPlaybackCriticalProxyPath("/Videos/1/foo%2Fbar"), false);
  const slashTraits = proxyService.classifyRequest(
    new Request(slashEncodedUrl),
    "/Videos/1/foo%2Fbar%2Ebaz",
    slashEncodedUrl,
    {},
  );
  assert.equal(slashTraits.isManifest, false);

  for (const segUrlText of [
    "https://worker.test/Videos/1/hls1/main/0.aac",
    "https://worker.test/Videos/1/dash/audio_0.ac3",
    "https://worker.test/Videos/1/dash/audio_0.ec3",
  ]) {
    const segUrl = new URL(segUrlText);
    const segTraits = proxyService.classifyRequest(
      new Request(segUrl),
      segUrl.pathname,
      segUrl,
      {},
    );
    assert.equal(segTraits.isSegment, true, segUrlText);
    assert.equal(segTraits.isBigStream, false, segUrlText);
  }

  const normalManifestUrl = new URL("https://worker.test/alpha/Videos/1/main.m3u8");
  const normalTraits = proxyService.classifyRequest(
    new Request(normalManifestUrl),
    "/Videos/1/main.m3u8",
    normalManifestUrl,
    {},
  );
  assert.equal(normalTraits.isLlHlsReload, false);
  assert.equal(
    proxyService.resolveResponseStreamIdleTimeoutMs(normalTraits),
    Config.Defaults.ProxyPlaylistIdleTimeoutMs,
  );

  for (const query of ["?_HLS_msn=10", "?_HLS_part=2"]) {
    const llUrl = new URL(`https://worker.test/alpha/Videos/1/main.m3u8${query}`);
    const llTraits = proxyService.classifyRequest(
      new Request(llUrl),
      "/Videos/1/main.m3u8",
      llUrl,
      {},
    );
    assert.equal(llTraits.isLlHlsReload, true, query);
    assert.equal(
      proxyService.resolveResponseStreamIdleTimeoutMs(llTraits),
      Config.Defaults.ProxyLlHlsPlaylistIdleTimeoutMs,
      query,
    );
  }
});

test("m3u8 sets identity Accept-Encoding for rewriting without prewarm while whitelisted mpd keeps both", async () => {
  const manifestReq = new Request("https://worker.test/alpha/Videos/1/main.mpd", {
    headers: { "Accept-Encoding": "gzip, deflate, br" },
  });
  const manifestTraits = proxyService.classifyRequest(
    manifestReq,
    "/Videos/1/main.mpd",
    new URL(manifestReq.url),
    {},
  );
  const transport = await proxyService.buildProxyRequestState(
    manifestReq,
    { target: "https://origin.test", headers: {} },
    "/Videos/1/main.mpd",
    new URL(manifestReq.url),
    "198.51.100.20",
    manifestTraits,
    false,
    [createTargetRecord("https://origin.test")],
  );
  const buildFetchOptions = proxyService.createBuildFetchOptions(
    {
      requestMethod: "GET",
      requestTraits: manifestTraits,
      protocolFallback: true,
    },
    transport,
  );
  const mpdOptions = await buildFetchOptions(new URL("https://origin.test/Videos/1/main.mpd"));
  assert.equal(mpdOptions.headers.get("Accept-Encoding"), "identity");

  const m3u8Options = await buildFetchOptions(new URL("https://origin.test/Videos/1/main.m3u8"));
  assert.equal(m3u8Options.headers.get("Accept-Encoding"), "identity");

  const encodedM3u8Options = await buildFetchOptions(
    new URL("https://origin.test/Videos/1/main%2Em3u8"),
  );
  assert.equal(encodedM3u8Options.headers.get("Accept-Encoding"), "identity");

  const m3u8FallbackOptions = await buildFetchOptions(
    new URL("https://cdn.test/Videos/1/main.m3u8"),
    {
      isExternalRedirect: true,
      protocolFallbackRetry: true,
      stripAuthOnProtocolFallback: true,
    },
  );
  assert.equal(m3u8FallbackOptions.headers.get("Accept-Encoding"), "gzip, deflate, br");

  const headBuildFetchOptions = proxyService.createBuildFetchOptions(
    {
      requestMethod: "HEAD",
      requestTraits: manifestTraits,
      protocolFallback: true,
    },
    transport,
  );
  const m3u8HeadOptions = await headBuildFetchOptions(
    new URL("https://origin.test/Videos/1/main.m3u8"),
  );
  assert.equal(m3u8HeadOptions.headers.get("Accept-Encoding"), "gzip, deflate, br");

  const transcodingOptions = await buildFetchOptions(
    new URL("https://origin.test/Videos/1/main.mpd?Transcoding=true"),
  );
  assert.equal(transcodingOptions.headers.get("Accept-Encoding"), "gzip, deflate, br");

  const fallbackOptions = await buildFetchOptions(new URL("https://cdn.test/Videos/1/main.mpd"), {
    isExternalRedirect: true,
    protocolFallbackRetry: true,
    stripAuthOnProtocolFallback: true,
  });
  assert.equal(fallbackOptions.headers.get("Accept-Encoding"), "gzip, deflate, br");

  const originalFetch = globalThis.fetch;
  const seenPrewarmEncodings = [];
  const waitUntilTasks = [];
  const { cache, stored } = createTrackedEdgeCache();
  try {
    globalThis.fetch = async (url, init) => {
      const target = String(url);
      seenPrewarmEncodings.push({
        url: target,
        acceptEncoding: new Headers(init?.headers).get("Accept-Encoding"),
      });
      if (target.includes("/Images/")) {
        return new Response("img", {
          status: 200,
          headers: { "Content-Type": "image/jpeg" },
        });
      }
      return new Response("<MPD/>", {
        status: 200,
        headers: { "Content-Type": "application/dash+xml" },
      });
    };
    await withWorkerGlobals(
      { caches: { default: { ...cache, match: async () => null } } },
      async () => {
        proxyService.scheduleMetadataPrewarmResponse(
          new Request("https://worker.test/alpha/Items/1"),
          new Response(
            JSON.stringify({ HlsUrl: "/Videos/1/main.m3u8", DashUrl: "/Videos/1/main.mpd" }),
            {
              status: 200,
              headers: { "Content-Type": "application/json" },
            },
          ),
          {
            enablePrewarm: true,
            prewarmDepth: "poster_manifest",
            prewarmPrefetchBytes: 1024 * 1024,
          },
          new URL("https://origin.test"),
          buildFetchOptions,
          "alpha",
          "",
          new URL("https://worker.test/alpha/Items/1"),
          { waitUntil: (promise) => waitUntilTasks.push(promise) },
          { proxyPath: "/Items/1", prewarmCacheTtl: 120, imageCacheMaxAge: 86400 },
        );
        await Promise.all(waitUntilTasks);
      },
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal(
    seenPrewarmEncodings.find((item) => item.url.includes("/main.m3u8")),
    undefined,
    ".m3u8 must not be prewarmed",
  );
  const mpdPrewarm = seenPrewarmEncodings.find((item) => item.url.includes("/main.mpd"));
  assert.ok(mpdPrewarm, "expected mpd prewarm fetch");
  assert.equal(mpdPrewarm.acceptEncoding, "identity");
  assert.ok(stored.includes("<MPD/>"));
});

test("rewriteM3u8PlaylistText handles node prefix, same-origin absolute, non-EXTM3U, and playback-relay URIs", () => {
  const bomPlaylist = [
    "\uFEFF#EXTM3U",
    '#EXT-X-KEY:METHOD=AES-128,URI="https://origin.test/emby/Videos/1/enc.key?sig=1"',
    '#EXT-X-KEY:METHOD=AES-128,URI="data:text/plain;base64,AAAA"',
    '#EXT-X-MAP:URI="/Videos/1/hls1/main/init.mp4"',
    '#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",NAME="en",URI="https://cdn.other/audio.m3u8"',
    '#EXT-X-PART:DURATION=1.0,URI="/emby/Videos/1/hls1/main/part0.m4s"',
    "#EXTINF:6.0,",
    "hls1/main/0.ts",
    "#EXTINF:6.0,",
    "../../../Videos/1/hls1/main/escape.ts",
    "#EXTINF:6.0,",
    "/alpha/secret/__proxy-a/Videos/1/hls1/main/already.ts",
    "#EXTINF:6.0,",
    "{$base}/segment.ts",
    "#EXTINF:6.0,",
    "https://cdn.other/seg.ts",
  ].join("\r\n");
  const rewritten = rewriteM3u8PlaylistText(
    bomPlaylist,
    buildM3u8RewriteOptions({
      targetBases: [new URL("https://origin.test/emby")],
      responseBaseUrl: new URL("https://origin.test/emby/Videos/1/master.m3u8"),
      requestUrl: new URL("https://worker.test/alpha/secret/__proxy-a/Videos/1/master.m3u8"),
      rawRequestUrl: new URL("https://worker.test/alpha/secret/__proxy-a/Videos/1/master.m3u8"),
      nodeName: "alpha",
      nodeKey: "secret",
      linkVariant: "proxy_a",
      entryMode: "kv_route",
      isPlaybackRelay: false,
      relayExternalAbsoluteUrls: false,
    }),
  );
  assert.equal(rewritten.changed, true);
  assert.ok(rewritten.text.startsWith("\uFEFF#EXTM3U\r\n"));
  assert.ok(
    rewritten.text.includes('URI="/alpha/secret/__proxy-a/Videos/1/enc.key?sig=1"'),
    rewritten.text,
  );
  assert.ok(rewritten.text.includes('URI="data:text/plain;base64,AAAA"'));
  assert.ok(rewritten.text.includes('URI="/alpha/secret/__proxy-a/Videos/1/hls1/main/init.mp4"'));
  assert.ok(rewritten.text.includes('URI="https://cdn.other/audio.m3u8"'));
  assert.ok(rewritten.text.includes('URI="/alpha/secret/__proxy-a/Videos/1/hls1/main/part0.m4s"'));
  assert.ok(rewritten.text.includes("\r\nhls1/main/0.ts\r\n"));
  assert.ok(
    rewritten.text.includes("\r\n/alpha/secret/__proxy-a/Videos/1/hls1/main/escape.ts\r\n"),
  );
  assert.ok(
    rewritten.text.includes("\r\n/alpha/secret/__proxy-a/Videos/1/hls1/main/already.ts\r\n"),
  );
  assert.ok(rewritten.text.includes("\r\n{$base}/segment.ts\r\n"));
  assert.ok(rewritten.text.endsWith("\r\nhttps://cdn.other/seg.ts"));

  const notPlaylist = rewriteM3u8PlaylistText(
    "not a playlist\n/Videos/1/0.ts\n",
    buildM3u8RewriteOptions({
      targetBases: [new URL("https://origin.test")],
      responseBaseUrl: new URL("https://origin.test/Videos/1/master.m3u8"),
      nodeName: "alpha",
      nodeKey: "",
      entryMode: "kv_route",
    }),
  );
  assert.equal(notPlaylist.changed, false);

  // __playback-relay 无 .m3u8 后缀清单：相对、根相对、绝对 URI 均改写回中继
  const relayTarget = new URL("https://cdn.example/hls/playlist?format=m3u8");
  const relayPlaylistUrl = buildPlaybackRelayProxyUrl(
    "https://worker.test/alpha/Videos/1/master",
    "alpha",
    "",
    relayTarget,
    { entryMode: "kv_route" },
  );
  const relayRewritten = rewriteM3u8PlaylistText(
    [
      "#EXTM3U",
      '#EXT-X-KEY:METHOD=AES-128,URI="/keys/k.bin?v=1"',
      "#EXTINF:6,",
      "seg0.ts?sig=a",
      "#EXTINF:6,",
      "https://cdn2.example/seg1.ts?sig=b",
    ].join("\n"),
    buildM3u8RewriteOptions({
      responseBaseUrl: relayTarget,
      requestUrl: relayPlaylistUrl,
      rawRequestUrl: relayPlaylistUrl,
      rawProxyPath: "/__playback-relay/hls/playlist",
      nodeName: "alpha",
      nodeKey: "",
      entryMode: "kv_route",
      isPlaybackRelay: true,
    }),
  );
  assert.equal(relayRewritten.changed, true);
  const keyMatch = /URI="([^"]+)"/.exec(relayRewritten.text);
  assert.ok(keyMatch, relayRewritten.text);
  const keyUrl = new URL(keyMatch[1], "https://worker.test");
  const keyResolved = resolvePlaybackRelayRequest(keyUrl.pathname.replace(/^\/alpha/, ""), keyUrl);
  assert.equal(keyResolved?.targetUrl?.toString(), "https://cdn.example/keys/k.bin?v=1");

  const lines = relayRewritten.text.split("\n");
  const seg0Url = new URL(lines[3], "https://worker.test");
  const seg0Resolved = resolvePlaybackRelayRequest(
    seg0Url.pathname.replace(/^\/alpha/, ""),
    seg0Url,
  );
  assert.equal(seg0Resolved?.targetUrl?.toString(), "https://cdn.example/hls/seg0.ts?sig=a");
  const seg1Url = new URL(lines[5], "https://worker.test");
  const seg1Resolved = resolvePlaybackRelayRequest(
    seg1Url.pathname.replace(/^\/alpha/, ""),
    seg1Url,
  );
  assert.equal(seg1Resolved?.targetUrl?.toString(), "https://cdn2.example/seg1.ts?sig=b");

  // 已带 /~<origin>/ 的 .m3u8 中继清单：普通相对路径保持不变，越界 ../ 改写回 /~<origin>/
  const encodedOrigin = new URL(
    buildPlaybackRelayProxyUrl(
      "https://worker.test/alpha/Videos/1/master.m3u8",
      "alpha",
      "",
      new URL("https://cdn.example/dir/master.m3u8"),
      { entryMode: "kv_route" },
    ),
  );
  const rawRelayM3u8Path = encodedOrigin.pathname.replace(/^\/alpha/, "");
  const relayPathRewritten = rewriteM3u8PlaylistText(
    "#EXTM3U\n#EXTINF:6,\nseg0.ts\n#EXTINF:6,\n../../escape.ts\n",
    buildM3u8RewriteOptions({
      responseBaseUrl: new URL("https://cdn.example/dir/master.m3u8"),
      requestUrl: encodedOrigin,
      rawRequestUrl: encodedOrigin,
      rawProxyPath: rawRelayM3u8Path,
      nodeName: "alpha",
      nodeKey: "",
      entryMode: "kv_route",
      isPlaybackRelay: true,
    }),
  );
  assert.equal(relayPathRewritten.changed, true);
  assert.ok(relayPathRewritten.text.includes("\nseg0.ts\n"));
  const escapeLine = relayPathRewritten.text.trim().split("\n").pop();
  const escapeUrl = new URL(escapeLine, "https://worker.test");
  const escapeResolved = resolvePlaybackRelayRequest(
    escapeUrl.pathname.replace(/^\/alpha/, ""),
    escapeUrl,
  );
  assert.equal(escapeResolved?.targetUrl?.toString(), "https://cdn.example/escape.ts");
});

test("buildSuccessResponse skips caching M3U8 while rewriting per linkVariant and marking MPEGURL no-store", async () => {
  const rawPlaylist = "#EXTM3U\n#EXTINF:6,\n/Videos/1/hls1/main/0.ts\n";
  const cacheStore = new Map();
  const cache = {
    async put(req, res) {
      cacheStore.set(req.url, {
        body: await res.text(),
        headers: [...res.headers.entries()],
        status: res.status,
        statusText: res.statusText,
      });
    },
    async match(req) {
      const entry = cacheStore.get(req.url);
      if (!entry) return null;
      return new Response(entry.body, {
        status: entry.status,
        statusText: entry.statusText,
        headers: entry.headers,
      });
    },
  };
  const waitUntilTasks = [];
  const baseUrl = new URL("https://worker.test/alpha/__proxy-a/Videos/1/master.m3u8");
  const node = { target: "https://origin.test" };
  const makeExecution = (url, linkVariant) => ({
    request: new Request(url),
    requestMethod: "GET",
    rawRequestUrl: url,
    requestUrl: url,
    rawProxyPath: "/Videos/1/master.m3u8",
    proxyPath: "/Videos/1/master.m3u8",
    node,
    nodeName: "alpha",
    nodeKey: "",
    entryMode: "kv_route",
    linkVariant,
    dynamicCors: {},
    finalOrigin: "*",
    enableH3: false,
    forceH1: false,
    imageCacheMaxAge: 86400,
    effectivePlaybackInfoMode: "passthrough",
    forceWorkerProxy: false,
    requestTraits: {
      isManifest: true,
      isMetadataCacheable: true,
      prewarmCacheTtl: 120,
    },
    metadataCacheKey: new Request("https://worker.test/_metadata/alpha/Videos/1/master.m3u8"),
    metadataCache: cache,
    ctx: { waitUntil: (promise) => waitUntilTasks.push(promise) },
  });

  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    const missResp = await proxyService.buildSuccessResponse(
      makeExecution(baseUrl, "proxy_a"),
      null,
      {
        response: new Response(rawPlaylist, {
          status: 200,
          headers: {
            "Content-Type": "application/vnd.apple.mpegurl",
            "Content-Length": String(rawPlaylist.length),
            ETag: '"raw-etag"',
          },
        }),
        activeTargetBase: new URL("https://origin.test"),
        finalUrl: new URL("https://origin.test/Videos/1/master.m3u8"),
        proxiedExternalRedirect: false,
      },
    );
    await Promise.all(waitUntilTasks);
    assert.equal(missResp.headers.get("Cache-Control"), "no-store");
    assert.equal(missResp.headers.get("Content-Length"), null);
    assert.equal(missResp.headers.get("ETag"), null);
    assert.equal(
      await missResp.text(),
      "#EXTM3U\n#EXTINF:6,\n/alpha/__proxy-a/Videos/1/hls1/main/0.ts\n",
    );
    assert.equal(cacheStore.size, 0, ".m3u8 must never be stored in caches.default");

    const mainUrl = new URL("https://worker.test/alpha/Videos/1/master.m3u8");
    const mainResp = await proxyService.buildSuccessResponse(makeExecution(mainUrl, "main"), null, {
      response: new Response(rawPlaylist, {
        status: 200,
        headers: {
          "Content-Type": "application/vnd.apple.mpegurl",
          "Content-Length": String(rawPlaylist.length),
          ETag: '"raw-etag"',
        },
      }),
      activeTargetBase: new URL("https://origin.test"),
      finalUrl: new URL("https://origin.test/Videos/1/master.m3u8"),
      proxiedExternalRedirect: false,
    });
    await Promise.all(waitUntilTasks);
    assert.equal(mainResp.headers.get("Cache-Control"), "no-store");
    assert.equal(mainResp.headers.get("Content-Length"), null);
    assert.equal(mainResp.headers.get("ETag"), null);
    assert.equal(await mainResp.text(), "#EXTM3U\n#EXTINF:6,\n/alpha/Videos/1/hls1/main/0.ts\n");
    assert.equal(cacheStore.size, 0);
  });

  const nonExtHeaders = proxyService.buildProxyResponseHeaders(
    new Response("#EXTM3U\n", {
      status: 200,
      headers: { "Content-Type": "application/x-mpegurl" },
    }),
    new Request("https://worker.test/alpha/playlist?format=hls"),
    {},
    "*",
    { isManifest: false },
  );
  assert.equal(nonExtHeaders.get("Cache-Control"), "no-store");

  const skipRewriteHeaders = new Headers({ "Content-Length": "4" });
  const skipResult = await maybeRewriteM3u8Response(
    {
      requestMethod: "GET",
      requestTraits: { isManifest: true },
      nodeName: "alpha",
      nodeKey: "",
      entryMode: "kv_route",
    },
    new Response("#EXTM3U\n", {
      status: 200,
      headers: { "Content-Encoding": "gzip", "Content-Type": "application/vnd.apple.mpegurl" },
    }),
    skipRewriteHeaders,
    buildM3u8RewriteOptions({ targetBases: [new URL("https://origin.test")] }),
  );
  assert.equal(skipResult.rewritten, false);
  assert.equal(skipRewriteHeaders.get("Content-Length"), "4");
});

test("HLS/DASH segments never enter Worker cache, are excluded from prewarm, and force Cache-Control no-store", async () => {
  const segmentHeaders = proxyService.buildProxyResponseHeaders(
    new Response("ts-bytes", {
      status: 200,
      headers: {
        "Content-Type": "video/mp2t",
        "Cache-Control": "public, max-age=86400",
      },
    }),
    new Request("https://worker.test/alpha/Videos/1/hls1/main/0.ts"),
    {},
    "*",
    { isSegment: true },
  );
  assert.equal(segmentHeaders.get("Cache-Control"), "no-store");

  const { cache, stored } = createTrackedEdgeCache();
  await withWorkerGlobals({ caches: { default: cache } }, async () => {
    const segResp = buildTrackedCacheResponse();
    assert.equal(
      await proxyService.storeMetadataCache(
        new Request("https://worker.test/_metadata/Videos/1/hls1/main/0.ts"),
        segResp.response,
        { isSegment: true },
        { sourceUrl: new URL("https://origin.test/Videos/1/hls1/main/0.ts") },
      ),
      false,
    );
    await metadataCacheTestTick();
    assert.equal(segResp.wasCancelled(), true);
    assert.deepEqual(stored, []);
  });

  for (const heavyPath of [
    "/Videos/1/hls1/main/0.ts",
    "/Videos/1/hls1/main/0.m4s",
    "/Videos/1/hls1/main/0.fmp4",
    "/Videos/1/dash/video_0.cmfv",
    "/Videos/1/dash/audio_0.cmfa",
    "/Videos/1/hls1/main/0.aac",
    "/Videos/1/dash/audio_0.ec3",
  ]) {
    assert.equal(isHeavyVideoBytePath(heavyPath), true, heavyPath);
  }
});

test("playback-relay keeps direct redirect with query auth on passthrough direct nodes while rewrite mode stays proxied", async () => {
  const externalTarget = "https://external-relay.example/video.mp4?time=1798345655&sign=abc";
  const relayUrl = buildPlaybackRelayProxyUrl(
    "https://worker.test/alpha/Videos/1/stream",
    "alpha",
    "",
    new URL(externalTarget),
    { entryMode: "kv_route" },
  );
  const relayPath = relayUrl.pathname.slice("/alpha".length);
  const directResponse = await withWorkerGlobals(
    {
      fetch: async () => {
        throw new Error("should not proxy on passthrough direct node");
      },
    },
    async () => {
      const request = new Request(relayUrl.toString(), {
        headers: {
          Authorization: 'MediaBrowser Token="cli-secret"',
          "X-Emby-Token": "cli-secret",
          Cookie: "emby_session=sess-1",
        },
      });
      return proxyService.handle(
        request,
        {
          target: "https://origin.test",
          playbackInfoMode: "passthrough",
          mainVideoStreamMode: "direct",
          mediaAuthMode: "auto",
        },
        relayPath,
        "alpha",
        "",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
    },
  );
  assert.equal(directResponse.status, 307);
  assert.equal(
    directResponse.headers.get("Location"),
    `${externalTarget}&api_key=cli-secret&ApiKey=cli-secret`,
  );

  // rewrite 模式仍走 Worker 代理，并按新契约透传客户端鉴权头与 Cookie。
  const seen = [];
  const proxiedResponse = await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        const headers = new Headers(init.headers);
        seen.push({
          url: String(url),
          authorization: headers.get("Authorization"),
          embyToken: headers.get("X-Emby-Token"),
          cookie: headers.get("Cookie"),
        });
        return new Response("relay-bytes", { status: 200 });
      },
    },
    async () => {
      const request = new Request(relayUrl.toString(), {
        headers: {
          Authorization: 'MediaBrowser Token="cli-secret"',
          "X-Emby-Token": "cli-secret",
          Cookie: "emby_session=sess-1",
        },
      });
      return proxyService.handle(
        request,
        {
          target: "https://origin.test",
          playbackInfoMode: "rewrite",
          mainVideoStreamMode: "direct",
          mediaAuthMode: "auto",
        },
        relayPath,
        "alpha",
        "",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
    },
  );
  assert.equal(proxiedResponse.status, 200);
  assert.equal(await proxiedResponse.text(), "relay-bytes");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, externalTarget);
  assert.equal(seen[0].authorization, 'MediaBrowser Token="cli-secret"');
  assert.equal(seen[0].embyToken, "cli-secret");
  assert.equal(seen[0].cookie, "emby_session=sess-1");
});

test("media auth preserves non-media Authorization schemes and URI-encodes tokens only for jellyfin", () => {
  for (const mode of ["auto", "emby", "jellyfin"]) {
    const basicHeaders = new Headers({
      Authorization: "Basic dXNlcjpwYXNz",
      "X-Emby-Token": "tok-1",
    });
    proxyService.normalizeMediaAuthHeaders(basicHeaders, mode, "query-tok");
    assert.equal(basicHeaders.get("Authorization"), "Basic dXNlcjpwYXNz", mode);
    assert.equal(basicHeaders.get("X-Emby-Token"), "tok-1", mode);

    const basicWithLegacy = new Headers({
      Authorization: "Basic dXNlcjpwYXNz",
      "X-Emby-Authorization": 'MediaBrowser Client="c"',
      "X-Emby-Token": "tok-1",
    });
    proxyService.normalizeMediaAuthHeaders(basicWithLegacy, mode);
    assert.equal(basicWithLegacy.get("Authorization"), "Basic dXNlcjpwYXNz", mode);
  }

  const basicPolicy = evaluateMediaClientRedirectAuthPolicy(
    new Headers({ Authorization: "Basic dXNlcjpwYXNz" }),
    new URL("https://worker.test/Videos/1/stream?api_key=tok-1"),
  );
  assert.equal(basicPolicy.canDirect, false);

  const deviceOnlyWithTokenPolicy = evaluateMediaClientRedirectAuthPolicy(
    new Headers({
      Authorization: 'MediaBrowser Client="c"',
      "X-Emby-Token": "tok-1",
    }),
  );
  assert.equal(deviceOnlyWithTokenPolicy.canDirect, true);

  const specialToken = "a+b%20c=d,e";
  const jellyfinSynth = new Headers({ "X-Emby-Token": specialToken });
  proxyService.normalizeMediaAuthHeaders(jellyfinSynth, "jellyfin");
  assert.equal(
    jellyfinSynth.get("Authorization"),
    `MediaBrowser Token="${encodeURIComponent(specialToken)}"`,
  );

  const jellyfinMerge = new Headers({
    Authorization: 'MediaBrowser Client="c"',
    "X-Emby-Token": specialToken,
  });
  proxyService.normalizeMediaAuthHeaders(jellyfinMerge, "jellyfin");
  assert.equal(
    jellyfinMerge.get("Authorization"),
    `MediaBrowser Client="c", Token="${encodeURIComponent(specialToken)}"`,
  );

  for (const mode of ["emby", "auto"]) {
    const rawHeaders = new Headers({ "X-Emby-Token": specialToken });
    proxyService.normalizeMediaAuthHeaders(rawHeaders, mode);
    assert.equal(
      rawHeaders.get("Authorization"),
      `${mode === "emby" ? "Emby" : "MediaBrowser"} Token="${specialToken}"`,
      mode,
    );
  }
});

test("unambiguous vendor signatures skip mutation without colliding with generic media params", () => {
  for (const url of [
    "https://bucket.tos-cn-beijing.volces.com/v.mp4?X-Tos-Signature=sig123",
    "https://bucket.tos-cn-beijing.volces.com/v.mp4?X-Tos-Credential=ak%2F2026%2Ftos",
    "https://acct.blob.core.windows.net/c/v.mp4?sv=2022-11-02&si=policy1&sig=abc",
  ]) {
    assert.equal(isPresignedStorageUrl(url), true, url);
    assert.equal(
      proxyService
        .appendMediaRedirectAuthToUrl(new URL(url), { auth: { token: "tok", deviceId: "d1" } })
        .toString(),
      url,
    );
  }

  const upyunUrl = "https://cdn.example/v.mp4?_upt=abcdef1234567890";
  assert.equal(isExpiringSignedUrl(upyunUrl), true);
  assert.equal(
    proxyService
      .appendMediaRedirectAuthToUrl(new URL(upyunUrl), { auth: { token: "tok", deviceId: "d1" } })
      .toString(),
    upyunUrl,
  );

  for (const genericUrl of [
    "https://media.example/Videos/1/stream?e=1&token=cli-tok",
    "https://media.example/Videos/1/stream?t=1798345655&sign=abc",
    "https://media.example/emya/video?time=1798345655&sign=abc",
  ]) {
    assert.equal(isPresignedStorageUrl(genericUrl), false, genericUrl);
    assert.equal(isExpiringSignedUrl(genericUrl), false, genericUrl);
  }
});

test("exact custom auth header names isolate cache, block direct, and avoid substring false positives", async () => {
  for (const name of ["cf-access-jwt-assertion", "x-jwt", "x-hmac", "x-sign", "x-auth-sign"]) {
    assert.equal(matchPrivateMediaAuthHeaderName(name), true, name);
    assert.equal(
      evaluateMediaClientRedirectAuthPolicy(new Headers({ [name]: "val" })).canDirect,
      false,
      name,
    );
    const p1 = buildWorkerMetadataCacheIdentityPartition(
      new Request("https://worker.test/alpha/Items/1/Images/Primary", {
        headers: { [name]: "user-a" },
      }),
      { isImage: true },
    );
    const p2 = buildWorkerMetadataCacheIdentityPartition(
      new Request("https://worker.test/alpha/Items/1/Images/Primary", {
        headers: { [name]: "user-b" },
      }),
      { isImage: true },
    );
    assert.notEqual(p1, p2, name);
  }

  for (const name of ["x-signal", "x-design", "x-assign", "x-nonce", "x-timestamp"]) {
    assert.equal(matchPrivateMediaAuthHeaderName(name), false, name);
    assert.equal(
      evaluateMediaClientRedirectAuthPolicy(new Headers({ [name]: "val" })).canDirect,
      true,
      name,
    );
  }

  const tosTarget =
    "https://bucket.tos-cn-beijing.volces.com/movie.mkv?X-Tos-Signature=sig123&X-Tos-Credential=ak";
  const seen = [];
  await withWorkerGlobals(
    {
      fetch: async (url, init = {}) => {
        const href = String(url);
        const headers = new Headers(init.headers);
        seen.push({
          url: href,
          cfAccessJwt: headers.get("CF-Access-Jwt-Assertion"),
          xSign: headers.get("X-Sign"),
          xSignal: headers.get("X-Signal"),
        });
        if (href.startsWith("https://origin.test/"))
          return new Response(null, { status: 302, headers: { Location: tosTarget } });
        return new Response("ok", { status: 200 });
      },
    },
    async () => {
      const request = new Request("https://worker.test/alpha/Videos/1/stream", {
        headers: {
          "CF-Access-Jwt-Assertion": "cf-jwt",
          "X-Sign": "hmac-sig",
          "X-Signal": "keep-me",
        },
      });
      const response = await proxyService.handle(
        request,
        { target: "https://origin.test", mediaAuthMode: "auto" },
        "/Videos/1/stream",
        "alpha",
        "",
        {},
        { waitUntil() {} },
        { requestUrl: new URL(request.url), runtimeConfig: { pingCacheMinutes: 0 } },
      );
      assert.equal(response.status, 200);
    },
  );
  assert.equal(seen.length, 2);
  assert.equal(seen[1].url, tosTarget);
  assert.equal(seen[1].cfAccessJwt, null);
  assert.equal(seen[1].xSign, null);
  assert.equal(seen[1].xSignal, "keep-me");
});
