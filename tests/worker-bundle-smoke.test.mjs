import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { CorePaths, Miniflare } from "miniflare";

import worker from "../worker.js";

const BUNDLED_WORKER_PATH = fileURLToPath(new URL("../worker.js", import.meta.url));
const FRONTEND_DIST_DIR = fileURLToPath(new URL("../frontend/dist", import.meta.url));

test("generated Worker bundle exposes the Cloudflare module handlers", () => {
  assert.deepEqual(Object.keys(worker).sort(), ["fetch", "scheduled"]);
  assert.equal(typeof worker.fetch, "function");
  assert.equal(typeof worker.scheduled, "function");
});

test("bundled worker.js serves ASSETS, rewrites vendor URLs, and handles scheduled() inside miniflare", async () => {
  const workerBundleCode = await readFile(BUNDLED_WORKER_PATH, "utf8");
  const mf = new Miniflare({
    unsafeTriggerHandlers: true,
    workers: [
      {
        config: {
          name: "cf-emby-proxy-ui-smoke",
          compatibilityDate: "2026-03-13",
          compatibilityFlags: ["enable_request_signal"],
          manifest: {
            mainModule: "worker.js",
            modules: {
              "worker.js": { type: "esm", contents: workerBundleCode },
            },
          },
          env: {
            ADMIN_PATH: { type: "text", value: "/admin" },
            ADMIN_PASS: { type: "text", value: "miniflare-smoke-pass" },
            JWT_SECRET: { type: "text", value: "miniflare-smoke-secret" },
            ENI_KV: { type: "kv", id: "ENI_KV" },
            DB: { type: "d1", id: "DB" },
            ASSETS: { type: "assets" },
          },
          assets: {
            directory: FRONTEND_DIST_DIR,
            hasUserWorker: true,
            htmlHandling: "none",
            runWorkerFirst: true,
          },
        },
      },
    ],
  });

  try {
    const rootResponse = await mf.dispatchFetch("https://worker.test/", { redirect: "manual" });
    assert.ok(rootResponse.status < 500, `Expected non-5xx on /, got ${rootResponse.status}`);
    await rootResponse.arrayBuffer();

    const unauthAdmin = await mf.dispatchFetch("https://worker.test/admin", {
      redirect: "manual",
    });
    assert.equal(unauthAdmin.status, 302);
    assert.equal(
      new URL(unauthAdmin.headers.get("Location") || "", "https://worker.test").pathname,
      "/admin/login",
    );
    await unauthAdmin.arrayBuffer();

    const loginResponse = await mf.dispatchFetch("https://worker.test/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "miniflare-smoke-pass" }),
    });
    assert.equal(loginResponse.status, 200);
    await loginResponse.arrayBuffer();
    const cookie = String(loginResponse.headers.get("Set-Cookie") || "").split(";", 1)[0];
    assert.match(cookie, /^auth_token=/);

    const adminHtmlResponse = await mf.dispatchFetch("https://worker.test/admin", {
      headers: { Cookie: cookie },
    });
    assert.equal(adminHtmlResponse.status, 200);
    const adminHtml = await adminHtmlResponse.text();
    assert.match(adminHtml, /data-admin-runtime-enhancements="1"/);

    const vendorMatch = adminHtml.match(/\/admin\/__release\/bundled\/vendor\/([a-z0-9]+\.js)/i);
    assert.ok(
      vendorMatch,
      "Admin HTML must rewrite bundled vendor scripts to /admin/__release/bundled/vendor/",
    );

    const unauthVendor = await mf.dispatchFetch(`https://worker.test${vendorMatch[0]}`);
    assert.equal(unauthVendor.status, 401);
    await unauthVendor.arrayBuffer();

    const vendorResponse = await mf.dispatchFetch(`https://worker.test${vendorMatch[0]}`, {
      headers: { Cookie: cookie },
    });
    const vendorBody = await vendorResponse.text();
    assert.equal(vendorResponse.status, 200);
    assert.match(vendorResponse.headers.get("Content-Type") || "", /javascript/i);
    assert.ok(vendorBody.length > 0, "Bundled vendor asset must be non-empty");

    const scheduledResponse = await mf.dispatchFetch(
      `https://worker.test${CorePaths.SCHEDULED}?cron=0%20*%20*%20*%20*&format=json`,
    );
    assert.equal(scheduledResponse.status, 200);
    const scheduledPayload = await scheduledResponse.json();
    assert.equal(scheduledPayload.outcome, "ok");
  } finally {
    await mf.dispose();
  }
});
