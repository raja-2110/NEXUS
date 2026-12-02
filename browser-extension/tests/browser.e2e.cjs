const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

async function main() {
  const liveBackendUrl = process.env.NEXUS_BROWSER_LIVE_BACKEND_URL || "";
  const liveBackendToken = process.env.NEXUS_BROWSER_LIVE_BACKEND_TOKEN || "";
  assert.equal(Boolean(liveBackendUrl), Boolean(liveBackendToken),
    "Set both live backend URL and test token, or neither");
  if (liveBackendUrl) {
    const backend = new URL(liveBackendUrl);
    assert.ok(["127.0.0.1", "localhost", "[::1]"].includes(backend.hostname),
      "Live browser integration is restricted to loopback");
    assert.equal(backend.origin, liveBackendUrl.replace(/\/$/, ""),
      "Live backend URL must be an origin without path or query");
  }
  const configuredToken = liveBackendToken || "browser-test-token";
  const sourceExtensionPath = path.resolve(__dirname, "..");
  const extensionPath = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-extension-fixture-"));
  const profilePath = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-chromium-profile-"));
  const requests = [];
  const server = http.createServer((request, response) => {
    if (request.url.startsWith("/redirect")) {
      response.writeHead(302, { Location: `/page${request.url.includes("?") ? request.url.slice(request.url.indexOf("?")) : ""}` }).end();
      return;
    }
    if (request.url.startsWith("/page")) {
      response.writeHead(200, { "Content-Type": "text/html" });
      response.end("<!doctype html><title>Fixture</title><body>Private fixture text is read only after the explicit summary action.<a id=\"download\" href=\"/download\">Download controlled text fixture</a></body>");
      return;
    }
    if (request.url === "/download") {
      response.writeHead(200, {
        "Content-Type": "text/plain",
        "Content-Disposition": "attachment; filename=\"nexus-controlled-fixture.txt\"",
      });
      response.end("Harmless local download fixture.");
      return;
    }
    if (request.url.startsWith("/api/")) {
      let body = "";
      request.on("data", (chunk) => { body += chunk; });
      request.on("end", () => requests.push({
        path: request.url,
        body,
        authorized: request.headers.authorization === `Bearer ${configuredToken}`,
      }));
      response.writeHead(200, { "Content-Type": "application/json" });
      response.end(JSON.stringify({ status: "ok", risk_score: 0, classification: "low_risk", evidence: [] }));
      return;
    }
    response.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const backendOrigin = liveBackendUrl || origin;
  const getLiveApi = async (path) => {
    const response = await fetch(`${backendOrigin}${path}`, {
      headers: { Authorization: `Bearer ${liveBackendToken}` },
    });
    assert.equal(response.status, 200, `Live backend returned ${response.status} for ${path}`);
    return response.json();
  };
  const waitForLiveState = async (read, predicate, description) => {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      const state = await read();
      if (predicate(state)) return state;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert.fail(`Timed out waiting for live backend ${description}`);
  };
  const waitForExtensionAnalysis = async (worker) => {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      const analysis = await worker.evaluate(async () => {
        const saved = await chrome.storage.local.get("nexusLatestAnalysis");
        return saved.nexusLatestAnalysis;
      });
      if (analysis?.domain === "127.0.0.1") return analysis;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert.fail("Timed out waiting for the extension to publish the live analysis");
  };
  const waitForMockApiRequest = async (predicate, description) => {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      const request = requests.find(predicate);
      if (request) return request;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert.fail(`Timed out waiting for mock API ${description}`);
  };
  const manifest = JSON.parse(fs.readFileSync(path.join(sourceExtensionPath, "manifest.json"), "utf8"));
  manifest.host_permissions = [...new Set([...manifest.host_permissions, "http://127.0.0.1/*"])];
  fs.writeFileSync(path.join(extensionPath, "manifest.json"), JSON.stringify(manifest));
  for (const file of ["popup.html", "popup.css", "options.html"]) {
    fs.copyFileSync(path.join(sourceExtensionPath, file), path.join(extensionPath, file));
  }
  fs.cpSync(path.join(sourceExtensionPath, "dist"), path.join(extensionPath, "dist"), { recursive: true });
  fs.cpSync(path.join(sourceExtensionPath, "icons"), path.join(extensionPath, "icons"), { recursive: true });
  let context;
  const launchOptions = {
    channel: "chromium",
    headless: !process.env.DISPLAY,
    ignoreDefaultArgs: ["--disable-extensions"],
    args: [
      `--disable-extensions-except=${extensionPath}`,
      `--load-extension=${extensionPath}`,
      "--no-sandbox",
      "--disable-dev-shm-usage",
    ],
  };
  try {
    context = await chromium.launchPersistentContext(profilePath, launchOptions);
    const worker = context.serviceWorkers()[0]
      || await context.waitForEvent("serviceworker", { timeout: 30000 });
    const extensionId = new URL(worker.url()).host;
    const settings = await worker.evaluate(async () => {
      const saved = await chrome.storage.local.get("nexusSettings");
      return saved.nexusSettings;
    });
    assert.equal(settings?.monitoring ?? false, false, "Monitoring must default off");

    await worker.evaluate(async ({ backendOrigin, configuredToken }) => {
      await chrome.storage.local.set({
        nexusSettings: {
          monitoring: false,
          notifications: true,
          autonomous: false,
          backendUrl: backendOrigin,
          token: configuredToken,
        },
      });
    }, { backendOrigin, configuredToken });

    await worker.evaluate(() => {
      chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
        if (changeInfo.url) {
          void chrome.storage.local.set({ nexusDiagnosticTabUpdate: { tabId, url: changeInfo.url } });
        }
      });
    });
    const page = await context.newPage();
    await page.goto(`${origin}/redirect?monitoring=disabled`);
    await page.waitForURL(`${origin}/page?monitoring=disabled`);
    await page.waitForTimeout(500);
    const navigationRequests = requests.filter((item) =>
      item.path.includes("/browser/events") || item.path.includes("/analyze/url"));
    assert.equal(navigationRequests.length, 0,
      `Navigation must not be sent while monitoring is disabled: ${JSON.stringify(navigationRequests)}`);
    if (liveBackendUrl) {
      const initialHistory = await getLiveApi("/api/v1/history?limit=100");
      assert.equal(initialHistory.total, 0, "Monitoring-off navigation must not persist a browser event");
    }

    await worker.evaluate(async ({ origin }) => {
      const current = (await chrome.storage.local.get("nexusSettings")).nexusSettings;
      await chrome.storage.local.set({ nexusSettings: { ...current, monitoring: true } });
    }, { origin });
    await page.goto(`${origin}/redirect?monitoring=enabled`);
    await page.waitForURL(`${origin}/page?monitoring=enabled`);
    if (!liveBackendUrl) await page.waitForTimeout(1000);
    const diagnostics = await worker.evaluate(async () => {
      const saved = await chrome.storage.local.get([
        "nexusSettings",
        "nexusDiagnosticTabUpdate",
        "nexusLatestAnalysis",
        "nexusPendingRequests",
      ]);
      return {
        monitoring: saved.nexusSettings?.monitoring,
        listenerRegistered: chrome.tabs.onUpdated.hasListeners(),
        lastTabUpdate: saved.nexusDiagnosticTabUpdate || null,
        latestDomain: saved.nexusLatestAnalysis?.domain || null,
        pendingCount: Array.isArray(saved.nexusPendingRequests) ? saved.nexusPendingRequests.length : 0,
      };
    });
    assert.equal(diagnostics.monitoring, true);
    assert.match(diagnostics.lastTabUpdate?.url || "", /monitoring=enabled$/);
    if (liveBackendUrl) {
      const savedAnalysis = await waitForExtensionAnalysis(worker);
      assert.equal(savedAnalysis?.source, "backend",
        "The live FastAPI analysis response should be published by the extension");
      assert.equal(savedAnalysis?.redirect_analysis?.observed_hops, 1,
        "FastAPI should report the browser-observed redirect hop");
      const history = await waitForLiveState(
        () => getLiveApi("/api/v1/history?limit=100"),
        (state) => state.items.some((item) =>
          item.event_type === "navigation" && item.url?.endsWith("/page?monitoring=enabled")),
        "navigation event persistence",
      );
      assert.equal(history.items.filter((item) =>
        item.event_type === "navigation" && item.url?.endsWith("/page?monitoring=enabled")).length, 1,
      "The live backend should persist exactly one enabled navigation event");
      const assessments = await waitForLiveState(
        () => getLiveApi("/api/v1/intelligence/history?domain=127.0.0.1"),
        (state) => state.total === 1,
        "analysis persistence",
      );
      assert.equal(assessments.total, 1, "The live backend should persist exactly one assessment");
    } else {
      assert.equal(diagnostics.latestDomain, "127.0.0.1",
        "The analysis response should be published by the extension");
      assert.equal(diagnostics.pendingCount, 0,
        "Successful requests should not remain in the offline queue");
      const browserEvents = requests.filter((item) => item.path.startsWith("/api/v1/browser/events"));
      const urlAnalyses = requests.filter((item) => item.path.startsWith("/api/v1/analyze/url"));
      assert.equal(browserEvents.length, 1, "Enabled navigation should produce exactly one browser event");
      assert.equal(urlAnalyses.length, 1, "Enabled navigation should produce exactly one URL analysis");
      assert.ok(browserEvents[0].authorized && urlAnalyses[0].authorized,
        "Navigation requests should use the configured authenticated session");
      assert.equal(JSON.parse(browserEvents[0].body).event_type, "navigation");
      assert.match(JSON.parse(urlAnalyses[0].body).url, /monitoring=enabled$/);
      assert.ok(
        JSON.parse(urlAnalyses[0].body).redirect_chain.includes(`${origin}/page?monitoring=enabled`),
        "The real controlled redirect should be included in the analysis request",
      );
    }

    const downloadPromise = page.waitForEvent("download");
    await page.locator("#download").click();
    const download = await downloadPromise;
    assert.equal(download.suggestedFilename(), "nexus-controlled-fixture.txt");
    if (liveBackendUrl) {
      const historyWithDownload = await waitForLiveState(
        () => getLiveApi("/api/v1/history?limit=100"),
        (state) => state.items.some((item) => item.event_type === "download"),
        "controlled download event persistence",
      );
      assert.equal(historyWithDownload.items.filter((item) => item.event_type === "download").length, 1,
        "The live backend should persist exactly one controlled download event");
      assert.equal(historyWithDownload.items.find((item) => item.event_type === "download").url, origin,
        "The download event should contain only the controlled origin, not a local filename or file content");
    } else {
      const downloadEvent = await waitForMockApiRequest((item) =>
        item.path.startsWith("/api/v1/browser/events")
        && JSON.parse(item.body).event_type === "download", "controlled download event");
      const downloadEvents = requests.filter((item) =>
        item.path.startsWith("/api/v1/browser/events")
        && JSON.parse(item.body).event_type === "download");
      assert.equal(downloadEvents.length, 1, "A real controlled download should produce one metadata event");
      const downloadPayload = JSON.parse(downloadEvent.body);
      assert.equal(downloadPayload.url, origin);
      assert.equal(typeof downloadPayload.payload.extension, "string");
      assert.match(downloadPayload.payload.extension, /^[a-z0-9]{0,20}$/,
        "Only a bounded extension token, never the local path or filename, may be sent");
      assert.equal(downloadPayload.payload.mime_type, "text/plain");
      assert.ok(downloadPayload.payload.file_size === null
        || (Number.isFinite(downloadPayload.payload.file_size) && downloadPayload.payload.file_size >= 0));
      assert.equal(JSON.stringify(downloadPayload).includes("Harmless local download fixture."), false);
      assert.equal(JSON.stringify(downloadPayload).includes("nexus-controlled-fixture.txt"), false);
    }
    await worker.evaluate(async () => {
      const current = (await chrome.storage.local.get("nexusSettings")).nexusSettings;
      await chrome.storage.local.set({ nexusSettings: { ...current, monitoring: false } });
    });
    const navigationRequestCount = requests.filter((item) =>
      item.path.startsWith("/api/v1/browser/events") || item.path.startsWith("/api/v1/analyze/url")).length;
    await page.goto(`${origin}/page?monitoring=disabled-again`);
    await page.waitForTimeout(500);
    assert.equal(requests.filter((item) =>
      item.path.startsWith("/api/v1/browser/events") || item.path.startsWith("/api/v1/analyze/url")).length,
    navigationRequestCount,
      "Navigation must stop generating analysis requests after monitoring is disabled");
    if (liveBackendUrl) {
    const historyAfterOptOut = await getLiveApi("/api/v1/history?limit=100");
    assert.equal(historyAfterOptOut.items.filter((item) =>
      item.event_type === "navigation" && item.url?.endsWith("/page?monitoring=enabled")).length, 1,
    "Opt-out navigation must not create another browser event");
    assert.equal(historyAfterOptOut.items.filter((item) => item.event_type === "download").length, 1,
      "Opt-out navigation must not create a download event");
    const assessmentsAfterOptOut = await getLiveApi("/api/v1/intelligence/history?domain=127.0.0.1");
    assert.equal(assessmentsAfterOptOut.total, 1,
      "Opt-out navigation must not create another assessment");
    }

    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);
    await popup.getByRole("button", { name: "Summarize page" }).waitFor();
    await popup.waitForTimeout(200);
    assert.equal(
      requests.some((item) => item.path.includes("/analyze/content")),
      false,
      "Opening the popup must not access or submit page content",
    );

    await worker.evaluate(async () => {
      await chrome.notifications.create("nexus-browser-test", {
        type: "basic",
        iconUrl: chrome.runtime.getURL("icons/nexus.png"),
        title: "NEXUS browser test",
        message: "Controlled test notification",
      });
    });
    const notifications = await worker.evaluate(async () => chrome.notifications.getAll());
    assert.ok(notifications["nexus-browser-test"], "Chrome notifications API should create the test notification");

    await context.close();
    context = await chromium.launchPersistentContext(profilePath, launchOptions);
    const restartedWorker = context.serviceWorkers()[0]
      || await context.waitForEvent("serviceworker", { timeout: 30000 });
    assert.ok(restartedWorker.url().includes(extensionId), "Extension service worker should restart");
    const restored = await restartedWorker.evaluate(async () => {
      const saved = await chrome.storage.local.get("nexusSettings");
      return saved.nexusSettings;
    });
    assert.equal(restored.monitoring, false);
    console.log(`Playwright Chromium checks passed (${liveBackendUrl ? "live FastAPI" : "mock API"}): monitoring default-off/on/off, navigation, redirect, download metadata, popup privacy, notifications API, worker/profile recovery.`);
  } finally {
    if (context) await context.close();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(profilePath, { recursive: true, force: true });
    fs.rmSync(extensionPath, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
