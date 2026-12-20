// Run after both builds. Never use an existing database or browser profile.
const { chromium } = require("playwright"),
  fs = require("node:fs"),
  http = require("node:http"),
  path = require("node:path"),
  os = require("node:os"),
  assert = require("node:assert/strict"),
  { spawn, execFileSync } = require("node:child_process");
const root = path.resolve(__dirname, "../.."),
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-")),
  home = "http://127.0.0.1:8765";
let dist = path.join(__dirname, "dist");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn) {
  for (let i = 0; i < 60; i++) {
    if (await fn()) return;
    await wait(200);
  }
  throw Error("Timed out: " + fn);
}
const ui = process.argv.includes("--dashboard");
const native = process.argv.includes("--native-permissions");
if (native) {
  assert(!ui && !process.argv.includes("--fixture-permissions"));
  require("./native-prompt.cjs").isolatedDisplay();
}
let context, server, child;
const button = (page, name) =>
  page.getByRole("button", { name, exact: true }).click();
function stopApi() {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null)
    return;
  // Windows virtual environments use a launcher with a child Python process.
  if (process.platform === "win32")
    execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"]);
  else child.kill();
}
async function startApi() {
  child = spawn(
    process.env.PYTHON ||
      path.join(
        root,
        ".venv",
        process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
      ),
    ["-m", "uvicorn", "apps.api.main:app", "--port", "8765", "--no-access-log"],
    {
      cwd: root,
      stdio: "inherit",
      env: {
        ...process.env,
        NEXUS_REGISTRATION: ui ? "invite" : "open",
        NEXUS_STORAGE: "sqlite",
        NEXUS_REDIS_URL: "",
        NEXUS_DB: path.join(tmp, "test.db"),
      },
    },
  );
  await until(() =>
    fetch(home + "/api/v1/health").then(
      (r) => r.ok,
      () => false,
    ),
  );
}
async function main() {
  if (
    await fetch(home).then(
      () => true,
      () => false,
    )
  )
    throw Error("Stop NEXUS on 8765 before running isolated tests");
  await startApi();
  server = http.createServer((req, res) => {
    if (req.url.startsWith("/jump"))
      res.writeHead(302, { Location: "/destination?private=123" });
    res.end(
      "A controlled page for testing the browser integration in a temporary workspace.",
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  // The native test must navigate outside the required 127.0.0.1 host grant.
  const site =
    (native ? "http://localhost:" : "http://127.0.0.1:") +
    server.address().port;
  // Headless runners cannot handle the native permission prompt.
  if (process.argv.includes("--fixture-permissions")) {
    const fixture = path.join(tmp, "extension");
    fs.cpSync(dist, fixture, { recursive: true });
    const file = path.join(fixture, "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(file, "utf8"));
    manifest.host_permissions.push(...manifest.optional_host_permissions);
    delete manifest.optional_host_permissions;
    fs.writeFileSync(file, JSON.stringify(manifest));
    dist = fixture;
  }
  const launch = (profile) =>
    chromium.launchPersistentContext(path.join(tmp, profile), {
      headless: !native,
      ignoreDefaultArgs: ["--disable-extensions"],
      channel: "chromium",
      executablePath: process.env.CHROMIUM,
      viewport: native ? null : { width: 1330, height: 840 },
      args: ui
        ? []
        : [
            ...(native ? [] : ["--disable-extensions-except=" + dist]),
            "--load-extension=" + dist,
            ...(native ? ["--window-size=1330,840", "--disable-gpu"] : []),
          ],
    });
  context = await launch("profile");
  const worker = () =>
    context
      .serviceWorkers()
      .find((w) => w.url().startsWith("chrome-extension://")) ||
    context.waitForEvent("serviceworker", {
      predicate: (w) => w.url().startsWith("chrome-extension://"),
      timeout: 20000,
    });
  let sw;
  if (!ui) {
    try {
      sw = await worker();
    } catch (error) {
      if (error.name !== "TimeoutError") throw error;
      console.warn(
        "No extension worker on initial Chromium startup. Retrying with a clean profile.",
      );
      await context.close();
      context = await launch("retry-profile");
      sw = await worker();
    }
  }
  if (process.argv.includes("--check-defaults")) {
    const defaults = await sw.evaluate(async () => {
      const { permissions, origins } = await chrome.permissions.getAll();
      const { enabled, token, queue } = await chrome.storage.local.get(null);
      return {
        permissions,
        origins,
        active: Boolean(enabled || token || queue?.length),
      };
    });
    assert(defaults.permissions.includes("webRequest"));
    assert(
      !defaults.origins.some(
        (origin) => origin.includes("://*/") || origin === "<all_urls>",
      ),
    );
    assert.equal(defaults.active, false);
    console.log(
      "Unmodified extension starts unpaired without broad permissions",
    );
    return;
  }
  const invoke = async (path, token, body, method = "POST") => {
    const response = await fetch(home + "/api/v1/" + path, {
      method,
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
    assert(response.ok, path + " " + response.status);
    return response.json();
  };
  if (native) {
    const user = await invoke("auth/register", "", {
      email: "native@example.org",
      password: require("node:crypto").randomUUID(),
    });
    const { code } = await invoke("devices/code", user.token);
    const target = await context.newPage();
    const popup = await context.newPage();
    await popup.goto(
      "chrome-extension://" + new URL(sw.url()).host + "/popup.html",
    );
    await popup.bringToFront();
    await popup.fill("#code", code);
    await button(popup, "Pair browser");
    await popup.getByText(/Optional monitoring/).waitFor();
    console.log("Native permission test paired");
    const count = async () =>
      (await invoke("events", user.token, undefined, "GET")).length;
    await require("./native-prompt.cjs").check(popup, target, site, count);
    const received = await invoke("events", user.token, undefined, "GET");
    assert.deepEqual(received.map((row) => row.kind).sort(), [
      "navigation",
      "redirect",
    ]);
    assert(
      received.every(
        (row) => row.target === site && (!row.origin || row.origin === site),
      ),
    );
    return;
  }
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", (e) => console.log("page error", e));
  page.on("response", (r) => {
    if (r.status() >= 400) console.log(r.status(), r.url());
  });
  await page.goto(home);
  await page.getByRole("button", { name: "Create local account" }).waitFor();
  await button(page, "Check a URL without signing in");
  const outgoing = [];
  const recordRequest = (request) => outgoing.push(request.resourceType());
  page.on("request", recordRequest);
  await context.setOffline(true);
  await page
    .getByLabel("Website address")
    .fill("http://127.0.0.1:8765/example?hidden=true");
  await button(page, "Check URL");
  await page.getByText("Literal IP address").waitFor();
  assert.equal(await page.getByLabel("Website address").inputValue(), "");
  assert(!(await page.locator("body").innerText()).includes("hidden=true"));
  await page
    .getByLabel("Website address")
    .fill("https://example.org/paypal%2Ecom/private-path?hidden=true");
  await button(page, "Check URL");
  await page.getByText(/A familiar domain appears in the path/).waitFor();
  assert.equal(await page.getByLabel("Website address").inputValue(), "");
  assert(
    !/private-path|hidden=true/.test(await page.locator("body").innerText()),
  );
  assert.deepEqual(outgoing, []);
  await context.setOffline(false);
  page.off("request", recordRequest);
  await button(page, "Back to sign in");
  await button(page, "Create local account");
  await page.getByLabel("Email").fill("demo@example.org");
  await page.getByLabel("Password").fill(require("node:crypto").randomUUID());
  if (ui) {
    const invitation = execFileSync(
      child.spawnfile,
      ["-m", "apps.api.admin", "invite"],
      {
        cwd: root,
        env: {
          ...process.env,
          NEXUS_STORAGE: "sqlite",
          NEXUS_DB: path.join(tmp, "test.db"),
        },
        encoding: "utf8",
      },
    ).trim();
    await page.getByLabel("Invitation code").fill(invitation);
  }
  await button(page, "Create account");
  await page.getByText("No assessments yet").waitFor();
  console.log("Registration and empty state passed");
  await page
    .getByLabel("URL", { exact: true })
    .fill("http://name@secure.login.a.b.paypa1.com/path?hidden=true");
  await button(page, "Scan URL");
  await page.getByText("Embedded user information").waitFor();
  await button(page, "Explain with Copilot");
  await button(page, "Ask Copilot");
  await page.locator(".answer").waitFor();
  const citation = page.getByRole("button", { name: /View evidence/ });
  await citation.waitFor();
  await page.getByLabel("Question").fill("Tell me the weather tomorrow");
  await button(page, "Ask Copilot");
  await page.getByText(/I can only explain risk/).waitFor();
  assert.equal(await citation.count(), 0);
  await button(page, "Clear selection (1)");
  await button(page, "Show alerts today");
  await button(page, "Ask Copilot");
  await page.getByText(/1 matching record/).waitFor();
  if (process.env.SHOTS)
    await page.screenshot({
      path: path.join(process.env.SHOTS, "copilot.png"),
      fullPage: true,
    });
  await citation.click();
  await page
    .getByRole("dialog")
    .getByRole("heading", { name: /paypa1\.com/ })
    .waitFor();
  await button(page, "Close");
  await button(page, "Settings");
  await button(page, "Generate pairing code");
  const code = await page.locator("code").textContent();
  const popup = await context.newPage();
  popup.on("pageerror", console.log);
  popup.setDefaultTimeout(6000);
  let token;
  if (ui) {
    token = (await invoke("devices/pair", "", { code })).token;
    await invoke("devices/self?enabled=true", token, undefined, "PATCH");
  } else {
    await popup.goto(
      "chrome-extension://" + new URL(sw.url()).host + "/popup.html",
    );
    await popup.fill("#code", code);
    await button(popup, "Pair browser");
    await popup.getByText(/Optional monitoring/).waitFor();
  }
  const target = await context.newPage();
  await target.goto(site + "/off");
  const count = () =>
    page.evaluate(
      async () =>
        (
          await (
            await fetch("/api/v1/events", {
              headers: { Authorization: "Bearer " + sessionStorage.token },
            })
          ).json()
        ).length,
    );
  assert.equal(await count(), 0);

  await button(page, "Live monitor");
  if (!ui) {
    await button(popup, "Enable monitoring");
    await wait(1200);
    console.log("Popup", await popup.locator("body").innerText());
    await popup.getByText("Monitoring on", { exact: true }).waitFor();
  }
  const start = Date.now();
  if (ui)
    await invoke("events/batch", token, {
      events: ["redirect", "navigation"].map((kind) => ({
        kind,
        id: require("node:crypto").randomUUID(),
        observed: new Date().toISOString(),
        url: site + "/test?private=true",
        origin: kind === "redirect" ? site : undefined,
      })),
    });
  await target.goto(site + "/jump?secret=true");
  await page.locator(".entry").first().waitFor();
  console.log("Live UI latency ms", Date.now() - start);
  await until(async () => (await count()) === 2);
  const events = await page.evaluate(
    async () =>
      await (
        await fetch("/api/v1/events", {
          headers: { Authorization: "Bearer " + sessionStorage.token },
        })
      ).json(),
  );
  assert(events.every((e) => e.target === site));
  assert(events.some((e) => e.kind === "redirect"));
  await button(page, "Overview");
  await page.locator(".entry").nth(2).waitFor();
  const shot = async (name) => {
    if (process.env.SHOTS)
      await page.screenshot({
        path: path.join(process.env.SHOTS, name + ".png"),
        fullPage: true,
      });
  };
  await shot("overview");
  if (process.env.SHOTS) {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.screenshot({
      path: path.join(process.env.SHOTS, "store-overview.png"),
    });
    await page.setViewportSize({ width: 1330, height: 840 });
  }
  for (const name of [
    "Live monitor",
    "URL scanner",
    "Alerts",
    "History",
    "Copilot",
    "Intelligence",
    "Settings",
    "Overview",
  ]) {
    await button(page, name);
    await page.setViewportSize({ width: 360, height: 760 });
    await wait(300);
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= 360),
      name,
    );
    if (name === "Overview") await shot("mobile");
    await page.setViewportSize({ width: 1330, height: 840 });
  }
  await button(page, "Alerts");
  await page.locator(".entry").first().click();
  await button(page, "Too high");
  await page.getByText(/Rating saved/).waitFor();
  await button(page, "Mark read");
  await page.locator(".entry").getByText("read", { exact: true }).waitFor();
  await button(page, "History");
  const download = page.waitForEvent("download");
  await button(page, "Export");
  const file = await download;
  const data = fs.readFileSync(await file.path(), "utf8");
  assert.equal(JSON.parse(data).length, 3);
  assert.equal(
    JSON.parse(data).filter((r) => r.feedback === "too_high").length,
    1,
  );
  for (const privateField of [
    "hidden=true",
    "secret=true",
    "private=123",
    "name@",
  ])
    assert(!data.includes(privateField));
  await button(page, "Live monitor");
  await button(page, "Pause");
  await button(page, "Resume");
  if (ui) await invoke("devices/self?enabled=false", token, undefined, "PATCH");
  else {
    // Take only the temporary API offline. The controlled site remains reachable.
    const exited = new Promise((resolve) => child.once("exit", resolve));
    stopApi();
    await exited;
    await target.goto(site + "/offline?private=123");
    const state = () =>
      popup.evaluate(() =>
        chrome.storage.local.get(["queue", "offline", "retry"]),
      );
    await until(async () => {
      const current = await state();
      return current.offline && current.queue.length === 1;
    });
    const queued = (await state()).queue;
    assert.equal(queued[0].url, site);
    assert(!JSON.stringify(queued).includes("private"));
    const cdp = await context.newCDPSession(popup);
    let stopped = false;
    cdp.on("ServiceWorker.workerVersionUpdated", ({ versions }) => {
      if (
        versions.some(
          (v) => v.scriptURL === sw.url() && v.runningStatus === "stopped",
        )
      )
        stopped = true;
    });
    await cdp.send("ServiceWorker.enable");
    await cdp.send("ServiceWorker.stopAllWorkers");
    await until(() => stopped);
    await cdp.detach();
    assert.deepEqual((await state()).queue, queued);
    await startApi();
    // Wake the worker through the popup after retry backoff, as an alarm would.
    await until(async () => {
      await popup.evaluate(() => chrome.runtime.sendMessage("sync"));
      const current = await state();
      return !current.offline && current.queue.length === 0;
    });
    await until(async () => (await count()) === 3);
    console.log("Offline recovery and persisted queue passed");
    await button(popup, "Disable monitoring");
    await popup.getByText("Monitoring off", { exact: true }).waitFor();
  }
  await target.goto(site + "/stopped");
  await wait(800);
  assert.equal(await count(), ui ? 2 : 3);
  await button(page, "Settings");
  await button(page, "Sign out other sessions");
  await page.getByText("Other sessions signed out · 0").waitFor();
  page.once("dialog", (d) => d.accept());
  await button(page, "Clear history and unlink browsers");
  await page
    .getByText("History cleared · Records removed: " + (ui ? 3 : 4))
    .waitFor();
  assert.equal(await count(), 0);
  await button(page, "Overview");
  await page.getByText("No assessments yet").waitFor();
  await button(page, "Settings");
  page.once("dialog", (d) => d.accept());
  await button(page, "Delete account and data");
  await page.getByText("Welcome back").waitFor();
  console.log(
    ui ? "Dashboard with API fixtures passed" : "Extension integration passed",
  );
}
main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(async () => {
    await context?.close();
    server?.close();
    stopApi();
    if (child && child.exitCode === null)
      await Promise.race([
        new Promise((r) => child.once("exit", r)),
        wait(3000),
      ]);
    fs.rmSync(tmp, { force: true, recursive: true, maxRetries: 3 });
  });
