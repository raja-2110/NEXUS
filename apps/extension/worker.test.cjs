const test = require("node:test"),
  assert = require("node:assert/strict"),
  vm = require("node:vm"),
  fs = require("node:fs");
const bundle = fs.readFileSync("dist/worker.js", "utf8");
const manifest = require("./dist/manifest.json");
function boot(state, code = bundle) {
  const event = () => ({
    addListener(fn) {
      this.fire = fn;
    },
    removeListener() {
      this.fire = undefined;
    },
    hasListener() {
      return false;
    },
  });
  const local = {
    async get() {
      return structuredClone(state);
    },
    async set(patch) {
      Object.assign(state, structuredClone(patch));
    },
    async clear() {
      for (const k in state) delete state[k];
    },
  };
  const chrome = {
    storage: { local },
    action: { setBadgeText() {} },
    permissions: {
      contains: async () => true,
      getAll: async () => ({
        permissions: ["webRequest", "alarms"],
        origins: ["http://*/*", "https://*/*", "http://127.0.0.1/*"],
      }),
      remove: async () => true,
      onAdded: event(),
      onRemoved: event(),
    },
    webRequest: { onCompleted: event(), onBeforeRedirect: event() },
    alarms: { create() {}, onAlarm: event() },
    runtime: { getManifest: () => manifest, onMessage: event() },
  };
  const env = {
    chrome,
    URL,
    crypto,
    AbortSignal,
    fetch: async () => {
      throw Error("offline");
    },
  };
  vm.runInNewContext(code, env);
  const send = (msg) =>
    new Promise((resolve) => chrome.runtime.onMessage.fire(msg, null, resolve));
  return { env, chrome, send };
}
test("manifest leaves broad access optional and excludes incognito", () => {
  assert.equal(manifest.incognito, "not_allowed");
  assert.deepEqual(manifest.host_permissions, ["http://127.0.0.1/*"]);
  assert(manifest.permissions.includes("webRequest"));
  assert.deepEqual(manifest.optional_host_permissions, [
    "https://*/*",
    "http://*/*",
  ]);
});
test("monitoring off, origin-only queue, retry after restart, permission loss", async () => {
  const state = { token: "device" };
  let { env, chrome, send } = boot(state);
  const tab = {
    tabId: 1,
    url: "https://secret@example.org/path?value=private#anchor",
  };
  chrome.webRequest.onCompleted.fire(tab);
  await send("sync");
  assert.equal(state.queue, undefined);
  state.enabled = true;
  chrome.webRequest.onCompleted.fire(tab);
  chrome.webRequest.onBeforeRedirect.fire({
    ...tab,
    redirectUrl: "http://other.test/hidden",
  });
  await send("sync");
  assert.equal(state.queue.length, 2);
  assert.equal(state.queue[0].url, "https://example.org");
  assert.equal(state.queue[1].origin, "https://example.org");
  assert(!JSON.stringify(state).includes("secret"));
  const ids = state.queue.map((e) => e.id);
  const restarted = boot(state);
  state.next = 0;
  restarted.env.fetch = async (url, opts) => {
    assert.deepEqual(
      JSON.parse(opts.body).events.map((e) => e.id),
      ids,
    );
    return Response.json({ accepted: ids, errors: [] });
  };
  await restarted.send("sync");
  assert.equal(state.queue.length, 0);
  state.queue.push({ id: "queued" });
  restarted.chrome.permissions.contains = async () => false;
  await restarted.send("sync");
  assert.equal(state.enabled, false);
  assert.equal(state.queue.length, 0);
});
test("queue bounded by age and count; revocation clears token", async () => {
  const state = {
    token: "device",
    enabled: true,
    queue: [
      { observed: "2020-01-01T00:00:00Z" },
      ...Array.from({ length: 502 }, (_, id) => ({
        id,
        observed: new Date().toISOString(),
      })),
    ],
  };
  const { send, env } = boot(state);
  await send("sync");
  assert.equal(state.dropped, 3);
  assert.equal(state.queue.length, 500);
  state.next = 0;
  env.fetch = async () => new Response("", { status: 401 });
  await send("sync");
  assert(!state.token && !state.queue);
});
for (const action of ["disable", "unlink"])
  test(
    "offline " + action + " survives restart without uploading events",
    async () => {
      const state = {
        token: "test",
        enabled: true,
        queue: [{ id: "discard" }],
      };
      const initial = boot(state);
      let released = false;
      initial.chrome.permissions.remove = async () => {
        released = true;
        return true;
      };
      const reply = await initial.send(action);
      assert(reply.ok);
      assert(released);
      assert.equal(state.pendingStop, action);
      assert.equal(state.enabled, false);
      assert.equal(state.queue.length, 0);
      const restarted = boot(state);
      const calls = [];
      restarted.env.fetch = async (url, opts) => {
        calls.push([url, opts.method]);
        return Response.json({ ok: true });
      };
      restarted.chrome.webRequest.onCompleted.fire({
        tabId: 2,
        url: "https://example.org",
      });
      await restarted.send("sync");
      assert.equal(calls.length, 1);
      assert.equal(calls[0][1], action === "disable" ? "PATCH" : "DELETE");
      assert(
        calls[0][0].endsWith(
          action === "disable" ? "devices/self?enabled=false" : "devices/self",
        ),
      );
      assert(!state.pendingStop);
      assert(!state.enabled);
      assert.equal(Boolean(state.token), action === "disable");
    },
  );

for (const paired of [false, true])
  test(
    "popup private origin check while " +
      (paired ? "paired and offline" : "unpaired"),
    async () => {
      const controls = {};
      const document = { getElementById: (id) => (controls[id] ??= {}) };
      const requests = [];
      const chrome = {
        tabs: {
          query: async () => [
            {
              url: "http://127.0.0.1/page?private=hidden",
              incognito: false,
              id: 1,
            },
          ],
        },
        storage: {
          local: {
            get: async () => (paired ? { token: "test" } : {}),
            set: async () => assert.fail("Offline results must stay in memory"),
          },
        },
      };
      const env = {
        document,
        chrome,
        URL,
        AbortSignal,
        DOMException,
        fetch: async (url, options) => {
          requests.push([url, options.body]);
          throw TypeError("Offline");
        },
      };
      vm.runInNewContext(fs.readFileSync("dist/popup.js", "utf8"), env);
      await new Promise((resolve) => setImmediate(resolve));
      await controls.scan.onclick();
      assert.match(controls.result.textContent, /30\/100/);
      assert(!controls.result.textContent.includes("hidden"));
      assert(!JSON.stringify(requests).includes("hidden"));
      assert.equal(requests.length, paired ? 2 : 0);
    },
  );

test("hosted builds pin one HTTPS origin and discard old server credentials", async () => {
  const build = require("./hosted.cjs");
  for (const bad of [
    "*.example.org",
    "http://example.org",
    "user@host.test",
    "example.org/path",
    "127.0.0.1",
    "host.local",
  ])
    assert.throws(() => build(bad));
  const out = build("nexus.example.org");
  const hostedManifest = require(out + "/manifest.json");
  assert.deepEqual(hostedManifest.host_permissions, [
    "https://nexus.example.org/*",
  ]);
  const state = {
    token: "old",
    enabled: true,
    queue: [{ url: "https://example.org" }],
  };
  const { env, send } = boot(
    state,
    fs.readFileSync(out + "/worker.js", "utf8"),
  );
  let count = 0;
  env.fetch = async (url, options) => {
    count++;
    assert.equal(url, "https://nexus.example.org/api/v1/devices/self");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers.Authorization, "Bearer new");
    return { ok: true, json: async () => ({ monitoring: true }) };
  };
  await send("sync");
  assert.deepEqual(state, {});
  assert.equal(count, 0);
  Object.assign(state, {
    token: "new",
    server: "https://nexus.example.org",
    enabled: true,
  });
  await send("sync");
  assert.equal(count, 1);
  assert.equal(state.offline, false);
});

for (const status of [401, 403])
  test(
    "remote revocation " + status + " drops the queue and optional access",
    async () => {
      const state = {
        enabled: true,
        token: "device",
        queue: [{ id: "old", observed: new Date().toISOString() }],
      };
      const { chrome, env, send } = boot(state);
      let removed;
      chrome.permissions.remove = async (grants) => {
        removed = structuredClone(grants);
        return true;
      };
      env.fetch = async () => new Response("", { status });
      await send("sync");
      assert(!state.enabled && !state.queue?.length);
      assert.equal(Boolean(state.token), status === 403);
      assert.deepEqual(removed, {
        origins: ["http://*/*", "https://*/*"],
      });
    },
  );
test("a late revocation response cannot clear a newer pairing", async () => {
  const state = { enabled: true, token: "old" };
  const { env, send } = boot(state);
  env.fetch = async () => {
    state.token = "replacement";
    state.enabled = false;
    return new Response("", { status: 401 });
  };
  await send("sync");
  assert.equal(state.token, "replacement");
  assert.equal(state.enabled, false);
});
test("failed enable releases permissions and leaves monitoring off", async () => {
  const state = { token: "device", enabled: false };
  const { chrome, send } = boot(state);
  let removed = false;
  chrome.permissions.remove = async () => {
    removed = true;
    return true;
  };
  assert((await send("enable")).error);
  assert.equal(state.enabled, false);
  assert(removed);
});
