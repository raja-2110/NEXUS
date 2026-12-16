const test = require("node:test"),
  assert = require("node:assert/strict"),
  vm = require("node:vm"),
  fs = require("node:fs");
const bundle = fs.readFileSync("dist/worker.js", "utf8");
const manifest = require("./dist/manifest.json");
function boot(state) {
  const event = () => ({
    addListener(fn) {
      this.fire = fn;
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
      remove: async () => true,
      onAdded: event(),
      onRemoved: event(),
    },
    webRequest: { onCompleted: event(), onBeforeRedirect: event() },
    alarms: { create() {}, onAlarm: event() },
    runtime: { onMessage: event() },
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
  vm.runInNewContext(bundle, env);
  const send = (msg) =>
    new Promise((resolve) => chrome.runtime.onMessage.fire(msg, null, resolve));
  return { env, chrome, send };
}
test("manifest leaves broad access optional and excludes incognito", () => {
  assert.equal(manifest.incognito, "not_allowed");
  assert.deepEqual(manifest.host_permissions, ["http://127.0.0.1/*"]);
  assert.deepEqual(manifest.optional_permissions, ["webRequest"]);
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
