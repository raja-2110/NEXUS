const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ts = require("typescript");

const source = fs.readFileSync(path.join(__dirname, "../src/services/api.ts"), "utf8")
  .replace(/^import \{ getSettings \} from "\.\.\/storage\/settings";\s*/m, "");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

function createApi({ token = "test-token", fetch, initial = {} } = {}) {
  const state = { ...initial };
  const exports = {};
  const sandbox = {
    exports,
    fetch,
    getSettings: async () => ({ backendUrl: "https://nexus.example", token }),
    chrome: {
      storage: {
        local: {
          get: async (key) => ({ [key]: state[key] }),
          set: async (values) => Object.assign(state, values),
        },
      },
    },
  };
  vm.runInNewContext(compiled, sandbox);
  return { ...exports, state };
}

async function testPostUsesTokenAndDeliversBackendResult() {
  let request;
  const { postApi } = createApi({
    fetch: async (url, options) => {
      request = { url, options };
      return { ok: true, json: async () => ({ risk_score: 35 }) };
    },
  });
  assert.deepEqual(await postApi("/api/v1/analyze/url", { url: "https://example.com" }), { risk_score: 35 });
  assert.equal(request.url, "https://nexus.example/api/v1/analyze/url");
  assert.equal(request.options.headers.Authorization, "Bearer test-token");
}

async function testNetworkFailureQueuesRequestForOfflineSync() {
  const { postApi, state } = createApi({ fetch: async () => { throw new TypeError("offline"); } });
  await assert.rejects(postApi("/api/v1/browser/events", { event_type: "navigation" }), /offline/);
  assert.equal(state.nexusPendingRequests.length, 1);
  assert.equal(state.nexusPendingRequests[0].path, "/api/v1/browser/events");
}

async function testHttpFailureIsNotQueuedAsOfflineRequest() {
  const { postApi, state } = createApi({ fetch: async () => ({ ok: false, status: 401 }) });
  await assert.rejects(postApi("/api/v1/analyze/url", { url: "https://example.com" }), /401/);
  assert.equal(state.nexusPendingRequests, undefined);
}

async function testPageTextIsNotQueuedForOfflineSynchronization() {
  const { postApi, state } = createApi({ fetch: async () => { throw new TypeError("offline"); } });
  await assert.rejects(postApi("/api/v1/analyze/content", { text: "private page text" }, false), /offline/);
  assert.equal(state.nexusPendingRequests, undefined);
}

Promise.resolve()
  .then(testPostUsesTokenAndDeliversBackendResult)
  .then(testNetworkFailureQueuesRequestForOfflineSync)
  .then(testHttpFailureIsNotQueuedAsOfflineRequest)
  .then(testPageTextIsNotQueuedForOfflineSynchronization)
  .then(() => console.log("Extension API communication tests passed"))
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
