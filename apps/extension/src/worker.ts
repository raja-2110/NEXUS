import { releaseAccess, boundState, access, request, origin } from "./common";
type EventData = {
  id: string;
  kind: string;
  url: string;
  observed: string;
  origin?: string;
};
const local = chrome.storage.local;
let chain = Promise.resolve();
function serialized(fn: () => Promise<void>) {
  const task = chain.then(fn);
  chain = task.catch(() => {});
  return task;
}
// Persist opt-out before network I/O. A suspended worker resumes it on the next alarm.
async function flushStop(pending: "disable" | "unlink") {
  try {
    if (pending === "unlink") {
      await request("devices/self", "DELETE");
      await local.clear();
    } else {
      await request("devices/self?enabled=false", "PATCH");
      await local.set({
        pendingStop: null,
        offline: false,
        lastSync: Date.now(),
      });
    }
  } catch {
    if ((await local.get("token")).token) await local.set({ offline: true });
  }
}
async function stop(pending: "disable" | "unlink" = "disable") {
  const { token, pendingStop } = await local.get(null);
  if (pendingStop === "unlink") pending = "unlink";
  await local.set({
    enabled: false,
    queue: [],
    retry: 0,
    next: 0,
    pendingStop: token ? pending : null,
    last:
      pending === "unlink" ? null : ((await local.get("last")).last ?? null),
  });
  await chrome.action.setBadgeText({ text: "" });
  try {
    await releaseAccess();
  } finally {
    if (token) await flushStop(pending);
  }
}
async function sync(event?: EventData) {
  const state = await boundState();
  if (!state.token) return;
  if (state.pendingStop) {
    if (!event) await flushStop(state.pendingStop);
    return;
  }
  if (!state.enabled) return;
  if (!(await chrome.permissions.contains(access))) {
    await stop();
    return;
  }
  const previous: EventData[] = state.queue || [];
  if (event) previous.push(event);
  const queue = previous
    .filter((e) => Date.now() - Date.parse(e.observed) < 86400000)
    .slice(-500);
  const dropped = (state.dropped || 0) + previous.length - queue.length;
  await local.set({ queue, dropped });
  if (Date.now() < (state.next || 0)) return;
  try {
    if (queue.length) {
      const result = await request("events/batch", "POST", {
        events: queue.slice(0, 50),
      });
      await local.set({
        queue: queue.slice(50),
        dropped: dropped + result.errors.length,
      });
    } else if (!(await request("devices/self")).monitoring) {
      await stop();
      return;
    }
    await local.set({
      retry: 0,
      next: 0,
      lastSync: Date.now(),
      offline: false,
    });
    await chrome.action.setBadgeText({ text: "ON" });
  } catch (e) {
    const current = await local.get(null);
    if (!current.enabled || current.token !== state.token) return;
    const retry = Math.min((state.retry || 0) + 1, 6);
    await local.set({
      retry,
      next: Date.now() + Math.random() * 1000 + 2 ** retry * 1000,
      offline: true,
    });
    await chrome.action.setBadgeText({
      text: (await local.get("token")).token ? "!" : "",
    });
  }
}
function record(url: string, from?: string) {
  const target = origin(url);
  if (!target || (from && !origin(from))) return;
  const data = {
    url: target,
    origin: origin(from) || undefined,
    id: crypto.randomUUID(),
    observed: new Date().toISOString(),
    kind: from ? "redirect" : "navigation",
  };
  void serialized(() => sync(data));
}
const filter = { urls: access.origins, types: ["main_frame" as const] };
function navigation(d: chrome.webRequest.WebResponseCacheDetails) {
  if (d.tabId >= 0) record(d.url);
}
function redirect(d: chrome.webRequest.WebRedirectionResponseDetails) {
  if (d.tabId >= 0) record(d.redirectUrl, d.url);
}
function listen() {
  if (!chrome.webRequest) return;
  if (!chrome.webRequest.onCompleted.hasListener(navigation))
    chrome.webRequest.onCompleted.addListener(navigation, filter);
  if (!chrome.webRequest.onBeforeRedirect.hasListener(redirect))
    chrome.webRequest.onBeforeRedirect.addListener(redirect, filter);
}
listen();
chrome.permissions.onAdded.addListener(listen);
chrome.permissions.onRemoved.addListener(
  () =>
    void serialized(async () => {
      if ((await local.get("enabled")).enabled) await stop();
    }),
);
chrome.alarms.onAlarm.addListener(() => void serialized(() => sync()));
chrome.alarms.create("sync", { periodInMinutes: 0.5 });
chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  serialized(async () => {
    if (msg === "enable") {
      if ((await local.get("pendingStop")).pendingStop)
        throw Error("Waiting for the previous opt-out to sync");
      if (!(await chrome.permissions.contains(access)))
        throw Error("Permission required");
      try {
        await request("devices/self?enabled=true", "PATCH");
      } catch (error) {
        await releaseAccess();
        throw error;
      }
      await local.set({ enabled: true, queue: [], next: 0 });
      listen();
      await sync();
    } else if (msg === "disable" || msg === "unlink") {
      await stop(msg);
    } else await sync();
  })
    .then(async () => {
      reply({ ok: true });
      // Chromium can report granted webRequest listeners without delivering events
      // until the extension registers them during startup. Preserve pairing and
      // consent in storage, and restart only after an explicit enable gesture.
      if (
        msg === "enable" &&
        chrome.runtime
          .getManifest()
          .optional_permissions?.includes("webRequest") &&
        (await local.get("enabled")).enabled
      ) {
        chrome.runtime.reload();
      }
    })
    .catch((e) => reply({ error: String(e) }));
  return true;
});
