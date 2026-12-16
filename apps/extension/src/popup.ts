import { home, origin, access, request } from "./common";
const el = (name: string) => document.getElementById(name)!;
const text = (name: string, value: string) => (el(name).textContent = value);
let tab: chrome.tabs.Tab,
  enabled = false;
function action(id: string, fn: () => Promise<void>) {
  el(id).onclick = async () => {
    text("error", "");
    try {
      await fn();
    } catch (e) {
      text("error", String(e));
      await render(false);
    }
  };
}
async function worker(msg: string) {
  const res = await chrome.runtime.sendMessage(msg);
  if (res?.error) throw Error(res.error);
}
async function render(check = true) {
  const state = await chrome.storage.local.get(null);
  enabled = !!state.enabled;
  el("pair").hidden = !!state.token;
  el("controls").hidden = !state.token;
  text(
    "state",
    !state.token ? "Signed out" : enabled ? "Monitoring on" : "Monitoring off",
  );
  text("toggle", enabled ? "Disable monitoring" : "Enable monitoring");
  text(
    "queue",
    (state.queue?.length || 0) +
      " queued · " +
      (state.dropped || 0) +
      " dropped" +
      (state.lastSync
        ? " · Synced " + new Date(state.lastSync).toLocaleTimeString()
        : ""),
  );
  if (state.last?.target === origin(tab.url))
    text("result", state.last.message);
  if (state.token && check) {
    try {
      const { days } = await request("devices/self");
      el("toggle").hidden = false;
      text(
        "privacy",
        "Optional monitoring observes normal HTTP(S) navigation and redirects across sites. Only origins, times and event IDs are sent locally. History lasts " +
          days +
          " days. No incognito or page text.",
      );
      if (enabled && !(await chrome.permissions.contains(access))) {
        await worker("disable");
        await render(false);
        text("error", "Permission revoked");
      }
    } catch {
      await render(false);
      text(
        "error",
        "Offline or pairing expired. Monitoring can be stopped here.",
      );
      if (!enabled) el("toggle").hidden = true;
    }
  }
}
action("dashboard", async () => {
  await chrome.tabs.create({ url: home });
});
action("connect", async () => {
  const { token } = await request("devices/pair", "POST", {
    code: (el("code") as HTMLInputElement).value,
  });
  await chrome.storage.local.set({ token, enabled: false });
  await render();
});
action("toggle", async () => {
  if (!enabled && !(await chrome.permissions.request(access)))
    throw Error("Permission denied · Monitoring remains off");
  await worker(enabled ? "disable" : "enable");
  await render();
});
action("scan", async () => {
  if (!origin(tab.url) || tab.incognito)
    throw Error("Choose a normal HTTP(S) tab");
  const r = await request("assessments", "POST", { url: origin(tab.url) });
  const message =
    r.target +
    " · " +
    r.severity +
    " " +
    r.score +
    "/100 · Coverage " +
    r.coverage +
    " · Local origin only. Reputation unknown.";
  await chrome.storage.local.set({ last: { target: r.target, message } });
  text("result", message);
});
action("summary", async () => {
  if (!origin(tab.url) || tab.incognito)
    throw Error("Choose a normal HTTP(S) tab");
  const [res] = await chrome.scripting.executeScript({
    target: { tabId: tab.id! },
    func: () =>
      document.body.innerText
        .slice(0, 12000)
        .split(/(?<=[.!?])\s+|\n+/)
        .filter((t) => t.length > 40)
        .slice(0, 3)
        .join(" ")
        .slice(0, 650),
  });
  text("result", res.result || "No readable sentences found");
});
action("unlink", async () => {
  await worker("unlink");
  await render();
});
chrome.tabs.query({ active: true, currentWindow: true }).then(async (tabs) => {
  tab = tabs[0];
  text("domain", origin(tab.url) || "Restricted page");
  await render();
});
