import { quickCheck } from "../../shared/quick";
import { boundState, home, origin, access, request } from "./common";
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
  const state = await boundState();
  text("server", "Workspace · " + home);
  for (const name of ["toggle", "scan", "summary", "unlink", "queue", "result"])
    el(name).hidden = false;
  enabled = !!state.enabled;
  text("scan", state.token ? "Scan this page" : "Check locally");
  if (!state.token) text("result", "");
  el("pair").hidden = !!state.token;
  el("controls").hidden = !state.token;
  text(
    "state",
    !state.token ? "Signed out" : enabled ? "Monitoring on" : "Monitoring off",
  );
  if (state.pendingStop) {
    text(
      "privacy",
      state.pendingStop === "unlink"
        ? "Offline · Unlink pending. Monitoring stopped."
        : "Monitoring stopped locally. Waiting to sync with the dashboard.",
    );
    for (const name of [
      "toggle",
      "scan",
      "summary",
      "unlink",
      "queue",
      "result",
    ])
      el(name).hidden = true;
    return;
  }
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
        "Optional monitoring observes normal HTTP(S) navigation and redirects across sites. Only origins, times and event IDs are sent to " +
          home +
          ". History lasts " +
          days +
          " days. No incognito or page text. Enabling monitoring restarts NEXUS. Reopen the popup to check its status.",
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
  await chrome.storage.local.set({ token, server: home, enabled: false });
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
  const target = origin(tab.url);
  const localResult = () => {
    const check = quickCheck(target);
    const signals =
      check.reasons.map((r) => r.text).join(", ") || "No structural flags";
    text(
      "result",
      check.target +
        " · " +
        check.severity +
        " " +
        check.score +
        "/100 · " +
        signals +
        ". Offline origin check only. Reputation unknown. Local result is not saved.",
    );
  };
  if (!(await chrome.storage.local.get("token")).token) return localResult();
  let r;
  try {
    r = await request("assessments", "POST", { url: target });
  } catch (e) {
    await render(false);
    text(
      "error",
      e instanceof TypeError || e instanceof DOMException
        ? "Service unavailable. Showing a local check."
        : String(e),
    );
    localResult();
    return;
  }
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
      Array.from(document.querySelectorAll("article p,main p,p"))
        .filter(
          (el) =>
            !el.closest(
              "form, [contenteditable], [hidden], [aria-hidden=true]",
            ) && el.getClientRects().length > 0,
        )
        .slice(0, 80)
        .map((el) => (el as HTMLElement).innerText)
        .join("\n")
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
