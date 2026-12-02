import { localUrlAnalysis } from "../services/localAnalysis";
import { postApi } from "../services/api";
import { getSettings } from "../storage/settings";
import { getDownloadExtension } from "./download-metadata";

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("nexus-sync", { periodInMinutes: 5 });
});

chrome.webRequest.onBeforeRedirect.addListener(async (details) => {
  const settings = await getSettings();
  if (!settings.monitoring || details.tabId < 0 || details.type !== "main_frame") return;
  const key = `redirects:${details.tabId}`;
  const stored = await chrome.storage.session.get(key);
  const chain = Array.isArray(stored[key]) ? stored[key] : [];
  chain.push(details.redirectUrl);
  await chrome.storage.session.set({ [key]: chain.slice(-20) });
}, { urls: ["http://*/*", "https://*/*"] });

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (!changeInfo.url || !/^https?:\/\//.test(changeInfo.url)) return;
  const settings = await getSettings();
  if (!settings.monitoring) return;

  const redirectKey = `redirects:${tabId}`;
  const redirectState = await chrome.storage.session.get(redirectKey);
  const redirectChain = Array.isArray(redirectState[redirectKey]) ? redirectState[redirectKey] : [];
  await chrome.storage.session.remove(redirectKey);

  if (settings.token) {
    try {
      await postApi("/api/v1/browser/events", {
        event_type: "navigation",
        url: changeInfo.url,
        deduplication_key: `${tabId}:${changeInfo.url}:${Date.now()}`,
        payload: {},
      });
    } catch {
      // The request service retains network-failed requests for the next sync.
    }
  }

  let result: Record<string, unknown> = { ...localUrlAnalysis(changeInfo.url), source: "local" };
  if (settings.token) {
    try {
      result = { ...(await postApi("/api/v1/analyze/url", { url: changeInfo.url, redirect_chain: redirectChain })), source: "backend" };
    } catch {
      result = { ...result, analysis_status: "Backend unavailable; local deterministic checks are shown." };
    }
  }
  await publishAnalysis(changeInfo.url, result, settings.notifications);
});

chrome.downloads.onCreated.addListener(async (download) => {
  const settings = await getSettings();
  if (!settings.monitoring || !settings.token) return;
  let origin = "";
  try {
    origin = new URL(download.url).origin;
  } catch {
    return;
  }
  const extension = getDownloadExtension(download.filename);
  try {
    await postApi("/api/v1/browser/events", {
      event_type: "download",
      url: origin,
      payload: {
        extension: extension.slice(0, 20),
        mime_type: download.mime || null,
        file_size: download.fileSize ?? null,
        danger: download.danger,
        state: download.state,
      },
    });
  } catch {
    // The request service retains network-failed requests for the next sync.
  }
});

async function publishAnalysis(url: string, result: Record<string, unknown>, notificationsEnabled: boolean) {
  let domain = "unknown";
  try {
    domain = new URL(url).hostname;
  } catch {
    return;
  }
  const storedResult = { ...result, domain, analyzedAt: Date.now() };
  await chrome.storage.local.set({
    nexusLatestAnalysis: storedResult,
  });

  const score = typeof result.risk_score === "number" ? result.risk_score : 0;
  if (!notificationsEnabled || score < 35) return;
  const storedAlert = await chrome.storage.local.get("nexusLastNotificationAt");
  if (Date.now() - Number(storedAlert.nexusLastNotificationAt || 0) < 60 * 1000) return;
  await chrome.storage.local.set({ nexusLastNotificationAt: Date.now() });
  await chrome.notifications.create(`nexus-${domain}`, {
    type: "basic",
    iconUrl: chrome.runtime.getURL("icons/nexus.png"),
    title: `NEXUS: ${String(result.classification || "suspicious").replace("_", " ")}`,
    message: `${domain} has a risk score of ${score}/100. Review the evidence before proceeding.`,
    priority: 1,
  });
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === "nexus-sync") {
    await chrome.storage.local.set({ nexusLastSync: Date.now() });
    await flushPendingRequests();
    if (!syncSocket || syncSocket.readyState > WebSocket.OPEN) await connectSynchronization();
  } else if (alarm.name === "nexus-reconnect") {
    await connectSynchronization();
  }
});

async function flushPendingRequests() {
  const settings = await getSettings();
  if (!settings.token) return;
  const stored = await chrome.storage.local.get("nexusPendingRequests");
  const pending = Array.isArray(stored.nexusPendingRequests) ? stored.nexusPendingRequests : [];
  const remaining: Array<{ path: string; body: unknown; queuedAt: number }> = [];
  const syncErrors = Array.isArray(stored.nexusSyncErrors) ? stored.nexusSyncErrors : [];
  for (const request of pending) {
    try {
      await postApi(request.path, request.body);
    } catch (error) {
      const status = error instanceof Error ? Number(error.message.match(/^Backend returned (\d+)$/)?.[1]) : 0;
      if (status >= 400 && status < 500 && status !== 429) {
        syncErrors.push({ path: request.path, status, queuedAt: request.queuedAt, failedAt: Date.now() });
      } else {
        remaining.push(request);
      }
    }
  }
  await chrome.storage.local.set({ nexusPendingRequests: remaining, nexusSyncErrors: syncErrors.slice(-20) });
}

let syncSocket: WebSocket | undefined;

async function connectSynchronization() {
  const settings = await getSettings();
  const previous = syncSocket;
  syncSocket = undefined;
  previous?.close();
  if (!settings.token) return;
  const socketUrl = settings.backendUrl.replace(/^http/, "ws") + "/api/v1/ws/sync?token=" + encodeURIComponent(settings.token);
  const socket = new WebSocket(socketUrl);
  syncSocket = socket;
  socket.onopen = () => chrome.storage.local.set({ nexusSyncStatus: "connected" });
  socket.onclose = () => {
    if (syncSocket !== socket) return;
    chrome.storage.local.set({ nexusSyncStatus: "offline" });
    chrome.alarms.create("nexus-reconnect", { delayInMinutes: 1 });
  };
  socket.onerror = () => socket.close();
  socket.onmessage = async (event) => {
    try {
      const message = JSON.parse(String(event.data));
      await chrome.storage.local.set({ nexusLastSyncMessage: message });
      if (message.type === "analysis.result" && message.analysis?.domain) {
        await publishAnalysis(`https://${message.analysis.domain}`, { ...message.analysis, source: "backend" }, settings.notifications);
      }
    } catch {
      await chrome.storage.local.set({ nexusLastSyncMessage: String(event.data) });
    }
  };
}

chrome.runtime.onStartup.addListener(connectSynchronization);
connectSynchronization();
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.nexusSettings) return;
  void chrome.alarms.clear("nexus-reconnect");
  void connectSynchronization();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === "getTab") {
    chrome.tabs.query({ active: true, currentWindow: true }).then((tabs) => sendResponse(tabs[0]));
  }
  return true;
});
