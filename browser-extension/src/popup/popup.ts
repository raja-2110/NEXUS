import { getSettings } from "../storage/settings";
import { getApi, postApi } from "../services/api";
import { localUrlAnalysis } from "../services/localAnalysis";

const domain = document.querySelector("#domain") as HTMLElement;
const risk = document.querySelector("#risk") as HTMLElement;
const classification = document.querySelector("#classification") as HTMLElement;
const explanation = document.querySelector("#explanation") as HTMLElement;
const statusText = document.querySelector("#status-text") as HTMLElement;
let activeUrl = "";

function renderAnalysis(result: Record<string, any>) {
  risk.textContent = `${result.risk_score ?? "--"}/100`;
  classification.textContent = String(result.classification || "unknown").replace("_", " ");
  const evidence = Array.isArray(result.evidence) ? result.evidence.join(" ") : "";
  explanation.textContent = [result.explanation, evidence, result.analysis_status].filter(Boolean).join(" ");
}

async function refresh() {
  const settings = await getSettings();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeUrl = tab.url || "";
  let hostname = "No active tab";
  if (activeUrl) {
    try { hostname = new URL(activeUrl).hostname; } catch { hostname = activeUrl; }
  }
  domain.textContent = hostname;
  const local = localUrlAnalysis(activeUrl);
  const cached = await chrome.storage.local.get("nexusLatestAnalysis");
  const cachedAnalysis = cached.nexusLatestAnalysis?.domain === hostname ? cached.nexusLatestAnalysis : null;
  renderAnalysis(cachedAnalysis || { ...local, analysis_status: "Limited local fallback active." });

  if (!settings.token) statusText.textContent = "Signed out - limited local mode";
  else {
    try {
      await getApi("/api/v1/health");
      statusText.textContent = "Connected";
    } catch {
      statusText.textContent = "Offline - local cache active";
    }
  }
}

document.querySelector("#analyze")?.addEventListener("click", async () => {
  if (!activeUrl) return;
  const settings = await getSettings();
  if (settings.token) {
    try {
      const result = await postApi("/api/v1/analyze/url", { url: activeUrl, redirect_chain: [] });
      renderAnalysis(result);
      return;
    } catch (error) {
      const local = localUrlAnalysis(activeUrl);
      renderAnalysis({
        ...local,
        analysis_status: `${error instanceof Error ? error.message : "Backend request failed"}; local deterministic checks are shown.`,
      });
      return;
    }
  }
  const local = localUrlAnalysis(activeUrl);
  renderAnalysis({ ...local, analysis_status: "Backend unavailable; local deterministic checks are shown." });
});

document.querySelector("#summary")?.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab.id) return;
  const assistant = document.querySelector("#assistant") as HTMLTextAreaElement;
  try {
    const [page] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => ({ text: (document.body?.innerText || "").replace(/\s+/g, " ").slice(0, 50000) }),
    });
    const text = typeof page.result?.text === "string" ? page.result.text : "";
    if (!text) throw new Error("No readable page text was available.");
    const settings = await getSettings();
    if (settings.token) {
      try {
        const result = await postApi("/api/v1/analyze/content", { text, question: null }, false);
        assistant.value = result.summary;
      } catch (error) {
        if (!(error instanceof TypeError)) throw error;
        assistant.value = `${text.split(/(?<=[.!?])\s+/).slice(0, 3).join(" ")}\n\nBackend offline; summarized locally without queuing webpage text.`;
      }
    } else {
      assistant.value = text.split(/(?<=[.!?])\s+/).slice(0, 3).join(" ") || "No readable page text was available.";
    }
  } catch (error) {
    assistant.value = error instanceof Error ? error.message : "Could not analyze this page.";
  }
});

chrome.storage.onChanged.addListener((changes) => {
  const value = changes.nexusLatestAnalysis?.newValue;
  if (!value || value.domain !== new URL(activeUrl || "https://invalid.local").hostname) return;
  renderAnalysis(value);
});

refresh();
