declare const NEXUS_HOME: string;
const localHome = "http://127.0.0.1:8765";
export const home = typeof NEXUS_HOME === "undefined" ? localHome : NEXUS_HOME;
export async function boundState() {
  const state = await chrome.storage.local.get(null);
  if (state.token && (state.server || localHome) !== home) {
    await chrome.storage.local.clear();
    return {};
  }
  return state;
}
export const access = {
  permissions: ["webRequest" as const],
  origins: ["http://*/*", "https://*/*"],
};
export function origin(url?: string) {
  try {
    const u = new URL(url || "");
    if (["http:", "https:"].includes(u.protocol) && u.origin !== home)
      return u.origin;
  } catch {}
  return "";
}
export async function request(path: string, method = "GET", body?: unknown) {
  const { token } = await boundState();
  const r = await fetch(home + "/api/v1/" + path, {
    method,
    redirect: "error",
    credentials: "omit",
    headers: {
      Authorization: "Bearer " + (token || ""),
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(4500),
  });
  if (r.status === 401) {
    await chrome.storage.local.clear();
    throw Error("Signed out · Pair again");
  }
  if (r.status === 403) {
    await chrome.storage.local.set({ enabled: false, queue: [] });
    throw Error("Monitoring disabled");
  }
  if (!r.ok) throw Error((await r.json()).detail || "Request failed");
  return r.json();
}
