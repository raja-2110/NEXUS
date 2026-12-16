export const home = "http://127.0.0.1:8765";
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
  const { token } = await chrome.storage.local.get("token");
  const r = await fetch(home + "/api/v1/" + path, {
    method,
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
