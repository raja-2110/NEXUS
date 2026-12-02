import { getSettings } from "../storage/settings";

export async function postApi(path: string, body: unknown, queueOnNetworkFailure = true): Promise<any> {
  const settings = await getSettings();
  if (!settings.token) throw new Error("NEXUS is not signed in");
  let response: Response;
  try {
    response = await fetch(`${settings.backendUrl}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${settings.token}`,
      },
      body: JSON.stringify(body),
    });
  } catch (error) {
    if (queueOnNetworkFailure) {
      const stored = await chrome.storage.local.get("nexusPendingRequests");
      const pending = Array.isArray(stored.nexusPendingRequests) ? stored.nexusPendingRequests : [];
      pending.push({ path, body, queuedAt: Date.now() });
      await chrome.storage.local.set({ nexusPendingRequests: pending.slice(-100) });
    }
    throw error;
  }
  if (!response.ok) throw new Error(`Backend returned ${response.status}`);
  return response.json();
}

export async function getApi(path: string): Promise<any> {
  const settings = await getSettings();
  const response = await fetch(`${settings.backendUrl}${path}`, {
    headers: settings.token ? { Authorization: `Bearer ${settings.token}` } : {},
  });
  if (!response.ok) throw new Error(`Backend returned ${response.status}`);
  return response.json();
}
