export type NexusSettings = {
  monitoring: boolean;
  notifications: boolean;
  autonomous: boolean;
  backendUrl: string;
  token: string;
};

export const defaultSettings: NexusSettings = {
  monitoring: false,
  notifications: true,
  autonomous: false,
  backendUrl: "http://localhost:8000",
  token: "",
};

export async function getSettings(): Promise<NexusSettings> {
  const values = await chrome.storage.local.get("nexusSettings");
  return { ...defaultSettings, ...(values.nexusSettings || {}) };
}

export async function saveSettings(settings: NexusSettings): Promise<void> {
  await chrome.storage.local.set({ nexusSettings: settings });
}
