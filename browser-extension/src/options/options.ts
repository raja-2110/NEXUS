import { getSettings, saveSettings } from "../storage/settings";

const backend = document.querySelector("#backend") as HTMLInputElement;
const token = document.querySelector("#token") as HTMLInputElement;
const monitoring = document.querySelector("#monitoring") as HTMLInputElement;
const notifications = document.querySelector("#notifications") as HTMLInputElement;
const autonomous = document.querySelector("#autonomous") as HTMLInputElement;
const saved = document.querySelector("#saved") as HTMLElement;
const monitoringOrigins = ["http://*/*", "https://*/*"];

getSettings().then((settings) => {
  backend.value = settings.backendUrl;
  token.value = settings.token;
  monitoring.checked = settings.monitoring;
  notifications.checked = settings.notifications;
  autonomous.checked = settings.autonomous;
});

document.querySelector("#save")?.addEventListener("click", async () => {
  let backendUrl: URL;
  try {
    backendUrl = new URL(backend.value);
    if (
      !["http:", "https:"].includes(backendUrl.protocol)
      || backendUrl.username
      || backendUrl.password
      || backendUrl.search
      || backendUrl.hash
    ) throw new Error("Unsupported backend URL");
  } catch {
    saved.textContent = "Enter a valid HTTP(S) backend origin without credentials or query values.";
    return;
  }
  const originPattern = `${backendUrl.origin}/*`;
  const requestedOrigins = [
    originPattern,
    ...(monitoring.checked ? monitoringOrigins : []),
  ];
  let granted: boolean;
  try {
    granted = await chrome.permissions.request({ origins: requestedOrigins });
  } catch {
    saved.textContent = "Could not request permission for this backend origin.";
    return;
  }
  if (!granted) {
    saved.textContent = "Backend permission was not granted; settings were not changed.";
    return;
  }
  const current = await getSettings();
  let permissionWarning = "";
  if (!monitoring.checked && current.monitoring) {
    try {
      const hadSiteAccess = await chrome.permissions.contains({ origins: monitoringOrigins });
      if (hadSiteAccess) {
        const removed = await chrome.permissions.remove({ origins: monitoringOrigins });
        if (!removed) permissionWarning = " Monitoring is disabled, but Chrome did not revoke all-site access.";
      }
    } catch {
      permissionWarning = " Monitoring is disabled, but Chrome could not confirm site-access revocation.";
    }
  }
  await saveSettings({
    ...current,
    backendUrl: backendUrl.origin,
    token: token.value.trim(),
    monitoring: monitoring.checked,
    notifications: notifications.checked,
    autonomous: autonomous.checked,
  });
  saved.textContent = permissionWarning ? `Settings saved.${permissionWarning}` : "Settings saved.";
});
