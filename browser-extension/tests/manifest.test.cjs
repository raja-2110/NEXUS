const fs = require("fs");
const manifest = JSON.parse(fs.readFileSync("manifest.json", "utf8"));
if (manifest.manifest_version !== 3) throw new Error("Manifest must use MV3");
for (const permission of ["storage", "tabs", "activeTab", "scripting", "notifications", "alarms", "webRequest", "downloads"]) {
  if (!manifest.permissions.includes(permission)) throw new Error(`Missing ${permission}`);
}
if (!manifest.background?.service_worker) throw new Error("Missing service worker");
if (!manifest.optional_host_permissions?.includes("https://*/*")) throw new Error("Custom backends must use optional host permissions");
if (manifest.content_scripts?.length) throw new Error("Page text must not be read through persistent all-site content scripts");
if (!fs.existsSync("icons/nexus.png")) throw new Error("Missing notification icon");
console.log("Manifest MV3 validation passed");
