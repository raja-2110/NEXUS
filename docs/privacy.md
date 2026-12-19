# NEXUS privacy policy

This policy covers NEXUS Browser intelligence for Chrome (local desktop edition) and NEXUS Link Check for Android, version 1.0.0.

## Android

The app processes links you enter or share in memory on your device. It has no internet permission, account, advertising, analytics or saved link history. Clear removes the current input and result. Your keyboard, clipboard and the app you share from operate independently.

## Chrome

When you open the extension, it reads the active tab address to display its origin (scheme, hostname and port). A local check uses that origin. On request the extension also reads parts of the visible page to produce a short extract in the popup. Page text stays in the browser.

Pairing connects the extension to the NEXUS workspace running on your computer at http://127.0.0.1:8765. The extension stores a device token, settings and temporary sync data in the local Chrome profile. Paired scans send the origin to this workspace. Optional monitoring requires consent and site access. It observes top-level navigations and redirects to supply the history and risk alerts you request. It sends origins, event types, times and identifiers to your local workspace. Paths, query strings, fragments, embedded credentials and page text are excluded from these events. Incognito is disabled.

Pending events are limited to 500 and entries older than 24 hours are discarded during sync. Disable monitoring or unlink to stop collection and discard queued events. Revoke site access in Chrome to withdraw browsing permission. Use workspace settings to manage paired devices, choose retention (1–30 days), clear history or delete your account. Cleanup runs while the workspace is running. Removing the extension does not erase the separate workspace database or exported copies.

The local workspace stores registration details, a password hash, device records and assessments on your computer. Optional external checks in the dashboard can disclose a hostname to DNS, certificate or registration services. If configured and separately approved, external Copilot sends scores, signal codes and check status to OpenAI. These dashboard features are separate from the extension's local checks.

NEXUS does not sell browsing data or use it for advertising. Use of information received from Google APIs adheres to the Chrome Web Store User Data Policy, including its Limited Use requirements.

For privacy questions email rajasethupathyka@gmail.com. Do not include private URLs, tokens or browsing history.

If you separately request reputation or phishing checks in the desktop dashboard, the server retrieves public lists from GitHub. GitHub receives normal request metadata including the server IP address. The submitted hostname is compared on the server and is not sent to GitHub by these checks. The advisory result follows the assessment retention setting.
