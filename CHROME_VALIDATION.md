# Chrome MV3 Validation Report

## Milestone 5 status

No Chrome or Chromium executable was available in the validation environment. Interactive installation and browser automation were therefore not executed.

## Static and automated validation

Passed:

- MV3 manifest parsing and required permission checks
- Service-worker entrypoint exists
- `content_scripts` is absent
- Optional all-site host permissions are declared
- Backend origin uses the localhost base host permission
- Page text extraction is present only in the explicit summary button action
- Offline network queue tests
- HTTP failure and content-page queue behavior tests
- TypeScript build

## Permission audit

- `storage`: local settings and bounded offline state
- `tabs`: active-tab URL/domain and popup status
- `activeTab`: user-selected tab actions
- `scripting`: explicit page-summary action only
- `notifications`: configurable notifications
- `alarms`: synchronization/reconnection
- `webRequest`: opt-in redirect observation
- `downloads`: opt-in limited download metadata
- Optional host permissions cover monitored HTTP/HTTPS destinations

Monitoring defaults off. The options page requests all-site monitoring origins only when monitoring is enabled. Disabling monitoring attempts to remove prior all-site access.

## Source-verified behavior

- Navigation analysis is gated by monitoring and an HTTP(S) URL.
- Redirect chains are bounded to 20 entries and session storage.
- Download events send origin, extension, MIME, size, danger, and state, not file contents.
- Page text is not persisted or queued for offline synchronization.
- The summary action reads `document.body.innerText` only after a user clicks it.
- Offline requests are bounded and HTTP 4xx failures are removed after retry.
- Service-worker startup reconnects synchronization and startup/installed alarms are registered.

## Interactive checks not completed

- Chrome's actual permission prompts
- Real extension installation and icon/popup UI
- Navigation/download event delivery in a browser
- Notification OS rendering
- Service-worker cold restart under Chrome
- WebSocket reconnect in a Chrome process

These remain production blockers because no Chrome executable or browser automation provider is available.

## Milestone 6 Chromium automation update

The later Milestone 6 environment installed Playwright Chromium and exercised the unpacked extension under Xvfb. Installation, monitoring-off behavior, lack of content access on popup open, notification API creation, and profile relaunch/recovery passed. The manual Chrome permission, download, toolbar-triggered summary, forced service-worker termination, and operating-system notification checks remain outstanding. See [BROWSER_AUTOMATION_REPORT.md](./BROWSER_AUTOMATION_REPORT.md) for the exact run and checklist.
