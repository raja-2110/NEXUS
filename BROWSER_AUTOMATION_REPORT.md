# Browser Automation Report — Milestones 7 and 7.1

## Environment

- Linux workspace, Node.js 24.22.2, npm 11.19.1
- Playwright 1.65.2 with bundled Chromium 159, run under `xvfb-run`
- Extension loaded from a temporary copy of the local MV3 package; the copy adds only `http://127.0.0.1/*` for the controlled fixture
- Controlled HTTP fixture and mock API bound to loopback; no external or malicious URLs visited

## Executed checks

`cd browser-extension && xvfb-run -a npm run test:browser` passed after fixing the test fixture. It verifies:

- The extension installs and its MV3 service worker is available.
- Monitoring defaults to disabled.
- A controlled redirect navigation while monitoring is disabled produces no navigation-event or analysis request.
- With monitoring explicitly enabled in extension storage and the loopback test host permission present, a **new URL** navigation produces exactly one `/api/v1/browser/events` request and one `/api/v1/analyze/url` request. Both carry the configured test bearer header; the saved result is published to extension storage and successful requests do not remain in the offline queue.
- The actual controlled HTTP redirect is included in the analysis request's redirect chain.
- Monitoring disabled again produces no additional navigation-event or analysis request.
- Opening the extension popup does not access or submit webpage text.
- Chrome's notification API accepts a controlled test notification.
- Closing and relaunching the persistent Chromium profile restores the extension worker and persisted monitoring-off setting.

For the Milestone 7.1 run above, the browser API endpoint was a controlled mock, not a live FastAPI process. The separate targeted backend regression command passed 3 tests, including browser-event persistence under the authenticated submitting user and invisibility in another user's history.

## Milestone 8 live backend and download check

The same browser test was run with `NEXUS_BROWSER_LIVE_BACKEND_URL=http://127.0.0.1:<ephemeral-port>` and a generated temporary-user token. FastAPI was bound to loopback and used a temporary SQLite database; the extension had only loopback access in its temporary test package.

- Off → on → off was exercised against the live API. The off navigations did not persist events or assessments.
- The enabled navigation created exactly one user-scoped browser event and one persisted assessment. The live analysis response was stored by the extension and reported one observed redirect hop.
- A user click on a harmless local download link produced one real `downloads.onCreated` event and one persisted backend event. The origin and metadata were stored; at creation time Chromium supplied `extension=""`, `file_size=0`, `mime_type="text/plain"`, `danger="safe"`, and `state="in_progress"`. The test confirmed the local filename and file bytes were not persisted.
- After monitoring was disabled again, no extra navigation event or assessment appeared.

The live integration passed. It does not automate Chrome's permission dialog or toolbar action.

## Milestone 7.1 diagnosis

The earlier enabled attempt reused the same redirect destination URL that the preceding disabled attempt had already loaded. The instrumented service worker observed the first URL update with monitoring off, but the second navigation did not produce a new `tabs.onUpdated` `changeInfo.url` event. Changing the enabled and disabled-again navigations to unique query URLs produced the URL-change event and completed the event/analysis flow. No production service-worker code or host permissions were changed; the fix was to the Playwright fixture and its assertions.

## Not verified

- The browser toolbar action/popup was not opened through a real Chrome user gesture. Consequently, the explicit summary click, `activeTab` grant, and page-text submission path were not exercised in this automation.
- The test seeds monitoring enabled in extension storage and grants loopback test access in its temporary extension package. It does not exercise Chrome's interactive site-permission prompt or verify denial/grant UX.
- The Milestone 7.1 API was mocked; Milestone 8 separately verifies the live loopback FastAPI/SQLite path. Neither run establishes dashboard rendering from the same browser session.
- The actual download-start event was verified in Milestone 8, but Chrome may not yet provide final file size or extension at `onCreated`; file completion/update behavior was not verified. No simulated extension event is reported as a real browser event.
- Profile relaunch validates extension recovery but is not a forced service-worker termination/restart test.
- OS-level notification rendering is not established by checking the Chrome notifications API.
- The explicit summary button click/activeTab content-read path was not exercised; only the absence of page-content submission on popup open was asserted.

## Manual Chrome checklist

1. Install the unpacked extension from `browser-extension/` in supported Chrome (116+).
2. Verify monitoring starts off and no site permission is requested on install.
3. Open Options, enable monitoring, and inspect/reject/accept the optional host permissions prompt; verify rejection leaves monitoring disabled.
4. With monitoring enabled, visit a controlled benign local test site and confirm the navigation request and redirect chain in Chrome DevTools.
5. Disable monitoring; confirm site access is revoked where Chrome permits and no further navigation/download event is sent.
6. Use the toolbar popup and click **Summarize page**. Confirm text is accessed only after the click and is not placed in the offline queue.
7. Download a harmless test file from a controlled site; verify only origin and limited metadata are transmitted, never file content or full local filename.
8. Trigger a controlled high-risk fixture result and verify configurable notification behavior and rate limiting.
9. Stop/restart the extension service worker in `chrome://serviceworker-internals` or `chrome://extensions`; verify settings, offline queue, and sync recover.
10. Disconnect/reconnect the backend and verify queued non-content requests synchronize once without cross-user results.

Capture screenshots and sanitized browser/network logs for each manual step; do not include tokens or private URLs.

## Targeted backend regression

```bash
cd backend
PYTHONPATH=. .venv/bin/pytest -q \
  tests/test_api.py::test_browser_event_deduplicates \
  tests/test_api.py::test_browser_event_is_persisted_only_for_authenticated_user \
  tests/test_api.py::test_assessment_history_is_not_visible_to_another_user
```

Result: **3 passed**, with 3 existing Starlette/FastAPI deprecation warnings. This checks endpoint authentication, duplicate behavior, event ownership, and cross-user history isolation; it is not a live browser/backend deployment test.
