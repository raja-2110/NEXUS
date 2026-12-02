# Privacy Validation Report — Milestone 7

## Verified from code and automation

- Extension monitoring setting defaults to false.
- Optional all-site host permissions are requested only when monitoring is enabled.
- Manifest has no persistent content script.
- Page text extraction is in the explicit popup summary click handler; a Chromium test confirms merely opening the popup does not submit page text.
- Automatic navigation uses URL assessment and does not include page title/content.
- Download event payload is limited to origin and selected metadata (extension, MIME type, size, Chrome danger/state); file bytes and local filename are not sent.
- Network-failed content-summary requests are not queued for later upload.
- Assessment history, retention deletion, and WebSocket channels are user-scoped by authenticated user ID.
- A live two-process Redis test confirmed that another authenticated user's WebSocket did not receive the assessment event.
- Retention cleanup applies the individual user's configured retention period to associated records.
- Live Uvicorn logging initially exposed the WebSocket JWT query parameter. A redaction filter is now covered by a unit test and a live log capture confirmed the sentinel token was omitted.

## Validation gaps

Chrome permission grant/revocation prompts, active monitoring event behavior, the actual download event, and explicit summary-click content access were not verified. Production retention/deletion verification remains outstanding. The WebSocket token remains a query parameter for compatibility; application Uvicorn logs redact it, but proxy and hosting logs require separate verification. Browser storage contains the user-provided bearer token; users should protect their browser profile and revoke credentials when needed.

No secrets, production credentials, or real malicious URLs were used in the test fixtures.

## Milestone 8 live browser/backend validation

- Chromium was run under Xvfb with a temporary extension profile and an isolated FastAPI server bound to `127.0.0.1`; the backend used a temporary SQLite database and a generated test account/token.
- Monitoring-off navigation created no browser event. After explicit opt-in in the test profile, one navigation event and one URL assessment were persisted for the test user; the controlled redirect hop was included. After opt-out, no additional navigation event or assessment was created.
- A user-clicked link downloaded a harmless loopback text fixture and generated one persisted download event. The stored event contained only the origin and bounded metadata; observed creation-time values were `extension=""`, `file_size=0`, `mime_type="text/plain"`, `danger="safe"`, and `state="in_progress"`. The test confirmed the local filename and file bytes were not persisted.
- Review found that a filename without a dot could cause the old extension extraction to derive a value from the full local path. Extraction now uses only the basename and accepts only bounded alphanumeric suffixes; focused tests cover path and extension edge cases.
- Popup opening still did not submit page text. This does not test the explicit summary button or a real Chrome toolbar gesture.
- Chrome's interactive site-permission dialog, actual permission denial/grant flow, forced worker termination, and persistent-profile erasure were not tested. No production data or credentials were used.
