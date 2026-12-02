# Privacy

## Browser collection

- Navigation monitoring is off by default. Enabling it requests optional HTTP/HTTPS site access through Chrome's permission flow.
- When enabled and signed in, the extension submits top-level navigation URLs and browser-observed redirect destinations for analysis. It submits a limited download event containing the origin and selected metadata (extension token when available, MIME type, size, Chrome danger/state); it does not send downloaded bytes or the local filename.
- Browser events and assessments are associated with the authenticated user. URLs may contain sensitive path/query data; do not enable monitoring on sites where this collection is inappropriate.
- No persistent content script is installed. Page text is read only after the user explicitly selects **Summarize page**. Opening the popup does not read page text.
- Content summaries are not queued for later upload. Other failed navigation/event requests may be kept in the bounded local offline queue until synchronization.
- The bearer token is stored in Chrome local storage. Protect the browser profile and revoke credentials when no longer needed.

## Persistence and retention

The backend stores user-scoped browser events, assessments, and (after explicit content-analysis requests) webpage text. Retention cleanup removes eligible user records according to each user's configured retention period. The Compose worker runs Celery Beat with a default hourly cleanup schedule; actual cleanup requires a healthy worker, database, and Redis. Single-process local development does not run that worker automatically. Authenticated users can also request their own retention cleanup through the API.

Extension local storage holds settings, cached analysis, sync state, and bounded pending requests. Use Chrome's extension storage/profile controls to clear local state. No automatic retention or deletion claim is made for deployment backups, browser profiles, or external infrastructure.

## External processing and evidence

The local content provider is the default. External LLM processing is optional, requires configuration and request-level consent, and sends the supplied text to that configured provider. URLhaus and PhishTank are disabled by default; enabling them can send submitted URLs to third parties and requires separate legal/terms approval.

Reputation stays unknown when there is no sourced provider evidence. Unknown/unavailable results are not benign verdicts. The offline ML artifact is not active: keep `NEXUS_ML_MODEL_ENABLED=false`.

For verification boundaries, see [PRIVACY_VALIDATION_REPORT.md](../PRIVACY_VALIDATION_REPORT.md) and [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
