# Security Hardening Report — Milestone 7

## Reviewed controls

- **Authentication:** bearer JWT authentication is required on protected HTTP routes; WebSocket tokens are validated against the active user before accepting the socket.
- **Authorization/isolation:** persisted assessments and history queries are scoped to the authenticated user. WebSocket connections are grouped by user ID, and Redis channels are `nexus:ws:user:{id}`.
- **Input validation:** Pydantic request schemas validate API inputs. URL analysis is non-fetching. Certificate inspection has scheme, port, hostname, DNS-address, and timeout restrictions.
- **Rate limiting:** Redis-backed shared limits are configured for authentication, analysis, and mutations, with an in-process fallback during Redis outages.
- **CORS/CSRF:** CORS origins are explicit and wildcard origins are rejected in production. API authentication uses bearer tokens rather than ambient cookies; CSRF protections are therefore not applicable to the current API auth mechanism. Deployment proxy/TLS configuration remains external.
- **Secrets/logging:** production startup requires a non-default secret of minimum length; secret-file configuration is supported. Provider keys use secret settings. A live Uvicorn check found the WebSocket JWT in the server's accepted-connection log because it is passed in the query string. Added a narrow log filter for credential-like query parameters to Uvicorn's error/access loggers; a live follow-up verified the sentinel JWT was absent and `[REDACTED]` was logged. Redis warnings log only the exception type.
- **Extension privacy:** navigation monitoring defaults off; broad HTTP(S) host access is optional and requested only when configured. No content script is installed. Page text access remains in the explicit summary click handler.

## Validation and findings

Milestone 7 added two-user history isolation and log-redaction regression tests, then verified per-user WebSocket isolation across two live backend processes. The final regression results are listed in `MILESTONE_7_VALIDATION_REPORT.md`. Tests cover authentication requirements, duplicate event handling, rate-limit fallback, prompt-injection warnings, retention, and WebSocket synchronization/fan-out logic.

No comprehensive penetration test was conducted. Live Chrome permission prompts, active-navigation/redirect reporting, actual download event monitoring, production proxy/CORS behavior, and exhaustive secret-log scanning remain outstanding. No vulnerability-free claim is made.

## Milestone 8 release-candidate checks

- A live Chromium run against a temporary loopback FastAPI/SQLite instance verified one authenticated navigation event, one persisted assessment, redirect-hop analysis, and one persisted controlled download event; monitoring-off and opt-out produced no records. A separate two-user API test covers cross-user event-history isolation.
- The persisted download event contained only origin plus early event metadata. Chromium supplied `file_size=0` and `extension=""` at `downloads.onCreated`; file bytes and local filename were absent.
- Static review found that splitting the full download path on its last dot could send a truncated local path for names without an extension. The extension now extracts only a basename suffix that matches a bounded alphanumeric token; regression tests cover Unix/Windows paths, no suffix, dotfiles, and invalid/overlong extensions.
- Compose published ports now bind to `127.0.0.1`; `docker compose config -q` and a rendered-port check passed. The dashboard dev command now binds to loopback.
- Full backend regression passed 66 tests. Existing deprecation warnings remain; two scikit-learn `InconsistentVersionWarning`s show the offline artifact was serialized under 1.9.1 while the runtime dependency is 1.6.1. Inference remains disabled.
- Chrome interactive permission prompts, explicit toolbar summary gesture, forced worker termination, exhaustive log review, production CORS/proxy behavior, and penetration testing remain unverified. These checks do not constitute a security certification or production-readiness claim.

## Residual risks

- Redis Pub/Sub provides best-effort ephemeral delivery; it is not durable and no replay/acknowledged ordering guarantee exists across reconnects.
- WebSocket credentials remain in the URL query for compatibility. Uvicorn logs redact credential-like query values; proxies, CDNs, and other deployment components must independently avoid logging query strings or redact them.
- Some existing API and extension paths intentionally use deterministic local fallback when services are unavailable; callers must preserve the displayed unknown/unavailable state.
- Dependency and container image security scans were not repeated as part of this milestone.
