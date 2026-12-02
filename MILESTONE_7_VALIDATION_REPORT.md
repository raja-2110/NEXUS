# Milestone 7 — Final Integration and Security Verification

## Summary

Milestone 7 found and fixed two functional defects and one sensitive-log exposure:

1. Redis Pub/Sub subscriptions did not recover after an established connection was interrupted.
2. The TLS certificate decoder was passed PEM contents where it requires a filesystem path, causing successful handshakes to appear `UNAVAILABLE`.
3. Uvicorn's accepted WebSocket log included the JWT passed in the existing query parameter.

The Redis and TLS fixes passed live controlled checks. Uvicorn query-credential redaction passed both a regression test and a live server-log check. No ML or external threat provider was enabled; no service was deployed or exposed publicly.

## Workstream results

### Redis multi-process WebSockets

**Environment:** Docker Redis 7 Alpine bound to `127.0.0.1` on a temporary port, two local Uvicorn processes, and one temporary SQLite database. Test accounts and assessment URLs used reserved `.example.test` domains; no external URL was fetched.

**Checks that passed:**

- An event submitted to process A reached the same authenticated user connected to processes A and B.
- A second user's WebSocket did not receive the event.
- No same-process Redis echo or duplicate event was observed on either intended connection.
- With Redis stopped, the API response and same-process WebSocket delivery remained available; the other process correctly received no event.
- After restarting Redis, the existing subscriber reconnected and the next event reached the intended user connections once; the unrelated user remained isolated.

The first live attempt exposed the reconnect defect. After adding a retry/resubscribe loop with bounded exponential backoff, the complete live sequence passed. Redis container, API processes, and temporary DB were cleaned up. This was an actual two-process/Redis run, not a mock. It does not establish throughput, durable replay, or ordering guarantees under load.

The command orchestration was an inline Python harness run from `backend/`; it created a loopback-only Redis container (`docker run -d --name <temporary-name> -p 127.0.0.1:<temporary-port>:6379 redis:7-alpine redis-server --save "" --appendonly no`), launched two Uvicorn processes, and exercised their HTTP/WebSocket endpoints.

### Controlled TLS

**Environment:** OpenSSL 3.5.8; local generated CA/leaf certificates and TLS servers bound to loopback. The test resolver was explicitly pinned to `127.0.0.1` for the controlled handshake. The TLS client trust context included only the generated test CA and asserted both `CERT_REQUIRED` and hostname checking remained enabled.

| Case | Observed state |
|---|---|
| Trusted certificate with matching SAN | `VALID` |
| Expired certificate | `EXPIRED` |
| Not-yet-valid certificate | `NOT_YET_VALID` |
| Trusted chain with mismatched hostname | `HOSTNAME_MISMATCH` |
| Certificate with untrusted issuer | `CHAIN_INVALID` |
| Self-signed certificate | `SELF_SIGNED` |
| Accepted TCP connection with stalled TLS handshake | `UNAVAILABLE` in 0.28 s for a 0.25 s timeout |

The valid result included issuer, SAN, and validity dates. A decoder-input defect found by this exercise was fixed with a scoped temporary PEM file. Unit tests also verify DNS failure and timeout outcomes are `UNAVAILABLE`, not `VALID`, and reject localhost/private destinations and private DNS answers.

These are controlled local tests, not public-certificate coverage. Public DNS outage, a live production DNS rebinding attempt, certificate revocation, and external certificate retrieval remain unverified. Revocation stays `UNKNOWN`.

A reproducible valid-certificate handshake regression is in `backend/tests/test_certificate_intelligence.py`; the six-state and slow-handshake integration checks were additionally run using a temporary OpenSSL harness from `backend/`.

### Browser validation

Command:

```bash
cd browser-extension
npm test
npm run build
xvfb-run -a npm run test:browser
```

The Milestone 7.1 follow-up established that the apparent active-monitoring failure was a Playwright fixture issue: it repeated the same final URL already visited in the disabled case, and the second visit produced no new `tabs.onUpdated` URL-change event. With unique controlled URLs, Playwright observed one authenticated navigation-event request, one URL-analysis request, the controlled redirect chain, and the stored analysis result. Monitoring-off and subsequent opt-out generated no analysis/event requests. A targeted backend regression separately verified that an event is persisted only to the authenticated user's history.

The Playwright API endpoint is mocked; this does not establish a live browser-to-FastAPI database round trip. Real Chrome permission prompts/denial, `downloads.onCreated` metadata transmission, explicit summary click/activeTab access, forced worker termination, and OS-level notification display remain unverified/manual checks.

No simulated extension event is represented as a real browser event.

### Targeted security regression

- Added two-user HTTP history isolation coverage.
- Live Redis testing verified user-scoped WebSocket event delivery across processes.
- Existing certificate tests verify private/localhost rejection and mocked private DNS answers; controlled TLS tests retain chain and hostname verification.
- Existing tests cover authentication requirement, rate-limit fallback, retention cleanup, and validation paths.
- A live Uvicorn check showed that its WebSocket accepted-connection log included the JWT query parameter. Added a narrow credential-query redaction filter to Uvicorn error/access logs. A real follow-up log capture confirmed the sentinel JWT was absent and `[REDACTED]` was present; a focused unit test protects the behavior.
- WebSocket credentials remain in the query string for compatibility. Reverse proxies and hosting access logs must independently redact query strings.
- No comprehensive penetration test, exhaustive secret scan, or production proxy/CORS test was performed.

## Final regression commands and results

| Command | Result |
|---|---|
| `cd backend && PYTHONPATH=. .venv/bin/pytest -q -rs` | **63 passed, 2 skipped, 3 warnings**. Skips: two artifact-dependent tests because the Milestone 3 model artifact is absent. Warnings: Starlette `BlockingPortal` deprecation and FastAPI `on_event` deprecations. |
| `cd dashboard && npm test -- --run && npm run build` | **2 tests passed**; TypeScript/Vite production build passed. |
| `cd browser-extension && npm test && npm run build && xvfb-run -a npm run test:browser` | Manifest/API tests passed; TypeScript/esbuild build passed; Playwright Chromium passed the assertions listed above. |
| `docker compose config -q && python3.12 -m compileall -q backend/app backend/tests && git diff --check` | Passed. |

Environment: Linux; Python 3.12.3 backend virtual environment; Node 24.22.2/npm 11.19.1; Playwright Chromium 159 under Xvfb; Docker 29.9.2; OpenSSL 3.5.8.

### Milestone 8 follow-up to historical skips

The two artifact-dependent skips above were caused by tests resolving `models/milestone3` relative to the `backend/` working directory. The artifacts exist at the repository root. Milestone 8 anchored those test paths to the test file/repository root; both tests now run and pass when invoked from `backend/`. Loading emits scikit-learn `InconsistentVersionWarning` because the artifact records scikit-learn 1.9.1 while the pinned runtime is 1.6.1. The model remains disabled; no artifact was regenerated or activated.

## Release status and remaining limitations

Milestone 7 and 7.1 validations do not establish production readiness. Active navigation analysis is verified in controlled Playwright Chromium with explicit monitoring state and loopback test access, but interactive Chrome permissions and download/summary flows remain outstanding. Redis Pub/Sub is ephemeral and has no replay guarantee. TLS verification was tested only with local certificates; no public coverage or revocation status is claimed. Proxy logging and production deployment settings still require environment-specific verification.

`NEXUS_ML_MODEL_ENABLED` remains false. URLhaus and PhishTank remain disabled. No deployment, public listener, real malicious URL, or third-party threat lookup was used.
