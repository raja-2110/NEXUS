# NEXUS Release Readiness Report — Milestone 8

## Initial gap checklist

This short checklist records the outstanding state identified before Milestone 8 code/configuration changes:

- [ ] Run extension → live local FastAPI integration; existing active-monitoring evidence used a mock API.
- [ ] Exercise an actual controlled download; preserve manual-only status for Chrome permission, toolbar-summary, and forced-worker checks.
- [ ] Run complete test/build/Compose/compilation/whitespace checks and investigate skipped artifact tests without enabling ML.
- [ ] Review setup, architecture, security/privacy documentation, and local network binding.
- [ ] Recheck authentication/user scoping, SSRF/TLS, JWT logging, CORS/rate limits, and retention.
- [ ] Record precise release status and safe local demonstration guidance.

## Checklist outcome

- [x] Live loopback FastAPI integration and end-to-end persistence.
- [~] Actual controlled download event observed; initial size/extension fields were incomplete.
- [x] Full backend/dashboard/extension/Playwright/configuration checks run; artifact skips investigated and removed.
- [x] Setup/configuration and security/privacy documentation reviewed and updated.
- [x] Targeted security/privacy review completed; download path leak fixed and local ports constrained to loopback.
- [x] Release boundaries and safe demonstration documented.

`[~]` means the download event was observed, but Chrome's initial download metadata was incomplete and some interactive checks remain manual.

## Release decision

**Controlled release candidate only; not production-ready.** High-priority local integrations exercised in this milestone passed. Important Chrome UI, production operations, public TLS, scale, and artifact compatibility checks remain outstanding. No deployment/public exposure, model activation, or external provider activation occurred.

## Readiness classification

| Area | Status | Evidence / boundary |
|---|---|---|
| MV3 opt-in monitoring | **Verified** | Chromium test observed monitoring off → on → off. Disabled navigations created no event/assessment; opt-in navigation created one event and one assessment; opt-out created no additional records. |
| Extension to live backend | **Verified** | Playwright Chromium, real loopback FastAPI, generated test-user JWT, temporary SQLite, temporary extension/profile. No public host or real user credentials. |
| Redirect handling | **Verified** | A real controlled loopback HTTP redirect was observed; FastAPI analysis reported one redirect hop. This does not validate arbitrary cross-domain redirect behavior. |
| Event/assessment persistence and user scope | **Verified** | Live event/analysis persisted under the temporary authenticated user. Targeted backend tests also verified duplicate behavior and cross-user history isolation. |
| Download event privacy | **Partially verified** | A real controlled download produced one event containing only origin and limited metadata; filename and file bytes were absent. At `downloads.onCreated`, Chromium reported `extension=""` and `file_size=0`; final metadata/update behavior is unverified. |
| Popup privacy | **Verified** | Opening the popup did not submit page text. |
| Explicit summary action | **Not verified** | A toolbar-triggered popup and real `activeTab` gesture were not automated. |
| Chrome permission consent | **Not verified** | Test installed a temporary package with loopback permission and seeded enabled storage. Interactive grant/denial and options-page consent UX were not exercised. |
| Service-worker restart | **Partially verified** | Closing/reopening the persistent profile restored the extension and setting; forced termination/restart was not tested. |
| Authentication / user isolation | **Verified** | Backend tests require JWT and confirm event/history isolation; live browser requests used a generated temporary user. |
| SSRF / DNS rebinding / TLS | **Partially verified** | Controlled certificate states, bounded handshake, and private-address protections passed in prior milestones and the backend suite. Public certificate coverage, revocation, and production DNS/proxy behavior are not established. |
| WebSocket JWT redaction | **Partially verified** | Uvicorn log redaction passed a regression and live capture. Proxy, gateway, and hosting access logs were not tested. |
| CORS / CSRF | **Partially verified** | Explicit-origin CORS and bearer-token design were reviewed; CSRF is not applicable to the current non-cookie API authentication. Production proxy/CORS behavior remains untested. |
| Rate limiting | **Partially verified** | Backend regression and prior Redis checks passed. High-volume/load behavior and distributed fallback semantics were not measured in this milestone. |
| Retention / deletion | **Partially verified** | User-scoped cleanup and Compose Celery Beat schedule are covered by code/tests; production worker, backup retention, and deletion verification were not exercised here. |
| Compose exposure | **Verified** | Compose ports now bind to `127.0.0.1`; `docker compose config -q` passed and rendered port bindings were checked. No Compose services were started in this milestone. |
| Dashboard | **Partially verified** | Dashboard tests and production build passed. A live browser-to-dashboard rendering flow was not exercised. |
| ML | **Not applicable** | Inference remains disabled (`NEXUS_ML_MODEL_ENABLED=false`). Artifact tests pass but warn that serialization used scikit-learn 1.9.1 while runtime pins 1.6.1; do not activate until resolved and reviewed. |
| Threat providers | **Not applicable** | URLhaus and PhishTank remain disabled; no provider was called. |
| Comprehensive security certification | **Not verified** | This was a targeted regression review, not a penetration test or exhaustive audit. |

## Changes made

- Added optional loopback-only live FastAPI mode and actual controlled-download assertions to the existing Playwright test.
- Fixed repository-relative paths for two artifact-dependent tests. They previously skipped when pytest ran from `backend/`; no artifacts were created or changed.
- Fixed download-extension extraction to use only a validated basename suffix; added regression cases for Unix/Windows paths, no-extension names, dotfiles, and invalid/overlong suffixes.
- Bound Docker Compose published ports and the dashboard development server to loopback by default.
- Updated README and architecture, development, testing, security, privacy, deployment, and intelligence documentation for actual behavior and safe local use.
- Added release notes and a final test summary; updated progress, limitations, and historical validation reports.

The only extension runtime change is the basename-only download metadata fix. The browser test used a test-only loopback host permission; no production permission was broadened. No ML artifact, threat-provider setting, or public service was activated.

## Required configuration and environment variables

### Local SQLite development

- Python 3.12 and packages in `backend/requirements.txt`.
- `NEXUS_DATABASE_URL=sqlite:///./backend/nexus.db` overrides the Compose/PostgreSQL URL in `.env.example`.
- Set a local-only `NEXUS_SECRET_KEY`; never reuse it in production. Keep `NEXUS_ENVIRONMENT=development`.
- `NEXUS_ML_MODEL_ENABLED=false`, `NEXUS_THREAT_URLHAUS_ENABLED=false`, and `NEXUS_THREAT_PHISHTANK_ENABLED=false`.
- Redis is optional for single-process local API use; shared rate limiting and cross-process WebSocket fan-out require it.
- If dashboard access is needed, configure `NEXUS_CORS_ORIGINS=http://localhost:5173` (or the exact local origin being used).

### Local Compose

Copy `.env.example` to `.env`. Replace `NEXUS_SECRET_KEY` and `POSTGRES_PASSWORD`. `POSTGRES_DB` and `POSTGRES_USER` are configurable; Compose injects the Postgres/Redis service URLs into backend/worker. Keep model and provider flags disabled. Compose binds exposed ports to loopback and is for local development only.

### Production (not validated)

Production requires `NEXUS_ENVIRONMENT=production`, `NEXUS_SECRET_KEY` or `NEXUS_SECRET_KEY_FILE` containing at least 32 characters of strong secret material, exact restrictive `NEXUS_CORS_ORIGINS`, HTTPS termination, `NEXUS_REQUIRE_HTTPS=true` behind a trusted ingress, non-default DB credentials, a managed secret store, proxy log redaction, backups, retention policy, and operational/security review. Do not treat this report as deployment approval.

Other supported settings, including rate-limit values, certificate timeout, LLM provider/key/URL/model, provider credentials/timeouts, and cleanup interval are documented in `.env.example` and [SECURITY.md](documentation/SECURITY.md). External LLM use is optional and requires request consent; threat-provider calls remain disabled pending approval.

## Local setup and operation

From the repository root, see [README.md](README.md) for copyable commands. The backend runs on `127.0.0.1:8000`; dashboard development server on `127.0.0.1:5173`; the extension is built and loaded unpacked. Do not bind development servers to public interfaces.

Local Compose startup and shutdown:

```bash
cp .env.example .env
# Replace NEXUS_SECRET_KEY and POSTGRES_PASSWORD with local random values.
docker compose up --build
docker compose down
```

`docker compose down -v` deletes the persistent database volume. No Compose services were started during Milestone 8; only configuration and loopback port rendering were validated.

## Safe demonstration

1. Use a disposable local SQLite database, loopback-only API, generated test account, and temporary browser profile.
2. Keep ML/provider flags false. Use the existing Playwright controlled fixture and the live backend mode documented in [TESTING.md](documentation/TESTING.md).
3. Use only its harmless loopback page, redirect, and small text download. The harness stores no real-user token and does not visit external or malicious URLs.
4. Confirm monitoring starts off, enable only the test profile's loopback scope, then disable it and remove the test profile/database afterward.
5. For manual Chrome checks, use a harmless local site; do not inspect private or authenticated pages.

## Remaining release gates

- Interactive Chrome permissions (grant and denial), actual toolbar summary click, forced worker termination, and OS notifications.
- Complete download lifecycle/final metadata semantics.
- Live dashboard integration, production proxy/CORS/log handling, backups/deletion, and high-load/scale testing.
- Public TLS coverage and certificate revocation.
- Reconcile the Random Forest artifact's scikit-learn version warning before any consideration of activation.
- Independent security/penetration review and deployment approval.

See [FINAL_TEST_SUMMARY.md](FINAL_TEST_SUMMARY.md), [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md), and [RELEASE_NOTES.md](RELEASE_NOTES.md).
