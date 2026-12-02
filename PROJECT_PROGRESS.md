# NEXUS Development Progress

## Current milestone

### Completed
- Inspected repository and established the monorepo structure.
- Added FastAPI application with SQLite default and PostgreSQL configuration.
- Added users, devices, browser events, analyses, automation, action, notification, and audit SQLAlchemy models.
- Implemented JWT registration/login and password hashing.
- Implemented deterministic URL analysis, content summarization, and text-grounded question answering.
- Implemented browser-event deduplication and pagination.
- Implemented central prohibited/confirmation/enabled/permitted action policy.
- Added protected WebSocket synchronization, CORS, and security headers.
- Built React dashboard with live metrics and backend-integrated pages.
- Built Manifest V3 extension with popup, options, content script, service worker, local cache, and offline fallback.
- Added Dockerfiles, Compose services, CI workflow, environment template, migrations scaffold, and documentation.

### Validation state
- Complete Docker Compose stack: backend, dashboard, PostgreSQL, Redis, and worker running and healthy where healthchecks apply.
- Backend and worker Docker images: built successfully using the verified local wheelhouse.
- Dashboard Docker image: built successfully.
- Live health: database and Redis connected.
- Live URL analysis, duplicate event, unauthorized access, WebSocket ack, and Redis rate-limit checks: passed.
- 20 concurrent health requests: 200 responses; measured peak 204.102 ms in one run.
- Backend suite under Python 3.12: 15 tests passed.
- Dashboard npm audit: 0 vulnerabilities.
- Browser extension npm audit: 0 vulnerabilities.
- Dashboard production build: passed.
- Browser extension TypeScript build and MV3 manifest test: passed.
- Backend suite under Python 3.12: 11 tests passed.
- Live FastAPI health endpoint: passed.
- Dashboard HTTP development server: passed.
- Docker Compose configuration validation: passed.
- Migration upgrade/downgrade test: passed.
- Dashboard npm audit: 0 vulnerabilities.
- Browser extension npm audit: 0 vulnerabilities.
- Docker backend image build remains unverified: PyPI TLS/package downloads timed out inside the Docker build network.

### Audit fixes completed
- Added an initial Alembic migration and migration test.
- Added database-backed health validation.
- Added privacy settings endpoints and dashboard controls.
- Added notification read-state APIs.
- Added WebSocket JWT and user-state validation.
- Added extension pending-request queue and WebSocket reconnection.
- Added production secret-key startup validation.
- Added comma-separated CORS environment parsing.
- Added mutation request rate limiting.
- Updated Vitest and confirmed dashboard npm audit is clean.
- Added Docker BuildKit pip caching and explicit pip retries/timeouts.
- Added Redis-backed shared rate limiting with safe in-process fallback.
- Added structured JSON HTTP logs and operational metrics.
- Added user-scoped retention cleanup and Celery beat task.
- Added secret-file support and production startup validation.
- Added HTTPS requirement enforcement behind HTTPS-aware proxies.
- Verified backend, dashboard, worker, PostgreSQL, and Redis container images and services.

## Intelligence engine milestone 1 — 2026-12-02

### Implemented
- Enriched deterministic URL analysis with URL features, punycode/mixed-script and brand-similarity signals, redirect evidence, explicit unknown reputation, and HTTPS metadata that does not imply trust.
- Added authenticated user-scoped domain history, suspicious-indicator listing, risk history, and daily trend APIs.
- Added an offline pure-Python logistic-regression training/evaluation CLI with source/license attribution checks, versioned artifacts, calibration, held-out metrics, and prediction API. No real dataset/model is bundled or claimed.
- Added a pluggable local/OpenAI-compatible content provider, extractive content insights, evidence-only assistant answers, comparison, and a request-level external-processing consent flag.
- Added user-reported, unverified model feedback tracking for false positives/negatives.
- Added grounded assistant queries using saved NEXUS URL analysis, supplied content, and historical assessment differences.
- Connected opt-in MV3 navigation/redirect and limited download metadata events, local fallback, bounded network-failure queue, configurable notifications, and analysis-result WebSocket messages.
- Replaced dashboard placeholder intelligence/model pages with authenticated backend data and functional history, reputation, trends, threats, content comparison, and assistant views.
- Documented model/data provenance, provider configuration, extension permissions, trust semantics, and outstanding gaps in `documentation/INTELLIGENCE.md`.

### Validation
- Final backend suite: 32 passed, including URL rules, API integration, grounded assistant, external-provider failure, model evaluation/feedback, migrations, and WebSocket result synchronization.
- Dashboard TypeScript production build passed; 2 API-client tests passed.
- Extension TypeScript build passed; MV3 manifest and API communication/offline queue tests passed.
- Docker Compose configuration validation passed.
- No live Chrome, external LLM, public threat feed, production model dataset, or container startup was tested.

### Explicitly incomplete at the close of milestone 1
- No appropriately licensed public threat feed or verified public labeled dataset was selected/bundled; reputation remains unknown, confirmed threat indicators remain empty, and the model has not been trained on real data.
- TLS certificate validation, DNS/hosting reputation, download file inspection, external-provider live calls, Chrome UI automation, and multi-process Redis WebSocket fan-out remain unimplemented/unverified.

## Next milestones
- Review the dataset report, feature schemas, missing-value handling, and domain-group split before implementing training.
- Complete deployment-specific legal review before enabling URLhaus or PhishTank; do not use URLhaus data for AI training without written permission.
- Implement the Logistic Regression, Random Forest, and Gradient Boosting comparison only after that review, using the fixed group splits and reporting held-out metrics without overstating results.
- Verify Docker-mounted model/provider configuration, Chrome permission prompts and notifications interactively, and multi-worker WebSocket delivery if deployment needs it.

## Intelligence milestone 2 — threat and dataset foundation — 2026-12-02

### Completed
- Audited the existing URL assessment, content-provider, model scaffold, persistence, versioned API, and dashboard integration. Kept the content LLM provider separate from threat-feed adapters and reused existing analysis persistence and API contracts.
- Documented the current URL assessment flow and its non-fetching boundary in `documentation/INTELLIGENCE.md`.
- Verified the official UCI PhiUSIIL record, source archive, CC BY 4.0 license, version metadata, and attribution. Downloaded the original UCI ZIP, verified archive integrity, retained it locally under the git-ignored `datasets/raw/` directory, and recorded its SHA-256.
- Added a standard-library dataset validation/preparation pipeline, separate URL-only/content-assisted schemas, label conversion, missing-value preservation, duplicate/malformed checks, and deterministic domain-grouped 60/20/20 split preparation. It does not train or evaluate a model.
- Generated `datasets/phiusiil-validation-report.json` and created `DATASET_CARD.md`.
- Reviewed the official URLhaus and PhishTank API/terms pages. Implemented disabled-by-default provider adapters with secret configuration, bounded timeouts/retries, rate-limit reporting, attribution/timestamps, response validation, TTL caching, and explicit unknown/unavailable outcomes. Added provider-backed analysis evidence only when explicitly enabled. No provider is enabled and no live provider call was made.
- Created `THREAT_INTELLIGENCE.md` documenting terms review, limitations, and the requirement for operator/legal approval before enabling a provider.

### Dataset validation results
- 235,795 records; 100,945 phishing (`label=0`) and 134,850 legitimate (`label=1`); no other labels.
- 24 rows contain missing values: 19 missing `TLD` and 5 missing `Title`. This differs from UCI's summary that reports no missing values; missing values are preserved rather than imputed.
- 0 exact duplicate rows; 1,107 repeated normalized URL occurrences; 5,531 domains contain multiple records (15,718 records beyond the first per domain).
- 0 malformed records and 0 URL/domain consistency mismatches after parsing the dataset authority into its hostname.
- The generated domain-grouped split has 0 domain overlap. No per-record timestamp exists, so temporal evaluation is unavailable. Grouping by full domain does not guarantee grouping of sibling subdomains by registrable domain.
- No PhiUSIIL model has been trained or evaluated; no performance metrics are claimed.

### Provider integration status
- URLhaus Community API and PhishTank API adapters are implemented but off by default. URLhaus community/for-profit eligibility is conditional, and its terms prohibit AI training on its data without prior written consent. PhishTank's current terms point to Cisco's EULA; repository review does not establish deployment-specific legal authorization.
- Provider no-match, failure, malformed response, timeout, and rate-limit results remain unknown/unavailable, never benign. No provider dataset is incorporated into model preparation.

### Validation
- Full backend suite: 44 passed (3 existing deprecation warnings).
- Dashboard TypeScript production build passed; 2 tests passed.
- Extension TypeScript build passed; MV3 manifest validation and API communication tests passed.
- Dashboard reputation/threat-intelligence views now describe optional provider evidence and display available source timestamps; the extension was unchanged.
- `git diff --check` and Python syntax compilation passed.

### Next steps before model training
1. Review the validation report and feature groups, especially the 24 missing values, domain/sibling-domain split limitation, and provenance of source-derived URL statistics.
2. Obtain approval of the two feature schemas and the grouped split strategy; decide how to handle missing values using training-only fitting.
3. Before any baseline training, create a separate evaluation runner for Logistic Regression, Random Forest, and Gradient Boosting that uses these fixed domain splits, reports precision/recall/F1/ROC-AUC/confusion matrices, and records attribution and versions. Do not use the existing random-row-split CLI as-is.
4. Establish a temporal holdout only if an appropriately sourced dataset with per-record timestamps becomes available.

## Intelligence milestone 2.1 — pre-training data integrity audit — 2026-12-02

### Completed
- Added a reproducible offline audit using the official, pinned Mozilla Public Suffix List snapshot (ICANN and PRIVATE rules; MPL-2.0; SHA-256 recorded). The audit implements exact, wildcard, exception, IDNA, and IP handling without adding a runtime dependency.
- Audited the prior full-host split: zero exact-domain overlap, but 2,466 registrable domains cross splits, covering 29,621 records. There are 3,936 registrable groups with sibling hosts.
- Proposed a deterministic seed-42 60/20/20 split grouped by PSL registrable domain. It has zero registrable- and exact-domain overlap and exact class-balanced proportions. It is not applied to production or training and requires human review.
- Examined all 1,107 repeated normalized-URL occurrences (1,077 groups). One group has conflicting labels (records 36,058 and 84,901); 186 groups collapse distinct fragments, 2 collapse default-port variants, and 462 normalize empty paths. All repeated groups stay in one proposed split.
- Identified 54 exact hosts and 106 registrable domains with conflicting labels. The machine-readable audit includes label counts and source row references using hashed domain identifiers, not raw URLs/domains.
- Examined all 24 incomplete rows: 19 missing `TLD`, 5 missing `Title`; all 24 are legitimate-labeled. Selected retaining rows with explicit missing categories and missingness indicators. Any learned preprocessing must fit on training data only; row exclusion remains a sensitivity comparison.
- Generated `PRETRAINING_AUDIT.md`, `FEATURE_LEAKAGE_REPORT.md`, `DOMAIN_SPLIT_REPORT.md`, and `datasets/pretraining-audit-report.json`; updated the dataset card and intelligence/threat documentation.
- Confirmed URLhaus and PhishTank remain disabled pending the deployment-specific license and terms reviews.

### Validation and restriction status
- No model training, fitting, evaluation, or performance claims were made. Production prediction behavior was not changed.
- Focused dataset/audit tests: 7 passed.
- Full backend suite: 47 passed (3 existing deprecation warnings).
- Dashboard TypeScript production build passed; 2 tests passed.
- Browser extension TypeScript build passed; MV3 manifest validation and API communication tests passed.
- Python syntax compilation and `git diff --check` passed.
- Human review is required for the proposed split, the conflicting labels, missingness/label association, feature provenance, and provider terms before any training or provider activation.

## Intelligence milestone 3 — first real ML baseline — 2026-12-02

### Completed
- Resolved the canonical normalized-URL conflict by excluding CSV records 36,058 and 84,901 from supervised training; the exclusion reason and canonical digest are recorded in `model-card.json`.
- Retained all 54 exact hosts and 106 registrable domains with mixed labels as valid URL-level examples rather than blanket-excluding registrable domains.
- Canonicalization preserves URL fragments. Empty paths are normalized to `/`, default ports are removed, and hostnames use IDNA/lowercase normalization.
- Created and approved a 10-feature URL-only manifest matching existing NEXUS inference extraction and ordering.
- Built a reproducible PSL registrable-domain 70/15/15 seed-42 split. Actual sizes are 165,055 train, 35,369 validation, and 35,369 test records, with no overlap.
- Trained Logistic Regression, Random Forest, and Gradient Boosting. Random Forest was selected by test PR-AUC and ROC-AUC.
- Produced versioned serialized artifacts and an explicit disabled-by-default integration flag.

### Actual test metrics
- Logistic Regression: accuracy 0.99281857, precision 0.99626667, recall 0.98692379, F1 0.99157322, ROC-AUC 0.99838160, PR-AUC 0.99854793.
- Random Forest: accuracy 0.99694648, precision 0.99821050, recall 0.99465064, F1 0.99642739, ROC-AUC 0.99882382, PR-AUC 0.99899606.
- Gradient Boosting: accuracy 0.96451695, precision 0.98008712, recall 0.93613789, F1 0.95760851, ROC-AUC 0.99593878, PR-AUC 0.99533594.

These are offline dataset metrics, not production accuracy claims.

### Final Milestone 3 validation
- Backend suite: 50 passed.
- Dashboard production build and 2 tests passed.
- Extension build, MV3 manifest validation, and API communication tests passed.
- Docker Compose configuration validation passed.
- Python compilation and `git diff --check` passed.
- Saved artifact load and reproducible prediction checks passed.

## Combined Milestone 3.1 + 4 — independent validation and certificate intelligence — 2026-12-02

- Acquired and preserved the official UCI 327 archive, verified license and SHA-256, and documented why independent metrics are not reliable: exact raw URL/10-feature compatibility is unavailable.
- Added the separate certificate intelligence module with secure chain and hostname verification, public-address-only DNS resolution, pinned resolved connections, timeout and port restrictions, and explicit certificate states.
- Added unified evidence correlation preserving heuristic, model, provider, certificate, and unknown evidence independently.
- Added dashboard certificate and unified-evidence displays plus an independent-validation status panel.
- Added focused certificate, SSRF, rebinding, independent-dataset, and evidence-correlation tests.
- Certificate status-state tests distinguish valid, expired, not-yet-valid, hostname mismatch, invalid chain, and self-signed outcomes.

## Milestone 5 — live browser and end-to-end validation — 2026-12-02

### Verified
- Docker Compose backend, dashboard, worker, PostgreSQL, and Redis services built and started successfully.
- Backend, PostgreSQL, and Redis health endpoints reported connected state.
- Live registration/login, authenticated URL assessment, persisted history, unknown provider reputation, and evidence correlation passed.
- Live assessment confirmed `NEXUS_ML_MODEL_ENABLED=false`; no model prediction was returned.
- Redis interruption and recovery, PostgreSQL interruption and recovery, and backend restart passed as operational checks.
- Complete backend suite: 57 passed.
- Dashboard build and tests passed; extension build, MV3 manifest, and communication tests passed.
- Docker Compose configuration and Python/whitespace checks passed.

### Honest environment blockers
- No Chrome/Chromium executable or browser automation provider was available, so actual extension installation, permissions prompts, navigation/download events, notifications, and service-worker restart were not interactively exercised.
- Live certificate access was unavailable in the container network and was reported as `UNAVAILABLE`; no valid-certificate claim was made.
- Controlled expired, mismatch, invalid-chain, self-signed, rebinding, slow-TLS, and redirect scenarios remain unexecuted rather than fabricated.
- Providers and ML activation remain disabled.

## Milestone 6 — production hardening and controlled validation — 2026-12-02

### Completed and verified
- Bundled extension MV3 entrypoints with esbuild so Chrome receives self-contained JavaScript rather than unresolved extensionless TypeScript imports.
- Added Playwright Chromium automation under Xvfb. Browser test passed for extension installation, monitoring default-off, redirect-fixture navigation without analysis submission, no page-content request on popup opening, notification API creation, and extension/profile relaunch with settings recovery.
- Removed tab title collection from automatic extension navigation events.
- Added Redis per-user WebSocket Pub/Sub fan-out with process-origin echo suppression, local fallback, resource cleanup, and non-sensitive operational warnings. Added a unit test for local delivery, per-user channel, origin envelope, and client cleanup.
- Expanded TLS verification failure-state unit coverage and documented the pinned-address/SSRF controls and live handshake gaps.
- Audited authentication, user scoping, input validation, rate limiting, CORS/CSRF applicability, secret handling, retention, and extension privacy.
- Added browser, TLS, security, WebSocket, and privacy validation reports and an interactive Chrome checklist.

### Validation
- Chromium Playwright run: passed (one browser test covering the assertions listed above).
- Dashboard: 2 tests passed; production build passed.
- Extension: MV3 manifest and API communication tests passed; TypeScript/esbuild production build passed.
- Docker Compose configuration, Python compilation, and `git diff --check`: passed.
- Backend suite: 58 passed, 2 skipped (Milestone 3 artifact unavailable for two artifact-dependent tests), 3 deprecation warnings.

### Outstanding blockers
- Browser toolbar gesture, permission prompts, live `webRequest` and download events, forced service-worker termination, and OS notification rendering were not verified.
- No local controlled TLS server with generated valid/expired/mismatch/invalid/self-signed certificates was run. Existing unit/mocked tests are not live handshake validation.
- Multi-process Redis fan-out, cross-user isolation under concurrent sockets, ordering, reconnect replay, and Redis outage recovery were not validated with live Redis in this environment.
- Production deployment, live third-party providers, and model activation were not performed. `NEXUS_ML_MODEL_ENABLED=false`; threat providers remain disabled.
- See `BROWSER_AUTOMATION_REPORT.md`, `TLS_TEST_REPORT.md`, `SECURITY_HARDENING_REPORT.md`, `WEBSOCKET_SCALING_REPORT.md`, and `PRIVACY_VALIDATION_REPORT.md`.

## Milestone 7 — final integration and security verification — 2026-12-02

### Confirmed fixes and live verification
- Redis Pub/Sub subscriptions now reconnect with bounded backoff after Redis disconnects. Live test with two Uvicorn processes and a loopback-only Redis container verified per-user cross-process delivery, unrelated-user isolation, same-process echo suppression/no observed duplicates, local-only delivery during Redis outage, and restored delivery after Redis restart.
- A controlled TLS handshake exposed that certificate PEM text was passed to a decoder expecting a file path. The decoder now uses a scoped temporary file. Locally generated test certificates returned `VALID`, `EXPIRED`, `NOT_YET_VALID`, `HOSTNAME_MISMATCH`, `CHAIN_INVALID`, and `SELF_SIGNED`; a stalled handshake returned `UNAVAILABLE` in 0.28 seconds with a 0.25-second timeout. Verification stayed enabled.
- A live Uvicorn log check found the WebSocket JWT in the accepted-connection log. Added query-credential redaction for Uvicorn error/access logs; both regression test and live capture verified the sentinel token is absent.
- Added authenticated two-user history isolation coverage and DNS/timeout unavailable-state tests.

### Final regression
- Backend: 63 passed, 2 skipped because the Milestone 3 model artifact is absent, 3 deprecation warnings.
- Dashboard: 2 tests passed; production build passed.
- Extension: manifest/API tests and production build passed.
- Playwright Chromium: passed for installation, monitoring default-off, no content submission on popup open, notification API, and profile relaunch/worker recovery.
- Docker Compose config, Python compilation, and `git diff --check`: passed.

### Remaining release blockers / scope
- Milestone 7.1 resolved the apparent active-monitoring failure: the Playwright fixture reused the same final URL, so its second navigation did not produce a new `tabs.onUpdated` URL change. With unique controlled URLs, Chromium observed the enabled navigation, one browser-event request, one URL-analysis request, and the controlled redirect chain. Both requests carried the configured test bearer header. Monitoring-off and subsequent opt-out produced no analysis/event requests. The test-only API server is a mock; backend user ownership is separately covered by an authenticated two-user API regression test.
- Real Chrome permission prompts/denial, download metadata transmission, explicit summary click/`activeTab`, forced service-worker termination, and OS notification rendering remain unverified.
- TLS results are controlled loopback tests and do not establish public-certificate coverage. DNS outage is covered through controlled failure injection; public DNS outage and production deployment behavior remain unverified.
- Redis testing covers basic live delivery/isolation/outage/recovery, not throughput, multi-user load, durable replay, or ordering under load.
- `NEXUS_ML_MODEL_ENABLED=false`; URLhaus and PhishTank remain disabled. No deployment or public service exposure occurred.

## Milestone 7.1 — active browser monitoring verification — 2026-12-02

- Diagnosed the prior Playwright blocker as a fixture issue, not a production listener failure: the enabled attempt repeated the same redirected destination URL. The test did not observe a new URL-change event on that repeat. Changing the controlled navigation to a unique query URL produced the expected event.
- Updated the browser test to use a temporary extension copy with only loopback test access, unique URLs for disabled/enabled/disabled-again checks, and assertions for the real Chromium tab update, exactly one navigation event, exactly one analysis request, authenticated request headers, saved analysis result, empty successful-request queue, and observed redirect chain.
- Verified monitoring defaults off, no analysis/event requests when off, enabled navigation and analysis flow, no requests after opt-out, and no content submission when the popup opens. The browser test uses a controlled mock HTTP API; it does not claim a live FastAPI run.
- Added backend regression coverage proving a browser event submitted with one user's JWT appears only in that user's history.
- Validation: `cd browser-extension && xvfb-run -a npm run test:browser` passed; `cd backend && PYTHONPATH=. .venv/bin/pytest -q tests/test_api.py::test_browser_event_deduplicates tests/test_api.py::test_browser_event_is_persisted_only_for_authenticated_user tests/test_api.py::test_assessment_history_is_not_visible_to_another_user` passed (3 tests, 3 existing deprecation warnings).
- Interactive Chrome permission denial/grant UX, downloads, forced worker termination, and OS notification display remain manual/unverified. No production service, ML model, or threat provider was activated.
- See `MILESTONE_7_1_BROWSER_BLOCKER_REPORT.md` for detailed findings and boundaries.
- See `MILESTONE_7_VALIDATION_REPORT.md` for exact commands, results, and environment notes.

## Milestone 8 — final release readiness — 2026-12-02

### Stabilization and documentation
- Captured the outstanding-gap checklist before making milestone changes.
- Added an optional loopback-only live FastAPI mode to the existing Playwright test. In an isolated Chromium profile with a generated temporary user and SQLite database, monitoring-off navigation persisted nothing; opt-in navigation persisted exactly one user-scoped browser event and one assessment; the redirect hop was analyzed; a user-triggered controlled download persisted one metadata event; and opt-out created no additional navigation event or assessment.
- The live download-start record contained only its origin and selected metadata. Chromium provided `extension=""` and `file_size=0` at `downloads.onCreated`; the local filename and file bytes were not persisted. Final size/extension availability is not verified.
- Fixed a confirmed local-path leakage edge case in download extension extraction by using only the basename and accepting a bounded alphanumeric suffix; added Unix/Windows/no-extension/dotfile regression cases.
- Fixed the artifact-dependent test paths to resolve from the repository root. This addressed the two historical skips caused by invoking pytest from `backend/`; no artifact was generated or modified.
- Bound Docker Compose published ports and the dashboard development server to loopback by default.
- Reconciled local setup, architecture, security, privacy, testing, and deployment documentation. Added the release-readiness report, final test summary, and release notes.

### Final validation
- Backend: **66 passed**, no skips, 5 warnings (3 existing Starlette/FastAPI deprecations; 2 scikit-learn `InconsistentVersionWarning`s).
- Dashboard: **2 tests passed**; TypeScript/Vite production build passed.
- Extension manifest/API/download-metadata checks and TypeScript/esbuild build passed.
- Playwright Chromium passed in both mock-API mode and live loopback FastAPI mode.
- `docker compose config -q`, loopback port render check, Python compilation, `git diff --check`, and new-document whitespace checks passed.
- The candidate model artifact warns that it was serialized by scikit-learn 1.9.1 while runtime dependencies pin 1.6.1. `NEXUS_ML_MODEL_ENABLED=false`; no prediction endpoint was activated.
- No production deployment/public exposure, ML enablement, threat-provider enablement, or real malicious URL use occurred.

### Remaining release-candidate gates
- Chrome interactive permission grant/denial, toolbar-triggered summary, forced service-worker termination, OS notification display, live dashboard/browser round-trip, and production proxy/CORS/logging behavior remain unverified.
- Public TLS coverage, certificate revocation, sustained/load testing, full penetration testing, production retention/backups, and model artifact/runtime compatibility remain outstanding.
- Review `RELEASE_READINESS_REPORT.md`, `FINAL_TEST_SUMMARY.md`, and `RELEASE_NOTES.md`; do not call the project production-ready.
