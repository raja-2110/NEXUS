# NEXUS Milestone 8 — Final Test Summary

## Result

All required local regression commands passed. The release candidate remains **not production-ready** because Chrome UI permissions/summary behavior, forced service-worker termination, production infrastructure, public TLS, scale, and model artifact compatibility remain unverified.

## Environment

- Linux workspace.
- Python 3.12.3, backend virtual environment, FastAPI/Uvicorn 0.115.12/0.34.2.
- Node.js 24.22.2, npm 11.19.1.
- Playwright 1.65.2 with bundled Chromium 159 under Xvfb.
- Docker 29.9.2; local Compose configuration validated; no Compose services started during Milestone 8.
- OpenSSL 3.5.8; local TLS scenario evidence is from prior controlled milestones.
- Final post-fix live integration used a temporary SQLite database and a FastAPI process bound to `127.0.0.1:34801`. Redis, ML inference, and threat providers were not activated.

## Final regression

| Command | Result |
|---|---|
| `cd backend && PYTHONPATH=. .venv/bin/pytest -q -rs` | **66 passed, 0 skipped**, 5 warnings. |
| `cd dashboard && npm test && npm run build` | **2 tests passed**; TypeScript/Vite production build passed. |
| `cd browser-extension && npm test && npm run build && xvfb-run -a npm run test:browser` | MV3 manifest, API communication, and download-metadata privacy checks passed; TypeScript/esbuild build passed; Playwright Chromium mock-API run passed. |
| `docker compose config -q` | Passed. |
| Compose rendered-port check | Passed; backend, dashboard, Postgres, and Redis host ports all rendered with `host_ip=127.0.0.1`. |
| `python3.12 -m compileall -q backend/app backend/tests` | Passed. |
| `git diff --check` and explicit whitespace/final-newline check of release documentation | Passed. |

The rendered-port check command was:

```bash
docker compose config --format json | python3.12 -c 'import json,sys; c=json.load(sys.stdin); print({s:v.get("ports", []) for s,v in c["services"].items() if v.get("ports")})'
```

### Backend warnings and skips

The 5 warnings were:

1. Starlette `anyio.abc.BlockingPortal` deprecation.
2. FastAPI `on_event` deprecation (application startup registration).
3. FastAPI/Starlette `on_event` deprecation (framework registration).
4–5. scikit-learn `InconsistentVersionWarning` for serialized `DecisionTreeClassifier` and `RandomForestClassifier`: artifact scikit-learn version **1.9.1**, test/runtime version **1.6.1**.

There were no skipped tests. The earlier two artifact-dependent skips were caused by relative paths resolving from `backend/`; the test now locates artifacts relative to the repository. Targeted artifact validation was `cd backend && PYTHONPATH=. .venv/bin/pytest -q tests/test_phiusiil_baseline.py -rs`: **3 passed**, with the two scikit-learn warnings. Artifacts were not regenerated or enabled. The version warning remains a blocker to model activation.

## Live browser-to-backend validation

The browser test was run separately with:

```bash
NEXUS_BROWSER_LIVE_BACKEND_URL=http://127.0.0.1:34801 \
NEXUS_BROWSER_LIVE_BACKEND_TOKEN=<generated temporary test-user JWT> \
xvfb-run -a npm run test:browser
```

The backend command was `PYTHONPATH=. .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 34801 --log-level warning`, with an isolated `sqlite:////tmp/nexus-m8-final-WpOw2U.sqlite` database and environment flags keeping ML and threat providers disabled. A random test user/password was generated at run time; no credential/token is included in this report. The temporary server and SQLite files were stopped/removed after the run.

**Observed results:**

- Monitoring-off navigation: zero browser events and zero assessments persisted.
- Monitoring-on unique controlled URL: exactly one authenticated navigation event and one persisted assessment for the generated user.
- Controlled loopback redirect: assessment reported one observed redirect hop.
- Harmless user-clicked download: one actual browser download-start event and one persisted event.
- Monitoring disabled again: no additional navigation event or assessment.
- Download record contained origin and metadata only: `extension=""`, `file_size=0`, `mime_type="text/plain"`, `danger="safe"`, `state="in_progress"`. The test confirmed the local filename and file bytes were not persisted. Final size/extension after completion was not tested.
- Opening the extension popup did not submit page text. The explicit summary button was not clicked.
- The test used the real local FastAPI endpoints and temporary SQLite, not a mock API. It did not use the dashboard, external hosts, malicious URLs, or production credentials.
- The extension's basename-only download extension extractor passed regression tests for Unix and Windows paths, no-extension names, dotfiles, and invalid/overlong suffixes.

An initial temporary signup using an `.test` email domain received HTTP 422 from email validation; the harness then used a generated `example.com` test address and the live run passed. This was test-account input validation, not a product-code failure.

## Previously verified security/integration evidence

Prior Milestone 7 controlled tests verified two-process Redis fan-out/user isolation/reconnect, six local TLS states and bounded handshake timeout, and Uvicorn JWT query redaction. Milestone 8's full backend suite reran regression coverage. These results do not prove public TLS coverage, proxy log redaction, Redis durability/order under load, or production deployment security.

## Not exercised in this test run

- Interactive Chrome permission grant/denial; the Playwright test seeds monitoring and loopback access in its temporary extension package.
- Real extension toolbar gesture and explicit `activeTab` summary/content submission.
- Forced service-worker termination; profile close/reopen was checked instead.
- OS-level notification display; only the Chrome notifications API was checked.
- Dashboard browser integration against the live backend.
- Compose service startup, deployment, external provider calls, public TLS/revocation, or high-load tests.
