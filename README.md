# NEXUS

**NEXUS is a controlled release candidate for permission-controlled browser and website intelligence. It is not production-ready.**

NEXUS brings together a Chrome Manifest V3 extension, a versioned FastAPI backend, and a React dashboard. The project explores how browser-observed navigation, deterministic URL analysis, user-scoped history, and local-first content analysis can be presented as explainable evidence without treating an HTTPS lock icon, an unknown reputation, or an offline model score as a guarantee of safety.

## What it does

- Analyzes submitted URLs with deterministic features and explainable indicators.
- Preserves unknown/unavailable threat reputation rather than inventing benign findings.
- Inspects HTTPS certificate evidence using chain and hostname verification, bounded timeouts, supported ports, public-address filtering, and pinned resolved addresses.
- Stores user-scoped browser events and website assessments; supports history, trends, and dashboard views backed by the API.
- Offers local extractive summaries, topics, keywords, grounded Q&A, and comparison of supplied text.
- Provides a pluggable external LLM adapter, disabled by default and guarded by per-request consent.
- Supports opt-in MV3 navigation, browser-observed redirect, and limited download-metadata monitoring. Monitoring is off by default; page text is read only after the user explicitly selects **Summarize page**.
- Includes an offline, versioned Random Forest research artifact. Model inference remains disabled; offline metrics are not production performance claims.

URLhaus and PhishTank integrations remain disabled pending licensing/terms review.

## Architecture

NEXUS is a modular monolith: the API owns authentication, persistence, analysis, evidence correlation, and WebSocket synchronization. Redis backs shared rate limits, Celery tasks, and best-effort per-user WebSocket Pub/Sub in multi-process deployments. SQLite supports local development; Docker Compose configures PostgreSQL. The dashboard and extension use versioned REST endpoints; the extension also uses WebSockets for synchronization.

```mermaid
flowchart LR
    Browser[Chrome / Chromium]
    Extension[MV3 Extension<br/>opt-in monitoring]
    Dashboard[React Dashboard]
    API[FastAPI<br/>/api/v1]
    Analyzer[URL heuristics<br/>TLS evidence<br/>optional ML/provider]
    Content[Local content analysis<br/>optional consented LLM]
    DB[(SQLite local<br/>PostgreSQL Compose)]
    Redis[(Redis<br/>rate limits / PubSub / Celery)]
    Worker[Celery worker<br/>retention cleanup]

    Browser --> Extension
    Extension -->|authenticated REST| API
    Extension <-->|user-scoped sync| API
    Dashboard -->|authenticated REST| API
    API --> Analyzer
    API --> Content
    API --> DB
    API <--> Redis
    Worker <--> Redis
    Worker --> DB
    API -->|per-user Pub/Sub| Redis
```

### Technology stack

| Component | Technologies |
|---|---|
| Backend | Python 3.12, FastAPI, Pydantic, SQLAlchemy, Alembic, JWT |
| Persistence | SQLite for local use; PostgreSQL in Compose |
| Coordination / jobs | Redis, Celery; Redis Pub/Sub for best-effort WebSocket fan-out |
| Dashboard | React, TypeScript, Vite, Vitest |
| Browser integration | Chrome Manifest V3, TypeScript, esbuild, Playwright |
| TLS inspection | Python `ssl` and socket APIs with secure verification and constrained destination handling |
| ML research | scikit-learn artifacts and offline evaluation pipeline; inference disabled |

## Local installation and execution

Requirements: Python 3.12, Node.js/npm, and Chrome/Chromium for browser use. Headless Playwright tests also use Xvfb. Run from the repository root unless a command explicitly changes directory.

### 1. Backend with local SQLite

```bash
python3.12 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env

NEXUS_SECRET_KEY="$(python3.12 -c 'import secrets; print(secrets.token_urlsafe(48))')" \
NEXUS_DATABASE_URL=sqlite:///./backend/nexus.db \
NEXUS_ML_MODEL_ENABLED=false \
NEXUS_THREAT_URLHAUS_ENABLED=false \
NEXUS_THREAT_PHISHTANK_ENABLED=false \
PYTHONPATH=backend uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

The generated key applies only to this server process. Redis is optional for single-process local use; shared rate limiting, WebSocket fan-out, and scheduled cleanup require Redis and the worker.

### 2. Dashboard

In another terminal:

```bash
cd dashboard
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` to the backend at `http://localhost:8000`.

### 3. Browser extension

In another terminal:

```bash
cd browser-extension
npm ci
npm run build
```

In Chrome, open `chrome://extensions`, enable Developer mode, select **Load unpacked**, and choose the repository's `browser-extension/` folder. Create a test account through the API, then enter its backend URL and temporary token in extension Options. Monitoring remains off unless deliberately enabled through the extension's settings/permission flow.

### Docker Compose (local development only)

Copy `.env.example` to `.env`, replace the development secret and database password with local random values, and keep ML/providers disabled:

```bash
cp .env.example .env
# Edit .env and replace NEXUS_SECRET_KEY and POSTGRES_PASSWORD.
docker compose up --build
```

The published ports bind to loopback: API `127.0.0.1:8000`, dashboard `127.0.0.1:5173`, PostgreSQL `127.0.0.1:5432`, and Redis `127.0.0.1:6379`. Compose is a development setup, not a production deployment template.

Shutdown without deleting database data:

```bash
docker compose down
```

`docker compose down -v` removes the persistent database volume.

## Configuration reference

The complete example is in [.env.example](.env.example). Never commit `.env`, account tokens, provider keys, or production secrets.

| Variable | Purpose / safe default |
|---|---|
| `NEXUS_SECRET_KEY` | JWT signing secret; replace the example value. Production requires at least 32 characters of strong secret material. |
| `NEXUS_SECRET_KEY_FILE` | Optional path to a mounted secret file. |
| `NEXUS_DATABASE_URL` | SQLAlchemy database URL. Compose points to PostgreSQL; local instructions override with SQLite. |
| `NEXUS_REDIS_URL` | Redis URL for shared rate limits, Pub/Sub, and Celery. |
| `NEXUS_CORS_ORIGINS` | Comma-separated allowed browser origins; Compose example uses `http://localhost:5173`. |
| `NEXUS_ENVIRONMENT` | Runtime environment; local default `development`. |
| `NEXUS_REQUIRE_HTTPS` | Reject non-HTTPS requests when enabled behind correctly configured ingress. Default false for local development. |
| `NEXUS_RATE_LIMIT_AUTH_PER_MINUTE` | Authentication request limit; example default `10`. |
| `NEXUS_RATE_LIMIT_ANALYSIS_PER_MINUTE` | Analysis request limit; example default `30`. |
| `NEXUS_RATE_LIMIT_MUTATIONS_PER_MINUTE` | Other mutation request limit; example default `60`. |
| `NEXUS_CLEANUP_INTERVAL_MINUTES` | Celery Beat retention cleanup interval; example default `60`. |
| `NEXUS_AUTONOMOUS_ENABLED` | Global autonomous-action setting; default false. |
| `NEXUS_ML_MODEL_ENABLED` | Model inference switch; keep `false`. |
| `NEXUS_ML_MODEL_PATH` | Optional model artifact path. Do not configure for this release candidate. |
| `NEXUS_CERTIFICATE_TIMEOUT_SECONDS` | Bounded certificate inspection timeout; example default `3`. |
| `NEXUS_LLM_PROVIDER` | `local` by default; external provider is optional. |
| `NEXUS_LLM_API_KEY` | External LLM credential; leave empty unless separately approved/configured. |
| `NEXUS_LLM_API_URL`, `NEXUS_LLM_MODEL` | OpenAI-compatible provider endpoint/model configuration. |
| `NEXUS_THREAT_URLHAUS_ENABLED`, `NEXUS_THREAT_PHISHTANK_ENABLED` | Keep `false`; provider use requires legal/terms approval. |
| `NEXUS_THREAT_URLHAUS_AUTH_KEY`, `NEXUS_THREAT_PHISHTANK_APP_KEY` | Provider credentials; keep empty while integrations are disabled. |
| `NEXUS_THREAT_REQUEST_TIMEOUT_SECONDS` | Provider timeout; example default `4`. |
| `NEXUS_THREAT_MAX_RETRIES` | Provider retry limit; example default `1`. |
| `NEXUS_THREAT_CACHE_TTL_SECONDS` | Provider cache time-to-live; example default `300`. |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Compose PostgreSQL database identity and password; replace development password. |

An external LLM also requires per-request consent. No external service is contacted in the release-candidate test suite.

## Testing and verified results

Commands from the repository root:

```bash
(cd backend && PYTHONPATH=. .venv/bin/pytest -q -rs)
(cd dashboard && npm test && npm run build)
(cd browser-extension && npm test && npm run build)
(cd browser-extension && xvfb-run -a npm run test:browser)
docker compose config -q
python3.12 -m compileall -q backend/app backend/tests
git diff --check
```

Recorded Milestone 8 results:

- Backend: **66 passed, 0 skipped**, 5 warnings.
- Dashboard: **2 tests passed**, production build passed.
- Extension: MV3 manifest, API communication, and download metadata privacy tests passed; TypeScript/esbuild build passed.
- Playwright Chromium: passed with mock API and separately with live loopback FastAPI/temporary SQLite. Verified monitoring off/on/off, navigation, redirect analysis, persisted event and assessment, and an actual controlled download event.
- Compose configuration and rendered loopback port check passed; Python compilation and whitespace checks passed.

Warnings: 3 existing Starlette/FastAPI deprecations, plus two scikit-learn `InconsistentVersionWarning`s. The offline candidate artifact was serialized using scikit-learn 1.9.1 while runtime pins 1.6.1. Model inference was not enabled. Exact commands, environment, outcomes, and limits are in [FINAL_TEST_SUMMARY.md](FINAL_TEST_SUMMARY.md).

## Security and privacy

- HTTP routes require bearer JWTs except documented public auth/health endpoints. Histories/events are user-scoped.
- Certificate inspection verifies TLS chain and hostname, uses bounded timeouts, restricts ports, blocks private/reserved destinations, and connects to the validated resolved address. It does not follow redirects.
- URL analysis does not fetch arbitrary submitted pages. HTTPS is transport evidence, not proof of trust.
- Extension monitoring is off by default and requests optional host access when enabled. No persistent content script is installed. Page text is read only after the explicit summary action.
- Download telemetry excludes file bytes and local filename. Download-start metadata may be incomplete.
- Unknown reputation remains unknown. ML and threat feeds are disabled. External LLM processing is optional and per-request consent-gated.
- Uvicorn redacts credential-like query values; external proxies/logging layers still need their own redaction.

See [SECURITY.md](documentation/SECURITY.md), [PRIVACY.md](documentation/PRIVACY.md), and the [privacy validation report](PRIVACY_VALIDATION_REPORT.md).

## Known limitations

- Not production-ready: production ingress, proxy logging, backups, retention operations, and deployment security were not validated.
- Chrome's interactive permission prompts, toolbar-triggered summary, forced service-worker termination, and OS-level notifications remain unverified.
- Download metadata at event creation can have empty extension and zero file size; final download metadata is not validated.
- Dashboard/browser live end-to-end rendering was not tested.
- Public TLS coverage and certificate revocation are unknown; local fixtures do not establish public coverage.
- Redis Pub/Sub is ephemeral, best-effort, and has no replay/exactly-once guarantee.
- The candidate ML artifact/runtime scikit-learn version mismatch is unresolved; keep inference disabled.
- URLhaus/PhishTank remain disabled. Independent UCI 327 metrics were not generated because exact compatible features were unavailable.
- A comprehensive penetration test, high-load testing, and production privacy/deletion validation have not been performed.

Full details: [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [RELEASE_READINESS_REPORT.md](RELEASE_READINESS_REPORT.md).

## Safe demonstration

Use the controlled, loopback-only workflow in [DEMO_GUIDE.md](DEMO_GUIDE.md). Use disposable test data and a temporary browser profile. Do not use real malicious URLs, production credentials, private webpages, public network exposure, or enabled threat providers/model inference.

## Documentation map

- [Demo guide](DEMO_GUIDE.md) · [Interview preparation](INTERVIEW_PREPARATION.md)
- [Architecture](documentation/ARCHITECTURE.md) · [API](documentation/API_DOCUMENTATION.md) · [database schema](documentation/DATABASE_SCHEMA.md)
- [Development](documentation/DEVELOPMENT.md) · [testing](documentation/TESTING.md) · [security](documentation/SECURITY.md) · [privacy](documentation/PRIVACY.md)
- [Release readiness](RELEASE_READINESS_REPORT.md) · [final test summary](FINAL_TEST_SUMMARY.md) · [release notes](RELEASE_NOTES.md)
- [Model card](MODEL_CARD.md) · [model evaluation](MODEL_EVALUATION.md) · [TLS report](TLS_TEST_REPORT.md) · [WebSocket report](WEBSOCKET_SCALING_REPORT.md)

## Visual assets

The repository currently contains the extension icon but no product screenshots or pre-existing architecture image. The Mermaid diagram above is source documentation and renders on compatible GitHub Markdown views; no screenshot or diagram image is presented as a captured product UI.
