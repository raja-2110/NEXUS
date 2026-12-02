# Development

## Requirements

- Python 3.12 (the pinned Pydantic/PyO3 dependency stack is not supported on the host's Python 3.14).
- Node.js and npm for dashboard and extension work.
- Chrome/Chromium and Xvfb for headless Playwright extension validation.
- Docker Compose is optional for PostgreSQL, Redis, worker, and dashboard integration.

Run local commands from the repository root unless noted. Copy `.env.example` to `.env` for configuration; never commit `.env`. For a SQLite-only backend, override the Compose-oriented database URL as shown below. The server binds to loopback:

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

Redis is optional for a single-process development backend; without it, shared rate limiting and WebSocket fan-out are unavailable and the local fallback applies.

## Dashboard

```bash
cd dashboard
npm ci
npm run dev
```

Vite binds to `127.0.0.1:5173`.

## Browser extension

```bash
cd browser-extension
npm ci
npm run build
```

Load the unpacked `browser-extension/` folder through `chrome://extensions`. Monitoring is off by default. Configure a test backend origin and test-user token in Options; do not use production credentials.

## Code and configuration constraints

- Keep `NEXUS_ML_MODEL_ENABLED=false` and threat-provider enable flags false during development and release-candidate validation.
- Never weaken TLS verification or the certificate destination/timeout restrictions.
- Do not use real malicious URLs; use reserved `.example` names and loopback fixtures.
- Keep extension site permissions optional and page-content access behind the explicit summary action.
- Treat Compose as local development only. Its host ports bind to `127.0.0.1`; do not expose them publicly.
