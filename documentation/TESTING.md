# Testing

Use Python 3.12 for backend tests. Run each command from the repository root:

```bash
(cd backend && PYTHONPATH=. .venv/bin/pytest -q -rs)
(cd dashboard && npm test && npm run build)
(cd browser-extension && npm test && npm run build)
(cd browser-extension && xvfb-run -a npm run test:browser)
docker compose config -q
python3.12 -m compileall -q backend/app backend/tests
git diff --check
```

The Playwright browser test normally uses an isolated mock API and loopback web fixture. To exercise a live FastAPI API, start a disposable backend bound to `127.0.0.1`, create a temporary test user, then set both:

- `NEXUS_BROWSER_LIVE_BACKEND_URL=http://127.0.0.1:<port>`
- `NEXUS_BROWSER_LIVE_BACKEND_TOKEN=<temporary test-user JWT>`

The test rejects a non-loopback backend host. It checks opt-in navigation, redirect analysis, assessment/event persistence, download-event delivery, and opt-out against the real API. Never pass a production JWT. The browser test does not automate Chrome's interactive permission dialog, a toolbar-action gesture, force-kill the service worker, or verify OS notification rendering.

The backend's two artifact-dependent tests locate `models/milestone3` relative to the repository, not the current working directory. When artifacts are absent, they are expected to skip; do not generate or activate an artifact merely to avoid skips.

External LLM and threat-provider services are not called. Controlled TLS tests use local fixtures; they do not establish public certificate coverage.
