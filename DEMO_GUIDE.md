# NEXUS Local Demonstration Guide

NEXUS is a controlled release candidate, not a production service. This guide uses only loopback services and harmless local content. It does not visit malicious URLs or require external LLM/threat providers.

## Prerequisites

- Linux/macOS shell or equivalent, Python 3.12, Node.js/npm.
- Chrome/Chromium for manual extension UI; Playwright and Xvfb for automated browser checks.
- Optional: Docker Compose for a PostgreSQL/Redis-backed local stack.
- Use a throwaway test account and a dedicated browser profile. Do not use personal browsing sessions or production credentials.

## Start the local backend

From the repository root:

```bash
python3.12 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt
```

In the same terminal, configure and launch a local SQLite backend:

```bash
export NEXUS_SECRET_KEY="$(python3.12 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export NEXUS_DATABASE_URL=sqlite:////tmp/nexus-demo.sqlite
export NEXUS_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
export NEXUS_ENVIRONMENT=development
export NEXUS_REQUIRE_HTTPS=false
export NEXUS_ML_MODEL_ENABLED=false
export NEXUS_THREAT_URLHAUS_ENABLED=false
export NEXUS_THREAT_PHISHTANK_ENABLED=false
PYTHONPATH=backend uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

The service listens only on loopback. Open `http://127.0.0.1:8000/docs` to register a throwaway account using `POST /api/v1/auth/register`, then authenticate with `POST /api/v1/auth/login`. Save the temporary token only in the demo browser profile; never paste it into screenshots, terminal recordings, or interview materials.

## Start the dashboard

In another terminal:

```bash
cd dashboard
npm ci
npm run dev
```

Open `http://127.0.0.1:5173` and sign in with the throwaway account. The dashboard routes to demonstrate include:

1. **Website Intelligence** — submit a reserved example such as `https://example.com/` for deterministic evidence. This submits the string for analysis; it does not cause the backend to fetch the URL.
2. **Activity History** — view only the signed-in test user's persisted records.
3. **Domain Reputation** — show `unknown` when no sourced provider finding exists; do not describe unknown as safe or malicious.
4. **Risk History / Intelligence Trends** — demonstrate data-backed history and trends after making test assessments.
5. **AI Assistant / Content Research** — use the harmless text in the local fixture below. Keep external processing unchecked; the local provider is the default.
6. **Model Performance** — demonstrate the disabled/not-activated state. Do not enable the offline model or present its benchmark metrics as live performance.

## Start a harmless local webpage and download fixture

In another terminal, run the following small in-memory server. It binds to loopback, serves one static text page, one same-origin redirect, and one harmless text download. It does not persist requests or page content.

```bash
python3.12 - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/page?via=redirect")
            self.end_headers()
            return
        if self.path == "/download":
            body = b"Harmless NEXUS local demo download.\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Disposition", 'attachment; filename="nexus-demo.txt"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"""<!doctype html>
<title>NEXUS Local Demo</title>
<main>
<h1>Controlled NEXUS demo page</h1>
<p>This harmless local page demonstrates evidence-grounded summaries.</p>
<p>It contains no account, payment, personal, or confidential information.</p>
<a href="/download">Download harmless text fixture</a>
</main>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass

HTTPServer(("127.0.0.1", 8765), Fixture).serve_forever()
PY
```

Navigate to `http://127.0.0.1:8765/page`. The `/redirect` and `/download` paths are local controlled scenarios.

## Browser extension walkthrough

1. Build and load the unpacked extension:

   ```bash
   cd browser-extension
   npm ci
   npm run build
   ```

   In Chrome, use `chrome://extensions` → Developer mode → **Load unpacked** → select `browser-extension/`.
2. Open Options and set backend URL to `http://127.0.0.1:8000`, then enter the throwaway account token.
3. Confirm monitoring is off first. Visit the local fixture and confirm there is no automatic browser event.
4. Monitoring opt-in requests optional HTTP/HTTPS host permissions. **The current Options flow requests broad HTTP/HTTPS host access.** Only proceed in a dedicated throwaway browser profile if you understand and accept that scope; decline if not. Permission prompt behavior has not been validated interactively for this release candidate.
5. If enabled, visit `http://127.0.0.1:8765/redirect?run=one`. Check the extension's latest result and the dashboard's user-scoped event/history. Do not enter credentials or private content.
6. Click the harmless `/download` link. The extension records only origin and limited metadata, not file contents or local filename. Chrome may report size `0` and no extension at download start.
7. Disable monitoring in Options and visit a new query URL. Confirm no new automatic navigation event appears.
8. Opening the popup alone should not read page text. Only use **Summarize page** if you intentionally demonstrate the explicit action on this harmless page. The toolbar gesture and `activeTab` summary flow remain unverified in automated tests; do not present them as validated.
9. Do not enable model inference, threat providers, or external LLM processing during this demo.

## Automated demonstration

The Playwright browser test uses a temporary extension/profile and loopback fixtures. Its mock mode:

```bash
cd browser-extension
xvfb-run -a npm run test:browser
```

For the live backend integration, use a throwaway loopback backend and token as documented in [TESTING.md](documentation/TESTING.md). The test rejects non-loopback backend URLs. Do not pass a real user's JWT.

## Expected results and interpretation

- Monitoring defaults to off and off-state navigation is not submitted.
- Opt-in controlled navigation produces a user-scoped event and assessment; the same-origin redirect is included in evidence.
- The controlled download produces a metadata event. At creation time some fields can be empty or zero.
- Opt-out stops subsequent automatic navigation submissions.
- Opening the popup does not submit page text.
- Unknown reputation remains unknown. A low heuristic score or HTTPS does not prove a site is safe.
- Model performance is disabled, and external threat-provider results are unavailable because integrations remain off.

For exact validation boundaries, consult [FINAL_TEST_SUMMARY.md](FINAL_TEST_SUMMARY.md) and [RELEASE_READINESS_REPORT.md](RELEASE_READINESS_REPORT.md).

## Shutdown and cleanup

- Stop the API, dashboard, and fixture with `Ctrl-C` in their respective terminals.
- Remove the temporary account through the API if appropriate, or delete the demo database: `rm -f /tmp/nexus-demo.sqlite /tmp/nexus-demo.sqlite-wal /tmp/nexus-demo.sqlite-shm`.
- Remove the throwaway Chrome profile and extension data; revoke the test token if it was retained.
- For Compose demonstrations, stop with `docker compose down`. Use `docker compose down -v` only when intentionally deleting the persistent database volume.
- Do not publish the ports or fixture outside loopback.
