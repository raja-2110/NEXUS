# NEXUS

A local browser security companion. Inspect a URL, review the evidence behind a score and follow opt-in navigation events as they arrive. The dashboard and API run in one Python process. No Docker, Redis, service account or paid provider is needed.

**Local release candidate under validation.** The [validation notes](docs/validation.md) distinguish tested paths from outstanding release checks. The earlier release candidate stays available at [b72dc5c](https://github.com/raja-2110/NEXUS/tree/b72dc5c). This branch uses a new database and does not migrate legacy accounts, telemetry or tokens.

![Dashboard showing controlled test activity](docs/overview.png)

## Optional Docker deployment

For a dedicated server, see the [invitation-only HTTPS deployment guide](docs/hosted.md). Hosted installations require a domain-specific extension build.

See the [Compose guide](docs/compose.md) for PostgreSQL, Redis, loopback HTTPS and backup verification. This mode starts with a separate database and requires a one-time invitation for each new account. Existing Docker installations need a separate runtime password before upgrading. See the guide for both steps.

## Run on Windows

Install Git, Python 3.12 with the Windows launcher, Node 24 LTS and Chrome 120+.

```powershell
git clone -b blueprint-v1 https://github.com/raja-2110/NEXUS.git
cd NEXUS
powershell -File scripts/setup.ps1
powershell -File scripts/start.ps1
```

Visit [NEXUS](http://127.0.0.1:8765/) and choose **Check a URL without signing in** for a private check, or **Create local account** for the full workspace. The password needs 10–72 characters. Use the same numeric loopback address throughout. Run `powershell -File scripts/doctor.ps1` in another terminal for build, database and API checks. Stop the server with Ctrl+C before running `powershell -File scripts/test.ps1`. The optional `-Browser` switch also downloads Playwright Chromium for integration checks.

## Run on Linux

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci --prefix apps/dashboard
npm ci --prefix apps/extension
npm run build --prefix apps/dashboard
npm run build --prefix apps/extension
.venv/bin/python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8765 --no-access-log
```

The API serves the production assets and the versioned API on the same origin. Rebuild after changing TypeScript. [Health](http://127.0.0.1:8765/api/v1/health) · [OpenAPI](http://127.0.0.1:8765/openapi.json) · [Mobile screenshot](docs/mobile.png)

## Try the workflow

1. In the full workspace, enter `https://example.org` in Overview. Inspect the local indicators and coverage. Try `http://127.0.0.1:8765` for an example of two local indicators. The local analyzer never visits the site.
2. In Chrome, open `chrome://extensions`, enable Developer mode, select **Load unpacked** and choose **apps/extension/dist**. Pin NEXUS.
3. In **Settings**, generate a one-time pairing code. Paste it in the popup within five minutes. Use **Scan this page** to inspect the active origin or **Summarize page locally** to extract up to three sentences on demand.
4. Review the collection notice before enabling monitoring. Chrome asks for optional access to HTTP(S) sites. The webRequest API is declared at installation so Chromium can initialize the listeners. Only the configured workspace host is required. Monitoring is off until you explicitly enable it. Disabling it removes the optional site grants. Visit a normal test page and check **Live monitor**. Open an event for its origin, browser identifier, time, redirect source and risk factors. Disable monitoring to clear pending events. Unlink a device in Settings to invalidate its token.
5. In **URL scanner**, optional network sources require both the Settings toggle and an explicit selection for this scan. DNS and TLS disclose the host, while RDAP uses the registrable domain. DNS can run as part of TLS. Already transmitted queries cannot be recalled. Reputation uses a local domain list when selected. External AI is off by default. ML inference remains disabled.
6. Select one or two assessments in **Copilot** for a cited explanation. Use **History** to filter or download your records. **Settings** controls retention and alerts. Deleting the account removes its sessions, paired credentials, stream and assessment history. Exported files and manual backups remain under your control.

## Private and offline checks

From the welcome screen, choose **Check a URL without signing in**. The loaded app checks URL structure in memory without a server request. Only the origin appears in the result. The quick check skips domain similarity, reputation and network providers. It cannot establish safety. Loading the dashboard initially requires the local service.

The popup also works before pairing. **Check locally** uses the active origin. A paired browser falls back to the same limited check when the API cannot respond. A timed-out request may already have reached the service. Local summaries use visible paragraphs and skip form and editable containers.

If the API is offline when you disable monitoring or unlink, collection stops and queued events are discarded locally. The pending change survives extension restarts and is retried via Chrome alarms. The dashboard can show the old status until the browser reconnects. For immediate server-side revocation, unlink from Settings while the server is running.

## Data and security

- SQLite WAL in ignored `.local/nexus.db`. Only bind to loopback. Protect the local account and filesystem. Browser tokens, local database and exports are sensitive. Session tokens last one hour, device tokens 90 days. The server stores token hashes. Session storage is per tab.
- The authenticated scanner sends the entered URL to the configured server for parsing. History retains the origin and derived indicators. Navigation sends origins, event types, UUIDs and timestamps. Incognito is excluded. The extension retains at most 500 pending events for up to 24 hours, plus its most recent manual result. Offline devices learn of server revocation on reconnect.
- History defaults to 30 days. Cleanup runs at startup and every minute. A seven-day database stream supplies ordered, owner-filtered replay. The client sends authentication in the first WebSocket message and refreshes via REST. A ten-second foreground poll supplements live updates.
- Policy local-1 adds points for IP literals or close brand similarity (20), embedded user information or TLS name mismatch (15), and cleartext HTTP, many subdomains, internationalized names, long URLs or account-related words (10 each). Scores cap at 100. Bands start at 0, 25, 50 and 75. Alerts start at 50 with a 30-minute per-origin cooldown. Coverage counts local analysis and completed requested checks. Unknown, disabled or stale data never reduces risk. Scores are uncalibrated. A low score does not guarantee safety.
- Use the [verified SQLite recovery tool](docs/release.md#sqlite-backup-and-recovery) to back up retained history without restoring sessions or paired devices. Protect the resulting file because it still contains account and activity data.

See [verification and release boundaries](docs/validation.md) for tests and known limits.

## Research and validation

Live ML predictions are disabled. The classifiers missed the external detection goals. The [release review](docs/launch-review.md) describes test coverage, remaining approvals and the 98% acceptance criteria. The [model card](ml/README.md) covers offline research and reproduction. Reproduce the 100-request local scan benchmark with `python -m scripts.benchmark` in the project environment. GitHub Actions builds both clients on Windows and Ubuntu and uploads the unpacked extension as a workflow artifact.

## Domain reputation

Enable optional checks in Settings, then select **Reputation** in URL scanner. NEXUS downloads [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) from a fixed GitHub URL. The list is GPL-3.0 and is not bundled. GitHub receives the download request and client IP. Matching runs on the configured server without sending the domain to the list publisher. DNS, TLS and RDAP are independent choices.

The worker compares the hostname and its parent domains down to the registrable domain. A fresh listing adds 70 points under policy local-1+reputation-1 and follows normal alert preferences. A missing listing gives no assurance of safety. The feed can have false positives and coverage gaps. It is cached in memory until eight hours after publication. Refresh happens on demand, with a five-minute retry cooldown. Stale or unavailable feeds cannot generate new matches. Saved scores describe evidence at scan time.

Run `python -m scripts.check_providers` in the project environment for a public example.org diagnostic. It performs DNS, verified TLS and RDAP checks and downloads the public list. It never visits listed URLs. A push with the marker `[provider-check]` runs this diagnostic on Linux CI. Check each source's reported status separately from the test result.

### Copilot and optional AI

With no selection, try “Show alerts today”, “Recent redirects” or “Highest scoring scans in the last 7 days”. Copilot searches your retained records using keywords and cites up to three results. Today starts at midnight UTC. Select one assessment for a specific check such as “Explain TLS” or two for “Compare risk”. Open the citations to inspect the underlying assessments.

Local explanations work without an API key. To let users opt into OpenAI prioritization, set NEXUS_AI_ENABLED=1 and NEXUS_AI_KEY in the API server environment and restart it. NEXUS_AI_MODEL defaults to gpt-4o-mini. Keep keys out of the dashboard and repository. Provider charges may apply.

For a consented question with selected records and available advice, the server sends scores, signal codes, check statuses and allowed advice codes to OpenAI. It omits the question, URLs and record IDs. Only an allowed code can change which local recommendation appears first. Provider failures fall back to local advice. This feature does not change risk scores or enable the experimental ML model.

## Release candidate

Open [GitHub Actions](https://github.com/raja-2110/NEXUS/actions/workflows/ci.yml) and choose a successful run on blueprint-v1. Download the NEXUS-RC artifact for your platform, unpack the outer artifact and verify the inner ZIP against its SHA-256 file. Extract that ZIP into an empty directory. The build includes dashboard and extension assets. It excludes local databases, browser profiles, credentials and the older applications. See the [release checklist](docs/release.md) for installation, checks and rollback.

### Remove activity without closing your account

In **Settings**, choose **Clear history and unlink browsers** and confirm. This deletes saved scans, events, alerts and their replay entries. It cancels unused pairing codes, revokes paired device tokens and signs out other dashboard sessions. A disconnected extension cannot submit its old queue when it reconnects. Pair again to resume monitoring. Your account and preferences remain. Local exports, backup copies and information already sent to providers are outside this operation.

### Assessment feedback and provider checks

Open an assessment and rate its score. Select the same rating again to clear it. Ratings are account-private, included in history exports and deleted with their assessments. A changed score resets its rating. Ratings do not train a model or change scores.

Run `python -m apps.api.check_ai` in the API environment to check optional provider settings offline. Exit code 2 indicates a disabled or missing configuration. With provider access configured, adding `--live` makes one potentially billable OpenAI request using synthetic evidence only. Exit code 1 indicates a failed live check. Local explanations work independently.

### Optional phishing advisory

In Settings enable network checks. In URL scanner select **Phishing** for an exact hostname check against [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database). GitHub receives the workspace IP and requests for public feed metadata and a versioned list. The checked address is never included in those requests. The server caches the list in memory for up to an hour and rejects snapshots older than 48 hours. A match is advisory only. It does not change the numeric score or create an alert. A missing or stale result cannot establish safety. See the [Phase 1 measurements](docs/phase1.md).

See the [Phase 2 domain evidence evaluation](docs/phase2.md) for registration age, certificate validity and model limitations.

[Phase 3 path evaluation](docs/phase3.md) covers the offline comparison and the private destination reminder.
