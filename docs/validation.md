# Verification record

## Current release checks

[Chromium permission run](https://github.com/raja-2110/NEXUS/actions/runs/50016729533/job/154179638302) used a disposable Linux virtual display, an unmodified extension and the actual Chromium consent dialog. After denial no events arrived. Approval produced two events with zero reported drops. Disabling monitoring removed the optional site permissions and stopped delivery. The follow-up check uses localhost as the navigation host, distinct from the required 127.0.0.1 workspace host. Windows CI still uses a temporary pre-granted manifest for the navigation flow. Verify the native prompt separately on target Chrome builds.

A 15-minute local baseline run on 9f8accc delivered 1,500 consecutive records in order. API p95 was 34.34 ms, WebSocket p95 was 776.25 ms, peak sampled outstanding events were two and the stream drained completely. The baseline used one synthetic account on Linux. The [release checklist](release.md) describes the separate multi-account reconnect workload and recovery checks.

The current Docker tests exercise PostgreSQL, Redis, automatic migrations, authenticated HTTPS and WebSocket access and a backup restore. Hosted TLS uses a reserved test hostname and private CA. No public service, public certificate, paid AI integration, independent security review or ML promotion is implied.

## Earlier local baseline

Tested on Linux with Python 3.12.14, Node 24.22.3 and system Chromium 156. The baseline is b72dc5c. Record the build revision with `git rev-parse HEAD`. A separate Python environment successfully installed requirements.txt. Both TypeScript projects built. The test client reports a Starlette/AnyIO deprecation warning. Vite ignores the Lucide client-module directive during bundling.

Run from the repository root after setup with the normal service stopped.

```sh
.venv/bin/python -m pytest apps/api -q
npm test --prefix apps/dashboard
npm test --prefix apps/extension
npm audit --prefix apps/dashboard
npm audit --prefix apps/extension
CHROMIUM=/usr/bin/chromium SHOTS=$PWD/docs node apps/extension/browser.cjs --dashboard
```

- 15 pytest cases include ownership, rotation, redaction, bounded ingestion, duplicate IDs, replay, alert cooldown, provider fixtures, cache isolation, retention, deletion and 30 supported plus 20 unsupported template questions. These prompts test a bounded local explainer. They do not establish general language understanding.
- Thirteen Vitest cases cover time boundaries, stream addresses, input validation, origin minimization and quick checks. Seven Node tests run the built service worker with simulated Chrome APIs and verify queue bounds, restart, permission loss, credential revocation, offline opt-out and local popup fallback. Both npm audits returned zero known vulnerabilities at test time.
- Chromium exercised registration, the empty state, manual URL analysis, Copilot, device pairing via API, WebSocket updates, history and deletion with a temporary SQLite file. The screenshots are from this session. Controlled event fixtures entered through the actual batch endpoint. The viewport test checks horizontal overflow at 360 pixels.
- The managed desktop browser rejects unpacked extensions. The Playwright Chromium CDN returned HTTP 403 locally. GitHub runners can install this test browser. On an extension-capable machine run `npx playwright install chromium` inside apps/extension and then `node browser.cjs --fixture-permissions`. This uses a temporary pre-granted copy of the manifest to exercise actual navigation and redirects. Also verify native permission denial, permission removal, toolbar gestures, on-demand summarization, offline recovery and worker suspension manually with the unmodified build.
- Provider tests use controlled responses or blocked inputs. No public site, paid API or external AI was queried. The local UCI request returned HTTP 403. The [research job](https://github.com/raja-2110/NEXUS/actions/runs/49832828169) subsequently retrieved and verified both datasets. See [external results](../ml/README.md). ML inference is disabled. Existing serialized artifacts were excluded because the baseline documents a scikit-learn version mismatch.
- This implementation targets a single machine and a single API process. No remote deployment, production certification, long-running load guarantee, public provider validation, independent ML evaluation is claimed. Optional PostgreSQL/Redis deployment, third-party reputation activation, production monitoring and formal security review remain outside this verified build.


## GitHub integration results

[Workflow 49736793087](https://github.com/raja-2110/NEXUS/actions/runs/49736793087) passed on Ubuntu and Windows at commit 562d910. The Windows job executed setup.ps1 and test.ps1. Both jobs launched the API and dashboard, installed the temporary pre-granted extension in a new Chromium profile, paired from the popup, verified monitoring off, opted in, navigated through a loopback redirect, verified two origin-only records, opted out and deleted the test account. The production extension manifest remained unchanged. These checks do not exercise native permission dialogs.

The observed single-run time from starting navigation to the first event appearing in the UI was 807 ms on Ubuntu and 804 ms on Windows. The local Python TestClient benchmark measured p50 11.8 ms and p95 16.7 ms over 100 sequential local scans. These observations do not establish sustained-load or target laptop latency. Reproduce with `python -m scripts.benchmark`. The follow-up revision adds account-scoped evidence caching, an offline ML evaluation script tested with 400 synthetic rows, and additional browser assertions for alerts, export and stream pause.


## Desktop follow-up

In shared Chromium, the private scanner rejected an incomplete address. It returned zero observed points for an HTTPS example and 30 points for an HTTP loopback address. The rendered result excluded the path and query. The browser test also switches the context offline, asserts no outgoing request during the check, then returns online for the authenticated workspace tests. Unsupported Copilot questions must not show unrelated evidence citations.

The worker tests simulate network loss while disabling or unlinking, reload the worker with its saved state and check that it sends only the pending preference or unlink request. These are controlled storage and transport tests. At that revision native permission dialogs were a manual check. See the Linux verification above.

![Private check running on the shared desktop with a local example](private-check.jpg)

### Phase 5 Copilot

API tests exercise owner isolation, history filters, score comparisons, consent and provider payload minimization. A simulated OpenAI response tests both valid advice selection and rejection of arbitrary prose. These tests do not verify live credentials or provider availability. The Chromium flow clears a selection, requests today's alerts and checks the cited assessment's hostname.
