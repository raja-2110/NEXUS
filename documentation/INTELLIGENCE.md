# NEXUS Intelligence Engine

## Trust and provenance

URL checks are deterministic local heuristics, not inherently a threat-feed verdict. Threat-provider integrations are explicitly disabled by default; with no enabled providers, `reputation.status` remains `unknown`. A provider miss, outage, invalid response, or rate limit never means benign. The URL `confidence` field is an uncalibrated indicator-count heuristic, not a probability; a configured model's separate probability must come from its evaluated artifact. HTTPS API assessments invoke a separate constrained certificate inspection and report its state independently; HTTPS is not treated as proof of trust.

Redirect evidence comes from redirect-style query parameters and, when monitoring is explicitly enabled, observed top-level redirects in the extension. NEXUS does not fetch submitted URLs, resolve DNS, download pages, or inspect downloaded file contents. This avoids turning URL analysis into a server-side request forgery or arbitrary download workflow.

Historical reputation endpoints expose only the authenticated user's saved assessments. They are observations, not a global reputation service. User-reported model feedback is labeled `user_reported_unverified`; it is not promoted to confirmed threat intelligence.

## Existing URL assessment pipeline

1. Authenticated `POST /api/v1/analyze/url` and URL-grounded assistant requests pass the URL to `analyze_url()` for local parsing and deterministic feature/risk checks.
2. The URL heuristic analyzer does not fetch the submitted URL or visit redirects. The API separately checks TLS metadata for HTTPS URLs using the constrained certificate module. Browser-observed redirect evidence is only used when supplied by the existing extension.
3. If an operator explicitly enables a threat provider, the API sends the submitted URL to that provider's fixed API endpoint. Provider status/evidence is additive to the existing response. Confirmed malicious matches add a provider-specific indicator, elevate the risk score to at least 90, and set `high_risk`; suspicious listings add evidence without a confirmed verdict. Local heuristic confidence remains separate.
4. Optional model inference runs only when a compatible artifact is configured. Results are saved in the existing user-scoped assessment record and broadcast through the existing WebSocket flow.

The database stores provider attribution/timestamp in the assessment evidence and provider identity/status in indicators; no migration was needed. Historical endpoints describe saved observations, not a current global verdict. See [THREAT_INTELLIGENCE.md](../THREAT_INTELLIGENCE.md) for provider terms, configuration, semantics, and failure handling.

## Model training and evaluation

An earlier generic logistic-regression training CLI remains separate from the PhiUSIIL baseline. It consumes a CSV with these required columns:

```csv
url,label,source,license
https://example.invalid,0,source-name,license-identifier
http://suspicious.invalid,1,source-name,license-identifier
```

Labels are `1` for malicious and `0` for not malicious. Every row must identify its dataset source and license. Use only data whose license and collection terms permit this use; retain the dataset's original attribution. This generic CLI currently uses a random row-level 60/20/20 split and is **not suitable for leakage-aware PhiUSIIL evaluation**. Its label convention also differs from PhiUSIIL (`0` is phishing). Do not use this command on the UCI archive as-is.

The PhiUSIIL foundation is separate: `backend/app/intelligence/dataset_pipeline.py` validates the official archive, exposes disjoint URL-only and content-assisted feature schemas, preserves missing values for training-only handling, and prepares deterministic full-host splits. `backend/app/intelligence/pretraining_audit.py` audits those splits against a pinned Mozilla Public Suffix List, checks repeated normalized URLs and conflicting labels, inventories all 54 UCI features for leakage, and generates a proposed registrable-domain split. The audit is pre-training only; it does not fit or evaluate a model or change production prediction behavior. Human review is required before training. See [DATASET_CARD.md](../DATASET_CARD.md), [PRETRAINING_AUDIT.md](../PRETRAINING_AUDIT.md), [DOMAIN_SPLIT_REPORT.md](../DOMAIN_SPLIT_REPORT.md), [FEATURE_LEAKAGE_REPORT.md](../FEATURE_LEAKAGE_REPORT.md), and [the generated audit JSON](../datasets/pretraining-audit-report.json).

Milestone 3 trained Logistic Regression, Random Forest, and Gradient Boosting candidates on 235,793 PhiUSIIL records after excluding the two genuinely conflicting canonical-URL records. The fixed PSL registrable-domain 70/15/15 split has no domain overlap. The 10-feature manifest contains only existing NEXUS URL-derived features. Random Forest was selected by the highest test PR-AUC/ROC-AUC, but the artifact remains disabled by default. See [MODEL_CARD.md](../MODEL_CARD.md), [MODEL_EVALUATION.md](../MODEL_EVALUATION.md), [FEATURE_MANIFEST.md](../FEATURE_MANIFEST.md), and [TRAINING_REPORT.md](../TRAINING_REPORT.md). URLhaus data is not used for model training; its terms require express written consent for AI training.

From `backend/`, train and write an artifact:

```bash
python -m app.intelligence.ml_pipeline /path/to/attributed_urls.csv /path/to/url-model.json
```

Training uses deterministic 60/20/20 train/validation/test splits. The validation split fits a Platt-style probability calibrator; evaluation metrics are computed on the held-out test split and include precision, recall, F1, ROC-AUC, Brier score, calibration bins, and confusion counts. Artifacts record a version, dataset SHA-256, source, and license. Predictions are enabled only when `NEXUS_ML_MODEL_PATH` points to a compatible artifact. The API keeps model probability separate from deterministic heuristic risk.

Configure a model in Docker by making its artifact available inside the backend container and setting `NEXUS_ML_MODEL_PATH` to that in-container path. Do not mount training datasets into the production container.

False-positive and false-negative feedback is saved as user-reported, unverified audit data, separated by model version. It does not silently retrain or alter production inference.

## Content analysis and LLMs

The local provider summarizes supplied text, extracts keywords/topics/basic entities, and answers by selecting a supporting sentence. The assistant does not fetch arbitrary URLs. A provider adapter for OpenAI-compatible chat-completions endpoints uses only Python's standard library; there are no new backend package dependencies.

External processing is disabled by default. It requires `NEXUS_LLM_PROVIDER=openai_compatible`, a configured `NEXUS_LLM_API_KEY`, and `allow_external_processing: true` on the individual content request. The provider endpoint must use HTTPS except for loopback development endpoints. The adapter has no tools and accepts only an answer quoted exactly from supplied text. Page text matching the current instruction-like pattern checks is flagged and not sent to the external provider; pattern checks cannot identify every possible injection. Provider failures return an API error rather than fabricated local success.

Text submitted to authenticated content/assistant endpoints is persisted in the existing per-user content-analysis table and is subject to the configured retention cleanup. Avoid submitting secrets or private communications. A configured external provider will receive submitted text only after per-request opt-in.

## API surfaces

- `POST /api/v1/analyze/url`: URL features, local risk indicators, reputation from explicitly enabled providers (otherwise unknown), redirect analysis, optional model prediction.
- `GET /api/v1/intelligence/history?domain=...`: current user's domain assessment history.
- `GET /api/v1/intelligence/history/recent`: paginated risk history.
- `GET /api/v1/intelligence/threats`: saved suspicious assessments and any provider indicators captured at assessment time.
- `GET /api/v1/analytics/intelligence-trends`: daily aggregates from persisted assessments.
- `POST /api/v1/analyze/content`: local or consent-gated provider-backed content analysis.
- `POST /api/v1/analyze/compare`: compare two supplied text selections locally.
- `POST /api/v1/assistant/query`: answer from a supplied URL analysis and/or supplied page text; unsupported questions receive no-evidence responses.
- `GET /api/v1/models/performance`, `POST /api/v1/models/predict`, and `POST /api/v1/models/feedback`: model status, predictions, and labeled user feedback.

All routes remain under the existing versioned `/api/v1` prefix and require authentication except existing health/auth routes.

## Certificate and independent evidence

`POST /api/v1/intelligence/certificate` returns certificate verification evidence for a public HTTPS destination. `GET /api/v1/models/independent-validation` reports the independent UCI 327 compatibility decision and intentionally returns no metrics when exact feature compatibility cannot be established.

URL analysis responses now include `certificate` and `evidence_correlation`. The correlation contains heuristic evidence, optional model prediction, threat-provider evidence, certificate evidence, unknown/unavailable evidence, an assessment timestamp, and a recommended action. Certificate validity does not override phishing evidence; missing certificate evidence does not imply maliciousness.

Certificate checks use secure chain and hostname verification, pinned resolved public addresses, timeout and port restrictions, and localhost/private-address blocking. Revocation remains UNKNOWN. No provider or ML activation changed.

## Live validation milestone

Milestone 7 verified Redis-backed two-process fan-out/recovery and controlled local TLS states. Milestone 7.1 verified extension monitoring off/on/off with a mocked API. Milestone 8 additionally ran Chromium against a loopback-only live FastAPI instance and temporary SQLite database: one enabled navigation event and assessment persisted, the redirect was analyzed, a controlled download event was persisted, and disabled navigation created no new records. The test did not automate interactive Chrome permission dialogs, popup toolbar gestures, or forced worker termination. The ML activation flag and all external threat providers remain disabled. See [RELEASE_READINESS_REPORT.md](../RELEASE_READINESS_REPORT.md), [FINAL_TEST_SUMMARY.md](../FINAL_TEST_SUMMARY.md), and the component reports.

## Browser extension permissions and behavior

Navigation monitoring defaults off and must be enabled in extension settings. Enabling it requests optional HTTP/HTTPS site access because passive redirect observation requires host permissions; monitoring records navigation URLs and top-level redirect observations. Download events contain only origin and limited metadata (extension token when available, MIME type, size, Chrome danger/state); file contents and full local filenames are not collected. A real Chromium test observed the download event at creation time with size `0` and an empty extension token; these fields are not guaranteed to be final/available at event creation. The `downloads` and passive `webRequest` permissions are required for those opt-in functions. Page text is read only after a user clicks the extension's summary action; `activeTab`/`scripting` permissions are used for that one tab rather than persistent all-site content-script injection. Remote backend origins use optional host permissions requested from the settings page. Risk notifications are configurable and rate-limited locally.

The extension keeps only the latest local analysis and a bounded network-failure request queue. Backend analysis updates are broadcast locally and through best-effort Redis Pub/Sub on a per-user channel. Pub/Sub does not persist or replay events; see [WEBSOCKET_SCALING_REPORT.md](../WEBSOCKET_SCALING_REPORT.md).

## Validation

The release-candidate regression commands are:

```bash
(cd backend && PYTHONPATH=. ../.venv/bin/pytest -q -rs)
(cd dashboard && npm test && npm run build)
(cd browser-extension && npm test && npm run build)
(cd browser-extension && xvfb-run -a npm run test:browser)
docker compose config -q
python3.12 -m compileall -q backend/app backend/tests
git diff --check
```

The browser suite supports an optional loopback-only live backend mode; it is not a test of public deployment. Chrome UI permission dialogs, real external-provider calls, and public-certificate coverage are not part of automated validation.
