# NEXUS Interview Preparation

Use this as a factual project walkthrough, not a production-readiness claim. NEXUS is a controlled release candidate. Keep `NEXUS_ML_MODEL_ENABLED=false` and threat-provider integrations disabled during demonstrations.

## 90-second architecture explanation

NEXUS is a modular monolith with three user-facing components: a Chrome Manifest V3 extension, a React/TypeScript dashboard, and a versioned FastAPI backend. The backend owns JWT authentication, user-scoped SQLAlchemy persistence, deterministic URL analysis, constrained TLS certificate inspection, local-first content analysis, evidence correlation, and WebSocket synchronization. SQLite is used for local development and tests; PostgreSQL is configured for the Compose stack. Redis provides shared rate limiting, Celery coordination, and best-effort per-user WebSocket Pub/Sub. A Celery Beat worker schedules retention cleanup.

The extension monitors navigation only after opt-in and optional host permission. It sends navigation URLs, browser-observed redirects, and limited download metadata; it does not install a persistent content script. Page text is read only after the user deliberately selects the summary action. The dashboard renders authenticated backend data rather than fabricating activity.

The design favors separable evidence: deterministic heuristics, provider findings, certificate state, and optional model output remain independently represented. Unknown or unavailable reputation is not a benign result. Model training is separated from inference, and inference is disabled because the artifact has a scikit-learn version warning and has no independent external validation.

## Technology choices and tradeoffs

- **FastAPI:** provides the Python API and request/schema validation that connect the analysis pipeline to the existing Python libraries. The application is still a modular monolith; splitting services would add operational complexity without a demonstrated need.
- **SQLite:** simplifies local development and isolated API tests without requiring a database service. It is not evidence of production concurrency or operations.
- **PostgreSQL:** supplies the relational persistence configured in Compose for an integrated multi-service environment. PostgreSQL startup, backup, failover, and production tuning are outside the Milestone 8 validation.
- **Redis:** shares rate-limit state across backend processes, carries transient per-user WebSocket messages, and brokers Celery tasks. Pub/Sub is ephemeral; it is not used as a durable event log.
- **Celery:** runs periodic retention cleanup outside API request handling in the Compose setup. A single-process local SQLite run does not start the worker automatically.
- **Chrome MV3:** the extension uses an event-driven service worker. It registers listeners at module load, stores settings and bounded offline requests in extension storage, and reconnects synchronization after lifecycle/network interruptions.
- **React/TypeScript/Vite:** provides the authenticated dashboard and a build pipeline with type checking and focused API-client tests.

## 30 technical interview questions and project-specific answers

### Architecture and API

1. **What problem does NEXUS explore?**
   It explores combining browser-observed navigation, deterministic URL analysis, certificate metadata, explainable evidence, and user-scoped history. It is a portfolio/release-candidate system, not a verified threat-prevention product.

2. **Why a modular monolith instead of microservices?**
   The backend components share authentication, models, and persistence and are validated as one API. A modular monolith keeps deployment and local integration understandable; there is no measured scale requirement that justifies service boundaries.

3. **What does the backend own?**
   FastAPI owns authenticated `/api/v1` routes, URL/content analysis, certificate inspection, evidence correlation, user-scoped records, rate limiting, and WebSocket endpoints.

4. **Why FastAPI?**
   The project is Python-based and uses Python analysis/security libraries. FastAPI provides request routing and schema validation with a generated API surface. It does not by itself prove high throughput or production readiness.

5. **Why both SQLite and PostgreSQL?**
   SQLite reduces setup friction for local work and isolated tests. PostgreSQL is configured for the Compose multi-service stack and represents the relational deployment target. The two configurations do not mean production DB operations have been verified.

6. **Why Redis?**
   Redis shares counters for rate limiting, brokers Celery jobs, and carries transient per-user Pub/Sub between API processes. The Pub/Sub channel is not durable and cannot replay missed messages.

7. **What does Celery do here?**
   The worker/Beat schedule invokes retention cleanup on a configured interval. Core URL assessment remains synchronous; a worker is not needed for the local API demonstration.

8. **How does a URL assessment flow through the system?**
   An authenticated request reaches `/api/v1/analyze/url`, runs deterministic parsing/heuristics, optionally adds configured provider/model/certificate evidence under their conditions, persists a user-scoped assessment, and broadcasts a result to that user. ML and threat providers remain disabled in the release candidate.

### Browser extension and privacy

9. **How does the MV3 extension work?**
   Its module service worker registers navigation, redirect, download, alarm, and message listeners; it reads `nexusSettings`, uses the API client for authenticated requests, stores the latest analysis and bounded offline queue, and connects to WebSocket synchronization.

10. **Why is monitoring off by default?**
    Automatic navigation monitoring processes browsing URLs, which can contain sensitive paths or query parameters. Explicit opt-in and optional host access make this collection a deliberate choice.

11. **Does opening the popup read a page?**
    No. Page text extraction is in the explicit summary button handler, using the active tab and scripting API. Browser tests assert that opening the popup alone does not submit content. The actual toolbar gesture/summary path remains unverified in the automated environment.

12. **What does the extension send for downloads?**
    It sends the origin and selected metadata (extension token when available, MIME type, size, Chrome danger/state), not bytes or the local filename. A regression fix extracts a suffix from the basename only; tests cover Unix/Windows paths and no-extension cases.

13. **What did the real download test show?**
    Chromium generated a real controlled download event and the live backend persisted one event. At creation time it reported `extension=""`, `file_size=0`, `mime_type="text/plain"`, `danger="safe"`, and `state="in_progress"`. Final metadata after download completion was not tested.

14. **How does offline synchronization work?**
    Network-level request failures can be held in a bounded Chrome-storage queue and retried on sync. Content-summary requests are explicitly excluded from that queue. Queue persistence means URL/event metadata can remain on the device until synchronization or user cleanup.

15. **How are extension permissions handled?**
    The manifest has required extension APIs and optional HTTP/HTTPS host permissions. Monitoring is off initially. The current Options code asks for broad HTTP/HTTPS host access to support passive monitoring, so this should be demonstrated only in a dedicated test profile after explaining the scope. Interactive prompt grant/denial has not been validated.

### WebSockets, TLS, and security

16. **How is WebSocket authentication implemented?**
    The browser extension supplies a JWT as a query parameter because the browser WebSocket API does not expose standard custom authorization headers. The backend validates it and associates the socket with the user. Uvicorn log filters redact credential-like query values; external proxies need their own redaction.

17. **How does multi-process WebSocket fan-out work?**
    Each process sends locally and publishes a user-channel message to Redis. Other processes subscribe to the per-user channel. An origin identifier prevents a process from re-delivering its own Redis echo.

18. **What delivery guarantees does Redis Pub/Sub provide here?**
    Best effort while subscribed. It is ephemeral and does not provide durable replay, exactly-once delivery, or ordering across a disconnection. Tests verified local two-process delivery, user isolation, echo suppression, and reconnection after Redis restart—not load behavior.

19. **How does certificate verification work?**
    The certificate module accepts HTTPS, supports only ports 443/8443, resolves and rejects non-public addresses, then connects to a validated address while using the original hostname for SNI and TLS hostname verification. Python's default trust context checks the chain; timeouts bound the attempt.

20. **How is SSRF and DNS rebinding risk reduced?**
    The module rejects localhost, raw IP targets, private/link-local/reserved/non-global addresses, validates resolver answers, and connects to one of the checked resolved addresses rather than performing a second hostname lookup for the connection. Redirects are not followed. This is a targeted control, not a claim that the system is immune to every network attack.

21. **Why are chain and hostname checks separate?**
    A trusted chain does not prove a certificate is valid for the requested hostname. NEXUS uses normal TLS verification and represents hostname mismatch separately from invalid chain, expiry, self-signed, and unavailable states.

22. **What did controlled TLS tests establish?**
    Local test certificates produced valid, expired, not-yet-valid, hostname-mismatch, invalid-chain, and self-signed states; a stalled handshake remained bounded. These tests do not establish public certificate coverage, revocation status, or production DNS behavior. Revocation is `UNKNOWN`.

23. **How are redirects handled safely?**
    The certificate module does not follow redirects. The extension records browser-observed top-level redirect targets and sends a bounded chain with URL analysis. The backend analyzes the supplied chain but does not fetch those URLs.

### Intelligence and ML

24. **What is deterministic URL analysis?**
    It extracts URL length, hostname length, subdomain count, query parameter count, HTTPS flag, punycode flag, suspicious TLD flag, brand similarity, embedded credentials, and raw-IP-host flag. Rules produce explanatory indicators; they do not prove maliciousness.

25. **How do you prevent unknown reputation from becoming a benign verdict?**
    Provider state, heuristic evidence, certificate state, and optional model prediction are kept as separate evidence. Missing provider responses stay unknown/unavailable; HTTPS or a valid certificate does not override suspicious URL evidence.

26. **What is the ML training/evaluation approach?**
    The offline PhiUSIIL baseline used a fixed seed-42 split grouped by Public Suffix List registrable domain: 70% train, 15% validation, 15% test, with no group overlap. It used the 10-feature inference manifest; training preprocessing was fit only on training data. The test set was not used for hyperparameter or threshold tuning; the threshold was 0.5.

27. **What evaluation results are recorded, and what do they mean?**
    The Random Forest held-out dataset report lists accuracy 0.99694648, precision 0.99821050, recall 0.99465064, F1 0.99642739, ROC-AUC 0.99882382, and PR-AUC 0.99899606. These are offline PhiUSIIL metrics only, not production accuracy or real-world safety. The artifact warns it was serialized by scikit-learn 1.9.1 while runtime pins 1.6.1; inference remains disabled.

28. **Why is there no independent UCI 327 score?**
    The independent dataset did not provide compatible raw URL fields and exact 10-feature definitions. Substituting unrelated fields or inventing features would make evaluation unreliable, so no metrics were produced.

29. **How is webpage prompt injection addressed?**
    Page text is treated as untrusted. Local analysis is deterministic, and the optional LLM adapter has no tools and accepts only exact-quote answers. Pattern detection is limited and cannot guarantee identifying every injection; external processing also requires request-level consent.

### Debugging and next steps

30. **What was a significant debugging lesson, and what would you improve next?**
    The apparent active-monitoring failure came from the Playwright fixture repeating the same final URL; a new URL-change event was not emitted. Unique local URLs proved the extension path and live FastAPI persistence. A separate review found download extension extraction could use a path fragment for no-extension files; basename-only extraction fixed it. Next, I would resolve the model serialization/runtime mismatch and complete the manual Chrome permission, summary, worker-lifecycle, and production operational checks before any feature expansion.

## Evidence to cite during discussion

- [Architecture](documentation/ARCHITECTURE.md)
- [Release readiness and verified/unverified classifications](RELEASE_READINESS_REPORT.md)
- [Final test summary](FINAL_TEST_SUMMARY.md)
- [Model card](MODEL_CARD.md) and [model evaluation](MODEL_EVALUATION.md)
- [Certificate test report](TLS_TEST_REPORT.md) and [certificate design](CERTIFICATE_INTELLIGENCE.md)
- [WebSocket scaling report](WEBSOCKET_SCALING_REPORT.md)
- [Privacy validation](PRIVACY_VALIDATION_REPORT.md) and [known limitations](KNOWN_LIMITATIONS.md)
