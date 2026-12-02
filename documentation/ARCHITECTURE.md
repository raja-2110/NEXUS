# Architecture

NEXUS is a modular monolith consisting of a FastAPI API, React dashboard, and Manifest V3 browser extension.

- FastAPI owns authentication, persistence, deterministic URL intelligence, disabled-by-default artifact-backed ML inference, grounded content analysis, policy decisions, audit logs, and WebSocket synchronization.
- SQLAlchemy uses SQLite by default and PostgreSQL in Docker deployments.
- The browser extension monitors navigation, observed redirects, and limited download metadata only after the user opts in; page text is read only after the explicit summary action.
- The dashboard consumes versioned REST APIs and does not fabricate live statistics.
- Redis provides shared rate limiting and best-effort per-user WebSocket Pub/Sub; Celery Beat schedules user-scoped retention cleanup in Compose. Core synchronous analysis has a local fallback when Redis is unavailable.
- User-scoped history/trends derive only from persisted assessments. No external domain reputation or threat feed is currently configured.
- Model training/evaluation is separate from API inference. An offline, versioned candidate artifact is stored under `models/milestone3/`; inference remains disabled unless an operator explicitly configures and enables it. Offline metrics are not production performance claims.
- The local content provider is the default. External OpenAI-compatible processing requires admin configuration and per-request consent; it has no tools and accepts only exact source quotations.

The Compose file and development servers bind published ports to loopback by default. This is a local-development configuration, not a production deployment architecture. Redis Pub/Sub is ephemeral and does not provide durable replay or exactly-once delivery.

The policy engine denies shell, browser-script, database, financial, and unknown actions. See [INTELLIGENCE.md](./INTELLIGENCE.md) for provenance, limitations, configuration, and endpoint details.
