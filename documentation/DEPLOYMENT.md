# Local Compose and deployment boundaries

## Local Compose

The Compose stack is for controlled local development only. Its published Postgres, Redis, API, and dashboard ports bind to `127.0.0.1`; do not expose this setup publicly.

1. Copy `.env.example` to `.env`.
2. Replace `NEXUS_SECRET_KEY` and `POSTGRES_PASSWORD` with local random values. Do not commit `.env`.
3. Keep `NEXUS_ENVIRONMENT=development`, `NEXUS_ML_MODEL_ENABLED=false`, and both threat-provider enable flags false for local validation.
4. Start and stop:

```bash
docker compose up --build
docker compose down
```

`docker compose down` preserves the named PostgreSQL volume. `docker compose down -v` deletes it.

## Production is not verified

This repository is not a production deployment template and Milestone 8 does not claim production readiness. A real deployment requires, at minimum:

- `NEXUS_ENVIRONMENT=production`, a strong 32+ character `NEXUS_SECRET_KEY` or mounted `NEXUS_SECRET_KEY_FILE`, and secret-manager provisioning.
- HTTPS termination and `NEXUS_REQUIRE_HTTPS=true` with a trusted ingress/proxy configuration.
- Explicit restrictive `NEXUS_CORS_ORIGINS`; no wildcard.
- Network policies, non-default database credentials, backups and tested restoration, retention/deletion policy including backups, and monitoring.
- Reverse-proxy/gateway log redaction for WebSocket JWT query parameters.
- Legal/terms approval before enabling external threat providers and separate model approval before activating inference.
- Independent security, scaling, and operational review.

Do not change loopback port bindings to public interfaces without that separate deployment design and approval.

## Secret files

Container secret managers may mount a file and set `NEXUS_SECRET_KEY_FILE=/run/secrets/nexus_secret_key`. Secret values, database credentials, provider keys, and user tokens must never enter source control or reports.
