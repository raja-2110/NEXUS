# Security

- Passwords use bcrypt.
- APIs use signed JWT bearer tokens.
- CORS is environment-configured.
- Security headers are applied to HTTP responses.
- SQLAlchemy parameterized queries prevent SQL injection.
- WebSocket bearer tokens are accepted via query parameter because browser WebSocket APIs cannot set standard authorization headers.
- Webpage text is treated as untrusted; the local content engine never executes extracted instructions.
- The action engine uses deterministic allow/confirm/prohibit rules.
- No endpoint accepts arbitrary shell commands or browser scripts.
- Certificate inspection is HTTPS-only, restricted to configured ports, blocks private/reserved destinations, pins validated DNS addresses for the connection, and uses bounded timeouts with normal chain and hostname verification.
- Extension monitoring is off by default; host access is optional. No webpage content is submitted unless the user initiates the summary action.
- Compose-published ports and the dashboard development server bind to loopback by default. This is a local-development safety measure, not a production ingress configuration.

Production deployments are not validated by this release-candidate work. They must replace development secrets, restrict CORS, terminate HTTPS safely, provision managed secrets, configure proxy log redaction, and assess backup/retention behavior.

The process validates production configuration at startup. It rejects the known development secret, secrets shorter than 32 characters, wildcard CORS origins, and HTTP requests when `NEXUS_REQUIRE_HTTPS=true`. Behind a trusted ingress, `X-Forwarded-Proto: https` is accepted.

Secret files are supported through `NEXUS_SECRET_KEY_FILE`. Rate limiting uses Redis with a process-local safe fallback when Redis is unavailable. The fallback is not shared across instances and Redis unavailability is logged operationally.

WebSocket JWTs remain in a query parameter for browser compatibility. Uvicorn error/access log filters redact credential-like query values; proxies, gateways, and hosting access logs must independently redact them. Redis Pub/Sub events are user-channel scoped but ephemeral and not replayable.

Security validation is targeted, not a comprehensive penetration test. See [SECURITY_HARDENING_REPORT.md](../SECURITY_HARDENING_REPORT.md) and [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md) for what was and was not checked.
