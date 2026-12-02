# Database Schema

Primary SQLAlchemy entities:

- `users`: identity, password hash, retention preferences, autonomy preference
- `devices`: browser/device registration metadata
- `browser_events`: permitted navigation and synchronization events
- `website_analyses`: URL classification and supporting evidence
- `content_analyses`: summaries and text-grounded answers
- `automation_rules`: future and configured action rules
- `action_logs`: policy-engine decisions and approved actions
- `notifications`: in-app/security notifications
- `audit_events`: security-relevant actor and outcome records

Indexes exist for users, events, domains, timestamps, and foreign keys. SQLite is used locally; PostgreSQL is used by Docker Compose.
