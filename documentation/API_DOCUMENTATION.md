# API Documentation

Interactive documentation is generated at `/docs`. Versioned endpoints are under `/api/v1`.

Key endpoints:

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `GET /api/v1/users/me`
- `POST /api/v1/analyze/url`
- `POST /api/v1/analyze/content`
- `POST /api/v1/browser/events`
- `GET /api/v1/history`
- `GET /api/v1/analytics/overview`
- `GET /api/v1/devices`
- `GET /api/v1/notifications`
- `GET /api/v1/audit`
- `POST /api/v1/actions/evaluate`
- `POST /api/v1/actions/approve`
- `GET /api/v1/health`
- `WS /api/v1/ws/sync?token=<JWT>`

REST endpoints except registration, login, and health require `Authorization: Bearer <token>`.
