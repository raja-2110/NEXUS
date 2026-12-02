# Milestone 5 End-to-End Test Report

**Status:** completed where infrastructure and browser tooling are available; environment-specific Chrome and live-certificate checks remain blocked.

**Environment:**

- Date: 2026-12-02
- Host OS: Linux
- Python: 3.12
- OpenSSL: 3.5.8
- Docker Compose services: PostgreSQL 16, Redis 7, backend, worker, dashboard
- Chrome executable: unavailable in the environment
- Real malicious URLs: none used

## Container and live stack

| Check | Result |
| --- | --- |
| PostgreSQL container | Healthy |
| Redis container | Healthy |
| Backend container | Healthy |
| Dashboard container | Reachable |
| Worker container | Running |
| Docker Compose configuration | Passed |
| Backend health | Passed |
| Dashboard HTTP reachability | Passed |
| Live registration/login | Passed |
| Live URL assessment | Passed |
| User-scoped assessment persistence | Passed |

The live URL submission for `https://example.com/login` returned low-risk deterministic heuristics, unknown threat reputation, no ML prediction, and `UNAVAILABLE` certificate evidence. It did not represent a fabricated successful certificate verification.

## Backend test counts

- Complete backend suite: 57 passed, 3 existing FastAPI deprecation warnings.
- Focused certificate/API/intelligence subset: 35 passed.
- Certificate and independent-validation tests: 7 state/SSRF tests after final status additions.

## Authentication and authorization

Live registration and login succeeded. Protected history returned a persisted assessment for the authenticated user. Unauthorized model endpoint access was rejected by the API. Unit coverage also exercised protected WebSocket and user-scoped records.

## Evidence correlation

Live assessment evidence remained distinct:

- URL heuristics
- Unknown threat reputation
- No ML prediction
- Certificate `UNAVAILABLE`
- Unknown revocation
- Assessment timestamp
- Recommended user action

## Reliability

| Failure | Observed behavior | Recovery |
| --- | --- | --- |
| Redis stop | Backend health reported Redis unavailable | Restart restored Redis and backend health |
| Backend restart | Health restored after restart | PostgreSQL and Redis remained connected |
| PostgreSQL stop | Health endpoint returned database error (HTTP 500) | Restart restored connected health |

Redis interruption did not prevent database-backed health from reporting; Redis unavailable was returned explicitly.

## Not live-validated

- Actual Chrome MV3 installation
- Interactive Chrome permissions and notification UI
- Real browser navigation/download events
- Real Chrome service-worker restart
- Live public certificate against a controlled browser origin
- Interactive dashboard browser automation

No pass claim is made for unavailable Chrome or browser automation.
