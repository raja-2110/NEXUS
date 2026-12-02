# NEXUS Release Candidate Notes — Milestone 8

## Summary

Milestone 8 stabilizes and documents the existing system for controlled review. It does not add intelligence features or enable deployment capabilities. NEXUS remains a **release candidate**, not a production-ready service.

## Validation and fixes

- Added a live loopback FastAPI mode to the existing Playwright test. It verifies monitoring off/on/off, actual navigation and redirect analysis, persisted user-scoped assessment/event records, and a real controlled download event.
- Fixed a download metadata privacy edge case so a local path without a filename extension cannot be transmitted as an extension value; added basename/path regression tests.
- Confirmed page text is not submitted by merely opening the popup. The explicit summary/toolbar gesture remains unverified.
- Fixed artifact-dependent test paths so they run from repository-root or backend test working directories. Backend suite now has 66 passes and no skips.
- Changed Docker Compose published ports and the dashboard development server to bind to loopback by default.
- Updated setup, testing, architecture, security, privacy, deployment, and intelligence docs; added the readiness classification and final test record.

## Known issues and release gates

- Chrome interactive permission prompts, toolbar summary action, forced worker termination, and OS notification rendering remain untested.
- Download-start metadata can be incomplete: the controlled Chromium run reported an empty extension token and a zero file size at creation time.
- Candidate Random Forest serialization used scikit-learn 1.9.1 while runtime pins 1.6.1. Tests load/predict with warnings; do not activate the model until compatibility is resolved and independently reviewed.
- Production proxy/logging, public TLS/revocation, scale/load, backup/deletion operations, and a comprehensive penetration test remain outstanding.

## Configuration state

- `NEXUS_ML_MODEL_ENABLED=false`.
- URLhaus and PhishTank remain disabled.
- No production deployment/public service exposure occurred.
- No real malicious URL or real user credential was used.

See [RELEASE_READINESS_REPORT.md](RELEASE_READINESS_REPORT.md), [FINAL_TEST_SUMMARY.md](FINAL_TEST_SUMMARY.md), and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for detailed evidence and exact boundaries.
