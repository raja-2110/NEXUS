# NEXUS Threat Intelligence

## Status and trust semantics

The URLhaus and PhishTank adapters are implemented in `backend/app/intelligence/threat_providers.py`. **Both are disabled by default and remain disabled in the checked-in configuration.** No live provider lookup was made during this milestone.

The response states are deliberately one-sided:

- `confirmed_malicious`: URLhaus lists the submitted URL as a malware URL, or PhishTank reports it as both verified and currently valid.
- `suspicious`: PhishTank has a listing that is not both verified and currently valid.
- `unknown`: a provider has no match, is disabled, or cannot provide a reliable answer.
- `unavailable`: a per-provider outcome for a timeout, transport/API failure, invalid response, or rate limit. An unavailable provider never counts as a clean result.

A feed's lack of a match is not a verified benign verdict. URLhaus may report a listed URL as offline; a feed match is sourced historical intelligence and does not prove that the URL is currently serving malicious content. HTTPS also does not change a threat result.

Each observation records provider attribution, provider-supplied timestamp when present, reference URL, observation type, evidence, and local check time. URLhaus uses `date_added`; PhishTank uses `verified_at` or `submitted_at`. Provider errors are represented by a stable error code and optional `Retry-After`, without returning credentials.

## Provider terms review

The following official materials were checked on 2026-12-02:

- [URLhaus Community API documentation](https://urlhaus.abuse.ch/api/)
- [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/)
- [PhishTank API documentation](https://phishtank.org/api_info.php)
- [PhishTank terms page](https://phishtank.org/terms.php)

URLhaus requires an Auth-Key for its API. Its community service is subject to authentication and fair-use limits; its terms state that commercial/for-profit use may require a paid subscription. The terms also prohibit using its data or confidential information to train or improve AI systems without prior written consent. NEXUS therefore does not use URLhaus responses in model training, and deployment eligibility must be confirmed before any operator enables it.

PhishTank's API documentation describes a POST lookup, recommends a descriptive User-Agent, and documents rate limiting (including HTTP 509). Its current terms page points to Cisco's EULA; the displayed archived OpenDNS terms are not treated as current authorization. That Cisco agreement's applicability to a particular NEXUS deployment and its data use still require operator/legal review.

**Legal review is not a code-level inference.** Because commercial eligibility and current PhishTank terms are deployment-specific, this repository does not enable either provider. An operator must review and approve the applicable current terms before setting an enable flag. No data from either feed may be used for training without express authorization.

The Milestone 2.1 pre-training audit reconfirmed that both providers remain disabled. Their responses were not collected, included in the PhiUSIIL audit, used to assign labels, or used for model training. The URLhaus prior-written-consent restriction and deployment-specific PhishTank/Cisco EULA questions remain open.

## Configuration and runtime behavior

All settings use the existing `NEXUS_` prefix. Defaults are explicitly off:

```dotenv
NEXUS_THREAT_URLHAUS_ENABLED=false
NEXUS_THREAT_URLHAUS_AUTH_KEY=
NEXUS_THREAT_PHISHTANK_ENABLED=false
NEXUS_THREAT_PHISHTANK_APP_KEY=
NEXUS_THREAT_REQUEST_TIMEOUT_SECONDS=4
NEXUS_THREAT_MAX_RETRIES=1
NEXUS_THREAT_CACHE_TTL_SECONDS=300
```

URLhaus cannot be enabled without its Auth-Key. PhishTank's key is optional in its published API documentation, but should be configured to avoid the tighter unauthenticated limits. Credentials are represented as secret settings and are not included in API responses. Timeout is bounded to 30 seconds, retry count to three, and cache TTL to 24 hours; setting TTL to zero disables caching. HTTP 429/509 is reported immediately with parsed `Retry-After` where available; rate-limited requests are not retried. Transient transport and upstream 5xx failures receive no more than the configured retries. Failed responses are not cached.

The cache is process-local and keyed by a SHA-256 digest of the submitted URL. Successful evidence and valid no-match responses are cached for the configured TTL. A future adapter can implement the `ThreatProvider` protocol without changing the existing content-LLM provider module.

When an operator enables a provider, its API receives the submitted URL. NEXUS performs no lookup by default. Existing authenticated `/api/v1/analyze/url` and URL-grounded `/api/v1/assistant/query` flows use enabled provider results; the user's saved assessment retains provider-specific indicators and evidence in the existing analysis tables. Historical results are presented as observations captured at analysis time, not live guarantees.

## Architecture and failure handling

1. The existing deterministic URL analyzer parses the supplied URL and computes local URL indicators. It does not fetch the submitted site, resolve DNS, follow redirects, or validate TLS certificates.
2. The API optionally asks only explicitly enabled provider adapters about the URL. The URL is sent to the providers' fixed HTTPS API endpoints; NEXUS never navigates to or executes it.
3. Adapter responses are schema-checked. URLhaus matches are attributed as malware-URL indicators; PhishTank matches are confirmed only when both `verified` and `valid` are true. Unlisted, malformed, timed-out, rate-limited, or failed responses cannot become benign verdicts.
4. A confirmed match raises the assessment risk score to at least 90 and marks it `high_risk`; a suspicious provider listing adds evidence without claiming confirmed maliciousness. Local heuristic confidence remains separate and is not recalibrated by provider results.
5. The existing user-scoped assessment persistence and WebSocket result broadcast continue unchanged. No database migration or provider response table was introduced.

The service combines multiple feeds by preferring confirmed malicious over suspicious, and otherwise returns unknown. If all providers are disabled, the result stays unknown with an explanatory note. These provider indicators are separate from the rule-based local signals.

## Limits

- Provider connections are mocked in tests; no live API requests, account credentials, production terms approvals, or provider SLAs were exercised.
- The in-memory TTL cache is not shared across worker processes and resets on restart.
- Provider datasets can be incomplete, delayed, or stale. A match is evidence from the named source, not a guarantee of current behavior.
- There is no verified-benign provider or status.
- Provider evidence is intentionally excluded from the PhiUSIIL training pipeline and all future ML training unless licensing explicitly permits that use.
