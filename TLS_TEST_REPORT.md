# TLS Test Report — Milestone 7

## Results

- A controlled loopback TLS server using locally generated certificates produced the expected distinct states: `VALID`, `EXPIRED`, `NOT_YET_VALID`, `HOSTNAME_MISMATCH`, `CHAIN_INVALID`, and `SELF_SIGNED`.
- A valid handshake returned issuer, SAN, and validity dates. A trusted local test CA was added only to the test client's trust store; chain and hostname verification remained enabled (`CERT_REQUIRED`, `check_hostname=True`).
- A server that accepted TCP but stalled the TLS handshake returned `UNAVAILABLE` in 0.28 seconds for a 0.25-second client timeout. The small scheduling overhead is expected; the timeout remained bounded.
- The controlled valid-certificate test exposed a production bug: `_test_decode_cert()` was passed PEM text instead of a file path. The decoder now receives the PEM through a scoped temporary file; the real handshake regression passes.
- Unit tests cover DNS resolution failures and timeouts remaining `UNAVAILABLE`, never `VALID`.
- Certificate state derivation is also covered by focused unit tests for all six states.
- DNS tests cover public-address filtering and reject private-address answers (including a mocked rebinding answer).
- Destination tests reject HTTP, localhost, raw IP addresses, malformed hostnames, and unsupported ports.
- The certificate client uses the system trust store, hostname verification, bounded timeouts, public DNS resolution, and connects to the validated resolved address rather than resolving again at connect time.
- No HTTP redirect is followed by certificate inspection; each later target must be independently assessed.

## Scope and remaining gaps

These were local controlled certificates only; they do not establish public certificate coverage. The loopback handshake harness explicitly pinned test hostname resolution to `127.0.0.1`; production still uses public-address filtering and pinned addresses. Existing resolver tests reject private answers. DNS failure and timeout are covered through controlled failure injection, not a live DNS outage. Certificate revocation remains `UNKNOWN`. The Milestone 5 live container result `UNAVAILABLE` remains an availability observation, not a certificate verdict.

## Security notes

- Verification is not disabled to obtain a certificate.
- Inspection is limited to HTTPS ports 443 and 8443.
- Localhost, private, link-local, reserved, and raw-IP targets are blocked.
- Resolved public addresses are pinned for the TCP connection, mitigating validation-to-connection DNS substitution.
- User-facing errors do not reveal internal network addresses.
- The module does not fetch page content or follow redirects.

Complete test counts are in `MILESTONE_7_VALIDATION_REPORT.md`.
