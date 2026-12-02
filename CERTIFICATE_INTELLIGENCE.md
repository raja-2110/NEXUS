# Certificate Intelligence

## Implementation

`backend/app/intelligence/certificate_intelligence.py` performs direct public TLS certificate inspection for HTTPS URLs.

It:

1. Validates only HTTPS URLs.
2. Permits only destination ports 443 and 8443.
3. Rejects localhost, raw IP destinations, private, loopback, link-local, multicast, reserved, and non-global addresses.
4. Resolves the hostname once through `getaddrinfo`.
5. Rejects all DNS answers that are not public.
6. Connects to a resolved public IP directly, so the resolved address cannot be silently substituted after validation.
7. Uses Python's default SSL context for chain and hostname verification.
8. Uses SNI with the original hostname.
9. Enforces connection and handshake timeouts.
10. Reports chain, hostname, validity, issuer, SAN, and availability evidence separately.

No certificate file is downloaded or executed. No webpage content is executed. No redirects are followed by this module.

## States

- `VALID`
- `EXPIRED`
- `NOT_YET_VALID`
- `HOSTNAME_MISMATCH`
- `CHAIN_INVALID`
- `SELF_SIGNED`
- `UNAVAILABLE`
- `UNKNOWN`

Revocation remains `UNKNOWN` because no verified revocation protocol is implemented.

## Chain and hostname semantics

Certificate chain and hostname verification are performed by the secure SSL context rather than by self-written trust checks. The module separately reports:

- issuer and subject names
- SAN DNS names
- not-before and not-after
- expiration and not-yet-valid flags
- self-signed detection
- hostname-mismatch and chain-invalid verification failures

Internal network details and resolved addresses are not returned in user-facing responses.

## Redirect safety

The module does not follow arbitrary redirects. Each future caller that supplies a redirect target must validate the full target URL again through `inspect_url()` before a connection is attempted.
