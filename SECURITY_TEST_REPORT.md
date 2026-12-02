# Milestone 5 Security Test Report

## Automated security coverage

Passed:

- HTTP destinations rejected by certificate inspection
- Localhost rejected
- Raw IP destinations rejected
- Unsupported ports rejected
- Private DNS answers rejected
- Duplicate DNS answers deduplicated
- Public DNS answers accepted
- Malformed URL/invalid hostname rejected
- Certificate states remain distinct
- Unified evidence remains independently represented
- Independent UCI 327 candidate is rejected when raw feature compatibility is unavailable

## Real security scenarios not live-tested

No real malicious URLs were used.

The environment could not perform a valid/live public certificate handshake reliably; the live `example.com` certificate result was `UNAVAILABLE`, not a trust result.

Not demonstrated against controlled infrastructure:

- Valid certificate end-to-end
- Expired certificate
- Not-yet-valid certificate
- Hostname mismatch
- Invalid chain
- Self-signed certificate
- Slow TLS handshake
- Redirect to localhost/private IP
- DNS rebinding
- DNS failure
- Punycode/IDN browser navigation

Controlled self-signed and expired certificates require local listener infrastructure plus test DNS or an explicit mock TLS socket. DNS rebinding requires authoritative controlled DNS and repeated resolutions.

## SSRF protections

- HTTPS only
- Public addresses only
- Ports 443/8443
- No arbitrary fetch or redirect following
- No raw-IP destination
- Direct connection to the validated resolved address
- 3-second default connection/handshake timeout
- Certificate revocation remains unknown

## Outstanding vulnerabilities

No code-level bypass was found in the automated tests, but live DNS rebinding and redirect behavior have not been exercised. Redirects are not followed by the certificate module, so any caller must revalidate a redirect destination before connection.
