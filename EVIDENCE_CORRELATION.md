# Unified Evidence Correlation

The unified assessment keeps evidence sources independent:

- URL heuristics
- Random Forest model prediction
- Threat-provider findings and provenance
- TLS certificate intelligence
- Unknown/unavailable evidence

## Correlation rules

1. A valid certificate does not override phishing indicators.
2. An expired or invalid certificate does not establish malicious intent.
3. Missing certificate information is not a maliciousness finding.
4. Provider unavailability remains unavailable and never becomes benign.
5. Unknown reputation remains unknown.
6. Model output is explicitly identified as a model prediction, not a real-world safety probability.
7. The existing heuristic classification remains the overall NEXUS risk classification; certificate evidence is not silently merged into it.

## User action

Recommended action is rule-based and evidence-specific:

- Confirmed threat-provider finding: avoid access and verify through a trusted independent source.
- Heuristic or ML suspicious/malicious evidence: verify the exact domain and avoid sensitive actions.
- Certificate validity problem: verify hostname and certificate issuer.
- No confirmed malicious evidence: continue with normal verification and avoid sensitive input if the site is unexpected.

These rules are intentionally not an opaque numeric weight or hidden score. The implementation records evidence, model version, assessment timestamp, and recommendation in `evidence_correlation`.
