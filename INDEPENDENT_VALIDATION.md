# Independent External Validation

## Candidate dataset

- **Dataset:** UCI Phishing Websites (UCI 327)
- **Source:** https://archive.ics.uci.edu/dataset/327/phishing+websites
- **Official archive:** https://archive.ics.uci.edu/static/public/327/phishing+websites.zip
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Attribution:** Rami Mohammad, Lee McCluskey, and T. Thabtah.
- **Acquisition date:** 2026-12-02
- **Preserved archive:** `datasets/raw/phishing-websites-uci327.zip`
- **SHA-256:** `514f582cb44cba17251baf1d59f64cddff16efa2b644d091ce8d2a1e8d492940`
- **Original instance count:** 11,055
- **Collection methodology:** Older UCI dataset assembled from PhishTank, MillerSmiles, and Google search operators.

## Validation decision

Independent evaluation was **not performed**. UCI 327 preserves coded tabular feature values and ARFF records, not raw URLs or exact NEXUS hostname/query structures. It cannot reproduce the existing 10-feature manifest:

- `url_length` is not recoverable as a character count.
- `hostname_length`, raw query counts, punycode, suspicious TLD, brand similarity, and embedded credentials are unavailable.
- `https` cannot be reconstructed safely from a generic SSL-final-state aggregate.
- `ip_address_host` is not a semantically equivalent raw-host indicator.
- `subdomain_count` is not recoverable as an exact count.

No feature values were zero-filled or substituted. The existing Random Forest artifact was not loaded, retrained, modified, or evaluated against this incompatible dataset. No independent metrics are claimed.

## Bias and overlap

Because no compatible URL-level records were established, domain overlap, duplicate URLs, label conflicts, collection bias, and feature-distribution shift cannot be measured. Both UCI sources are old UCI tabular datasets, and UCI 327 uses a substantially different collection and feature engineering methodology, but overlapping source provenance may still exist and is not assumed to be absent.
