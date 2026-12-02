# NEXUS URL-Only Feature Manifest

**Manifest version:** `nexus-url-feature-manifest-v1`

The first PhiUSIIL baseline uses only the existing deterministic URL feature extraction from `extract_features()` and `analyze_url()`. It does not use any PhiUSIIL webpage-content field or undocumented reputation/target-derived field.

| Order | Feature | NEXUS definition | Available at inference |
| ---: | --- | --- | --- |
| 1 | `url_length` | Character length of the submitted URL string. | Yes |
| 2 | `hostname_length` | Character length of the normalized ASCII hostname. | Yes |
| 3 | `subdomain_count` | Maximum of zero and hostname label count minus two. | Yes |
| 4 | `query_parameter_count` | Number of parsed query parameters, preserving blank values. | Yes |
| 5 | `https` | 1 for HTTPS, 0 otherwise. | Yes |
| 6 | `punycode` | 1 when the hostname contains an `xn--` label. | Yes |
| 7 | `suspicious_tld` | 1 when the hostname TLD is in the NEXUS local watch list. | Yes |
| 8 | `brand_similarity` | 1 for NEXUS local brand/registrable-label similarity checks. | Yes |
| 9 | `embedded_credentials` | 1 when URL authority contains username or password data. | Yes |
| 10 | `ip_address_host` | 1 when the hostname is a raw IP address. | Yes |

Training and inference use exactly this order and the existing extraction implementation. Preprocessing is Standard Scaling for Logistic Regression and is fit on training records only. Random Forest and Gradient Boosting receive the unscaled 10-feature vector.
