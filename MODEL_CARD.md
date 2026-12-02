# PhiUSIIL NEXUS First Baseline Model Card

## Status

This is an offline research baseline. It is not production activated, does not replace sourced threat intelligence, and must not be interpreted as a production-level safety guarantee.

## Dataset and integrity

- Dataset: PhiUSIIL Phishing URL (Website), UCI dataset 967
- License: CC BY 4.0
- Archive SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- Archive records: 235,795
- Records used: 235,793
- Records excluded: 2

Canonical normalized URL conflict records 36,058 and 84,901 were excluded because they disagree on the same canonical URL identity and no source evidence establishes a correct label.

The 54 exact hosts and 106 registrable domains with mixed labels were retained. Different URLs below a legitimate shared domain can legitimately have different labels; those records are not silent duplicate conflicts.

## Split

Fixed seed 42 and Public Suffix List registrable-domain grouping produced:

| Split | Registrable domains | Records | Phishing | Legitimate |
| --- | ---: | ---: | ---: | ---: |
| Train | 153,762 | 165,055 | 70,660 | 94,395 |
| Validation | 21,768 | 35,369 | 15,142 | 20,227 |
| Test | 21,770 | 35,369 | 15,142 | 20,227 |

Zero registrable-domain overlap and zero exact-domain overlap were verified. Training preprocessing was fitted only on training data.

## Features

See [FEATURE_MANIFEST.md](./FEATURE_MANIFEST.md). The 10 features are all URL-derived and available during NEXUS inference. PhiUSIIL webpage-dependent fields, undocumented derived/reputation fields, raw URLs/domains, and filename metadata are excluded.

## Models

- Logistic Regression with Standard Scaling and balanced class weights
- Random Forest with 300 estimators and balanced subsampling
- Gradient Boosting with 200 estimators, learning rate 0.05, and balanced positive/negative sample weights

No test-set hyperparameter tuning or threshold optimization was performed. The fixed threshold is 0.5.

## Selected model

Random Forest was selected because it had the highest test PR-AUC and ROC-AUC. It is not claimed to generalize beyond this offline dataset distribution.

## Limitations

- Offline benchmark only; no live threat-provider or production-traffic validation.
- The dataset label can disagree across duplicate/domain records and may be stale or biased.
- HTTPS remains a transport feature, not trust evidence.
- Probability estimates must not be treated as calibrated production probabilities.
- The URL-only feature vector cannot include webpage content or live reputation.
- User-reported feedback is not automatically used for retraining.
- Independent UCI 327 external validation was not performed because raw URL fields and exact 10-feature definitions are unavailable. No external metrics are claimed. See [INDEPENDENT_VALIDATION.md](./INDEPENDENT_VALIDATION.md).
