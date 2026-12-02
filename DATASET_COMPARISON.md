# Dataset Comparison

| Measure | PhiUSIIL (967) | UCI 327 |
| --- | --- | --- |
| License | CC BY 4.0 | CC BY 4.0 |
| Records | 235,795 | 11,055 |
| Source format | URL/page-feature CSV | Coded tabular ARFF |
| Raw URL retained | Yes | No |
| Raw hostname retained | Yes | No |
| Collection | PhiUSIIL URL/page collection | PhishTank, MillerSmiles, Google search operators |
| Target format | 0 phishing / 1 legitimate | -1 phishing / 1 legitimate in the archived feature model |
| Feature extraction | Mixed URL/page-derived fields | 30 coded historical webpage/URL features |
| Temporal information | Not provided per record | Not provided per record |
| Independence | First NEXUS baseline | Different historical collection and feature methodology |

## Compatibility assessment

The two datasets are not feature-compatible. The Random Forest manifest contains exactly 10 live URL-derived features and requires a real URL to call the existing `extract_features()` implementation.

UCI 327 contains coded aggregate features rather than raw URLs. Mapping it by guessing URL strings or filling missing values would not be an independent evaluation of the existing model. The candidate is therefore documented but not used for metrics.

## Required unresolved investigations

- Raw URL provenance and overlap: unavailable.
- URL duplicate detection: unavailable.
- Domain overlap with PhiUSIIL: not measurable from UCI 327.
- Label conflicts: not measurable for raw URLs.
- Feature distribution shift: the exact NEXUS vector cannot be reconstructed.
- Collection bias: likely from older source/provider search collection, but no quantitative conclusion is claimed.
