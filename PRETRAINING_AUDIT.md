# NEXUS Pre-Training Data Integrity Audit

**Status: human review required. No model was trained, evaluated, or enabled. Production prediction behavior was not changed.**

## Scope

Audited the existing Milestone 2 PhiUSIIL validation/preprocessing code, the original UCI archive, the feature metadata, and the previous exact-host split. URL strings were treated only as data; no dataset URL was visited or executed.

- Dataset: [UCI PhiUSIIL, dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
- License: CC BY 4.0; see [DATASET_CARD.md](DATASET_CARD.md).
- Records: 235,795 (100,945 phishing, 134,850 legitimate).
- Archive SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- PSL snapshot: version `2026-12-01_18-26-48_UTC`, SHA-256 `1ca2e80e885e7f4062b73d30c9124cfa14ede463a842d941d20dae6803e3f3c1`.

## Findings

1. **Domain grouping:** Existing full-host grouping has zero exact-domain overlap, but 2,466 registrable domains (including siblings) cross old splits. See [DOMAIN_SPLIT_REPORT.md](DOMAIN_SPLIT_REPORT.md).
2. **Repeated URLs:** 1,107 repeated occurrences beyond the first row (1,077 groups) were grouped and checked. There is 1 duplicate group with conflicting labels and 0 proposed split crossings. The normalization drops credentials/fragments; see its audit and caveats in the domain report.
3. **Features:** The [FEATURE_LEAKAGE_REPORT.md](FEATURE_LEAKAGE_REPORT.md) inventories all 54 UCI features. Raw identifiers, source-derived probabilities/similarity values, historical page features, and unknown score formulas need review or exclusion.
4. **Conflicting domain labels:** 54 exact hosts and 106 registrable domains contain both labels. Group digests and record numbers are in the JSON report; raw hosts and URLs are omitted.
5. **Missing values:** 24 rows are incomplete. Missing fields: `TLD` 19, `Title` 5. All 24 incomplete rows are labeled legitimate. The per-record table below and machine-readable audit list record number, missing fields, label, duplicate status, and a hashed domain-group key without exposing URLs.

## Missing-value decision

Retain rows and represent missing `TLD`/`Title` explicitly using dedicated missing categories plus missingness indicators. Do not impute the mode or derive `TLD` from the URL until source semantics are verified. No numeric fields are missing. Encoders, vocabularies, scalers, and any future numeric imputers must be fit on training data only; validation and test are transform-only. Row exclusion would remove 24 rows (0.010178%) and should be a sensitivity comparison, not the default.

All incomplete records are `label=1` (legitimate), which is a small but real missingness/label association to monitor. Record numbers below are 1-based data-row positions after the CSV header; URL values are deliberately omitted.

| CSV data record | Missing features | Label | Registrable-domain key (SHA-256 prefix) | Repeated normalized URL? |
| ---: | --- | --- | --- | --- |
| 3003 | TLD | legitimate | `3f55de45c01b1a3f` | no |
| 4463 | TLD | legitimate | `2b7536c123460ae3` | no |
| 31238 | TLD | legitimate | `035c040352f40b82` | no |
| 33274 | Title | legitimate | `f5020d647152069a` | no |
| 35089 | TLD | legitimate | `48dfc3bdda3790a8` | no |
| 37358 | TLD | legitimate | `6a935679ec12644a` | no |
| 40697 | TLD | legitimate | `feef6f40a171d634` | no |
| 43882 | Title | legitimate | `00f7a335996b4808` | no |
| 75749 | Title | legitimate | `96bd758aa6074808` | no |
| 76187 | TLD | legitimate | `e1c45f1b71401878` | no |
| 96878 | TLD | legitimate | `435ad04c6cc48b1f` | no |
| 101635 | Title | legitimate | `dc90a0489439442f` | no |
| 105453 | TLD | legitimate | `d7fa486e3371c34e` | no |
| 115383 | TLD | legitimate | `57c2f93ad928ee81` | no |
| 144768 | TLD | legitimate | `33db1a8999cb42ea` | no |
| 155261 | TLD | legitimate | `ad5453a88505d898` | no |
| 158926 | TLD | legitimate | `fad70a7bb72f5650` | no |
| 178761 | TLD | legitimate | `08cf7968cb3e84aa` | no |
| 179168 | TLD | legitimate | `68ccb9b24a2aa870` | no |
| 209876 | TLD | legitimate | `9fddfa02c6df5f75` | no |
| 210890 | TLD | legitimate | `86d13bf8fb12bc76` | no |
| 214245 | TLD | legitimate | `58ebd5f410e3b9a2` | no |
| 218554 | TLD | legitimate | `760334596ddea230` | no |
| 233321 | Title | legitimate | `837800427d379a20` | no |

## Split recommendation

Use the reproducible 60/20/20 PSL-aware, registrable-domain grouped split (seed 42) in [DOMAIN_SPLIT_REPORT.md](DOMAIN_SPLIT_REPORT.md). It preserves groups and optimizes class balance where feasible. No timestamps exist for a temporal split. The new split is a proposal for human review, not a trained/evaluated artifact.

## Provider terms still outstanding

Both URLhaus and PhishTank remain disabled. Confirm URLhaus fair-use/account eligibility and whether a paid commercial subscription is required; its terms prohibit AI training on its data without prior written permission. Review the current Cisco EULA governing PhishTank and clarify deployment-specific API use, retention, and redistribution. The archived OpenDNS terms are not current authorization. See [THREAT_INTELLIGENCE.md](THREAT_INTELLIGENCE.md).

## Unresolved issues before training

- Resolve the 106 registrable-domain groups with mixed labels; determine whether these are legitimate label changes, URL-level differences, or annotation issues.
- Review every `URLSimilarityIndex`, `URLCharProb`, and `TLDLegitimateProb` calculation for target/source/corpus leakage.
- Confirm exact URL normalization policy, especially user-info and fragments.
- Approve feature inclusion and the PSL snapshot/private-suffix treatment.
- Decide whether content-assisted fields can be collected safely and consistently at inference; currently they are unavailable to the model endpoint.
- There is no per-row timestamp, so temporal robustness cannot be measured.

**No performance claims are made. Stop here for human review before any training.**
