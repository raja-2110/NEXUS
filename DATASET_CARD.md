# PhiUSIIL Phishing URL (Website) Dataset Card

## Provenance and license

- **Official source:** [UCI Machine Learning Repository, dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
- **Original archive:** [Official UCI ZIP](https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip)
- **Dataset version:** UCI record last updated 2024-05-12; archive acquired 2026-12-02.
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0), as stated on the UCI record.
- **Required attribution:** Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website) Dataset*. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545
- **Preserved source archive:** `datasets/raw/phiusiil-phishing-url-dataset.zip` (local and git-ignored; not modified or committed).
- **Archive SHA-256:** `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- **Validation report:** [datasets/phiusiil-validation-report.json](./datasets/phiusiil-validation-report.json)
- **Pre-training audit:** [PRETRAINING_AUDIT.md](./PRETRAINING_AUDIT.md), [FEATURE_LEAKAGE_REPORT.md](./FEATURE_LEAKAGE_REPORT.md), [DOMAIN_SPLIT_REPORT.md](./DOMAIN_SPLIT_REPORT.md), and [machine-readable audit](./datasets/pretraining-audit-report.json)
- **Pinned Public Suffix List attribution:** [datasets/publicsuffix/README.md](./datasets/publicsuffix/README.md)
- **Milestone 3 baseline:** [MODEL_CARD.md](./MODEL_CARD.md), [MODEL_EVALUATION.md](./MODEL_EVALUATION.md), [FEATURE_MANIFEST.md](./FEATURE_MANIFEST.md), [TRAINING_REPORT.md](./TRAINING_REPORT.md)

The archive was fetched directly from UCI. Its one CSV member was read as data without extracting arbitrary paths, opening any contained URL, resolving domains, or executing downloaded content. The original ZIP remains unchanged.

## Dataset scope and labels

UCI describes 235,795 URL/page records and 54 features, with no missing values. The downloaded CSV has 56 columns including `FILENAME`, `URL`, `Domain`, and the target. The 54-feature inventory includes `URL` and `Domain` identifiers; the 23 URL-only and 29 content-assisted predictive fields listed below are 52 model candidates. UCI defines `label=0` as phishing and `label=1` as legitimate.

Validation of the acquired archive found:

| Measure | Observed |
| --- | ---: |
| Total records | 235,795 |
| Phishing (`label=0`) | 100,945 |
| Legitimate (`label=1`) | 134,850 |
| Other labels | 0 |
| Rows with at least one missing value | 24 |
| Missing `TLD` values | 19 |
| Missing `Title` values | 5 |
| Structurally malformed records / URL-domain mismatches | 0 / 0 |
| Exact duplicate rows after the first occurrence | 0 |
| Repeated normalized URL occurrences | 1,107 |
| Unique normalized domains | 220,077 |
| Domains with multiple records | 5,531 |
| Records beyond the first per domain | 15,718 |

This validation found missing values even though UCI's summary says there are none. The preprocessing pipeline preserves those missing values as `None`; it does not impute them. All 24 incomplete rows are legitimate-labeled records: 19 have no `TLD`, and 5 have no `Title`. The model feature schemas below deliberately exclude raw identifiers and the filename.

## Feature schemas

The official variable metadata generally provides field names and types but little field-level prose. Group descriptions below are based on the published names; they do not imply that NEXUS independently verified each feature's extraction method.

- **URL-only (23 fields):** `URLLength`, `DomainLength`, `IsDomainIP`, `TLD`, `URLSimilarityIndex`, `CharContinuationRate`, `TLDLegitimateProb`, `URLCharProb`, `TLDLength`, `NoOfSubDomain`, `HasObfuscation`, `NoOfObfuscatedChar`, `ObfuscationRatio`, `NoOfLettersInURL`, `LetterRatioInURL`, `NoOfDegitsInURL`, `DegitRatioInURL`, `NoOfEqualsInURL`, `NoOfQMarkInURL`, `NoOfAmpersandInURL`, `NoOfOtherSpecialCharsInURL`, `SpacialCharRatioInURL`, and `IsHTTPS`.
- **Content-assisted additions (29 fields):** `LineOfCode`, `LargestLineLength`, `HasTitle`, `Title`, `DomainTitleMatchScore`, `URLTitleMatchScore`, `HasFavicon`, `Robots`, `IsResponsive`, `NoOfURLRedirect`, `NoOfSelfRedirect`, `HasDescription`, `NoOfPopup`, `NoOfiFrame`, `HasExternalFormSubmit`, `HasSocialNet`, `HasSubmitButton`, `HasHiddenFields`, `HasPasswordField`, `Bank`, `Pay`, `Crypto`, `HasCopyrightInfo`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `NoOfSelfRef`, `NoOfEmptyRef`, and `NoOfExternalRef`.
- **Not model inputs:** `FILENAME`, raw `URL`, and raw `Domain`. `Domain` is retained only for duplicate checks and grouped splitting. The target is converted explicitly to a phishing-positive label by the preparation helper; the source CSV label is preserved.

URL parsing normalizes authority values through the parsed hostname, so user-info and port decorations in the dataset's `Domain` field are not mistaken for distinct domains. URL strings are never fetched.

## Reproducible validation and preparation

From the repository root, using the existing Python 3.12 environment:

```bash
PYTHONPATH=backend .venv/bin/python -m app.intelligence.dataset_pipeline \
  datasets/raw/phiusiil-phishing-url-dataset.zip \
  datasets/phiusiil-validation-report.json
```

The standard-library pipeline records archive digest and acquisition metadata, validates the header and row shape, counts missing and malformed values, checks labels and numeric fields, calculates exact/normalized URL and domain duplicates, and emits field/group descriptions. `prepare_features()` yields the disjoint URL-only or content-assisted feature map while preserving missing values for later training-only imputation.

## Leakage assessment

The existing pipeline uses normalized full `Domain` groups in a deterministic 60/20/20 train/validation/test assignment. Its exact-domain overlap is zero, but PSL-aware audit found 2,466 registrable domains crossing those assignments, covering 29,621 records. In total 3,936 registrable domains have sibling hosts. The old split therefore does not prevent sibling-domain leakage.

The audit pinned the official Public Suffix List snapshot `2026-12-01_18-26-48_UTC` (MPL-2.0; SHA-256 `1ca2e80e885e7f4062b73d30c9124cfa14ede463a842d941d20dae6803e3f3c1`). Its exact, wildcard, exception, IDNA, IP, and PRIVATE suffix handling groups sibling hosts by registrable domain. The proposed seed-42 split has zero registrable- and exact-domain overlap, 141,477 / 47,159 / 47,159 records, and retains exact 60/20/20 class shares. This is an audit proposal only; it has not replaced production or training behavior.

The CSV has no per-record collection timestamp, so a temporal holdout is not possible. Of 1,107 repeated normalized URL occurrences (1,077 URL groups), one group has conflicting labels (one phishing, one legitimate; source CSV data rows 36,058 and 84,901). All duplicate groups remain within one proposed registrable-domain split. The existing normalizer strips fragments and user-info; distinct fragments were collapsed in 186 duplicate groups, and default-port variants in 2. See the [complete duplicate and split audit](./DOMAIN_SPLIT_REPORT.md); group-level identifiers and the exact conflict record references are in the JSON report.

The audit also found 54 exact hosts and 106 registrable domains containing conflicting labels. Their SHA-256 identifiers, labels, and CSV row positions are listed in `datasets/pretraining-audit-report.json`, without raw domains or URLs. Human review is required before training.

UCI notes that fields including `URLSimilarityIndex`, `URLCharProb`, and `TLDLegitimateProb` are derived from existing features, but the metadata does not describe the exact fitting scope or formulas. Audit their provenance against the paper/source before training; if they depend on corpus-wide or label-derived statistics, recompute them within training folds or exclude them.

The selected missingness proposal retains all 24 records, uses explicit missing tokens and missingness indicators for `TLD` and `Title`, and does not mode-impute or infer missing TLDs. Any learned transformation must be fitted on training records only. Excluding the 24 incomplete rows is reserved for a later sensitivity comparison.

## Milestone 3 resolved data integrity

Two canonical normalized-URL conflict records, CSV positions 36,058 and 84,901, were excluded. They canonically identify the same slash-normalized URL with opposite labels, and the archive contains no source evidence establishing a correct label. The conflict pair is hashed in `models/milestone3/model-card.json`; raw URLs are not copied into model artifacts.

The 54 exact hosts and 106 registrable domains with mixed labels were retained because different URLs beneath the same domain can legitimately receive different labels. No blanket domain-label exclusion was applied.

Fragments are retained by the Milestone 3 canonicalizer. Default ports are removed and the path/host rules are documented in `TRAINING_REPORT.md`.

## Planned baseline comparison (not run)

- **Logistic Regression:** transparent linear reference model; requires train-fitted scaling and categorical encoding.
- **Random Forest:** useful nonlinear/tree-based reference for interactions among URL signals; categorical fields still need an explicit encoding strategy.
- **Gradient Boosting:** tabular nonlinear reference; preprocessing, class balance, calibration, and overfitting must be evaluated using the fixed validation split.

These are design candidates only. No estimator has been fitted on PhiUSIIL. The later evaluation must use the same domain-grouped splits for both feature pipelines and report precision, recall, F1, ROC-AUC, and confusion matrices on held-out data. Any missing-value handling or feature encoding must be fitted on training data only.

## Limitations and use

- This dataset combines URL and page-derived features; it is not suitable for a URL-only model unless the 29 content-assisted fields are excluded.
- Feature collection dates and page-capture conditions are not available per row. The dataset may be stale or distribution-shifted relative to current traffic.
- UCI's class label is the dataset's ground truth, not a live verdict about a domain.
- Missing feature values are all on legitimate-labeled rows; missingness itself may therefore correlate with the label.
- One normalized URL group and multiple exact/registrable domains have conflicting labels; investigate before training.
- The proposed registrable-domain split is deterministic and leakage-aware but remains subject to human review.
- Some source-derived features may contain corpus-level or label-derived information; their calculation must be reviewed for split leakage.
- No model has been trained or evaluated on this dataset. No accuracy or other performance claim is made.
- URLhaus/PhishTank output is not mixed into this dataset or its labels.
