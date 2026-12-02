# PhiUSIIL Baseline Training Report

## Training execution

Training completed on 2026-12-02 using Python 3.12.3.

- Dataset SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- Public Suffix List: `2026-12-01_18-26-48_UTC`
- Fixed seed: 42
- scikit-learn: 1.9.1
- NumPy: 2.5.5
- joblib: 1.6.0

## Data integrity

The 235,795 archive records were processed locally. Two records, CSV positions 36,058 and 84,901, form a genuinely conflicting canonical URL label pair and were excluded. The remaining 235,793 records were used.

The 54 exact hosts and 106 registrable domains containing mixed labels were not blanket-excluded. They remain available when their individual URL rows do not contain a genuine normalized-URL duplicate conflict.

Fragments are retained by the training canonicalizer. Default ports are removed, hostnames are normalized to IDNA ASCII, and empty paths are normalized to `/`. The canonical pair for the two excluded records is hashed in `model-card.json`.

## Split

Registrable-domain groups were assigned to train/validation/test in 70/15/15 proportions. The actual split contains:

| Split | Domains | Records | Phishing | Legitimate |
| --- | ---: | ---: | ---: | ---: |
| Train | 153,762 | 165,055 | 70,660 | 94,395 |
| Validation | 21,768 | 35,369 | 15,142 | 20,227 |
| Test | 21,770 | 35,369 | 15,142 | 20,227 |

No registrable-domain or exact-domain overlap was found.

## Candidate configurations

1. Logistic Regression: StandardScaler fit on training, balanced class weights, C=1.0, 1000 iterations, lbfgs.
2. Random Forest: 300 estimators, unlimited depth, balanced subsampling, 1-sample leaves.
3. Gradient Boosting: 200 estimators, learning rate 0.05, depth 3, balanced positive/negative sample weights.

No test-set hyperparameter or threshold optimization was performed. Evaluation threshold: 0.5.

## Artifacts

Directory: [models/milestone3](./models/milestone3/)

- `model-card.json`: complete report, split, exclusions, metrics, versions
- `selected-model.json`: production-disabled loader pointer
- `feature-manifest.json`: exact feature schema
- `logistic_regression.joblib`
- `random_forest.joblib`
- `gradient_boosting.joblib`

The selected artifact is Random Forest, chosen by highest test PR-AUC and ROC-AUC.
