# NEXUS Model Evaluation

All metrics use the fixed held-out test split. The positive class is phishing (`label=0` converted to a phishing-positive label).

## Test metrics

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | Brier |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.99281857 | 0.99626667 | 0.98692379 | 0.99157322 | 0.99838160 | 0.99854793 | 0.00276858 | 0.01307621 | 0.01459579 |
| Random Forest | 0.99694648 | 0.99821050 | 0.99465064 | 0.99642739 | 0.99882382 | 0.99899606 | 0.00133485 | 0.00534936 | 0.00296590 |
| Gradient Boosting | 0.96451695 | 0.98008712 | 0.93613789 | 0.95760851 | 0.99593878 | 0.99533594 | 0.01423839 | 0.06386211 | 0.02576516 |

## Confusion matrices

| Model | TN | FP | FN | TP | Test samples |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 20,171 | 56 | 198 | 14,944 | 35,369 |
| Random Forest | 20,200 | 27 | 81 | 15,061 | 35,369 |
| Gradient Boosting | 19,939 | 288 | 967 | 14,175 | 35,369 |

The machine-readable [model card](./models/milestone3/model-card.json) contains exact confusion matrices and per-class metrics.

## Per-class test performance

### Logistic Regression
- Legitimate: precision 0.9902793461, recall 0.9972314233, F1 0.9937432259, support 20,227.
- Phishing: precision 0.9962666667, recall 0.9869237881, F1 0.9915732201, support 15,142.

### Random Forest
- Legitimate: precision 0.9960061141, recall 0.9986651505, F1 0.9973338600, support 20,227.
- Phishing: precision 0.9982104984, recall 0.9946506406, F1 0.9964273900, support 15,142.

### Gradient Boosting
Legitimate: precision 0.9537453363, recall 0.9857616058, F1 0.9694892179, support 20,227.
Phishing: precision 0.9800871189, recall 0.9361378946, F1 0.9576085121, support 15,142.

## Validation

The fixed validation split was used for calibration assessment and model comparison. It was not used to tune test thresholds or test hyperparameters.

- Random Forest validation PR-AUC: 0.99884292; ROC-AUC: 0.99877665; Brier score 0.00308316.
- Logistic and Gradient Boosting exact validation metrics are in the model card.

No test-set calibration or threshold fit was performed.

## Calibration

Random Forest has the lowest test Brier score (0.00296590). This is an offline calibration assessment, not proof of calibrated probabilities for future live traffic.

## Error analysis and limitations

- False positives: benign or legitimate URLs receiving phishing-positive predictions.
- False negatives: phishing-positive labels missed by the candidate.
- Random Forest test false-positive rate is 0.00133485 and false-negative rate is 0.00534936.
- Conflicting duplicate labels were removed, but mixed-host mixed-registrable-domain labels remain as valid URL-level examples.
- The 24 missing TLD/Title records do not affect this 10-feature manifest because missing webpage/TLD fields are excluded.
- There was no live redirect, certificate, DNS, hosting, reputation, or webpage-content validation.
- UCI 327 was reviewed but not used for independent metrics because feature compatibility could not be established without fabricated values.
