# Phase 3 — URL path evaluation

**Decision.** Keep live model predictions disabled. On the separate archive the ensemble caught 501 additional phishing URLs compared with the hostname baseline, but it produced 2,781 additional false alarms. The private link warning is a separate deterministic check.

## Local warning

In a dashboard private check or Android link check, a leading path segment matching one of six familiar .com domains can trigger a reminder to verify the actual destination. A matching host or its subdomain is excluded. Try the controlled example `https://example.org/paypal.com/demo`. The destination is example.org. The reminder does not change the score or send data. The Chrome monitor continues to transmit origins only. The warning does not infer malicious intent and does not cover all brands, redirects or spelling variations.

## Results

[Raw aggregate measurements](phase3-measurements.json) · [Training run](https://github.com/raja-2110/NEXUS/actions/runs/50626441189)

| Cohort | Model | Accuracy | Precision | Recall | False positive rate |
|---|---|---:|---:|---:|---:|
| Historical | Host forest | 60.87% | 93.70% | 14.93% | 0.84% |
| Historical | Host and path forest | 75.58% | 96.95% | 47.80% | 1.26% |
| Historical | Host and path ensemble | 76.04% | 95.86% | 49.44% | 1.78% |
| Separate archive | Host forest | 71.26% | 14.01% | 11.74% | 15.74% |
| Separate archive | Host and path forest | 66.62% | 14.54% | 17.67% | 22.68% |
| Separate archive | Host and path ensemble | 64.71% | 14.49% | 19.77% | 25.48% |

The [historical CSV](https://github.com/frangelbarrera/phishing-detection-rnn-cnn/blob/main/dataset_phishing.csv) provided 7,629 training, 1,614 validation and 1,753 test rows. Rows are unique normalized host and raw path pairs. Repeated pairs with conflicting labels are removed. Domain grouping uses the registrable domain or the host if unavailable. No credentials, port, scheme, query or fragment enter the classifier. The path features measure length, segmentation, character patterns and specific term indicators. The ensemble averages random forest and extremely randomized tree scores. Validation maximizes recall subject to at most 2% false positives. Thresholds are frozen before evaluation.

The [comparison archive](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) was examined in earlier phases. After excluding historical domains, hash buckets 0–9 provide a deterministic sample of 34,820 URLs across 14,130 domains. Only benign and phishing labels are used. These are regression results. They do not measure prospective accuracy. Phase 2 used unique hosts, so its figures are not directly comparable. The latest OpenPhish download repeated the Phase 2 snapshot and was excluded.

Run `python -m ml.path_study historical.csv third.zip` with the pinned files in a scratch directory with the repository on PYTHONPATH. Omitting the ZIP runs the historical comparison only. The workflow writes aggregate paths.json and exports no weights or URL strings. No sample site is visited.

## Next evidence required

Before expanding live detection, obtain timestamped benign and phishing URLs from comparable sources, record label provenance, separate later domains and freeze the protocol before scoring. Report results separately for shared hosting, home pages and deeper paths. Check whether the apparent gains are due to dataset collection patterns. A test with verified benign examples is necessary to measure false alarms.
