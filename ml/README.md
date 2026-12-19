# Offline model card

Research status only. The local application has no path to load serialized models. No live threshold is approved.

The evaluator accepts the official [UCI PhiUSIIL archive](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) by the SHA-256 recorded in the earlier NEXUS dataset card. Prasad, A. & Chandra, S. (2024), PhiUSIIL Phishing URL (Website) Dataset, UCI Machine Learning Repository, CC BY 4.0. Only the URL and label columns are read for analysis. Source label 0 becomes the positive phishing class.

From the project root, after installing the core requirements, install the optional dependencies and supply a local archive.

```sh
.venv/bin/python -m pip install -r ml/requirements.txt
.venv/bin/python -m ml.evaluate /path/to/phiusiil.zip
```

The script drops malformed inputs and conflicting canonical keys, deduplicates URL keys, then assigns registrable domains to 70/15/15 buckets by SHA-256. Features use lexical signals only. Scaling fits on training rows. Logistic regression and a seeded forest choose the best recall at validation precision of at least 90%. If no threshold qualifies, the report flags the failed gate and reports the 0.5 baseline. Test recall includes a Wilson interval. Brier scores for deterministic rules describe numerical error only. The heuristic score has no probabilistic calibration.

## Release decision

**Do not deploy any candidate.** [Training run](https://github.com/raja-2110/NEXUS/actions/runs/50021978818) · [Metrics, hashes, thresholds and confidence intervals](results.json)

| Model | Internal precision | External precision | External recall | External false positives |
|---|---:|---:|---:|---:|
| Logistic regression | 91.39% | 48.45% | 99.78% | 4,341 of 4,369 |
| Random forest | 91.30% | 48.47% | 99.88% | 4,342 of 4,369 |
| Host-only forest | 89.54% | 76.25% | 54.41% | 693 of 4,369 |
| Lexical forest | 91.41% | 67.56% | 75.69% | 1,486 of 4,369 |

Training used 162,148 records, validation 35,404 and internal testing 37,128 after 1,115 exclusions. The external source was a [separate labeled CSV](https://github.com/frangelbarrera/phishing-detection-rnn-cnn/blob/main/dataset_phishing.csv) with 5,715 phishing and 5,715 legitimate examples. Only URL and status were used. Hash checks precede parsing. After exclusions for overlapping domains, invalid records and duplicate or conflicting keys, 8,458 URLs remained across 5,780 domains. Of these 4,089 were phishing. No retained registrable domain crossed sources. Source collection independence and upstream data rights have not been independently audited. Neither raw dataset is redistributed.

The validation thresholds favored recall and transferred poorly. Even the forest's external ROC AUC was only 0.545. At a 50-point cutoff the local rules alone flagged no external positives. These results do not support safety guarantees for either approach. URL formats and sampling differ, and no reliable temporal split is available. Future revisions need representative benign deep links, deployment prevalence estimates, and a new untouched evaluation set. Do not tune against these external results.

## Reproduction and offline scoring

Run the Offline phishing evaluation workflow or supply both hash-matched files to the evaluator from a scratch directory with the repository on PYTHONPATH. It writes results.json and logistic.json in the working directory. Only the logistic model is exported, as plain numbers. CI tests parity, digest rejection and domain exclusion. The digest checks accidental changes and assumes a trusted repository checkout.

From the repository root, after core setup, run the following local experiment. No URL is fetched, saved or echoed by the predictor.

```sh
echo "https://example.org" | .venv/bin/python -m ml.predict
```

The flag applies the research threshold and has no effect on the scanner, monitoring, alerts or network requests. Model scores are uncalibrated.

### Host-only ablation

The research workflow also retrains a shallow forest using only host length, dot count, IP, lookalike and internationalized-name indicators. This checks dependence on link formatting without changing the validation rule. The previously examined external set is a regression check. A new untouched dataset is required before promotion. No candidate is enabled automatically.

### Host structure experiment

The lexical forest uses 16 host features, including character entropy, digit runs, label lengths and hostname indicators. It excludes scheme, path and query. It uses the original domain split, fits on training data only and selects its threshold on validation data. The previously inspected external dataset is a regression set. Projected precision at 1% prevalence is a sensitivity calculation using the measured true and false positive rates. It assumes those rates transfer and does not establish real-world accuracy. The experiment exports no deployable weights and cannot enable inference. Promotion requires new independent evidence.

[Evaluation run 50021978818](https://github.com/raja-2110/NEXUS/actions/runs/50021978818) produced the checked-in results and logistic artifact. The lexical forest achieved 91.41% precision internally and 67.56% externally, with 1,486 external false positives. All four candidates failed the two-set precision requirement. Live scoring stays deterministic.

### 98% accuracy evaluation

The transfer job trains a separate, offline character classifier on unique hostnames from the two earlier sources. It removes conflicting labels, excludes registrable domains already used by earlier sources, and groups related names into the same train, validation or test split. It chooses a threshold on validation alone to maximize balanced accuracy. These comparisons use different cohorts from the earlier URL-level runs. Never compare their percentages as if the test populations were identical.

The additional [Kaggle dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) uses only phishing and benign rows. Missing schemes are normalized for parsing. No scheme, path or query reaches this model. The report includes the downloaded archive digest. Upstream collection methods, timestamps and class prevalence may differ from deployment. All datasets are treated as inert data. No listed site is contacted.

Each test must independently reach 98% accuracy, balanced accuracy, precision and recall for eligibility. Missing external data fails the gate. No training job modifies production. Any candidate still needs a fresh time-separated evaluation, privacy review, latency measurements and explicit release approval.

The first [independent source run](https://github.com/raja-2110/NEXUS/actions/runs/50475397720) measured only 23.25% accuracy on 149,060 previously excluded hosts. The follow-up pooled experiment reuses the fixed domain partitions across all three sources, including the earlier holdout. It is permanently ineligible for promotion because it lacks an untouched external source. The original two-source experiment remains in the report for comparison.
