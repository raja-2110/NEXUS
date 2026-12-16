# Offline model card

Research status only. The local application has no path to load serialized models. No live threshold is approved.

The evaluator accepts the official [UCI PhiUSIIL archive](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) by the SHA-256 recorded in the earlier NEXUS dataset card. Prasad, A. & Chandra, S. (2024), PhiUSIIL Phishing URL (Website) Dataset, UCI Machine Learning Repository, CC BY 4.0. Only the URL and label columns are read for analysis. Source label 0 becomes the positive phishing class.

From the project root, after installing the core requirements, install the optional dependencies and supply a local archive.

```sh
.venv/bin/python -m pip install -r ml/requirements.txt
.venv/bin/python -m ml.evaluate /path/to/phiusiil.zip
```

The script drops malformed inputs and conflicting canonical keys, deduplicates URL keys, then assigns registrable domains to 70/15/15 buckets by SHA-256. Features use lexical signals only. Scaling fits on training rows. Logistic regression and a seeded forest choose the best recall at validation precision of at least 90%. If no threshold qualifies, the report flags the failed gate and reports the 0.5 baseline. Test recall includes a Wilson interval. Brier scores for deterministic rules describe numerical error only. The heuristic score has no probabilistic calibration.

No acquisition timestamps support temporal holdout. Historical data can overrepresent particular domains and URL formats. Independent evaluation, subgroup testing, drift monitoring and approval are still needed. This revision has only exercised synthetic fixtures because access to the official archive failed. No dataset performance claim is made.
