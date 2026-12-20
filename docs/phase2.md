# Phase 2 — Domain evidence

**Keep ML offline.** Adding archived domain age and DNS observations helped detect more historical phishing hosts. The combined model missed 71.60% of phishing hosts and exceeded the 2% false positive limit. None of these models changes the displayed risk score.

## User-visible evidence

Select RDAP or TLS on a scan after enabling optional network checks. The RDAP result reports elapsed full days from a unique registration timestamp at the time of the check. Conflicting registration dates leave age unknown. Copilot can answer “How old is this domain?” from selected evidence without initiating a network lookup. The TLS result includes certificate validity dates and remaining whole days. Certificate verification establishes the encrypted connection to the hostname. It cannot establish that the operator is trustworthy. The certificate cache lifetime is capped at the remaining certificate validity.

## Comparison

The [aggregate report](phase2-measurements.json) compares four random forests with the same 150 trees, seed and data partitions. Each model used its own validation threshold for maximum recall within 2% false positives. Results are on the same 1,221 historical hosts after 5,691 training and 1,317 validation hosts grouped by registrable domain.

| Inputs | Accuracy | Precision | Recall | False positives among benign hosts |
|---|---:|---:|---:|---:|
| Host structure | 57.17% | 96.15% | 12.61% | 0.48% |
| Structure and age | 62.90% | 91.76% | 26.22% | 2.24% |
| Structure and DNS | 57.08% | 98.63% | 12.10% | 0.16% |
| Structure, age and DNS | 63.96% | 92.35% | 28.40% | 2.24% |

The archived feature file and [historical labels](https://github.com/frangelbarrera/phishing-detection-rnn-cnn/blob/main/dataset_phishing.csv) share 11,424 distinct URL strings. They are one historical sample. Only the age and DNS columns were joined by normalized hostname. Conflicting pairs were treated as missing. Of 8,229 hosts, 2,058 lacked reliable age and 511 lacked DNS values. Archive provenance and observation times are unverified. The numeric DNS indicator is not assumed equivalent to a live DNS lookup. No certificate field was available. Queries to today's infrastructure would introduce evidence unavailable at the original observation time.

## Later snapshot

The structure-only model flagged 16 of 83 [OpenPhish](https://github.com/openphish/public_feed) hosts remaining after removing registrable domains in the historical cohort or earlier snapshot. It also flagged 365 of 9,856 hosts sampled systematically from the [CrUX ranking](https://github.com/zakird/crux-top-lists), excluding all those prior domains and the later phishing cohort. Popularity is not a verified benign label. These groups do not estimate real-world accuracy. No listed site was contacted.

Run with the local snapshots in the same order as the SHA-256 digests in the report. The script checks the first two digests and records all five. Raw files are excluded from the repository.

```sh
python -m ml.evidence status.csv ind.csv previous-feed.txt later-feed.txt current.csv.gz
```

A deployment decision still needs date-matched verified labels, registration, DNS and TLS observations recorded before outcomes were known, and a future holdout with no shared registrable domains.
