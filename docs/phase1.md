# Detection experiments, Phase 1

[Aggregate results and input hashes](phase1-measurements.json)

## Optional checks

Select **Phishing** on an individual dashboard scan after enabling network checks. This downloads [Phishing.Database active domains](https://github.com/Phishing-Database/Phishing.Database) at a commit identified by GitHub. The workspace matches only the exact hostname. No path is inspected and no parent-domain listing propagates to a subdomain. Unlike the existing HaGeZi reputation score, this is a separate advisory. A listing can reflect one compromised page on shared infrastructure. Review the result before acting. The dashboard distinguishes incomplete evidence from an offline check.

The offline comparison used 300 URL rows from [OpenPhish](https://github.com/openphish/public_feed), the earlier labeled CSV from the [research workflow](../.github/workflows/research.yml), HaGeZi TIF Mini and Phishing.Database active domains in that hash order. It removed invalid rows, collapsed duplicates by hostname and excluded three registrable domains shared by the two sample groups. It normalized inputs to HTTPS origins before scoring. Only downloaded files were processed. No sample host was contacted.

| Sample | Hosts | Structure at 50 | HaGeZi | Exact advisory | Either list |
|---|---:|---:|---:|---:|---:|
| OpenPhish | 223 | 0 | 28 | 1 | 28 |
| Historically legitimate | 4,263 | 0 | 2 | 3 | 5 |

These are agreement counts. Lists can share upstream data, change over time and lag reports. Historical labels cannot establish whether a host is currently benign. This experiment does not support increasing the score for an advisory match.

## Offline ensemble

The labeled CSV served as the only training source. After removing conflicting hostname labels and grouping by registrable domain, 5,691 hosts went to training, 1,317 to validation and 1,221 to testing. A character TF-IDF logistic regression and a structural random forest contributed equal weight. Validation selected the best recall at no more than 2% false positives separately for each model. The test sample comes from a previously studied dataset.

| Candidate | Test accuracy | False positive rate | Phishing recall | OpenPhish matches out of 185 |
|---|---:|---:|---:|---:|
| Character model | 63.88% | 3.04% | 29.08% | 85 |
| Structural forest | 57.17% | 0.48% | 12.61% | 59 |
| Equal weight | 62.98% | 2.40% | 26.55% | 88 |

For this comparison we excluded 103 OpenPhish hosts sharing a registrable domain with any historical row, including phishing rows. The resulting positive-only sample cannot measure accuracy or false positives. No weights were deployed. The next evaluation needs a contemporary, independently labeled benign sample and untouched future phishing reports.

Run with local inert snapshots in the research environment. Input order matters. New snapshots will return different results. The comparison rejects expired HaGeZi data. No lists are redistributed.

```sh
python -m ml.feed_comparison openphish.txt historical.csv tif.mini-onlydomains.txt phishing-domains-ACTIVE.txt
python -m ml.ensemble historical.csv openphish.txt
```

## Phishing.Database notice

MIT License

Copyright (c) 2018-2025 Mitchell Krog - @mitchellkrogza
Copyright (c) 2018-2025 Nissar Chababy - @funilrys
Copyright (c) 2018-2025 Phishing.Database Contributors - @Phishing-Database

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
