# NEXUS release review

**Decision — keep this build in testing.** The app explains selected signs of risk. It must not be advertised as providing 98% protection. A low score does not mean a link is safe. The Chrome local check and Android client inspect structure only. Android does not monitor other apps. The desktop API can additionally check network evidence when requested.

## Test the candidate

Use Python 3.12 and Node 24. Follow the root README to install the app and build both clients. From the activated environment run these commands on an isolated machine. The browser checks need the app port 8765 free and Chromium installed through Playwright. Use a separate environment for research requirements on production hosts.

```sh
python -m pip install -r ml/requirements.txt
python -m pytest -q apps/api ml
npm test --prefix apps/dashboard
npm test --prefix apps/extension
python -m scripts.benchmark
python -m scripts.replay_soak --smoke
python -m scripts.package_rc
node apps/extension/browser.cjs --dashboard
node apps/extension/browser.cjs --check-defaults
node apps/extension/browser.cjs --fixture-permissions
```

The fixture supplies site permissions in a disposable copy. The separate native Chromium job uses the original manifest. Test on a physical Android phone and a clean desktop profile before wider distribution. Check keyboard focus, accessibility, large text, consent withdrawal and offline recovery. Record the release revision, device and OS against each result.

## Detection acceptance

The 50-point high-risk threshold is a product rule. Scores are not probabilities. Compare accuracy, balanced accuracy, precision, recall and confusion counts on an untouched, time-separated sample representative of each client. Include both newly reported phishing and ordinary benign links from the same time period. Remove overlaps by registrable domain, validate labels independently, exclude disputed cases with counts and freeze the sample before testing. Record prevalence and confidence intervals. Do not open untrusted URLs or collect user histories for training.

The release goal for a new classifier is at least 98% on all four metrics. Keep inference disabled while any gate fails. Current checks measure host or URL structure only. Separately evaluate opt-in reputation with a feed snapshot available at the time of the visit. Monitor false positives and missed reports with voluntary feedback. Reassess after changes to data sources or thresholds.

## Independent security sign-off

Give a reviewer a disposable deployment with synthetic accounts, the exact Git revision, dependency manifests, [hosted deployment guide](hosted.md), [privacy policy](privacy.md) and [recovery procedure](release.md). Obtain a written scope, finding severities, remediation evidence and retest results. No open critical or high severity finding should remain for release.

| Area | Evidence required |
|---|---|
| Accounts | Session rotation, expiry, account deletion and device revocation. Verify isolation across API, exports, events and stream replay. |
| Browsers | Permission prompts and withdrawal, origin filtering, redacted events and removal of queued data. Review site permissions against the published privacy notice. |
| Providers | Review network destination controls, output limits, consent and fallback when providers are unavailable. Confirm raw links and credentials stay out of logs and AI prompts. |
| Operations | Rebuild from pinned versions, review dependency advisories, inspect role grants, verify backup access, restore a disposable copy and rehearse rollback. |
| Production | Record the actual hostname, valid certificate and renewal checks, operator contact, monitoring alerts, incident escalation and recovery objectives. |

## Remaining external actions

- Configure a production hostname and infrastructure only when deployment is authorized. Confirm the public certificate and backup recovery on that target. Sandbox TLS uses a reserved name.
- For optional external Copilot, use a server-side secret manager. Run `python -m apps.api.check_ai --live` only with permission for a billable synthetic request. Keep external AI disabled otherwise. Local explanations work without it.
- Complete developer registration and identity checks, sign Android with the publisher's upload key, meet any required Play testing period and submit the [listings](stores.md). Verify public desktop installation and privacy links from a signed-out browser. CI artifact downloads require GitHub access and can expire.

## Measured release evidence

[Application verification](https://github.com/raja-2110/NEXUS/actions/runs/50475643393) · [Android build and emulator](https://github.com/raja-2110/NEXUS/actions/runs/50475643630) · [Model training](https://github.com/raja-2110/NEXUS/actions/runs/50475734651) · [Detailed metrics](detection-results.json)

The application changes in c439954 passed 37 Python, 14 dashboard and 12 extension tests locally. Android verified startup and a shared HTTP link in an emulator. The 100-scan benchmark recorded 7.0 ms p95 on this runner. A separate 300-event run at 100/minute drained completely with 9.01 ms API p95 and 764.12 ms stream p95. A three-account replay check deduplicated 30 retries. The example.org diagnostic verified DNS, TLS and RDAP and returned no reputation listing. This does not validate live OpenAI requests or represent a production load guarantee.

| Method and population | Accuracy | Balanced accuracy | Phishing precision | Phishing recall |
|---|---:|---:|---:|---:|
| Offline API rules at 50 points, 8,458 comparison URLs | 51.83% | 50.18% | 100% on 15 flags | 0.37% |
| Random forest, 37,128 UCI URLs | 95.44% | 95.74% | 91.30% | 99.59% |
| Same forest, 8,458 comparison URLs | 48.60% | 50.25% | 48.47% | 99.88% |
| Lexical forest, 8,458 comparison URLs | 70.68% | 70.84% | 67.56% | 75.69% |
| Two-source character model, 149,060 third-source hosts | 23.25% | 36.18% | 22.14% | 66.50% |
| Pooled character model, UCI domain split | 85.60% | 85.25% | 84.15% | 82.51% |
| Pooled character model, comparison domain split | 66.49% | 65.37% | 66.28% | 53.27% |
| Pooled character model, third-source domain split | 74.20% | 66.12% | 56.34% | 47.02% |

The offline rules missed 4,074 of 4,089 phishing URLs in the comparison set. The two-source classifier flagged 100,068 benign hosts in the third source. Adding third-source training data reduced accuracy on both earlier test splits. The pooled third-source test uses only its held-out subset, so its result cannot be compared directly with performance on the entire source. No model qualified for deployment. These measurements do not include opt-in provider evidence and do not measure Android or private-check accuracy.

The next research requirement is a time-stamped evaluation with representative benign domains and independently confirmed phishing labels. Evaluate source artifacts such as www prefixes and missing schemes, then measure the incremental value of consented reputation evidence. Keep host-only monitoring distinct from full URL scans and publish coverage alongside detection metrics.
