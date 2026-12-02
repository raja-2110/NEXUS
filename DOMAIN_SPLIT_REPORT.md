# Domain Split Report

## Public Suffix List snapshot

- Source: [https://publicsuffix.org/list/public_suffix_list.dat](https://publicsuffix.org/list/public_suffix_list.dat)
- PSL version: `2026-12-01_18-26-48_UTC`
- License: Mozilla Public License 2.0 ([text](https://mozilla.org/MPL/2.0/))
- SHA-256: `1ca2e80e885e7f4062b73d30c9124cfa14ede463a842d941d20dae6803e3f3c1`
- ICANN and PRIVATE rules are included so hosting boundaries such as `github.io` are treated as suffixes.
- Implementation: standard-library PSL rule matching with exact, wildcard, exception, IDNA, and IP handling; no third-party runtime dependency.

## Audit of the existing full-host split

The Milestone 2 pipeline grouped by the normalized full `Domain` hostname. That prevents exact host overlap, but it is not registrable-domain-aware.

- Exact domains: 220,077; conflicting-label exact domains: 54.
- Registrable domains: 197,301; conflicting-label registrable domains: 106.
- Registrable domains with sibling hosts: 3,936.
- Registrable domains crossing the existing train/validation/test assignments: **2,466**, covering 29,621 records.
- Sibling-host groups crossing existing splits: 2,466.
- Exact-domain overlap under the existing grouped assignment: 0.

## Duplicate URL audit

The audit revisited 1,107 repeated occurrences beyond the first row across 1,077 normalized URL groups. The complete per-group index uses SHA-256 keys and record numbers in `datasets/pretraining-audit-report.json`; it contains no raw URL strings.

- Conflicting-label duplicate groups: **1** (2 records).
- Duplicate URL groups crossing the existing exact-host split: 0.
- Duplicate URL groups crossing the proposed registrable-domain split: 0.
- Existing normalizer drops fragments and user-info, lowercases scheme/host, converts host to IDNA, removes trailing dots and default ports, and normalizes an empty path to `/`. It preserves scheme, non-default ports, path case/escapes, and query order/encoding.
- Of repeated groups, user-info identity was collapsed in 0; distinct fragments in 186; scheme case variants in 0; default-port variants in 2; empty-path variants in 462.

Dropping user-info and fragments can merge URLs whose browser-visible/security features differ. This is conservative for split assignment only because the proposed split groups the entire registrable domain, but URL deduplication should preserve these differences or record a separate request-identity key before future training.

Conflicting normalized-URL group details (URL values omitted):

- SHA-256 `ac51a96990c0eb199cfb423ebc93f11e9b69bce862d423abac442ce758e5031c`: records 36058, 84901, labels phishing=1/legitimate=1, registrable split=validation.

## Reproducible proposed split

Use the PSL `registrable_domain` as the indivisible group, including private suffixes, and seed `42`. Sort groups by descending record count and then by SHA-256 of `seed:group`; assign each whole group to the split that minimizes normalized per-class deviation from 60/20/20 targets. The exact algorithm and assignment counts are recorded in the JSON audit.

| Split | Records | Record share | Registrable/exact groups | Phishing | Legitimate | Phishing share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| train | 141477 | 60.0% | 133612 | 60567 | 80910 | 42.8105% |
| validation | 47159 | 20.0% | 31844 | 20189 | 26970 | 42.8105% |
| test | 47159 | 20.0% | 31845 | 20189 | 26970 | 42.8105% |

Proposed registrable-domain overlap: **0**. Proposed exact-domain overlap: **0**. Assignment SHA-256: `7be83cf1d9a77df890950d8d8b7f261673542534899ea2a3f0a138eab4532dee`. All duplicated normalized URL groups stay in one proposed split. No per-record time field exists, so a temporal holdout cannot be constructed.

Conflicting labels within a registrable domain are retained as source data but are reported; they require human review before training. Grouping and label balancing do not assert that labels are correct or that all domains are independent.
