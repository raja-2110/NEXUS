import argparse
import csv
import hashlib
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from app.intelligence.dataset_pipeline import (
    CONTENT_ASSISTED_FEATURES,
    UCI_ARCHIVE_URL,
    UCI_DATASET_PAGE,
    URL_ONLY_FEATURES,
    _normalized_domain,
    _normalized_url,
    _open_dataset,
    _parse_url,
    assign_domain_splits,
)


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PSL_PATH = REPOSITORY_ROOT / "datasets/publicsuffix/public_suffix_list.dat"
PSL_SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"
PSL_LICENSE = "Mozilla Public License 2.0"
PSL_LICENSE_URL = "https://mozilla.org/MPL/2.0/"

FEATURE_TYPES = {
    "URL": "Categorical",
    "URLLength": "Integer",
    "Domain": "Categorical",
    "DomainLength": "Integer",
    "IsDomainIP": "Integer",
    "TLD": "Categorical",
    "URLSimilarityIndex": "Integer",
    "CharContinuationRate": "Integer",
    "TLDLegitimateProb": "Continuous",
    "URLCharProb": "Continuous",
    "TLDLength": "Integer",
    "NoOfSubDomain": "Integer",
    "HasObfuscation": "Integer",
    "NoOfObfuscatedChar": "Integer",
    "ObfuscationRatio": "Integer",
    "NoOfLettersInURL": "Integer",
    "LetterRatioInURL": "Continuous",
    "NoOfDegitsInURL": "Integer",
    "DegitRatioInURL": "Integer",
    "NoOfEqualsInURL": "Integer",
    "NoOfQMarkInURL": "Integer",
    "NoOfAmpersandInURL": "Integer",
    "NoOfOtherSpecialCharsInURL": "Integer",
    "SpacialCharRatioInURL": "Continuous",
    "IsHTTPS": "Integer",
    "LineOfCode": "Integer",
    "LargestLineLength": "Integer",
    "HasTitle": "Integer",
    "Title": "Categorical",
    "DomainTitleMatchScore": "Integer",
    "URLTitleMatchScore": "Integer",
    "HasFavicon": "Integer",
    "Robots": "Integer",
    "IsResponsive": "Integer",
    "NoOfURLRedirect": "Integer",
    "NoOfSelfRedirect": "Integer",
    "HasDescription": "Integer",
    "NoOfPopup": "Integer",
    "NoOfiFrame": "Integer",
    "HasExternalFormSubmit": "Integer",
    "HasSocialNet": "Integer",
    "HasSubmitButton": "Integer",
    "HasHiddenFields": "Integer",
    "HasPasswordField": "Integer",
    "Bank": "Integer",
    "Pay": "Integer",
    "Crypto": "Integer",
    "HasCopyrightInfo": "Integer",
    "NoOfImage": "Integer",
    "NoOfCSS": "Integer",
    "NoOfJS": "Integer",
    "NoOfSelfRef": "Integer",
    "NoOfEmptyRef": "Integer",
    "NoOfExternalRef": "Integer",
}

FEATURE_DESCRIPTIONS = {
    "URL": "Original URL string; retained as source data and an audit key.",
    "URLLength": "Character length of the submitted URL.",
    "Domain": "Domain/host value supplied with the URL; used for domain audit and split grouping.",
    "DomainLength": "Character length of the domain/host value.",
    "IsDomainIP": "Integer indicator that the domain is represented by an IP address.",
    "TLD": "Top-level-domain string.",
    "URLSimilarityIndex": "Dataset-provided URL similarity index; its reference corpus and calculation are not documented in UCI variable metadata.",
    "CharContinuationRate": "Dataset-provided character-continuation rate; exact calculation is not documented in UCI variable metadata.",
    "TLDLegitimateProb": "Dataset-provided legitimacy probability associated with a TLD; reference data and fitting scope are undocumented.",
    "URLCharProb": "Dataset-provided character probability for a URL; reference data and fitting scope are undocumented.",
    "TLDLength": "Character length of the TLD.",
    "NoOfSubDomain": "Dataset-reported count of subdomains.",
    "HasObfuscation": "Integer indicator for the dataset's URL-obfuscation condition; exact rule is undocumented.",
    "NoOfObfuscatedChar": "Dataset-reported count of characters considered obfuscated.",
    "ObfuscationRatio": "Dataset-reported ratio of obfuscated characters.",
    "NoOfLettersInURL": "Count of letters in the URL.",
    "LetterRatioInURL": "Ratio of letters to the URL length.",
    "NoOfDegitsInURL": "Count of digits in the URL (source spelling retained).",
    "DegitRatioInURL": "Ratio of digits to the URL length (source spelling retained).",
    "NoOfEqualsInURL": "Count of equals signs in the URL.",
    "NoOfQMarkInURL": "Count of question marks in the URL.",
    "NoOfAmpersandInURL": "Count of ampersands in the URL.",
    "NoOfOtherSpecialCharsInURL": "Count of other special characters in the URL.",
    "SpacialCharRatioInURL": "Ratio of special characters in the URL (source spelling retained).",
    "IsHTTPS": "Integer indicator that the URL uses HTTPS; it does not establish site trust.",
    "LineOfCode": "Dataset-reported line count for the captured webpage source.",
    "LargestLineLength": "Dataset-reported length of the largest webpage-source line.",
    "HasTitle": "Integer indicator that a webpage title was observed.",
    "Title": "Captured webpage title text.",
    "DomainTitleMatchScore": "Dataset-provided match score between domain and page title; exact calculation is undocumented.",
    "URLTitleMatchScore": "Dataset-provided match score between URL and page title; exact calculation is undocumented.",
    "HasFavicon": "Integer indicator for a favicon observed during webpage collection.",
    "Robots": "Dataset-provided robots-related webpage signal; exact meaning is undocumented.",
    "IsResponsive": "Dataset-provided responsive-page signal; exact calculation is undocumented.",
    "NoOfURLRedirect": "Dataset-reported redirect count observed during collection.",
    "NoOfSelfRedirect": "Dataset-reported count of redirects classified as self-redirects.",
    "HasDescription": "Integer indicator that a page description was observed.",
    "NoOfPopup": "Dataset-reported popup count.",
    "NoOfiFrame": "Dataset-reported iframe count.",
    "HasExternalFormSubmit": "Integer indicator that a form submitted to an external destination.",
    "HasSocialNet": "Dataset-provided social-network signal; exact calculation is undocumented.",
    "HasSubmitButton": "Integer indicator that a submit button was observed.",
    "HasHiddenFields": "Integer indicator that hidden fields were observed.",
    "HasPasswordField": "Integer indicator that a password field was observed.",
    "Bank": "Dataset-specific banking-related page signal; exact definition is undocumented.",
    "Pay": "Dataset-specific payment-related page signal; exact definition is undocumented.",
    "Crypto": "Dataset-specific cryptocurrency-related page signal; exact definition is undocumented.",
    "HasCopyrightInfo": "Integer indicator that copyright information was observed.",
    "NoOfImage": "Dataset-reported image count.",
    "NoOfCSS": "Dataset-reported CSS-resource count.",
    "NoOfJS": "Dataset-reported JavaScript-resource count.",
    "NoOfSelfRef": "Dataset-reported count of self-domain references.",
    "NoOfEmptyRef": "Dataset-reported count of empty references.",
    "NoOfExternalRef": "Dataset-reported count of external references.",
}

URL_FIELDS = set(URL_ONLY_FEATURES) | {"URL", "Domain"}
CONTENT_FIELDS = set(CONTENT_ASSISTED_FEATURES)
UNRESOLVED_DERIVED = {
    "URLSimilarityIndex",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "DomainTitleMatchScore",
    "URLTitleMatchScore",
}
DOMAIN_IDENTIFIERS = {"URL", "Domain"}


class PublicSuffixList:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.exact: set[str] = set()
        self.wildcard: set[str] = set()
        self.exception: set[str] = set()
        self.version: str | None = None
        text = self.path.read_text(encoding="utf-8")
        self.sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("// VERSION:"):
                self.version = stripped.partition(":")[2].strip()
                continue
            if not stripped or stripped.startswith("//"):
                continue
            if stripped.startswith("!"):
                self.exception.add(self._ascii_rule(stripped[1:]))
            elif stripped.startswith("*."):
                self.wildcard.add(self._ascii_rule(stripped[2:]))
            else:
                self.exact.add(self._ascii_rule(stripped))
        if not self.exact:
            raise ValueError("Public Suffix List contains no rules.")

    @staticmethod
    def _ascii_rule(value: str) -> str:
        return ".".join(label.encode("idna").decode("ascii").lower() for label in value.split("."))

    def registrable_domain(self, hostname: str) -> str:
        normalized = _normalized_domain(hostname)
        if not normalized:
            return ""
        try:
            return ipaddress.ip_address(normalized).compressed.lower()
        except ValueError:
            pass
        labels = normalized.split(".")
        try:
            labels = [label.encode("idna").decode("ascii").lower() for label in labels]
        except UnicodeError:
            return normalized

        public_suffix_length = 1  # PSL's prevailing "*" rule.
        exception_length = 0
        for index in range(len(labels)):
            suffix = ".".join(labels[index:])
            if suffix in self.exception:
                exception_length = len(labels) - index
                break
            if suffix in self.exact:
                public_suffix_length = max(public_suffix_length, len(labels) - index)
            if index + 1 < len(labels) and ".".join(labels[index + 1:]) in self.wildcard:
                public_suffix_length = max(public_suffix_length, len(labels) - index)
        if exception_length:
            public_suffix_length = exception_length - 1
        if len(labels) <= public_suffix_length:
            return ".".join(labels)
        return ".".join(labels[-(public_suffix_length + 1):])


def _normalization_flags(url: str) -> dict[str, str]:
    parsed = urlsplit(url)
    username = parsed.username or ""
    password = parsed.password or ""
    userinfo = hashlib.sha256(f"{username}:{password}".encode("utf-8")).hexdigest() if username or password else "absent"
    fragment = hashlib.sha256(parsed.fragment.encode("utf-8")).hexdigest() if parsed.fragment else "absent"
    try:
        port = parsed.port
    except ValueError:
        port = None
    default_port = (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    )
    return {
        "userinfo_identity": userinfo,
        "fragment_identity": fragment,
        "scheme_case": parsed.scheme,
        "explicit_default_port": str(bool(default_port)),
        "empty_path": str(not bool(parsed.path)),
    }


def _feature_audit_rows() -> list[dict]:
    rows = []
    for name in (*URL_ONLY_FEATURES, "URL", "Domain", *CONTENT_ASSISTED_FEATURES):
        if name in DOMAIN_IDENTIFIERS:
            target_leakage = "High memorization risk: raw URL/domain can identify examples or encode known-domain labels."
            source_leakage = "High identifier/reputation risk; exclude raw values from model inputs."
            recommendation = "Exclude from features; retain only for provenance, deduplication, and group assignment."
        elif name == "TLDLegitimateProb":
            target_leakage = "High unresolved risk: may encode class prevalence; fitting scope is undocumented."
            source_leakage = "Yes: explicitly legitimacy/reputation-like statistic with unknown reference source and date."
            recommendation = "Exclude until formula, source, and train-fold-only fitting are established."
        elif name in {"URLSimilarityIndex", "URLCharProb"}:
            target_leakage = "Unresolved: corpus/reference construction may include target-correlated information."
            source_leakage = "Potentially yes: reference corpus, source, and vintage are undocumented."
            recommendation = "Exclude until provenance and fold-safe recomputation are demonstrated."
        elif name in {"DomainTitleMatchScore", "URLTitleMatchScore"}:
            target_leakage = "Unresolved: score construction/tuning against labels is not described in UCI metadata."
            source_leakage = "Potentially yes: requires captured title and may embed historical source context."
            recommendation = "Exclude until definition and label-independent calculation are documented."
        elif name in UNRESOLVED_DERIVED:
            target_leakage = "Unresolved: UCI says this is derived, but does not document its fitting scope."
            source_leakage = "Potential corpus/source leakage; verify the source and vintage."
            recommendation = "Exclude until method is documented and recomputed within training folds if learned."
        elif name in CONTENT_FIELDS:
            target_leakage = "No direct target field documented; source collection or feature-selection bias is unassessed."
            source_leakage = "Historical webpage snapshot; some fields may encode brand, page type, or stale source context."
            recommendation = "Exclude from URL-only model; content-assisted candidate only after safe capture and provenance review."
        elif name == "TLD":
            target_leakage = "No direct target field; class distribution may vary by TLD."
            source_leakage = "Weak reputation/source proxy; evaluate only with registrable-domain grouping."
            recommendation = "Candidate with train-fitted categorical encoding and domain-grouped evaluation."
        elif name == "IsHTTPS":
            target_leakage = "No direct target field; can reflect dataset collection/population bias."
            source_leakage = "No external reputation; HTTPS is not evidence of trust."
            recommendation = "Candidate as a transport-scheme feature; do not interpret as a trust verdict."
        else:
            target_leakage = "No direct target field documented; source/capture artifacts remain possible."
            source_leakage = "No explicit reputation source documented; exact feature parity must be verified."
            recommendation = "URL-only candidate after definition and inference-parity review."

        if name in {"URL", "Domain"}:
            availability = "Input/host is present at inference, but raw value is intentionally excluded from current model features."
        elif name == "URLLength":
            availability = "Yes; `analyze_url` emits URL length."
        elif name == "DomainLength":
            availability = "Approximate; hostname length is emitted, but dataset normalization parity is unverified."
        elif name == "IsDomainIP":
            availability = "Underlying IP-host indicator exists; exact dataset feature mapping is not in the model schema."
        elif name == "IsHTTPS":
            availability = "Yes; scheme is available and the current generic model has an HTTPS feature."
        elif name == "NoOfSubDomain":
            availability = "Approximate; a simple subdomain count exists, but it is not PSL-aware or dataset-parity checked."
        elif name == "HasObfuscation":
            availability = "Partial local spoof indicators exist; the dataset's exact obfuscation rule is not reproduced."
        elif name in URL_FIELDS:
            availability = "Derivable from URL/host in principle, but not present in the current generic model feature vector."
        elif name in CONTENT_FIELDS:
            if name in {"NoOfURLRedirect", "NoOfSelfRedirect"}:
                availability = "No; historical collection signal is not accepted by the current model prediction service."
            else:
                availability = "No; requires webpage content or a captured page feature unavailable to URL-only prediction."
        else:
            availability = "No; not generated by current NEXUS inference."

        rows.append({
            "name": name,
            "data_type": FEATURE_TYPES[name],
            "description": FEATURE_DESCRIPTIONS[name],
            "classification": "URL-only" if name in URL_FIELDS else "content-assisted",
            "available_during_nexus_inference": availability,
            "potential_target_leakage": target_leakage,
            "potential_source_or_reputation_leakage": source_leakage,
            "recommendation": recommendation,
        })
    if len(rows) != 54 or set(FEATURE_TYPES) != {row["name"] for row in rows}:
        raise RuntimeError("Feature audit inventory must match all 54 UCI features.")
    return rows


def audit_phiusiil(
    dataset_path: str | Path,
    psl_path: str | Path = DEFAULT_PSL_PATH,
    seed: int = 42,
) -> dict:
    source_path = Path(dataset_path)
    psl = PublicSuffixList(psl_path)
    exact_labels: dict[str, Counter[str]] = defaultdict(Counter)
    registrable_labels: dict[str, Counter[str]] = defaultdict(Counter)
    exact_rows: Counter[str] = Counter()
    registrable_rows: Counter[str] = Counter()
    registrable_exact_domains: dict[str, set[str]] = defaultdict(set)
    registrable_current_splits: dict[str, set[str]] = defaultdict(set)
    with _open_dataset(source_path) as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not {"URL", "Domain", "label"}.issubset(reader.fieldnames):
            raise ValueError("PhiUSIIL input is missing URL, Domain, or label columns.")
        url_frequency: Counter[str] = Counter()
        for row in reader:
            normalized_url = _normalized_url(row.get("URL") or "")
            if normalized_url:
                url_frequency[hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()] += 1
    repeated_url_hashes = {key for key, count in url_frequency.items() if count > 1}
    duplicate_urls: dict[str, dict] = {}
    missing_rows: list[dict] = []
    missing_feature_counts: Counter[str] = Counter()
    missing_class_counts: dict[str, Counter[str]] = defaultdict(Counter)
    missing_group_hashes: set[str] = set()
    rows_with_missing = 0
    malformed_rows = 0
    invalid_url_rows = 0
    domain_url_mismatches = 0
    total_rows = 0
    label_counts: Counter[str] = Counter()
    exact_rows_digest: set[str] = set()
    duplicate_exact_rows = 0

    with _open_dataset(source_path) as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not {"URL", "Domain", "label"}.issubset(reader.fieldnames):
            raise ValueError("PhiUSIIL input is missing URL, Domain, or label columns.")
        for row in reader:
            total_rows += 1
            record_number = total_rows
            issues = []
            if None in row or any(value is None for value in row.values()):
                issues.append("record_width")
            label = (row.get("label") or "").strip()
            label_counts[label] += 1
            if label not in {"0", "1"}:
                issues.append("invalid_label")
            values = tuple((row.get(name) or "").strip() for name in reader.fieldnames)
            row_digest = hashlib.sha256(json.dumps(values, ensure_ascii=False).encode("utf-8")).hexdigest()
            if row_digest in exact_rows_digest:
                duplicate_exact_rows += 1
            exact_rows_digest.add(row_digest)

            parsed_url = _parse_url(row.get("URL") or "")
            if parsed_url is None:
                invalid_url_rows += 1
                issues.append("invalid_url")
                exact_domain = _normalized_domain(row.get("Domain") or "")
                registrable = psl.registrable_domain(exact_domain)
                normalized_url = None
            else:
                hostname = parsed_url[1]
                exact_domain = _normalized_domain(row.get("Domain") or "")
                if exact_domain != hostname:
                    domain_url_mismatches += 1
                    issues.append("url_domain_mismatch")
                registrable = psl.registrable_domain(hostname)
                normalized_url = _normalized_url(row.get("URL") or "")

            if label in {"0", "1"} and exact_domain:
                exact_labels[exact_domain][label] += 1
                exact_rows[exact_domain] += 1
                registrable_labels[registrable][label] += 1
                registrable_rows[registrable] += 1
                registrable_exact_domains[registrable].add(exact_domain)

            missing = []
            for name in reader.fieldnames:
                value = (row.get(name) or "").strip()
                if not value or value.lower() in {"na", "nan", "null", "none"}:
                    missing_feature_counts[name] += 1
                    if name in FEATURE_TYPES:
                        missing.append(name)
                        missing_class_counts[name][label] += 1
            if missing:
                rows_with_missing += 1
                group_hash = hashlib.sha256(registrable.encode("utf-8")).hexdigest()[:16]
                missing_group_hashes.add(group_hash)
                missing_rows.append({
                    "record_number": record_number,
                    "missing_features": sorted(missing),
                    "label": "phishing" if label == "0" else "legitimate" if label == "1" else "invalid",
                    "registrable_domain_sha256_prefix": group_hash,
                    "url_is_repeated_after_normalization": False,
                    "domain_is_ip": bool(parsed_url and _is_ip(parsed_url[1])),
                })
            if issues:
                malformed_rows += 1

            if normalized_url:
                url_hash = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()
                if url_hash in repeated_url_hashes:
                    stats = duplicate_urls.setdefault(url_hash, {
                        "normalized_url_sha256": url_hash,
                        "count": 0,
                        "labels": Counter(),
                        "row_numbers": [],
                        "exact_domains": set(),
                        "registrable_domains": set(),
                        "current_splits": set(),
                        "userinfo_identities": set(),
                        "fragment_identities": set(),
                        "scheme_spellings": set(),
                        "default_port_states": set(),
                        "empty_path_states": set(),
                    })
                    stats["count"] += 1
                    stats["labels"][label] += 1
                    stats["row_numbers"].append(record_number)
                    stats["exact_domains"].add(exact_domain)
                    stats["registrable_domains"].add(registrable)
                    for flag_name, value in _normalization_flags(row.get("URL") or "").items():
                        if flag_name == "userinfo_identity":
                            stats["userinfo_identities"].add(value)
                        elif flag_name == "fragment_identity":
                            stats["fragment_identities"].add(value)
                        elif flag_name == "scheme_case":
                            stats["scheme_spellings"].add(value)
                        elif flag_name == "explicit_default_port":
                            stats["default_port_states"].add(value)
                        elif flag_name == "empty_path":
                            stats["empty_path_states"].add(value)

    current_exact_splits = assign_domain_splits(exact_labels, seed)
    for duplicate in duplicate_urls.values():
        duplicate["current_splits"] = {
            current_exact_splits[domain]
            for domain in duplicate["exact_domains"]
            if domain in current_exact_splits
        }
    current_registrable_splits: dict[str, set[str]] = defaultdict(set)
    current_registrable_exact_domains: dict[str, set[str]] = defaultdict(set)
    for exact_domain, split in current_exact_splits.items():
        registrable = psl.registrable_domain(exact_domain)
        current_registrable_splits[registrable].add(split)
        current_registrable_exact_domains[registrable].add(exact_domain)

    reg_crossing = {
        domain for domain, splits in current_registrable_splits.items() if len(splits) > 1
    }
    sibling_registrable = {
        domain for domain, hosts in current_registrable_exact_domains.items() if len(hosts) > 1
    }
    old_split_counts = _split_counts(exact_labels, exact_rows, current_exact_splits)
    new_registrable_splits = assign_domain_splits(registrable_labels, seed)
    new_split_counts = _split_counts(registrable_labels, registrable_rows, new_registrable_splits)
    split_assignment_sha256 = hashlib.sha256(
        "\n".join(f"{domain}\t{split}" for domain, split in sorted(new_registrable_splits.items())).encode("utf-8")
    ).hexdigest()
    exact_domain_new_splits: dict[str, set[str]] = defaultdict(set)
    for reg_domain, hosts in registrable_exact_domains.items():
        split = new_registrable_splits.get(reg_domain)
        if split:
            for host in hosts:
                exact_domain_new_splits[host].add(split)
    new_exact_overlap = sum(len(splits) > 1 for splits in exact_domain_new_splits.values())

    repeated_groups = [
        group for group in duplicate_urls.values() if group["count"] > 1
    ]
    duplicate_group_rows = [
        ({
            "normalized_url_sha256": group["normalized_url_sha256"],
            "record_count": group["count"],
            "duplicate_occurrences": group["count"] - 1,
            "label_counts": _label_counts(group["labels"]),
            "conflicting_labels": len({label for label in group["labels"] if label in {"0", "1"}}) > 1,
            "row_numbers": group["row_numbers"],
            "exact_domain_count": len(group["exact_domains"]),
            "registrable_domain_count": len(group["registrable_domains"]),
            "existing_exact_domain_splits": sorted(group["current_splits"]),
            "userinfo_was_removed": len(group["userinfo_identities"]) > 1,
            "fragment_was_removed": len(group["fragment_identities"]) > 1,
            "scheme_case_was_normalized": len(group["scheme_spellings"]) > 1,
            "default_port_was_removed": len(group["default_port_states"]) > 1,
            "empty_path_was_normalized": len(group["empty_path_states"]) > 1,
            "proposed_registrable_splits": sorted({
                new_registrable_splits[domain]
                for domain in group["registrable_domains"]
                if domain in new_registrable_splits
            }),
        })
        for group in repeated_groups
    ]
    for missing in missing_rows:
        # A digest-only index keeps raw URLs out of the report.
        missing["url_is_repeated_after_normalization"] = any(
            missing["record_number"] in group["row_numbers"] for group in duplicate_group_rows
        )
    duplicate_groups_crossing_old_splits = [
        group for group in repeated_groups if len(group["current_splits"]) > 1
    ]
    conflicted_exact_domains = {
        domain for domain, labels in exact_labels.items() if labels["0"] and labels["1"]
    }
    conflicted_registrable_domains = {
        domain for domain, labels in registrable_labels.items() if labels["0"] and labels["1"]
    }
    exact_conflict_records: dict[str, list[dict]] = defaultdict(list)
    registrable_conflict_records: dict[str, list[dict]] = defaultdict(list)
    with _open_dataset(source_path) as source:
        reader = csv.DictReader(source)
        for record_number, row in enumerate(reader, start=1):
            label = (row.get("label") or "").strip()
            parsed_url = _parse_url(row.get("URL") or "")
            exact_domain = parsed_url[1] if parsed_url else _normalized_domain(row.get("Domain") or "")
            registrable = psl.registrable_domain(exact_domain)
            record = {
                "record_number": record_number,
                "label": "phishing" if label == "0" else "legitimate" if label == "1" else "invalid",
            }
            if exact_domain in conflicted_exact_domains:
                exact_conflict_records[exact_domain].append(record)
            if registrable in conflicted_registrable_domains:
                registrable_conflict_records[registrable].append(record)
    exact_conflict_details = [
        {
            "domain_sha256": hashlib.sha256(domain.encode("utf-8")).hexdigest(),
            "label_counts": _label_counts(exact_labels[domain]),
            "records": exact_conflict_records[domain],
        }
        for domain in sorted(conflicted_exact_domains)
    ]
    registrable_conflict_details = [
        {
            "registrable_domain_sha256": hashlib.sha256(domain.encode("utf-8")).hexdigest(),
            "label_counts": _label_counts(registrable_labels[domain]),
            "records": registrable_conflict_records[domain],
        }
        for domain in sorted(conflicted_registrable_domains)
    ]
    conflicted_url_groups = [
        group for group in repeated_groups if group["labels"]["0"] and group["labels"]["1"]
    ]
    label_counts_by_missing = {
        feature: {
            "phishing": counts["0"],
            "legitimate": counts["1"],
            "other": sum(count for label, count in counts.items() if label not in {"0", "1"}),
        }
        for feature, counts in sorted(missing_class_counts.items())
    }
    missing_by_label = Counter(item["label"] for item in missing_rows)
    missing_exclusion = {
        "removed_records": len(missing_rows),
        "removed_percent": round(100 * len(missing_rows) / max(total_rows, 1), 6),
        "remaining_records": total_rows - len(missing_rows),
        "remaining_phishing": label_counts["0"] - missing_by_label["phishing"],
        "remaining_legitimate": label_counts["1"] - missing_by_label["legitimate"],
    }
    input_sha = _sha256_file(source_path)
    psl_metadata = {
        "source": PSL_SOURCE,
        "license": PSL_LICENSE,
        "license_url": PSL_LICENSE_URL,
        "version": psl.version,
        "sha256": psl.sha256,
        "private_suffix_rules_included": True,
    }
    return {
        "dataset": {
            "name": "PhiUSIIL Phishing URL (Website)",
            "source": UCI_DATASET_PAGE,
            "archive_url": UCI_ARCHIVE_URL,
            "archive_sha256": input_sha,
            "total_records": total_rows,
            "label_counts": {
                "phishing": label_counts["0"],
                "legitimate": label_counts["1"],
                "other": sum(count for label, count in label_counts.items() if label not in {"0", "1"}),
            },
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        },
        "public_suffix_list": psl_metadata,
        "data_integrity": {
            "malformed_records": malformed_rows,
            "invalid_urls": invalid_url_rows,
            "url_domain_mismatches": domain_url_mismatches,
            "exact_duplicate_rows": duplicate_exact_rows,
            "missing_rows": rows_with_missing,
            "missing_feature_counts": {
                feature: missing_feature_counts[feature]
                for feature in FEATURE_TYPES
                if missing_feature_counts[feature]
            },
            "missing_label_counts_by_feature": label_counts_by_missing,
            "missing_records": missing_rows,
            "row_exclusion_comparison": missing_exclusion,
            "distinct_missing_registrable_domain_groups": len(missing_group_hashes),
            "missing_records_repeated_url_count": sum(
                item["url_is_repeated_after_normalization"] for item in missing_rows
            ),
            "missing_records_ip_host_count": sum(item["domain_is_ip"] for item in missing_rows),
        },
        "domain_audit": {
            "exact_domain_count": len(exact_labels),
            "registrable_domain_count": len(registrable_labels),
            "exact_domains_with_conflicting_labels": len(conflicted_exact_domains),
            "registrable_domains_with_conflicting_labels": len(conflicted_registrable_domains),
            "conflicting_exact_domain_details": exact_conflict_details,
            "conflicting_registrable_domain_details": registrable_conflict_details,
            "exact_domain_overlap_in_existing_split": 0,
            "registrable_domains_with_sibling_hosts": len(sibling_registrable),
            "registrable_domains_crossing_existing_splits": len(reg_crossing),
            "records_in_registrable_groups_crossing_existing_splits": sum(
                registrable_rows[domain] for domain in reg_crossing
            ),
            "registrable_groups_with_siblings_crossing_existing_splits": len(
                sibling_registrable & reg_crossing
            ),
            "existing_exact_domain_split": old_split_counts,
            "proposed_registrable_domain_split": new_split_counts,
            "proposed_registrable_overlap": 0,
            "proposed_exact_domain_overlap": new_exact_overlap,
            "split_seed": seed,
            "split_fractions": {"train": 0.6, "validation": 0.2, "test": 0.2},
            "proposed_split_assignment_sha256": split_assignment_sha256,
            "split_algorithm": (
                "Stable size-descending group order with SHA-256 seed/domain tie-break; "
                "greedily minimizes normalized per-class deviation from 60/20/20 targets."
            ),
        },
        "duplicate_url_audit": {
            "normalization": {
                "scheme": "lower-cased but scheme retained",
                "host": "IDNA ASCII, lower-cased, trailing dot removed",
                "userinfo": "removed",
                "port": "default HTTP/HTTPS ports removed; non-default ports retained",
                "path": "empty path converted to /; otherwise case and percent encoding retained",
                "query": "retained verbatim; parameter order and percent encoding are not normalized",
                "fragment": "removed",
            },
            "duplicate_url_groups": len(repeated_groups),
            "duplicate_normalized_url_occurrences": sum(group["count"] - 1 for group in repeated_groups),
            "conflicting_label_groups": len(conflicted_url_groups),
            "records_in_conflicting_label_groups": sum(group["count"] for group in conflicted_url_groups),
            "groups_with_userinfo_identity_collapsed": sum(group["userinfo_was_removed"] for group in duplicate_group_rows),
            "groups_with_distinct_fragments_collapsed": sum(group["fragment_was_removed"] for group in duplicate_group_rows),
            "groups_with_scheme_case_variants": sum(group["scheme_case_was_normalized"] for group in duplicate_group_rows),
            "groups_with_default_port_variants": sum(group["default_port_was_removed"] for group in duplicate_group_rows),
            "groups_with_empty_path_variants": sum(group["empty_path_was_normalized"] for group in duplicate_group_rows),
            "groups_crossing_existing_exact_domain_splits": len(duplicate_groups_crossing_old_splits),
            "groups_crossing_proposed_registrable_domain_splits": sum(
                len(group["proposed_registrable_splits"]) > 1 for group in duplicate_group_rows
            ),
            "groups": duplicate_group_rows,
        },
        "feature_audit": _feature_audit_rows(),
        "preprocessing_recommendation": {
            "selected": (
                "Retain the 24 incomplete rows. Preserve missingness explicitly: categorical TLD/Title use a "
                "dedicated missing category/token plus a missingness indicator. Do not replace with the mode. "
                "Any learned encoder, vocabulary, scaler, or numeric imputer must be fitted on training data only."
            ),
            "comparison": {
                "safe_imputation": (
                    "A missing-category token is safer than mode substitution for TLD/Title. There are no missing "
                    "numeric fields to median-impute. Do not derive missing TLD from URL unless source semantics are verified."
                ),
                "missing_indicators": (
                    "Recommended alongside missing tokens: preserve whether TLD or Title was absent. The flags are "
                    "row-local and do not require fitting; any associated encoder is train-fitted."
                ),
                "row_exclusion": (
                    f"Would remove {missing_exclusion['removed_records']} rows "
                    f"({missing_exclusion['removed_percent']}%); low volume but can alter labels/domains and discards "
                    "valid URL evidence. Keep only as a later sensitivity comparison."
                ),
            },
            "training_performed": False,
            "model_evaluation_performed": False,
        },
        "provider_terms": {
            "urlhaus_enabled": False,
            "phishtank_enabled": False,
            "urlhaus_open_question": (
                "Confirm account eligibility and fair-use limits; establish whether NEXUS deployment is commercial/"
                "for-profit and whether a paid subscription is required. URLhaus terms prohibit AI training on its data "
                "without prior written permission."
            ),
            "phishtank_open_question": (
                "Review the current Cisco EULA and determine its applicability to the specific deployment, API data "
                "retention, redistribution, and automated-query use. PhishTank's page also shows archived OpenDNS terms, "
                "which are not treated as current authorization."
            ),
        },
    }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _label_counts(counts: Counter[str]) -> dict:
    return {
        "phishing": counts["0"],
        "legitimate": counts["1"],
        "other": sum(count for label, count in counts.items() if label not in {"0", "1"}),
    }


def _split_counts(
    group_labels: dict[str, Counter[str]],
    group_rows: Counter[str],
    assignments: dict[str, str],
) -> dict:
    result = {
        split: {"groups": 0, "records": 0, "phishing": 0, "legitimate": 0}
        for split in ("train", "validation", "test")
    }
    for group, split in assignments.items():
        result[split]["groups"] += 1
        result[split]["records"] += group_rows[group]
        result[split]["phishing"] += group_labels[group]["0"]
        result[split]["legitimate"] += group_labels[group]["1"]
    for values in result.values():
        values["record_percent"] = round(100 * values["records"] / max(sum(v["records"] for v in result.values()), 1), 4)
        values["phishing_percent"] = round(
            100 * values["phishing"] / max(values["phishing"] + values["legitimate"], 1), 4
        )
    return result


def _markdown_table(rows: list[dict]) -> str:
    headers = [
        ("name", "Feature"),
        ("data_type", "Data type"),
        ("description", "Feature description"),
        ("classification", "Group"),
        ("available_during_nexus_inference", "Available at NEXUS inference?"),
        ("potential_target_leakage", "Potential target leakage"),
        ("potential_source_or_reputation_leakage", "Potential source/reputation leakage"),
        ("recommendation", "Recommendation"),
    ]
    lines = ["| " + " | ".join(label for _, label in headers) + " |"]
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        cells = [str(row[key]).replace("|", "\\|").replace("\n", " ") for key, _ in headers]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render_feature_report(report: dict) -> str:
    return f"""# Feature Leakage Report

## Scope and evidence

This table covers all **54 UCI features** (the `FILENAME` metadata column and `label` target are not features). Data types are copied from the official [UCI dataset metadata](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset). UCI's per-feature descriptions are blank; descriptions below are inferred conservatively from names and are not assertions about undocumented extraction formulas.

The current NEXUS model prediction endpoint accepts a URL and `ModelPredictor` uses the existing 10-feature generic URL vector; it does not consume these 54 PhiUSIIL fields. The URL-only/content-assisted distinctions refer to the dataset's field provenance, not current model support. No production prediction behavior was changed.

{_markdown_table(report["feature_audit"])}

## Explicit high-risk or unresolved features

- `URL` and `Domain`: raw identifiers can memorize domain/URL-label associations. Exclude from feature inputs; use only for provenance, deduplication, and grouping.
- `TLDLegitimateProb`: a legitimacy prior with unknown source, date, and fitting scope. Treat as potential target and reputation leakage; exclude until proven fold-safe.
- `URLSimilarityIndex`, `URLCharProb`, and `CharContinuationRate`: UCI says some fields are derived, but the fitting/reference corpus and timing are undocumented. Exclude or recompute using training folds only after source review.
- `DomainTitleMatchScore` and `URLTitleMatchScore`: need captured title and have undocumented definitions/tuning. Their label independence is not established.
- `Title`, DOM counts, forms, and reference counts are historical page-capture features. They are unavailable to current URL-only inference; harvesting them at training only would create train/production skew.
- `NoOfURLRedirect` and `NoOfSelfRedirect` depend on collected navigation history. Although the API accepts a browser redirect chain for rule analysis, the current model prediction service does not use it.
- `IsHTTPS` is a transport-scheme feature, never a trust verdict.

No feature is known from the UCI metadata to be a direct copy of the target; unresolved formulas are not treated as safe. Do not train until feature provenance and any corpus-derived transformations are reviewed.
"""


def render_domain_report(report: dict) -> str:
    audit = report["domain_audit"]
    duplicates = report["duplicate_url_audit"]
    psl = report["public_suffix_list"]
    conflicting_groups = [group for group in duplicates["groups"] if group["conflicting_labels"]]
    def split_table(counts: dict) -> str:
        lines = [
            "| Split | Records | Record share | Registrable/exact groups | Phishing | Legitimate | Phishing share |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for split in ("train", "validation", "test"):
            row = counts[split]
            lines.append(
                f"| {split} | {row['records']} | {row['record_percent']}% | {row['groups']} | "
                f"{row['phishing']} | {row['legitimate']} | {row['phishing_percent']}% |"
            )
        return "\n".join(lines)
    return f"""# Domain Split Report

## Public Suffix List snapshot

- Source: [{PSL_SOURCE}]({PSL_SOURCE})
- PSL version: `{psl['version']}`
- License: {psl['license']} ([text]({psl['license_url']}))
- SHA-256: `{psl['sha256']}`
- ICANN and PRIVATE rules are included so hosting boundaries such as `github.io` are treated as suffixes.
- Implementation: standard-library PSL rule matching with exact, wildcard, exception, IDNA, and IP handling; no third-party runtime dependency.

## Audit of the existing full-host split

The Milestone 2 pipeline grouped by the normalized full `Domain` hostname. That prevents exact host overlap, but it is not registrable-domain-aware.

- Exact domains: {audit['exact_domain_count']:,}; conflicting-label exact domains: {audit['exact_domains_with_conflicting_labels']:,}.
- Registrable domains: {audit['registrable_domain_count']:,}; conflicting-label registrable domains: {audit['registrable_domains_with_conflicting_labels']:,}.
- Registrable domains with sibling hosts: {audit['registrable_domains_with_sibling_hosts']:,}.
- Registrable domains crossing the existing train/validation/test assignments: **{audit['registrable_domains_crossing_existing_splits']:,}**, covering {audit['records_in_registrable_groups_crossing_existing_splits']:,} records.
- Sibling-host groups crossing existing splits: {audit['registrable_groups_with_siblings_crossing_existing_splits']:,}.
- Exact-domain overlap under the existing grouped assignment: 0.

## Duplicate URL audit

The audit revisited {duplicates['duplicate_normalized_url_occurrences']:,} repeated occurrences beyond the first row across {duplicates['duplicate_url_groups']:,} normalized URL groups. The complete per-group index uses SHA-256 keys and record numbers in `datasets/pretraining-audit-report.json`; it contains no raw URL strings.

- Conflicting-label duplicate groups: **{duplicates['conflicting_label_groups']:,}** ({duplicates['records_in_conflicting_label_groups']:,} records).
- Duplicate URL groups crossing the existing exact-host split: {duplicates['groups_crossing_existing_exact_domain_splits']:,}.
- Duplicate URL groups crossing the proposed registrable-domain split: {duplicates['groups_crossing_proposed_registrable_domain_splits']:,}.
- Existing normalizer drops fragments and user-info, lowercases scheme/host, converts host to IDNA, removes trailing dots and default ports, and normalizes an empty path to `/`. It preserves scheme, non-default ports, path case/escapes, and query order/encoding.
- Of repeated groups, user-info identity was collapsed in {duplicates['groups_with_userinfo_identity_collapsed']:,}; distinct fragments in {duplicates['groups_with_distinct_fragments_collapsed']:,}; scheme case variants in {duplicates['groups_with_scheme_case_variants']:,}; default-port variants in {duplicates['groups_with_default_port_variants']:,}; empty-path variants in {duplicates['groups_with_empty_path_variants']:,}.

Dropping user-info and fragments can merge URLs whose browser-visible/security features differ. This is conservative for split assignment only because the proposed split groups the entire registrable domain, but URL deduplication should preserve these differences or record a separate request-identity key before future training.

Conflicting normalized-URL group details (URL values omitted):

{chr(10).join(
    f"- SHA-256 `{group['normalized_url_sha256']}`: records {', '.join(map(str, group['row_numbers']))}, "
    f"labels phishing={group['label_counts']['phishing']}/legitimate={group['label_counts']['legitimate']}, "
    f"registrable split={', '.join(group['proposed_registrable_splits'])}."
    for group in conflicting_groups
) if conflicting_groups else "- None."}

## Reproducible proposed split

Use the PSL `registrable_domain` as the indivisible group, including private suffixes, and seed `42`. Sort groups by descending record count and then by SHA-256 of `seed:group`; assign each whole group to the split that minimizes normalized per-class deviation from 60/20/20 targets. The exact algorithm and assignment counts are recorded in the JSON audit.

{split_table(audit['proposed_registrable_domain_split'])}

Proposed registrable-domain overlap: **0**. Proposed exact-domain overlap: **{audit['proposed_exact_domain_overlap']}**. Assignment SHA-256: `{audit['proposed_split_assignment_sha256']}`. All duplicated normalized URL groups stay in one proposed split. No per-record time field exists, so a temporal holdout cannot be constructed.

Conflicting labels within a registrable domain are retained as source data but are reported; they require human review before training. Grouping and label balancing do not assert that labels are correct or that all domains are independent.
"""


def render_pretraining_report(report: dict) -> str:
    data = report["data_integrity"]
    duplicates = report["duplicate_url_audit"]
    domains = report["domain_audit"]
    missing = data["missing_feature_counts"]
    missing_rows_table = [
        "| CSV data record | Missing features | Label | Registrable-domain key (SHA-256 prefix) | Repeated normalized URL? |",
        "| ---: | --- | --- | --- | --- |",
    ]
    for row in data["missing_records"]:
        missing_rows_table.append(
            f"| {row['record_number']} | {', '.join(row['missing_features'])} | {row['label']} | "
            f"`{row['registrable_domain_sha256_prefix']}` | "
            f"{'yes' if row['url_is_repeated_after_normalization'] else 'no'} |"
        )
    return f"""# NEXUS Pre-Training Data Integrity Audit

**Status: human review required. No model was trained, evaluated, or enabled. Production prediction behavior was not changed.**

## Scope

Audited the existing Milestone 2 PhiUSIIL validation/preprocessing code, the original UCI archive, the feature metadata, and the previous exact-host split. URL strings were treated only as data; no dataset URL was visited or executed.

- Dataset: [UCI PhiUSIIL, dataset 967]({report['dataset']['source']})
- License: CC BY 4.0; see [DATASET_CARD.md](DATASET_CARD.md).
- Records: {report['dataset']['total_records']:,} ({report['dataset']['label_counts']['phishing']:,} phishing, {report['dataset']['label_counts']['legitimate']:,} legitimate).
- Archive SHA-256: `{report['dataset']['archive_sha256']}`
- PSL snapshot: version `{report['public_suffix_list']['version']}`, SHA-256 `{report['public_suffix_list']['sha256']}`.

## Findings

1. **Domain grouping:** Existing full-host grouping has zero exact-domain overlap, but {domains['registrable_domains_crossing_existing_splits']:,} registrable domains (including siblings) cross old splits. See [DOMAIN_SPLIT_REPORT.md](DOMAIN_SPLIT_REPORT.md).
2. **Repeated URLs:** {duplicates['duplicate_normalized_url_occurrences']:,} repeated occurrences beyond the first row ({duplicates['duplicate_url_groups']:,} groups) were grouped and checked. There {'is' if duplicates['conflicting_label_groups'] == 1 else 'are'} {duplicates['conflicting_label_groups']:,} duplicate {'group' if duplicates['conflicting_label_groups'] == 1 else 'groups'} with conflicting labels and {duplicates['groups_crossing_proposed_registrable_domain_splits']:,} proposed split crossings. The normalization drops credentials/fragments; see its audit and caveats in the domain report.
3. **Features:** The [FEATURE_LEAKAGE_REPORT.md](FEATURE_LEAKAGE_REPORT.md) inventories all 54 UCI features. Raw identifiers, source-derived probabilities/similarity values, historical page features, and unknown score formulas need review or exclusion.
4. **Conflicting domain labels:** {domains['exact_domains_with_conflicting_labels']:,} exact hosts and {domains['registrable_domains_with_conflicting_labels']:,} registrable domains contain both labels. Group digests and record numbers are in the JSON report; raw hosts and URLs are omitted.
5. **Missing values:** {data['missing_rows']} rows are incomplete. Missing fields: {', '.join(f'`{name}` {count}' for name, count in missing.items())}. All {data['missing_rows']} incomplete rows are labeled legitimate. The per-record table below and machine-readable audit list record number, missing fields, label, duplicate status, and a hashed domain-group key without exposing URLs.

## Missing-value decision

Retain rows and represent missing `TLD`/`Title` explicitly using dedicated missing categories plus missingness indicators. Do not impute the mode or derive `TLD` from the URL until source semantics are verified. No numeric fields are missing. Encoders, vocabularies, scalers, and any future numeric imputers must be fit on training data only; validation and test are transform-only. Row exclusion would remove {data['row_exclusion_comparison']['removed_records']} rows ({data['row_exclusion_comparison']['removed_percent']}%) and should be a sensitivity comparison, not the default.

All incomplete records are `label=1` (legitimate), which is a small but real missingness/label association to monitor. Record numbers below are 1-based data-row positions after the CSV header; URL values are deliberately omitted.

{chr(10).join(missing_rows_table)}

## Split recommendation

Use the reproducible 60/20/20 PSL-aware, registrable-domain grouped split (seed 42) in [DOMAIN_SPLIT_REPORT.md](DOMAIN_SPLIT_REPORT.md). It preserves groups and optimizes class balance where feasible. No timestamps exist for a temporal split. The new split is a proposal for human review, not a trained/evaluated artifact.

## Provider terms still outstanding

Both URLhaus and PhishTank remain disabled. Confirm URLhaus fair-use/account eligibility and whether a paid commercial subscription is required; its terms prohibit AI training on its data without prior written permission. Review the current Cisco EULA governing PhishTank and clarify deployment-specific API use, retention, and redistribution. The archived OpenDNS terms are not current authorization. See [THREAT_INTELLIGENCE.md](THREAT_INTELLIGENCE.md).

## Unresolved issues before training

- Resolve the {domains['registrable_domains_with_conflicting_labels']:,} registrable-domain groups with mixed labels; determine whether these are legitimate label changes, URL-level differences, or annotation issues.
- Review every `URLSimilarityIndex`, `URLCharProb`, and `TLDLegitimateProb` calculation for target/source/corpus leakage.
- Confirm exact URL normalization policy, especially user-info and fragments.
- Approve feature inclusion and the PSL snapshot/private-suffix treatment.
- Decide whether content-assisted fields can be collected safely and consistently at inference; currently they are unavailable to the model endpoint.
- There is no per-row timestamp, so temporal robustness cannot be measured.

**No performance claims are made. Stop here for human review before any training.**
"""


def write_audit_outputs(report: dict, report_path: Path, docs_root: Path) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (docs_root / "FEATURE_LEAKAGE_REPORT.md").write_text(render_feature_report(report), encoding="utf-8")
    (docs_root / "DOMAIN_SPLIT_REPORT.md").write_text(render_domain_report(report), encoding="utf-8")
    (docs_root / "PRETRAINING_AUDIT.md").write_text(render_pretraining_report(report), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit PhiUSIIL data integrity without training a model.")
    parser.add_argument("dataset", type=Path, help="Original UCI dataset ZIP or CSV")
    parser.add_argument("--psl", type=Path, default=DEFAULT_PSL_PATH, help="Pinned Mozilla Public Suffix List snapshot")
    parser.add_argument(
        "--report",
        type=Path,
        default=REPOSITORY_ROOT / "datasets/pretraining-audit-report.json",
        help="Machine-readable audit report output",
    )
    parser.add_argument("--docs-root", type=Path, default=REPOSITORY_ROOT, help="Directory for generated Markdown reports")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = audit_phiusiil(args.dataset, args.psl, args.seed)
    write_audit_outputs(report, args.report, args.docs_root)
    print(json.dumps({
        "total_records": report["dataset"]["total_records"],
        "registrable_domains_crossing_existing_splits": report["domain_audit"]["registrable_domains_crossing_existing_splits"],
        "duplicate_url_occurrences": report["duplicate_url_audit"]["duplicate_normalized_url_occurrences"],
        "conflicting_duplicate_url_groups": report["duplicate_url_audit"]["conflicting_label_groups"],
        "missing_rows": report["data_integrity"]["missing_rows"],
        "training_performed": report["preprocessing_recommendation"]["training_performed"],
        "report": str(args.report),
    }, indent=2))


if __name__ == "__main__":
    main()
