import argparse
import csv
import hashlib
import json
import math
import re
import zipfile
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Iterator
from urllib.parse import urlsplit, urlunsplit


UCI_DATASET_ID = 967
UCI_DATASET_VERSION = "UCI dataset 967, last updated 2024-05-12"
UCI_DATASET_PAGE = "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"
UCI_ARCHIVE_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
UCI_LICENSE = "CC BY 4.0"
LABEL_COLUMN = "label"
DOMAIN_COLUMN = "Domain"
URL_COLUMN = "URL"

URL_ONLY_FEATURES = (
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLD",
    "URLSimilarityIndex",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
)

CONTENT_ASSISTED_FEATURES = (
    "LineOfCode",
    "LargestLineLength",
    "HasTitle",
    "Title",
    "DomainTitleMatchScore",
    "URLTitleMatchScore",
    "HasFavicon",
    "Robots",
    "IsResponsive",
    "NoOfURLRedirect",
    "NoOfSelfRedirect",
    "HasDescription",
    "NoOfPopup",
    "NoOfiFrame",
    "HasExternalFormSubmit",
    "HasSocialNet",
    "HasSubmitButton",
    "HasHiddenFields",
    "HasPasswordField",
    "Bank",
    "Pay",
    "Crypto",
    "HasCopyrightInfo",
    "NoOfImage",
    "NoOfCSS",
    "NoOfJS",
    "NoOfSelfRef",
    "NoOfEmptyRef",
    "NoOfExternalRef",
)

URL_NUMERIC_FEATURES = frozenset(URL_ONLY_FEATURES) - {"TLD"}
CONTENT_NUMERIC_FEATURES = frozenset(CONTENT_ASSISTED_FEATURES) - {"Title"}
EXPECTED_FEATURES = frozenset(URL_ONLY_FEATURES) | frozenset(CONTENT_ASSISTED_FEATURES)

_FEATURE_DESCRIPTIONS = {
    "FILENAME": ("metadata", "Dataset filename field; excluded from model features."),
    "URL": ("provenance", "Original URL string; used for record validation and duplicate checks, not a model feature."),
    "Domain": ("split_key", "Domain field; used for domain-grouped splits and duplicate analysis, not a model feature."),
    "TLD": ("url_only", "Top-level domain string."),
    "Title": ("content_assisted", "Page title text."),
    "label": ("target", "UCI label: 1 is legitimate and 0 is phishing."),
}


def _feature_description(name: str) -> tuple[str, str]:
    if name in _FEATURE_DESCRIPTIONS:
        return _FEATURE_DESCRIPTIONS[name]
    if name in URL_ONLY_FEATURES:
        return "url_only", f"URL-derived feature: {name}."
    return "content_assisted", f"Webpage-content or observed-navigation feature: {name}."


def _normalized_domain(value: str) -> str:
    domain = value.strip().rstrip(".").lower()
    parsed = urlsplit(domain if "://" in domain else f"//{domain}")
    try:
        hostname = parsed.hostname
    except ValueError:
        hostname = None
    if hostname:
        domain = hostname.rstrip(".").lower()
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def _parse_url(value: str):
    candidate = value.strip()
    parsed = urlsplit(candidate)
    if not parsed.scheme and parsed.netloc == "":
        parsed = urlsplit(f"https://{candidate}")
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        parsed.port
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError):
        return None
    return parsed, hostname


def _normalized_url(value: str) -> str | None:
    parsed_result = _parse_url(value)
    if parsed_result is None:
        return None
    parsed, hostname = parsed_result
    try:
        port = parsed.port
    except ValueError:
        return None
    netloc = hostname
    if port is not None and not (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    ):
        netloc = f"{hostname}:{port}"
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def prepare_features(row: dict[str, str], pipeline: str) -> dict:
    if pipeline not in {"url_only", "content_assisted"}:
        raise ValueError("pipeline must be 'url_only' or 'content_assisted'.")
    label = str(row.get(LABEL_COLUMN, "")).strip()
    if label not in {"0", "1"}:
        raise ValueError("UCI PhiUSIIL label must be 0 (phishing) or 1 (legitimate).")
    columns = URL_ONLY_FEATURES
    numeric_columns = URL_NUMERIC_FEATURES
    if pipeline == "content_assisted":
        columns += CONTENT_ASSISTED_FEATURES
        numeric_columns |= CONTENT_NUMERIC_FEATURES
    features: dict[str, str | float | None] = {}
    for column in columns:
        value = str(row.get(column, "")).strip()
        if not value or value.lower() in {"na", "nan", "null", "none"}:
            features[column] = None
            continue
        if column in numeric_columns:
            try:
                number = float(value)
            except ValueError as error:
                raise ValueError(f"Invalid numeric feature value: {column}.") from error
            if not math.isfinite(number):
                raise ValueError(f"Invalid numeric feature value: {column}.")
            features[column] = number
        else:
            features[column] = value
    return {
        "features": features,
        "label_phishing": int(label == "0"),
    }


def assign_domain_splits(
    domain_labels: dict[str, Counter[str]], seed: int = 42
) -> dict[str, str]:
    if not domain_labels:
        return {}
    split_names = ("train", "validation", "test")
    fractions = {"train": 0.6, "validation": 0.2, "test": 0.2}
    label_totals: Counter[str] = Counter()
    for counts in domain_labels.values():
        label_totals.update(counts)
    targets = {
        split: {label: total * fractions[split] for label, total in label_totals.items()}
        for split in split_names
    }
    assigned_counts = {split: Counter() for split in split_names}
    assignments: dict[str, str] = {}
    ordered_domains = sorted(
        domain_labels,
        key=lambda domain: (
            -sum(domain_labels[domain].values()),
            hashlib.sha256(f"{seed}:{domain}".encode("utf-8")).hexdigest(),
        ),
    )
    for domain in ordered_domains:
        group_counts = domain_labels[domain]
        candidates = []
        for split in split_names:
            error = 0.0
            for candidate in split_names:
                for label, target in targets[candidate].items():
                    count = assigned_counts[candidate][label]
                    if candidate == split:
                        count += group_counts[label]
                    error += ((count - target) / max(target, 1.0)) ** 2
            candidates.append((error, split_names.index(split), split))
        chosen = min(candidates)[2]
        assignments[domain] = chosen
        assigned_counts[chosen].update(group_counts)
    return assignments


@contextmanager
def _open_dataset(path: Path) -> Iterator[IO[str]]:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            csv_members = [
                member for member in archive.infolist()
                if not member.is_dir() and member.filename.lower().endswith(".csv")
            ]
            if len(csv_members) != 1:
                raise ValueError("Dataset ZIP must contain exactly one CSV file.")
            if csv_members[0].file_size > 250_000_000:
                raise ValueError("Dataset CSV exceeds the supported 250 MB limit.")
            with archive.open(csv_members[0]) as binary:
                import io

                with io.TextIOWrapper(binary, encoding="utf-8-sig", newline="") as text:
                    yield text
    else:
        with path.open(encoding="utf-8-sig", newline="") as text:
            yield text


def validate_phiusiil_dataset(path: str | Path, acquired_at: str | None = None) -> dict:
    source_path = Path(path)
    validated_at = datetime.now(timezone.utc).isoformat()
    file_acquired_at = datetime.fromtimestamp(source_path.stat().st_mtime, timezone.utc).isoformat()
    digest = hashlib.sha256()
    with source_path.open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
            digest.update(chunk)

    record_count = 0
    missing_counts: Counter[str] = Counter()
    label_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    domain_labels: dict[str, Counter[str]] = {}
    exact_rows: set[str] = set()
    normalized_urls: set[str] = set()
    malformed_count = 0
    rows_with_missing_values = 0
    malformed_reasons: Counter[str] = Counter()
    malformed_examples: list[dict] = []
    duplicate_exact_rows = 0
    duplicate_urls = 0
    url_domain_mismatches = 0
    headers: list[str] = []

    with _open_dataset(source_path) as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("Dataset must have a non-empty header with unique column names.")
        headers = [name.strip() for name in reader.fieldnames]
        if not {URL_COLUMN, DOMAIN_COLUMN, LABEL_COLUMN}.issubset(headers):
            raise ValueError("Dataset is missing required URL, Domain, or label columns.")
        if not EXPECTED_FEATURES.issubset(headers):
            raise ValueError("Dataset is missing one or more documented PhiUSIIL feature columns.")
        for row in reader:
            record_count += 1
            issues: list[str] = []
            if None in row:
                issues.append("extra_fields")
            if any(row.get(column) is None for column in headers):
                issues.append("missing_fields")
            normalized_values = tuple(
                (row.get(column) or "").strip() for column in headers
            )
            has_missing = False
            for column, value in zip(headers, normalized_values):
                if not value or value.lower() in {"na", "nan", "null", "none"}:
                    missing_counts[column] += 1
                    has_missing = True
            rows_with_missing_values += int(has_missing)
            row_digest = hashlib.sha256("\x1f".join(normalized_values).encode("utf-8")).hexdigest()
            if row_digest in exact_rows:
                duplicate_exact_rows += 1
            else:
                exact_rows.add(row_digest)

            label = (row.get(LABEL_COLUMN) or "").strip()
            label_counts[label] += 1
            if label not in {"0", "1"}:
                issues.append("invalid_label")

            url = (row.get(URL_COLUMN) or "").strip()
            parsed_url = _parse_url(url)
            if not url:
                issues.append("missing_url")
            elif parsed_url is None:
                issues.append("invalid_url")
            else:
                normalized_url = _normalized_url(url)
                if normalized_url in normalized_urls:
                    duplicate_urls += 1
                else:
                    normalized_urls.add(normalized_url)
                domain = _normalized_domain(row.get(DOMAIN_COLUMN) or "")
                if not domain:
                    issues.append("missing_domain")
                elif parsed_url[1] != domain:
                    url_domain_mismatches += 1
                    issues.append("url_domain_mismatch")
                domain_counts[domain] += 1
                if label in {"0", "1"}:
                    domain_labels.setdefault(domain, Counter())[label] += 1

            for column in URL_NUMERIC_FEATURES | CONTENT_NUMERIC_FEATURES:
                value = (row.get(column) or "").strip()
                if value:
                    try:
                        number = float(value)
                        if not math.isfinite(number):
                            raise ValueError
                    except ValueError:
                        issues.append(f"invalid_numeric:{column}")
            if issues:
                malformed_count += 1
                malformed_reasons.update(set(issues))
                if len(malformed_examples) < 10:
                    malformed_examples.append({
                        "record_number": record_count,
                        "issues": sorted(set(issues)),
                    })

    split_assignments = assign_domain_splits(domain_labels)
    split_counts = {
        split: {"records": 0, "domains": 0, "phishing": 0, "legitimate": 0}
        for split in ("train", "validation", "test")
    }
    for domain, split in split_assignments.items():
        split_counts[split]["domains"] += 1
        for label, count in domain_labels[domain].items():
            split_counts[split]["records"] += count
            key = "phishing" if label == "0" else "legitimate"
            split_counts[split][key] += count

    temporal_columns = [
        column for column in headers
        if re.search(r"(timestamp|collected_at|capture_date|observed_at)", column, re.IGNORECASE)
    ]
    feature_descriptions = [
        {"name": column, "group": _feature_description(column)[0], "description": _feature_description(column)[1]}
        for column in headers
    ]
    return {
        "dataset": {
            "name": "PhiUSIIL Phishing URL (Website)",
            "uci_id": UCI_DATASET_ID,
            "version": UCI_DATASET_VERSION,
            "license": UCI_LICENSE,
            "source_page": UCI_DATASET_PAGE,
            "archive_url": UCI_ARCHIVE_URL,
            "acquired_at": acquired_at or file_acquired_at,
            "validated_at": validated_at,
            "original_archive": str(source_path),
            "sha256": digest.hexdigest(),
        },
        "validation": {
            "total_records": record_count,
            "column_count": len(headers),
            "columns": headers,
            "label_distribution": {
                "phishing_label_0": label_counts["0"],
                "legitimate_label_1": label_counts["1"],
                "other_or_malformed_labels": sum(
                    count for label, count in label_counts.items() if label not in {"0", "1"}
                ),
            },
            "missing_value_counts": {column: missing_counts[column] for column in headers},
            "rows_with_missing_values": rows_with_missing_values,
            "duplicate_statistics": {
                "duplicate_exact_row_occurrences": duplicate_exact_rows,
                "duplicate_normalized_url_occurrences": duplicate_urls,
                "unique_normalized_urls": len(normalized_urls),
                "unique_normalized_domains": len(domain_counts),
                "rows_beyond_first_per_domain": sum(max(0, count - 1) for count in domain_counts.values()),
                "domains_with_multiple_records": sum(count > 1 for count in domain_counts.values()),
            },
            "malformed_records": {
                "count": malformed_count,
                "reasons": dict(sorted(malformed_reasons.items())),
                "examples": malformed_examples,
                "url_domain_mismatches": url_domain_mismatches,
            },
            "feature_descriptions": feature_descriptions,
            "feature_groups": {
                "url_only": list(URL_ONLY_FEATURES),
                "content_assisted_additions": list(CONTENT_ASSISTED_FEATURES),
                "excluded_from_model_inputs": ["FILENAME", "URL", "Domain"],
                "target": {"column": LABEL_COLUMN, "uci_0": "phishing", "uci_1": "legitimate"},
            },
            "leakage_assessment": {
                "domain_key": "normalized full Domain field; excluded from model inputs",
                "domain_group_split": split_counts,
                "domain_overlap_between_splits": 0,
                "temporal_columns": temporal_columns,
                "temporal_split_feasible": bool(temporal_columns),
                "limitations": [
                    "The dataset has no per-record collection timestamp, so a temporal holdout cannot be constructed.",
                    "Grouping uses the dataset's normalized full Domain value; sibling subdomains may not be grouped by registrable domain.",
                ],
            },
            "training_performed": False,
            "model_evaluation_performed": False,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the official UCI PhiUSIIL dataset without visiting URLs.")
    parser.add_argument("dataset", type=Path, help="Original UCI dataset ZIP or CSV")
    parser.add_argument("report", type=Path, help="JSON validation report output path")
    args = parser.parse_args()
    report = validate_phiusiil_dataset(args.dataset)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "total_records": report["validation"]["total_records"],
        "label_distribution": report["validation"]["label_distribution"],
        "malformed_records": report["validation"]["malformed_records"]["count"],
        "report": str(args.report),
    }, indent=2))


if __name__ == "__main__":
    main()
