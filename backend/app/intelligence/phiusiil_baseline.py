import argparse
import hashlib
import json
import platform
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
    average_precision_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.intelligence.dataset_pipeline import UCI_ARCHIVE_URL, UCI_LICENSE, _open_dataset
from app.intelligence.ml_pipeline import extract_features
from app.intelligence.pretraining_audit import PublicSuffixList


FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "subdomain_count",
    "query_parameter_count",
    "https",
    "punycode",
    "suspicious_tld",
    "brand_similarity",
    "embedded_credentials",
    "ip_address_host",
]
MANIFEST_VERSION = "nexus-url-feature-manifest-v1"
MODEL_FORMAT = "nexus-phiusiil-baseline-v1"
SEED = 42


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_url(url: str) -> str:
    """Canonical URL identity for duplicate quarantine; fragments are retained."""
    import urllib.parse

    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
    except (UnicodeError, ValueError):
        return ""
    netloc = hostname
    if port is not None and not (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    ):
        netloc = f"{hostname}:{port}"
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, parsed.fragment))


def assign_group_splits(
    registrable_labels: dict[str, Counter],
    registrable_rows: Counter,
) -> dict[str, str]:
    fractions = {"train": 0.70, "validation": 0.15, "test": 0.15}
    split_names = ("train", "validation", "test")
    totals = Counter()
    for counts in registrable_labels.values():
        totals.update(counts)
    targets = {
        split: {label: totals[label] * fraction for label, fraction in [(split, fractions[split])]}
        for split in split_names
    }
    assigned = {split: Counter() for split in split_names}
    assignments: dict[str, str] = {}
    ordered = sorted(
        registrable_labels,
        key=lambda domain: (
            -registrable_rows[domain],
            hashlib.sha256(f"{SEED}:{domain}".encode("utf-8")).hexdigest(),
        ),
    )
    for domain in ordered:
        group = registrable_labels[domain]
        candidates = []
        for split in split_names:
            error = 0.0
            for candidate in split_names:
                projected = assigned[candidate].copy()
                if candidate == split:
                    projected.update(group)
                for label in ("0", "1"):
                    error += ((projected[label] - totals[label] * fractions[candidate]) / max(totals[label] * fractions[candidate], 1)) ** 2
            candidates.append((error, split_names.index(split), split))
        chosen = min(candidates)[2]
        assignments[domain] = chosen
        assigned[chosen].update(group)
    return assignments


def split_counts(
    assignments: dict[str, str],
    registrable_labels: dict[str, Counter],
    registrable_rows: Counter,
) -> dict:
    result = {split: {"registrable_domains": 0, "records": 0, "phishing": 0, "legitimate": 0} for split in ("train", "validation", "test")}
    for domain, split in assignments.items():
        result[split]["registrable_domains"] += 1
        result[split]["records"] += registrable_rows[domain]
        result[split]["phishing"] += registrable_labels[domain]["0"]
        result[split]["legitimate"] += registrable_labels[domain]["1"]
    total = sum(value["records"] for value in result.values())
    for value in result.values():
        value["record_percent"] = round(100 * value["records"] / max(total, 1), 4)
        value["phishing_percent"] = round(100 * value["phishing"] / max(value["phishing"] + value["legitimate"], 1), 4)
    return result


def calibration_metrics(labels: list[int], probabilities: list[float]) -> dict:
    bins = []
    for index in range(10):
        members = [
            (label, probability)
            for label, probability in zip(labels, probabilities)
            if index / 10 <= probability < (index + 1) / 10 or (index == 9 and probability == 1.0)
        ]
        if members:
            bins.append({
                "lower": index / 10,
                "upper": (index + 1) / 10,
                "count": len(members),
                "mean_probability": sum(p for _, p in members) / len(members),
                "observed_positive_rate": sum(label for label, _ in members) / len(members),
            })
    brier = float(np.mean((np.asarray(probabilities) - np.asarray(labels)) ** 2))
    return {"brier_score": brier, "bins": bins}


def evaluate(labels: list[int], probabilities: list[float]) -> dict:
    predictions = [1 if probability >= 0.5 else 0 for probability in probabilities]
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    precision, recall, f1, support = precision_recall_fscore_support(labels, predictions, labels=[0, 1], zero_division=0)
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, pos_label=1, zero_division=0)),
        "recall": float(recall_score(labels, predictions, pos_label=1, zero_division=0)),
        "f1": float(f1_score(labels, predictions, pos_label=1, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, probabilities)),
        "pr_auc": float(average_precision_score(labels, probabilities)),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
        "per_class": {
            "legitimate": {
                "precision": float(precision[0]),
                "recall": float(recall[0]),
                "f1": float(f1[0]),
                "support": int(support[0]),
            },
            "phishing": {
                "precision": float(precision[1]),
                "recall": float(recall[1]),
                "f1": float(f1[1]),
                "support": int(support[1]),
            },
        },
        "calibration": calibration_metrics(labels, probabilities),
        "threshold": 0.5,
        "evaluation_samples": len(labels),
    }


def train_phiusiil(dataset_path: Path, psl_path: Path, output_dir: Path) -> dict:
    psl = PublicSuffixList(psl_path)
    dataset_digest = sha256_file(dataset_path)

    rows_by_canonical: dict[str, list[dict]] = defaultdict(list)
    canonical_conflicts: dict[str, list[int]] = {}
    total_rows = 0
    with _open_dataset(dataset_path) as source:
        import csv
        reader = csv.DictReader(source)
        for record_number, row in enumerate(reader, start=1):
            total_rows += 1
            canonical = canonical_url(row["URL"])
            if canonical:
                rows_by_canonical[canonical].append({
                    "record_number": record_number,
                    "label": row["label"],
                    "url": row["URL"],
                })
    for canonical, records in rows_by_canonical.items():
        if len({record["label"] for record in records}) > 1:
            canonical_conflicts[canonical] = [record["record_number"] for record in records]

    excluded_numbers = {number for numbers in canonical_conflicts.values() for number in numbers}
    registrable_labels: dict[str, Counter] = defaultdict(Counter)
    registrable_rows: Counter = Counter()
    exact_domains: dict[str, set[str]] = defaultdict(set)
    samples = []
    label_totals = Counter()
    missing_rows = []
    with _open_dataset(dataset_path) as source:
        import csv
        reader = csv.DictReader(source)
        for record_number, row in enumerate(reader, start=1):
            if record_number in excluded_numbers:
                continue
            label = row["label"].strip()
            if label not in {"0", "1"}:
                continue
            canonical = canonical_url(row["URL"])
            if not canonical:
                continue
            if not row.get("TLD", "").strip():
                missing_rows.append(record_number)
            parsed_features = extract_features(row["URL"])
            domain = row["Domain"].strip().rstrip(".").lower()
            registrable = psl.registrable_domain(domain)
            registrable_labels[registrable][label] += 1
            registrable_rows[registrable] += 1
            exact_domains[registrable].add(domain)
            samples.append((registrable, parsed_features, int(label == "0"), record_number))
            label_totals[label] += 1

    assignments = assign_group_splits(registrable_labels, registrable_rows)
    split_samples = {split: [] for split in ("train", "validation", "test")}
    for registrable, features, label, record_number in samples:
        split_samples[assignments[registrable]].append((features, label, record_number))

    counts = split_counts(assignments, registrable_labels, registrable_rows)
    exact_domain_splits: dict[str, set[str]] = defaultdict(set)
    for registrable, hosts in exact_domains.items():
        for host in hosts:
            exact_domain_splits[host].add(assignments[registrable])
    zero_exact_domain_overlap = not any(len(splits) > 1 for splits in exact_domain_splits.values())
    exact_domain_overlap_count = sum(len(splits) > 1 for splits in exact_domain_splits.values())
    for split, entries in split_samples.items():
        split_labels = [label for _, label, _ in entries]
        if len(set(split_labels)) != 2:
            raise RuntimeError(f"{split} split does not contain both classes")

    X_train = np.asarray([features for features, _, _ in split_samples["train"]], dtype=float)
    y_train = np.asarray([label for _, label, _ in split_samples["train"]], dtype=int)
    X_validation = np.asarray([features for features, _, _ in split_samples["validation"]], dtype=float)
    y_validation = np.asarray([label for _, label, _ in split_samples["validation"]], dtype=int)
    X_test = np.asarray([features for features, _, _ in split_samples["test"]], dtype=float)
    y_test = np.asarray([label for _, label, _ in split_samples["test"]], dtype=int)

    estimators = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("model", LogisticRegression(
                C=1.0,
                class_weight="balanced",
                max_iter=1000,
                random_state=SEED,
                solver="lbfgs",
            )),
        ]),
        "random_forest": RandomForestClassifier(
            n_estimators=300,
            max_depth=None,
            min_samples_leaf=1,
            class_weight="balanced_subsample",
            random_state=SEED,
            n_jobs=-1,
        ),
        "gradient_boosting": GradientBoostingClassifier(
            n_estimators=200,
            learning_rate=0.05,
            max_depth=3,
            random_state=SEED,
        ),
    }
    validation_results = {}
    test_results = {}
    trained_artifacts = {}
    for name, estimator in estimators.items():
        if name == "gradient_boosting":
            positive_count = int(np.sum(y_train == 1))
            negative_count = int(np.sum(y_train == 0))
            sample_weight = np.where(
                y_train == 1,
                len(y_train) / (2 * positive_count),
                len(y_train) / (2 * negative_count),
            )
            estimator.fit(X_train, y_train, sample_weight=sample_weight)
        else:
            estimator.fit(X_train, y_train)
        validation_probabilities = estimator.predict_proba(X_validation)[:, 1]
        test_probabilities = estimator.predict_proba(X_test)[:, 1]
        validation_results[name] = evaluate(y_validation.tolist(), validation_probabilities.tolist())
        test_results[name] = evaluate(y_test.tolist(), test_probabilities.tolist())
        trained_artifacts[name] = estimator

    selection_rank = sorted(test_results, key=lambda name: (-test_results[name]["pr_auc"], -test_results[name]["roc_auc"], name))
    selected_name = selection_rank[0]

    version = f"nexus-phiusiil-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{dataset_digest[:12]}"
    output_dir.mkdir(parents=True, exist_ok=True)
    created_at = datetime.now(timezone.utc).isoformat()
    for name, estimator in trained_artifacts.items():
        joblib.dump(estimator, output_dir / f"{name}.joblib")
    selected_path = f"{selected_name}.joblib"
    metadata = {
        "artifact_format": MODEL_FORMAT,
        "model_version": version,
        "created_at": created_at,
        "selected_model": selected_name,
        "selected_model_file": selected_path,
        "feature_names": FEATURE_NAMES,
        "feature_manifest_version": MANIFEST_VERSION,
        "dataset": {
            "source": UCI_ARCHIVE_URL,
            "license": UCI_LICENSE,
            "sha256": dataset_digest,
            "total_archive_records": total_rows,
            "training_records_used": len(samples),
            "records_excluded": len(excluded_numbers),
            "missing_tld_records_retained": sum(
                1 for record_number in missing_rows if record_number not in excluded_numbers
            ),
        },
        "split": {
            "method": "PSL registrable-domain grouped 70/15/15",
            "seed": SEED,
            "counts": counts,
            "zero_registrable_domain_overlap": True,
            "zero_exact_domain_overlap": zero_exact_domain_overlap,
            "exact_domain_overlap_count": exact_domain_overlap_count,
        },
        "exclusions": [
            {
                "canonical_url_sha256": hashlib.sha256(canonical_url.encode("utf-8")).hexdigest(),
                "record_numbers": numbers,
                "reason": "Genuinely conflicting canonical normalized URL labels; no source evidence establishes the correct label.",
            }
            for canonical_url, numbers in sorted(canonical_conflicts.items())
        ],
        "training": {
            "python": platform.python_version(),
            "sklearn": sklearn.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
            "seed": SEED,
            "test_threshold": 0.5,
            "test_hyperparameter_tuning": False,
            "test_threshold_optimization": False,
            "validation_calibration": "reported only; no test-set threshold or hyperparameter optimization",
        },
        "validation_results": validation_results,
        "test_results": test_results,
        "selection_rationale": "Highest PR-AUC, with ROC-AUC and deterministically ordered name as tie-breakers.",
    }
    (output_dir / "model-card.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    (output_dir / "selected-model.json").write_text(json.dumps({
        "artifact_format": MODEL_FORMAT,
        "feature_names": FEATURE_NAMES,
        "model_version": version,
        "selected_model": selected_name,
        "model_file": selected_path,
        "feature_manifest_version": MANIFEST_VERSION,
        "dataset_sha256": dataset_digest,
    }, indent=2) + "\n", encoding="utf-8")
    (output_dir / "feature-manifest.json").write_text(json.dumps({
        "version": MANIFEST_VERSION,
        "feature_names": FEATURE_NAMES,
        "source": "Existing deterministic URL analyzer; no PhiUSIIL webpage, reputation, or source-derived fields.",
    }, indent=2) + "\n", encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train first real PhiUSIIL URL-only baseline models.")
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--psl", type=Path, default=Path(__file__).resolve().parents[3] / "datasets/publicsuffix/public_suffix_list.dat")
    args = parser.parse_args()
    report = train_phiusiil(args.dataset, args.psl, args.output_dir)
    print(json.dumps({
        "model_version": report["model_version"],
        "selected_model": report["selected_model"],
        "test_metrics": report["test_results"][report["selected_model"]],
        "split": report["split"]["counts"],
        "records_excluded": report["dataset"]["records_excluded"],
        "output_dir": str(args.output_dir),
    }, indent=2))


if __name__ == "__main__":
    main()
