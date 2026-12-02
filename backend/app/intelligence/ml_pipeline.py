import argparse
import csv
import hashlib
import json
import math
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import numpy as np

from app.intelligence.url_analysis import analyze_url


FEATURE_NAMES = (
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
)


def extract_features(url: str) -> list[float]:
    analysis = analyze_url(url)
    features = analysis["url_features"]
    indicators = set(analysis["indicators"])
    return [
        float(features.get("url_length", 0)),
        float(features.get("hostname_length", 0)),
        float(features.get("subdomain_count", 0)),
        float(features.get("query_parameter_count", 0)),
        float(features.get("scheme") == "https"),
        float("punycode_hostname" in indicators),
        float("suspicious_tld" in indicators),
        float("brand_similarity" in indicators),
        float("embedded_credentials" in indicators),
        float("ip_address_host" in indicators),
    ]


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-min(value, 709)))
    exp_value = math.exp(max(value, -709))
    return exp_value / (1.0 + exp_value)


def _logit(probability: float) -> float:
    probability = min(max(probability, 1e-8), 1 - 1e-8)
    return math.log(probability / (1 - probability))


def _fit_logistic(
    samples: list[list[float]], labels: list[int], epochs: int = 1200
) -> tuple[list[float], float, list[float], list[float]]:
    dimensions = len(samples[0])
    means = [sum(row[index] for row in samples) / len(samples) for index in range(dimensions)]
    scales = [
        max(math.sqrt(sum((row[index] - means[index]) ** 2 for row in samples) / len(samples)), 1.0)
        for index in range(dimensions)
    ]
    normalized = [[(value - means[index]) / scales[index] for index, value in enumerate(row)] for row in samples]
    weights = [0.0] * dimensions
    bias = 0.0
    learning_rate = 0.08
    for epoch in range(epochs):
        weight_gradient = [0.0] * dimensions
        bias_gradient = 0.0
        for row, label in zip(normalized, labels):
            probability = _sigmoid(sum(weight * value for weight, value in zip(weights, row)) + bias)
            error = probability - label
            bias_gradient += error
            for index, value in enumerate(row):
                weight_gradient[index] += error * value
        step = learning_rate / len(samples)
        weights = [weight - step * (gradient + 0.001 * weight) for weight, gradient in zip(weights, weight_gradient)]
        bias -= step * bias_gradient
    return weights, bias, means, scales


def _raw_probability(row: list[float], weights: list[float], bias: float, means: list[float], scales: list[float]) -> float:
    normalized = [(value - means[index]) / scales[index] for index, value in enumerate(row)]
    return _sigmoid(sum(weight * value for weight, value in zip(weights, normalized)) + bias)


def _fit_calibrator(probabilities: list[float], labels: list[int]) -> tuple[float, float]:
    logits = [_logit(probability) for probability in probabilities]
    slope = 1.0
    intercept = 0.0
    for _ in range(500):
        slope_gradient = sum((_sigmoid(slope * value + intercept) - label) * value for value, label in zip(logits, labels))
        intercept_gradient = sum(_sigmoid(slope * value + intercept) - label for value, label in zip(logits, labels))
        slope -= 0.02 * slope_gradient / len(labels)
        intercept -= 0.02 * intercept_gradient / len(labels)
    return slope, intercept


def _metrics(labels: list[int], probabilities: list[float]) -> dict:
    predictions = [int(value >= 0.5) for value in probabilities]
    tp = sum(actual == 1 and predicted == 1 for actual, predicted in zip(labels, predictions))
    tn = sum(actual == 0 and predicted == 0 for actual, predicted in zip(labels, predictions))
    fp = sum(actual == 0 and predicted == 1 for actual, predicted in zip(labels, predictions))
    fn = sum(actual == 1 and predicted == 0 for actual, predicted in zip(labels, predictions))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    ranked_scores = sorted(zip(probabilities, labels))
    positive_count = sum(labels)
    negative_count = len(labels) - positive_count
    positive_rank_sum = 0.0
    rank = 1
    cursor = 0
    while cursor < len(ranked_scores):
        end = cursor + 1
        while end < len(ranked_scores) and ranked_scores[end][0] == ranked_scores[cursor][0]:
            end += 1
        average_rank = (rank + rank + end - cursor - 1) / 2
        positive_rank_sum += average_rank * sum(label for _, label in ranked_scores[cursor:end])
        rank += end - cursor
        cursor = end
    auc = (
        (positive_rank_sum - positive_count * (positive_count + 1) / 2) / (positive_count * negative_count)
        if positive_count and negative_count
        else None
    )
    brier = sum((score - label) ** 2 for label, score in zip(labels, probabilities)) / len(labels)
    bins = []
    for index in range(5):
        members = [
            (label, score) for label, score in zip(labels, probabilities)
            if index / 5 <= score < (index + 1) / 5 or (index == 4 and score == 1)
        ]
        if members:
            bins.append({
                "lower_bound": index / 5,
                "upper_bound": (index + 1) / 5,
                "count": len(members),
                "mean_confidence": sum(score for _, score in members) / len(members),
                "observed_positive_rate": sum(label for label, _ in members) / len(members),
            })
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": auc,
        "brier_score": brier,
        "confusion_matrix": {"true_negative": tn, "false_positive": fp, "false_negative": fn, "true_positive": tp},
        "calibration_bins": bins,
        "evaluation_samples": len(labels),
    }


def train_and_evaluate(rows: Iterable[dict], dataset_digest: str) -> dict:
    examples = []
    sources = set()
    licenses = set()
    for row in rows:
        url = str(row.get("url", "")).strip()
        source = str(row.get("source", "")).strip()
        license_name = str(row.get("license", "")).strip()
        label = str(row.get("label", "")).strip()
        if not url or not source or not license_name or label not in {"0", "1"}:
            raise ValueError("Each row must contain url, binary label (0/1), source, and license attribution.")
        examples.append((extract_features(url), int(label)))
        sources.add(source)
        licenses.add(license_name)
    if len(examples) < 30:
        raise ValueError("At least 30 attributed labeled URLs are required for train/validation/test splits.")

    random.Random(42).shuffle(examples)
    train_end = int(len(examples) * 0.6)
    validation_end = int(len(examples) * 0.8)
    train, validation, test = examples[:train_end], examples[train_end:validation_end], examples[validation_end:]
    for split_name, split in (("training", train), ("validation", validation), ("test", test)):
        if {label for _, label in split} != {0, 1}:
            raise ValueError(f"The {split_name} split must contain examples from both classes.")

    train_features, train_labels = zip(*train)
    weights, bias, means, scales = _fit_logistic(list(train_features), list(train_labels))
    validation_probabilities = [
        _raw_probability(features, weights, bias, means, scales) for features, _ in validation
    ]
    validation_labels = [label for _, label in validation]
    calibration_slope, calibration_intercept = _fit_calibrator(validation_probabilities, validation_labels)
    test_labels = [label for _, label in test]
    test_probabilities = [
        _sigmoid(calibration_slope * _logit(_raw_probability(features, weights, bias, means, scales)) + calibration_intercept)
        for features, _ in test
    ]
    digest = dataset_digest[:8]
    version = f"url-logreg-v1-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{digest}"
    return {
        "version": version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": list(FEATURE_NAMES),
        "weights": weights,
        "bias": bias,
        "means": means,
        "scales": scales,
        "calibration": {"slope": calibration_slope, "intercept": calibration_intercept},
        "dataset": {"sha256": dataset_digest, "sources": sorted(sources), "licenses": sorted(licenses), "samples": len(examples)},
        "evaluation": _metrics(test_labels, test_probabilities),
    }


class ModelPredictor:
    def __init__(self, artifact: dict):
        if not isinstance(artifact, dict):
            raise ValueError("Model artifact must be a JSON object.")
        if artifact.get("artifact_format") == "nexus-phiusiil-baseline-v1":
            if tuple(artifact.get("feature_names", ())) != FEATURE_NAMES:
                raise ValueError("Model feature schema does not match this NEXUS version.")
            self.artifact = artifact
            self.sklearn_estimator = None
            self.sklearn_model_path = None
            return
        if tuple(artifact.get("feature_names", ())) != FEATURE_NAMES:
            raise ValueError("Model feature schema does not match this NEXUS version.")
        numeric_fields = ("weights", "means", "scales")
        for field in numeric_fields:
            values = artifact.get(field)
            if (
                not isinstance(values, list)
                or len(values) != len(FEATURE_NAMES)
                or any(not isinstance(value, (int, float)) or not math.isfinite(value) for value in values)
            ):
                raise ValueError(f"Model artifact contains invalid {field}.")
        if any(value <= 0 for value in artifact["scales"]):
            raise ValueError("Model feature scales must be positive.")
        calibration = artifact.get("calibration")
        if (
            not isinstance(calibration, dict)
            or any(
                not isinstance(calibration.get(field), (int, float))
                or not math.isfinite(calibration[field])
                for field in ("slope", "intercept")
            )
        ):
            raise ValueError("Model artifact contains invalid calibration parameters.")
        if not isinstance(artifact.get("bias"), (int, float)) or not math.isfinite(artifact["bias"]):
            raise ValueError("Model artifact contains an invalid bias.")
        if not isinstance(artifact.get("version"), str):
            raise ValueError("Model artifact is missing a version.")
        self.artifact = artifact

    @classmethod
    def load(cls, path: str | Path) -> "ModelPredictor":
        with Path(path).open(encoding="utf-8") as file:
            artifact = json.load(file)
        predictor = cls(artifact)
        if artifact.get("artifact_format") == "nexus-phiusiil-baseline-v1":
            import joblib
            model_file = artifact.get("model_file")
            if not isinstance(model_file, str):
                raise ValueError("PhiUSIIL artifact is missing model_file.")
            model_path = Path(path).resolve().parent / model_file
            predictor.sklearn_estimator = joblib.load(model_path)
            predictor.sklearn_model_path = model_path
        return predictor

    def predict(self, url: str) -> dict:
        if analyze_url(url)["classification"] == "invalid":
            raise ValueError("A valid HTTP(S) URL is required for model prediction.")
        artifact = self.artifact
        if artifact.get("artifact_format") == "nexus-phiusiil-baseline-v1":
            if self.sklearn_estimator is None:
                raise ValueError("PhiUSIIL model is not loaded.")
            features = np.asarray([extract_features(url)], dtype=float)
            probability = float(self.sklearn_estimator.predict_proba(features)[0, 1])
            return {
                "malicious_probability": probability,
                "confidence": max(probability, 1 - probability),
                "prediction": "malicious" if probability >= 0.5 else "not_malicious",
                "model_version": artifact["model_version"],
                "feature_manifest_version": artifact["feature_manifest_version"],
            }
        raw = _raw_probability(
            extract_features(url), artifact["weights"], artifact["bias"], artifact["means"], artifact["scales"]
        )
        calibration = artifact["calibration"]
        probability = _sigmoid(calibration["slope"] * _logit(raw) + calibration["intercept"])
        return {
            "malicious_probability": probability,
            "confidence": max(probability, 1 - probability),
            "prediction": "malicious" if probability >= 0.5 else "not_malicious",
            "model_version": artifact["version"],
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate the NEXUS URL model from an attributed CSV.")
    parser.add_argument("dataset", type=Path, help="CSV columns: url,label,source,license")
    parser.add_argument("output", type=Path, help="Versioned JSON model artifact output path")
    args = parser.parse_args()
    raw = args.dataset.read_bytes()
    with args.dataset.open(newline="", encoding="utf-8") as dataset_file:
        artifact = train_and_evaluate(csv.DictReader(dataset_file), hashlib.sha256(raw).hexdigest())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(json.dumps({"version": artifact["version"], "evaluation": artifact["evaluation"]}, indent=2))


if __name__ == "__main__":
    main()
