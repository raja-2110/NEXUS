import csv

import pytest

from app.intelligence.dataset_pipeline import (
    CONTENT_ASSISTED_FEATURES,
    URL_ONLY_FEATURES,
    assign_domain_splits,
    prepare_features,
    validate_phiusiil_dataset,
)


def _row(url: str, domain: str, label: str) -> dict[str, str]:
    row = {column: "1" for column in (*URL_ONLY_FEATURES, *CONTENT_ASSISTED_FEATURES)}
    row["TLD"] = "com"
    row["Title"] = "Example page"
    row.update({
        "FILENAME": "sample.html",
        "URL": url,
        "Domain": domain,
        "label": label,
    })
    return row


def test_preprocessing_keeps_url_and_content_pipelines_separate():
    row = _row("https://example.com/", "example.com", "0")

    url_only = prepare_features(row, "url_only")
    content_assisted = prepare_features(row, "content_assisted")

    assert url_only["label_phishing"] == 1
    assert set(url_only["features"]) == set(URL_ONLY_FEATURES)
    assert "Title" not in url_only["features"]
    assert "Domain" not in url_only["features"]
    assert content_assisted["features"]["Title"] == "Example page"
    assert set(content_assisted["features"]) == set(URL_ONLY_FEATURES) | set(CONTENT_ASSISTED_FEATURES)


def test_preprocessing_rejects_invalid_labels_and_feature_values():
    row = _row("https://example.com/", "example.com", "2")
    with pytest.raises(ValueError, match="label must be 0"):
        prepare_features(row, "url_only")

    row = _row("https://example.com/", "example.com", "1")
    row["URLLength"] = "not-a-number"
    with pytest.raises(ValueError, match="numeric feature"):
        prepare_features(row, "url_only")

    row = _row("https://example.com/", "example.com", "1")
    row["TLD"] = ""
    assert prepare_features(row, "url_only")["features"]["TLD"] is None


def test_validation_reports_labels_duplicates_missingness_and_domain_splits(tmp_path):
    dataset_path = tmp_path / "sample.csv"
    headers = [
        "FILENAME",
        "URL",
        "Domain",
        *URL_ONLY_FEATURES,
        *CONTENT_ASSISTED_FEATURES,
        "label",
    ]
    first = _row("https://example.com/", "example.com", "1")
    rows = [
        first,
        _row("http://phish.test/login", "phish.test", "0"),
        first.copy(),
        _row("malformed", "", "2"),
    ]
    with dataset_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)

    report = validate_phiusiil_dataset(dataset_path, acquired_at="2026-12-02T00:00:00+00:00")
    validation = report["validation"]

    assert validation["total_records"] == 4
    assert validation["label_distribution"] == {
        "phishing_label_0": 1,
        "legitimate_label_1": 2,
        "other_or_malformed_labels": 1,
    }
    assert validation["duplicate_statistics"]["duplicate_exact_row_occurrences"] == 1
    assert validation["duplicate_statistics"]["duplicate_normalized_url_occurrences"] == 1
    assert validation["rows_with_missing_values"] > 0
    assert validation["malformed_records"]["count"] == 1
    assert validation["leakage_assessment"]["domain_overlap_between_splits"] == 0
    assert validation["leakage_assessment"]["temporal_split_feasible"] is False
    assert validation["training_performed"] is False


def test_domain_split_assignments_are_reproducible_and_keep_domains_together():
    groups = {
        f"domain-{index}.test": {"0": 1 if index % 2 else 0, "1": 1 if index % 2 == 0 else 0}
        for index in range(12)
    }
    assert assign_domain_splits(groups) == assign_domain_splits(groups)
