import csv
from pathlib import Path

from app.intelligence.dataset_pipeline import (
    CONTENT_ASSISTED_FEATURES,
    URL_ONLY_FEATURES,
    _normalized_url,
)
from app.intelligence.pretraining_audit import (
    DEFAULT_PSL_PATH,
    PublicSuffixList,
    audit_phiusiil,
)


def _row(url: str, domain: str, label: str) -> dict[str, str]:
    row = {column: "1" for column in (*URL_ONLY_FEATURES, *CONTENT_ASSISTED_FEATURES)}
    row.update({
        "FILENAME": "sample.html",
        "URL": url,
        "Domain": domain,
        "TLD": "com",
        "Title": "Sample page",
        "label": label,
    })
    return row


def _write_dataset(path: Path, rows: list[dict[str, str]]) -> None:
    headers = [
        "FILENAME",
        "URL",
        "Domain",
        *URL_ONLY_FEATURES,
        *CONTENT_ASSISTED_FEATURES,
        "label",
    ]
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)


def test_psl_registrable_domain_includes_wildcard_exception_and_private_rules():
    psl = PublicSuffixList(DEFAULT_PSL_PATH)

    assert psl.registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert psl.registrable_domain("foo.bar.ck") == "foo.bar.ck"
    assert psl.registrable_domain("a.www.ck") == "www.ck"
    assert psl.registrable_domain("alice.github.io") == "alice.github.io"
    assert psl.registrable_domain("192.0.2.1") == "192.0.2.1"
    assert psl.version
    assert len(psl.sha256) == 64


def test_existing_url_normalization_merges_userinfo_fragments_and_default_ports():
    assert _normalized_url("HTTP://user:pass@Example.COM:80/path#first") == "http://example.com/path"
    assert _normalized_url("http://example.com/path#second") == "http://example.com/path"
    assert _normalized_url("https://example.com") == _normalized_url("https://example.com/")
    assert _normalized_url("https://example.com/Path") != _normalized_url("https://example.com/path")
    assert _normalized_url("https://example.com:8443/path") != _normalized_url("https://example.com/path")
    assert _normalized_url("https://example.com/?a=1&b=2") != _normalized_url("https://example.com/?b=2&a=1")


def test_audit_reports_conflicting_duplicates_missing_rows_and_registrable_split(tmp_path):
    dataset_path = tmp_path / "sample.csv"
    psl_path = tmp_path / "psl.dat"
    psl_path.write_text("com\norg\nnet\nuk\nco.uk\n", encoding="utf-8")
    rows = [
        _row("https://login.example.com/path#first", "login.example.com", "0"),
        _row("https://login.example.com/path#second", "login.example.com", "1"),
        _row("https://www.example.com/other", "www.example.com", "0"),
        _row("https://alpha.org/", "alpha.org", "1"),
        _row("https://beta.net/", "beta.net", "0"),
        _row("https://gamma.co.uk/", "gamma.co.uk", "1"),
        _row("https://sub.gamma.co.uk/", "sub.gamma.co.uk", "0"),
    ]
    rows[0]["TLD"] = ""
    rows[1]["Title"] = ""
    _write_dataset(dataset_path, rows)

    report = audit_phiusiil(dataset_path, psl_path)
    repeat_report = audit_phiusiil(dataset_path, psl_path)
    duplicates = report["duplicate_url_audit"]
    integrity = report["data_integrity"]
    domains = report["domain_audit"]

    assert report["dataset"]["total_records"] == 7
    assert duplicates["duplicate_normalized_url_occurrences"] == 1
    assert duplicates["conflicting_label_groups"] == 1
    assert duplicates["groups_with_distinct_fragments_collapsed"] == 1
    assert duplicates["groups_crossing_proposed_registrable_domain_splits"] == 0
    assert duplicates["groups"][0]["proposed_registrable_splits"] in (["train"], ["validation"], ["test"])
    assert domains["registrable_domains_with_sibling_hosts"] == 2
    assert domains["exact_domains_with_conflicting_labels"] == 1
    assert domains["registrable_domains_with_conflicting_labels"] == 2
    assert len(domains["conflicting_exact_domain_details"]) == 1
    assert len(domains["conflicting_registrable_domain_details"]) == 2
    assert domains["conflicting_exact_domain_details"][0]["records"] == [
        {"record_number": 1, "label": "phishing"},
        {"record_number": 2, "label": "legitimate"},
    ]
    assert domains["proposed_registrable_overlap"] == 0
    assert domains["proposed_exact_domain_overlap"] == 0
    assert len(domains["proposed_split_assignment_sha256"]) == 64
    assert domains["proposed_split_assignment_sha256"] == (
        repeat_report["domain_audit"]["proposed_split_assignment_sha256"]
    )
    assert integrity["missing_rows"] == 2
    assert integrity["missing_feature_counts"] == {"TLD": 1, "Title": 1}
    assert integrity["missing_records_repeated_url_count"] == 2
    assert report["preprocessing_recommendation"]["training_performed"] is False
