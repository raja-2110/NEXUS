from pathlib import Path

import pytest

from app.intelligence.ml_pipeline import ModelPredictor
from app.intelligence.phiusiil_baseline import (
    FEATURE_NAMES,
    MANIFEST_VERSION,
    canonical_url,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def test_fragment_canonicalization_is_preserved():
    assert canonical_url("HTTPS://Example.COM:443/a#first") == "https://example.com/a#first"
    assert canonical_url("https://example.com/a#first") != canonical_url("https://example.com/a#second")


def test_selected_phiusiil_artifact_load_and_prediction_are_reproducible():
    selected = REPOSITORY_ROOT / "models/milestone3/selected-model.json"
    if not selected.is_file():
        pytest.skip("Milestone 3 artifact is not present")
    predictor = ModelPredictor.load(selected)
    first = predictor.predict("https://example.com/login")
    second = predictor.predict("https://example.com/login")
    assert first == second
    assert 0.0 <= first["malicious_probability"] <= 1.0
    assert first["feature_manifest_version"] == MANIFEST_VERSION
    assert tuple(predictor.artifact["feature_names"]) == tuple(FEATURE_NAMES)


def test_milestone3_card_records_real_split_and_exclusions():
    import json

    card_path = REPOSITORY_ROOT / "models/milestone3/model-card.json"
    if not card_path.is_file():
        pytest.skip("Milestone 3 artifact is not present")
    card = json.loads(card_path.read_text(encoding="utf-8"))
    counts = card["split"]["counts"]
    assert sum(counts[name]["records"] for name in ("train", "validation", "test")) == 235793
    assert card["split"]["seed"] == 42
    assert card["split"]["zero_registrable_domain_overlap"] is True
    assert card["split"]["zero_exact_domain_overlap"] is True
    assert card["dataset"]["records_excluded"] == 2
    assert len(card["exclusions"]) == 1
    assert card["exclusions"][0]["record_numbers"] == [36058, 84901]
    assert card["training"]["test_hyperparameter_tuning"] is False
    assert card["training"]["test_threshold_optimization"] is False
