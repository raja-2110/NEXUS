import json
import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from . import predict
from .evaluate import prepare


def test_domain_isolation():
    groups = set()
    prepare([dict(URL="https://a.example.co.uk", label="0")], groups)
    rows = [
        dict(URL="http://b.example.co.uk/path", label="1"),
        dict(URL="https://other.org", label="1"),
    ]
    assert prepare(rows, exclude=groups)[-1] == 1
    with pytest.raises(ValueError):
        prepare([rows[0], dict(rows[0], label="0")])


def test_parity_and_tamper(tmp_path, monkeypatch):
    model = predict.load_model()
    for url in [
        "https://example.org",
        "http://127.0.0.1/path?q=1",
        "https://bücher.example",
    ]:
        x = prepare([dict(URL=url, label="1")])[0]
        scaler = StandardScaler()
        scaler.mean_ = np.array(model["mean"])
        scaler.scale_ = np.array(model["scale"])
        clf = LogisticRegression()
        clf.classes_ = np.array([0, 1])
        clf.coef_ = np.array([model["weights"]])
        clf.intercept_ = np.array([model["intercept"]])
        assert predict.predict(url)["model_score"] == pytest.approx(
            clf.predict_proba(scaler.transform(x))[0, 1], abs=1e-12
        )
    (tmp_path / "results.json").write_bytes(
        (predict.ROOT / "results.json").read_bytes()
    )
    (tmp_path / "logistic.json").write_text(json.dumps(dict(model, threshold=0.99)))
    monkeypatch.setattr(predict, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="digest"):
        predict.load_model()


def test_release_status():
    from apps.api.main import research_metrics

    report = json.loads((predict.ROOT / "results.json").read_bytes())
    assert report["external"]["overlap"] == 0
    assert report["external"]["rows"] + report["external"]["excluded"] == 11430
    for key in ["logistic", "forest", "host_only", "lexical"]:
        assert report["precision_gate"][key] == (
            report[key]["validation_gate"]
            and min(report[key]["precision"], report["external"][key]["precision"])
            >= 0.9
        )
    assert "external" in research_metrics()["forest_precision"]


def test_host_features_exclude_transport_path_and_query():
    from .features import FEATURES
    from .lexical import NAMES

    rows = [
        {"URL": "http://login-44.example.org/secret?value=1", "label": "0"},
        {"URL": "https://login-44.example.org/other", "label": "0"},
    ]
    x = prepare(rows, extended=True)[0]
    assert x.shape == (2, len(FEATURES) + len(NAMES))
    assert np.array_equal(x[0, len(FEATURES) :], x[1, len(FEATURES) :])
    assert x[0, len(FEATURES) + NAMES.index("entropy")] > 0


def test_host_split():
    from .transfer import sample

    seen = set()
    rows = [
        {"URL": "https://a.example.org/a", "label": "0"},
        {"URL": "https://a.example.org/b", "label": "1"},
        {"URL": "https://b.example.org/", "label": "0"},
    ]
    assert [x[:2] for x in sample(rows, seen)] == [("b.example.org", 1)]
    assert sample([{"URL": "https://new.example.org", "label": "1"}], seen) == []


def test_advisory_scope_and_threshold():
    from .ensemble import cutoff
    from .feed_comparison import compare

    counts = compare(
        {"a.example.org": "example.org", "example.net": "example.net"},
        {"org"},
        {"example.org", "example.net"},
    )
    assert (
        counts["reputation"] == 0
        and counts["phishing"] == 1
        and counts["additional"] == 1
    )
    assert cutoff([0, 1, 0, 1], [0.1, 0.7, 0.8, 0.9]) == 0.9


def test_evidence_context_and_domain_exclusion():
    from .evidence import context, unseen

    assert context(set()) == [0, 1, -1]
    assert context({(0, 0)}) == [0, 0, 0]
    assert context({(3, 0), (4, 1)}) == [0, 1, -1]
    assert (
        unseen(
            {"a.example.org": "example.org", "b.example.org": "example.org"},
            {"example.org"},
        )
        == {}
    )


def test_path_scope():
    from .path_study import cohort, path_features

    def row(url, label="1"):
        return {"URL": url, "label": label}

    a = row("https://a.example.org/check?secret=1")
    b = row("http://user:password@a.example.org:8080/check#token")
    x, y, _, domains = cohort([a, b])
    assert len(x) == 1 and y.tolist() == [0]
    assert np.array_equal(x, cohort([b])[0])
    assert path_features("/%6cogin")[11] == 1
    assert path_features("/catalog")[11] == 0
    with pytest.raises(ValueError):
        cohort([a, dict(b, label="0"), a])
    with pytest.raises(ValueError):
        cohort([row("https://b.example.org/path")], domains)


def test_offline_model_cannot_promote_itself():
    from apps.api.intelligence import analyze
    _, reasons = analyze("https://example.org")
    assert reasons == []  # Research artifacts must not alter the local engine.
