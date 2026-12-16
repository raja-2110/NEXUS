"""Offline research prediction. Read a URL from stdin and never echo it."""

import hashlib
import json
import math
import sys
from pathlib import Path
from urllib.parse import urlsplit

from apps.api.intelligence import analyze
from .features import FEATURES, vector

ROOT = Path(__file__).parent


def load_model():
    raw = (ROOT / "logistic.json").read_bytes()
    report = json.loads((ROOT / "results.json").read_text())
    if hashlib.sha256(raw).hexdigest() != report["artifact_sha256"]:
        raise ValueError("Artifact digest mismatch")
    m = json.loads(raw)
    if (
        m["schema"] != 1
        or m["features"] != FEATURES
        or m["version"] != report["version"]
        or m["source"] != report["archive_sha256"]
    ):
        raise ValueError("Incompatible artifact")
    for key in ["mean", "scale", "weights"]:
        if len(m[key]) != len(FEATURES) or not all(map(math.isfinite, m[key])):
            raise ValueError("Invalid parameters")
    if (
        min(m["scale"]) <= 0
        or not math.isfinite(m["intercept"])
        or not 0 < m["threshold"] <= 1
    ):
        raise ValueError("Invalid calibration")
    return m


def predict(url):
    m = load_model()
    target, reasons = analyze(url)
    x = vector(url, urlsplit(target).hostname, urlsplit(url), reasons)
    logit = m["intercept"] + sum(
        (v - u) * w / s
        for v, u, w, s in zip(x, m["mean"], m["weights"], m["scale"], strict=True)
    )
    score = 1 / (1 + math.exp(-max(-700, min(700, logit))))
    return dict(
        research_only=True,
        model_score=score,
        threshold=m["threshold"],
        flagged=score >= m["threshold"],
        warning="Experimental output. Do not use for safety decisions.",
    )


if __name__ == "__main__":
    try:
        print(json.dumps(predict(sys.stdin.readline(4098).strip())))
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("Invalid URL or incompatible model.")
