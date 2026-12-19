"""Offline only. Compare host patterns across sources without browsing links."""

import csv
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import roc_curve

from apps.api.intelligence import analyze, suffix
from .evaluate import read, external, score


def sample(rows, seen):
    hosts = {}
    for row in rows:
        try:
            host = urlsplit(analyze(row["URL"])[0]).hostname
        except (ValueError, UnicodeError):
            continue
        group = suffix(host).top_domain_under_public_suffix or host
        if group in seen:
            continue
        label = int(row["label"] == "0")
        if host in hosts and hosts[host][0] != label:
            label = -1
        hosts[host] = label, group
    seen.update(group for _, group in hosts.values())
    return [
        (h, y, int(hashlib.sha256(g.encode()).hexdigest(), 16) % 100)
        for h, (y, g) in hosts.items()
        if y >= 0
    ]


def third(path):
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo("malicious_phish.csv")
        if info.file_size > 150_000_000:
            raise ValueError("Oversize dataset")
        with archive.open(info) as file:
            for row in csv.DictReader(io.TextIOWrapper(file, encoding="utf-8-sig")):
                if row["type"] not in ("benign", "phishing"):
                    continue
                url = row["url"]
                if "://" not in url:
                    url = "https://" + url
                yield {"URL": url, "label": "1" if row["type"] == "benign" else "0"}


def main(paths):
    seen = set()
    sources = [sample(read(paths[0]), seen), sample(external(paths[1]), seen)]
    extra = None
    if len(paths) > 2:
        digest = hashlib.sha256(paths[2].read_bytes()).hexdigest()
        if digest != "8d085ce1fb4e462111e233a6a302970f699264ae129e3f6e5ac0496f5b69ca79":
            raise ValueError("Unexpected third dataset digest")
        extra = sample(third(paths[2]), seen)
    report = fit(sources, extra)
    if extra is not None:
        report["third_sha256"] = digest
        report["pooled"] = fit([*sources, extra], None)
    print("TRANSFER " + json.dumps(report))
    Path("transfer.json").write_text(json.dumps(report, indent=2))


def fit(sources, extra):
    train = [(h, y) for rows in sources for h, y, b in rows if b < 70]
    val = [(h, y) for rows in sources for h, y, b in rows if 70 <= b < 85]
    vec = HashingVectorizer(
        analyzer="char",
        ngram_range=(2, 5),
        n_features=2**20,
        alternate_sign=False,
        dtype=np.float32,
    )

    def matrix(rows):
        return vec.transform("^" + h + "$" for h, _ in rows), np.array(
            [y for _, y in rows]
        )

    model = SGDClassifier(
        loss="log_loss",
        alpha=0.000002,
        max_iter=100,
        random_state=41,
        class_weight="balanced",
    )
    model.fit(*matrix(train))
    x, y = matrix(val)
    fp, tp, thresholds = roc_curve(y, model.predict_proba(x)[:, 1])
    threshold = thresholds[np.argmax(tp - fp)]

    def measure(rows):
        x, y = matrix(rows)
        result = score(y, model.predict_proba(x)[:, 1], threshold)
        tn, fp, fn, tp = result["confusion_tn_fp_fn_tp"]
        result["accuracy"] = (tn + tp) / len(y)
        result["balanced_accuracy"] = (
            result["recall"] + 1 - result["false_positive_rate"]
        ) / 2
        result["passes"] = bool(
            min(
                result[k]
                for k in ("accuracy", "balanced_accuracy", "precision", "recall")
            )
            >= 0.98
        )
        return result

    report = {"train": len(train), "validation": len(val)}
    for name, rows in zip(("uci", "regression", "third"), sources):
        report[name] = measure([(h, y) for h, y, b in rows if b >= 85])
    if extra is not None:
        report["third"] = measure([(h, y) for h, y, _ in extra])
    report["independent_source"] = extra is not None
    report["eligible"] = extra is not None and all(
        report.get(k, {}).get("passes", False) for k in ("uci", "regression", "third")
    )
    return report


if __name__ == "__main__":
    main(list(map(Path, sys.argv[1:])))
