"""Offline research only. Never resolve, visit or execute a URL from this data."""

import csv
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import sklearn
from sklearn import metrics
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from apps.api.intelligence import analyze, suffix

ARCHIVE_SHA256 = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
FEATURES = [
    "length",
    "host_length",
    "dots",
    "path_length",
    "digits",
    "encoded",
    "hyphens",
    "https",
    "query_fields",
    "ip",
    "userinfo",
    "similar",
    "idna",
]


def read(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("Unexpected dataset digest")
    with zipfile.ZipFile(path) as z:
        (file,) = [x for x in z.namelist() if x.lower().endswith(".csv")]
        with z.open(file) as member:
            yield from csv.DictReader(io.TextIOWrapper(member, encoding="utf-8-sig"))


def prepare(rows):
    records = {}
    excluded = 0
    for row in rows:
        url = row["URL"]
        try:
            target, reasons = analyze(url)
        except (ValueError, UnicodeError):
            excluded += 1
            continue
        host = urlsplit(target).hostname
        group = suffix(host).top_domain_under_public_suffix or host
        parts = urlsplit(url)
        key = (target, parts.path or "/", parts.query)
        label = {"0": 1, "1": 0}[row["label"]]
        if key in records:
            if records[key] and records[key][1] != label:
                records[key] = None
            excluded += 1
            continue
        codes = {r["code"] for r in reasons}
        features = [
            len(url),
            len(host),
            host.count("."),
            len(parts.path),
            sum(c.isdigit() for c in url),
            url.count("%"),
            host.count("-"),
            parts.scheme == "https",
            parts.query.count("&") + bool(parts.query),
            *[c in codes for c in FEATURES[9:]],
        ]
        bucket = int(hashlib.sha256(group.encode()).hexdigest(), 16) % 100
        records[key] = (
            features,
            label,
            min(1, sum(r["points"] for r in reasons) / 100),
            bucket,
        )
    rows = [r for r in records.values() if r]
    x, y, rules, buckets = map(np.asarray, zip(*rows))
    return x, y, rules, buckets, excluded + len(records) - len(rows)


def score(y, p, threshold):
    pred = p >= threshold
    tn, fp, fn, tp = metrics.confusion_matrix(y, pred, labels=[0, 1]).ravel()
    n = tp + fn
    recall = tp / n
    z = 1.96
    mid = (recall + z * z / (2 * n)) / (1 + z * z / n)
    width = (
        z * np.sqrt(recall * (1 - recall) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    )
    return dict(
        threshold=float(threshold),
        precision=metrics.precision_score(y, pred, zero_division=0),
        recall=recall,
        recall_wilson_95=[mid - width, mid + width],
        f1=metrics.f1_score(y, pred),
        false_positive_rate=fp / (fp + tn),
        confusion_tn_fp_fn_tp=[int(tn), int(fp), int(fn), int(tp)],
        average_precision=metrics.average_precision_score(y, p),
        roc_auc=metrics.roc_auc_score(y, p),
        brier=metrics.brier_score_loss(y, p),
    )


def evaluate(rows):
    x, y, rules, b, excluded = prepare(rows)
    train, val, test = b < 70, (b >= 70) & (b < 85), b >= 85
    if any(len(set(y[m])) < 2 for m in (train, val, test)):
        raise ValueError("Both labels required in each split")
    report = dict(
        version=sklearn.__version__,
        features=FEATURES,
        excluded=excluded,
        split_sizes=[int(m.sum()) for m in (train, val, test)],
        rules=score(y[test], rules[test], 0.5),
    )
    for name, model in [
        (
            "logistic",
            make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
        ),
        (
            "forest",
            RandomForestClassifier(
                n_estimators=100, max_depth=18, random_state=21, n_jobs=2
            ),
        ),
    ]:
        model.fit(x[train], y[train])
        p = model.predict_proba(x[val])[:, 1]
        precision, recall, thresholds = metrics.precision_recall_curve(y[val], p)
        valid = np.where(precision[:-1] >= 0.9)[0]
        threshold = thresholds[valid[np.argmax(recall[valid])]] if len(valid) else 0.5
        start = time.perf_counter()
        predictions = model.predict_proba(x[test])[:, 1]
        latency = (time.perf_counter() - start) * 1000 / len(predictions)
        report[name] = dict(
            **score(y[test], predictions, threshold),
            validation_gate=bool(len(valid)),
            batch_ms_per_row=latency,
        )
    return report


if __name__ == "__main__":
    print(
        json.dumps(
            dict(
                archive_sha256=ARCHIVE_SHA256, results=evaluate(read(Path(sys.argv[1])))
            ),
            indent=2,
        )
    )
