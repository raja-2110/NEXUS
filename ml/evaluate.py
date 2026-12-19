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
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .lexical import NAMES, lexical
from .features import FEATURES, vector
from apps.api.intelligence import analyze, suffix

ARCHIVE_SHA256 = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"


def read(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("Unexpected dataset digest")
    with zipfile.ZipFile(path) as z:
        (file,) = [x for x in z.namelist() if x.lower().endswith(".csv")]
        with z.open(file) as member:
            yield from csv.DictReader(io.TextIOWrapper(member, encoding="utf-8-sig"))


EXTERNAL_SHA256 = "a45012250981654326e34547e7affe02c563776f924ff8e15de938334a793cef"


def external(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != EXTERNAL_SHA256:
        raise ValueError("Unexpected external dataset digest")
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            yield {
                "URL": row["url"],
                "label": {"legitimate": "1", "phishing": "0"}[row["status"]],
            }


def prepare(rows, groups=None, exclude=None, *, extended=False):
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
        if exclude is not None and group in exclude:
            excluded += 1
            continue
        if groups is not None:
            groups.add(group)
        parts = urlsplit(url)
        key = (target, parts.path or "/", parts.query)
        label = {"0": 1, "1": 0}[row["label"]]
        if key in records:
            if records[key] and records[key][1] != label:
                records[key] = None
            excluded += 1
            continue
        features = vector(url, host, parts, reasons)
        if extended:
            parsed = suffix(host)
            features.extend(lexical(host, parsed.domain, parsed.suffix, reasons))
        bucket = int(hashlib.sha256(group.encode()).hexdigest(), 16) % 100
        records[key] = (
            features,
            label,
            min(1, sum(r["points"] for r in reasons) / 100),
            bucket,
        )
    rows = [r for r in records.values() if r]
    if not rows:
        raise ValueError("No eligible rows")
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
        accuracy=metrics.accuracy_score(y, pred),
        balanced_accuracy=metrics.balanced_accuracy_score(y, pred),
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


def evaluate(rows, independent=None, export=False):
    groups = set()
    x, y, rules, b, excluded = prepare(rows, groups, extended=True)
    train, val, test = b < 70, (b >= 70) & (b < 85), b >= 85
    if any(len(set(y[m])) < 2 for m in (train, val, test)):
        raise ValueError("Both labels required in each split")
    report = dict(
        version=sklearn.__version__,
        features=FEATURES,
        lexical_features=NAMES,
        excluded=excluded,
        split_sizes=[int(m.sum()) for m in (train, val, test)],
        rules=score(y[test], rules[test], 0.5),
    )
    if independent is not None:
        held = set()
        ext_x, ext_y, ext_rules, _, dropped = prepare(
            independent, held, groups, extended=True
        )
        if groups & held or len(set(ext_y)) != 2:
            raise ValueError("Invalid external split")
        report["external"] = dict(
            rows=len(ext_y),
            excluded=dropped,
            domains=len(held),
            overlap=len(groups & held),
            phishing=int(ext_y.sum()),
            rules=score(ext_y, ext_rules, 0.5),
        )
    all_x = x
    all_ext = ext_x if independent is not None else None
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
        (
            "host_only",
            make_pipeline(
                ColumnTransformer([("host", "passthrough", [1, 2, 9, 11, 12])]),
                RandomForestClassifier(
                    n_estimators=64, max_depth=10, random_state=21, n_jobs=2
                ),
            ),
        ),
        (
            "lexical",
            RandomForestClassifier(
                n_estimators=120,
                min_samples_leaf=10,
                max_depth=16,
                random_state=21,
                n_jobs=2,
            ),
        ),
    ]:
        cols = (
            slice(len(FEATURES), None)
            if name == "lexical"
            else slice(None, len(FEATURES))
        )
        x = all_x[:, cols]
        if all_ext is not None:
            ext_x = all_ext[:, cols]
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
        if independent is not None:
            report["external"][name] = score(
                ext_y, model.predict_proba(ext_x)[:, 1], threshold
            )
        if export and name == "logistic":
            scaler, clf = model.steps[0][1], model.steps[1][1]
            artifact = dict(
                schema=1,
                features=FEATURES,
                weights=clf.coef_[0].tolist(),
                intercept=float(clf.intercept_[0]),
                mean=scaler.mean_.tolist(),
                scale=scaler.scale_.tolist(),
                threshold=float(threshold),
                version=sklearn.__version__,
                source=ARCHIVE_SHA256,
            )
            Path("logistic.json").write_text(json.dumps(artifact, sort_keys=True))
            report["artifact_sha256"] = hashlib.sha256(
                Path("logistic.json").read_bytes()
            ).hexdigest()
            print("MODEL " + json.dumps(artifact))
    if independent is not None:
        report["precision_gate"] = {
            name: bool(
                report[name]["validation_gate"]
                and min(
                    report[name]["precision"], report["external"][name]["precision"]
                )
                >= 0.9
            )
            for name in ["logistic", "forest", "host_only", "lexical"]
        }
        for name in report["precision_gate"]:
            row = report["external"][name]
            tn, fp, fn, tp = row["confusion_tn_fp_fn_tp"]
            tpr = tp / (tp + fn)
            fpr = fp / (fp + tn)
            row["projected_precision_at_1pct"] = (
                tpr / (tpr + 99 * fpr) if tpr + fpr else None
            )
    return report


if __name__ == "__main__":
    independent = external(Path(sys.argv[2])) if len(sys.argv) > 2 else None
    report = evaluate(read(Path(sys.argv[1])), independent, export=True)
    report["archive_sha256"] = ARCHIVE_SHA256
    if independent is not None:
        report["external_sha256"] = EXTERNAL_SHA256
    Path("results.json").write_text(json.dumps(report, indent=2))
    print("REPORT " + json.dumps(report))
