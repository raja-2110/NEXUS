"""Compare hostname and path signals offline. Emit aggregate results only."""

import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier

from apps.api.intelligence import analyze, suffix
from .ensemble import cutoff, features
from .evaluate import external, score
from .transfer import third

ARCHIVE = "8d085ce1fb4e462111e233a6a302970f699264ae129e3f6e5ac0496f5b69ca79"


def path_features(raw):
    path = unquote(raw).casefold()
    segments = [s for s in path.split("/") if s]
    tokens = set(re.findall("[a-z]+", path))
    return [
        len(raw),
        len(segments),
        max(map(len, segments), default=0),
        raw.count("%"),
        path.count("."),
        path.count("-"),
        path.count("_"),
        sum(c.isdigit() for c in path),
        len(tokens),
        int("@" in path),
        int("://" in path),
        int(
            bool(
                tokens
                & {
                    "login",
                    "signin",
                    "verify",
                    "security",
                    "wallet",
                    "password",
                    "account",
                    "update",
                }
            )
        ),
        int(
            bool(
                tokens & {"google", "microsoft", "paypal", "amazon", "apple", "github"}
            )
        ),
        int(path.endswith((".php", ".html", ".htm", ".asp", ".aspx"))),
    ]


def cohort(rows, exclude=None):
    records = {}
    domains = set()
    for row in rows:
        raw = row["URL"]
        try:
            origin = analyze(raw)[0]
            host = urlsplit(origin).hostname
            group = suffix(host).top_domain_under_public_suffix or host
        except (ValueError, UnicodeError):
            continue
        bucket = int(hashlib.sha256(group.encode()).hexdigest(), 16) % 100
        if exclude is not None and (group in exclude or bucket >= 10):
            continue
        domains.add(group)
        # Discard credentials, scheme, port, query and fragment before deduplication.
        key = (host, urlsplit(raw).path or "/")
        label = {"0": 1, "1": 0}[row["label"]]
        if key in records and records[key][0] != label:
            label = -1
        records[key] = label, bucket
    rows = [(h, p, y, b) for (h, p), (y, b) in records.items() if y >= 0]
    if not rows:
        raise ValueError("Empty cohort")
    x = np.asarray([features(h) + path_features(p) for h, p, _, _ in rows])
    y, b = np.asarray([(y, b) for _, _, y, b in rows]).T
    return x, y, b, domains


def evaluate(history, archive=None):
    x, y, b, groups = cohort(external(history))
    train, val, test = b < 70, (b >= 70) & (b < 85), b >= 85
    sets = {"historical": (x[test], y[test])}
    report = {
        "split": [int(mask.sum()) for mask in (train, val, test)],
        "history_sha256": hashlib.sha256(history.read_bytes()).hexdigest(),
    }
    if archive:
        if hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE:
            raise ValueError("Unexpected comparison archive")
        z, labels, _, held = cohort(third(archive), groups)
        if groups & held:
            raise ValueError("Shared domains")
        sets["comparison"] = (z, labels)
        report.update(
            comparison_sha256=ARCHIVE,
            comparison_rows=len(z),
            comparison_domains=len(held),
        )
    width = x.shape[1] - len(path_features("/"))

    def forest():
        return RandomForestClassifier(
            n_estimators=150, min_samples_leaf=3, random_state=17
        )

    models = [
        (forest(), width),
        (forest(), x.shape[1]),
        (
            ExtraTreesClassifier(n_estimators=150, min_samples_leaf=3, random_state=17),
            x.shape[1],
        ),
    ]
    for model, n in models:
        model.fit(x[train, :n], y[train])

    def predict(data):
        host, path, trees = [m.predict_proba(data[:, :n])[:, 1] for m, n in models]
        return dict(host=host, path=path, ensemble=(path + trees) / 2)

    thresholds = {k: cutoff(y[val], p) for k, p in predict(x[val]).items()}
    for source, (data, labels) in sets.items():
        report[source] = {
            k: score(labels, p, thresholds[k]) for k, p in predict(data).items()
        }
    return report


if __name__ == "__main__":
    result = evaluate(*map(Path, sys.argv[1:]))
    print("PATH_REPORT " + json.dumps(result))
    Path("paths.json").write_text(json.dumps(result, indent=2))
