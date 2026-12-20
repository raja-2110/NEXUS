"""Offline paired comparisons using archived evidence only."""

import csv
import gzip
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from apps.api.intelligence import analyze
from .ensemble import cutoff, features
from .evaluate import external, score
from .feed_comparison import hosts
from .transfer import sample


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def metadata(path):
    if (
        digest(path)
        != "193183068640832cc35ff0a19f20d73af72c341a402bb8f7d408459a2199eafc"
    ):
        raise ValueError("Unexpected evidence file")
    result = {}
    with path.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            try:
                host = urlsplit(analyze(row["URL"])[0]).hostname
            except (ValueError, UnicodeError):
                continue
            result.setdefault(host, set()).add(
                (int(row["domain_age"]), int(row["dns_record"]))
            )
    return result


def context(values):
    # Missing or contradictory observations must not imply a young domain.
    age, dns = next(iter(values)) if len(values) == 1 else (-1, -1)
    return [max(age, 0), int(age < 0), dns]


def unseen(group, excluded):
    return {h: d for h, d in group.items() if d not in excluded}


def run(history, archive, old, new, traffic):
    seen = set()
    rows = sample(external(history), seen)
    evidence = metadata(archive)
    prior, _ = hosts(old.read_text().splitlines())
    fresh, _ = hosts(new.read_text().splitlines())
    excluded = seen | set(prior.values())
    positives = unseen(fresh, excluded)
    with gzip.open(traffic, "rt") as f:
        # Fixed systematic sample across rank buckets. No site visits.
        popular, _ = hosts(
            r["origin"] for i, r in enumerate(csv.DictReader(f)) if i % 100 == 0
        )
    popular = unseen(popular, excluded | set(fresh.values()))
    if not popular or not positives:
        raise ValueError("Empty comparison cohort")
    x = np.array([features(h) + context(evidence.get(h, set())) for h, _, _ in rows])
    y, b = np.array([(label, bucket) for _, label, bucket in rows]).T
    train, val, test = b < 70, (b >= 70) & (b < 85), b >= 85
    report = dict(
        hashes=[digest(p) for p in (history, archive, old, new, traffic)],
        split=[int(m.sum()) for m in (train, val, test)],
        new_hosts=len(positives),
        traffic_hosts=len(popular),
        unknown_age=int(x[:, -2].sum()),
        unknown_dns=int((x[:, -1] < 0).sum()),
    )
    for name, cols in {
        "host": slice(None, -3),
        "age": slice(None, -1),
        "dns": [*range(x.shape[1] - 3), -1],
        "combined": slice(None),
    }.items():
        z = x[:, cols]
        model = RandomForestClassifier(
            n_estimators=150, min_samples_leaf=3, random_state=17
        )
        model.fit(z[train], y[train])

        def predict(data):
            return model.predict_proba(data)[:, 1]

        threshold = cutoff(y[val], predict(z[val]))
        report[name] = score(y[test], predict(z[test]), threshold)
        if name == "host":
            for key, group in [("new_hits", positives), ("traffic_flags", popular)]:
                report[key] = int(
                    (predict([features(h) for h in group]) >= threshold).sum()
                )
    return report


if __name__ == "__main__":
    print(json.dumps(run(*map(Path, sys.argv[1:])), indent=2))
