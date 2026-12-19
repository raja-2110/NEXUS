"""Domain-separated historical evaluation and a positive-only feed check."""

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from apps.api.intelligence import analyze, suffix
from .evaluate import external, score
from .feed_comparison import hosts
from .lexical import lexical
from .transfer import sample


def features(host):
    parts = suffix(host)
    reasons = analyze("https://" + ("[" + host + "]" if ":" in host else host))[1]
    return lexical(host, parts.domain, parts.suffix, reasons)


def cutoff(y, p):
    fp, tp, t = roc_curve(y, p, drop_intermediate=False)
    valid = np.flatnonzero((fp <= 0.02) & np.isfinite(t))
    if not len(valid):
        raise ValueError("No usable threshold")
    return float(t[valid[np.argmax(tp[valid])]])


def evaluate(history, snapshot):
    seen = set()
    rows = sample(external(history), seen)
    train = [(h, y) for h, y, b in rows if b < 70]
    val = [(h, y) for h, y, b in rows if 70 <= b < 85]
    test = [(h, y) for h, y, b in rows if b >= 85]
    raw, dropped = hosts(snapshot.read_text().splitlines())
    fresh = [h for h, d in raw.items() if d not in seen]
    if not fresh:
        raise ValueError("No new hosts")
    train_hosts, y = zip(*train)
    text = TfidfVectorizer(
        analyzer="char", ngram_range=(2, 5), min_df=2, sublinear_tf=True
    )
    linear = LogisticRegression(C=4, random_state=17, max_iter=500).fit(
        text.fit_transform(train_hosts), y
    )
    forest = RandomForestClassifier(
        n_estimators=150, min_samples_leaf=3, random_state=17
    ).fit([features(h) for h in train_hosts], y)

    def predict(items):
        p = linear.predict_proba(text.transform(items))[:, 1]
        q = forest.predict_proba([features(h) for h in items])[:, 1]
        return {"linear": p, "forest": q, "ensemble": (p + q) / 2}

    vh, vy = zip(*val)
    th, ty = zip(*test)
    validation = predict(vh)
    holdout = predict(th)
    feed = predict(fresh)
    report = dict(
        train=len(train),
        validation=len(val),
        test=len(test),
        fresh=len(fresh),
        rejected=dropped,
        overlap_removed=len(raw) - len(fresh),
        snapshot_sha256=hashlib.sha256(snapshot.read_bytes()).hexdigest(),
    )
    for name, p in validation.items():
        threshold = cutoff(vy, p)
        result = score(np.array(ty), holdout[name], threshold)
        result["feed_hits"] = int((feed[name] >= threshold).sum())
        report[name] = result
    return report


if __name__ == "__main__":
    print(json.dumps(evaluate(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
