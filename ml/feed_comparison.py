"""Offline agreement check. Never resolve or visit any sampled site."""

import argparse
import csv
import hashlib
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from apps.api import phishing, reputation
from apps.api.intelligence import analyze, suffix


def hosts(urls):
    result = {}
    rejected = 0
    for url in urls:
        try:
            origin, _ = analyze(url)
            host = urlsplit(origin).hostname
            domain = suffix(host).top_domain_under_public_suffix
            if not domain:
                raise ValueError()
        except (ValueError, UnicodeError):
            rejected += 1
            continue
        result[host] = domain
    return result, rejected


def compare(group, domains, exact):
    def listed(host, domain):
        while host not in domains:
            if host == domain:
                return False
            host = host.split(".", 1)[1]
        return True

    counts = dict(
        hosts=len(group),
        structure=0,
        reputation=0,
        phishing=0,
        any_signal=0,
        additional=0,
    )
    for host, domain in group.items():
        # Normalize paths and schemes to compare only hostname evidence.
        structural = sum(r["points"] for r in analyze("https://" + host)[1]) >= 50
        rep = listed(host, domain)
        hit = host in exact
        counts["structure"] += structural
        counts["reputation"] += rep
        counts["phishing"] += hit
        counts["any_signal"] += structural or rep or hit
        counts["additional"] += hit and not (structural or rep)
    return counts


def run(openphish, historical, hagezi, database):
    domains, version, expiry = reputation.parse(hagezi.read_bytes())
    if expiry <= time.time():
        raise ValueError("Expired reputation snapshot")
    exact = phishing.parse(database.read_bytes())
    positive, dropped = hosts(openphish.read_text().splitlines())
    with historical.open(encoding="utf-8-sig", newline="") as source:
        control, invalid = hosts(
            row["url"]
            for row in csv.DictReader(source)
            if row["status"] == "legitimate"
        )
    shared = set(positive.values()) & set(control.values())
    positive = {h: d for h, d in positive.items() if d not in shared}
    control = {h: d for h, d in control.items() if d not in shared}
    if not positive or not control:
        raise ValueError("Missing samples")
    return dict(
        openphish=compare(positive, domains, exact),
        historical_legitimate=compare(control, domains, exact),
        excluded_invalid=[dropped, invalid],
        excluded_shared_domains=len(shared),
        reputation_version=version,
        sha256=[
            hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (openphish, historical, hagezi, database)
        ],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("openphish", "historical", "hagezi", "database"):
        parser.add_argument(name, type=Path)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
