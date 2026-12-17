"""Offline host features. DNS, paths and transport metadata are excluded."""

import math
import re
from collections import Counter

NAMES = [
    "host_length",
    "label_count",
    "longest_label",
    "domain_length",
    "suffix_length",
    "entropy",
    "unique_ratio",
    "digit_ratio",
    "hyphens",
    "longest_digit_run",
    "longest_consonant_run",
    "transitions",
    "account_terms",
    "idna",
    "ip",
    "lookalike",
]


def lexical(host, domain, suffix, reasons):
    labels = host.split(".")
    counts = Counter(host)
    n = len(host)
    codes = {reason["code"] for reason in reasons}

    def longest(pattern):
        return max((len(value) for value in re.findall(pattern, host)), default=0)

    return [
        n,
        len(labels),
        max(map(len, labels)),
        len(domain),
        len(suffix),
        -sum((v / n) * math.log2(v / n) for v in counts.values()),
        len(counts) / n,
        sum(c.isdigit() for c in host) / n,
        host.count("-"),
        longest(r"[0-9]+"),
        longest(r"[b-df-hj-np-tv-z]+"),
        sum(a.isdigit() != b.isdigit() for a, b in zip(host, host[1:])),
        "keyword" in codes,
        "idna" in codes,
        "ip" in codes,
        "similar" in codes,
    ]
