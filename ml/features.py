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


def vector(url, host, parts, reasons):
    codes = {r["code"] for r in reasons}
    return [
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
