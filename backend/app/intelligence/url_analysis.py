import ipaddress
import re
import urllib.parse


SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".country", ".kim", ".gq", ".work"}
BRAND_DOMAINS = {
    "amazon": "amazon.com",
    "apple": "apple.com",
    "bank": None,
    "google": "google.com",
    "microsoft": "microsoft.com",
    "netflix": "netflix.com",
    "paypal": "paypal.com",
}
REDIRECT_PARAMETERS = {"continue", "dest", "destination", "next", "redirect", "redirect_url", "return", "return_to", "url"}


def _edit_distance(left: str, right: str) -> int:
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, 1):
        current = [row]
        for column, right_char in enumerate(right, 1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def _host(url: str) -> tuple[urllib.parse.ParseResult, str]:
    parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return parsed, hostname


def _registrable_label(hostname: str) -> str:
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        labels = hostname.split(".")
        return labels[-2] if len(labels) >= 2 else hostname


def _similar_brands(hostname: str) -> list[str]:
    label = _registrable_label(hostname).lower()
    parts = [part for part in re.split(r"[^a-z0-9]+", f"{hostname} {label}") if part]
    normalized_parts = [part.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "8": "b"})) for part in parts]
    candidates = []
    for brand, official_domain in BRAND_DOMAINS.items():
        is_official = official_domain is not None and (
            hostname == official_domain or hostname.endswith(f".{official_domain}")
        )
        if is_official:
            continue
        if any(
            part == brand
            or (len(part) >= 5 and _edit_distance(part, brand) <= 1)
            or (part.startswith(brand) and len(part) - len(brand) <= 8)
            for part in normalized_parts
        ):
            candidates.append(brand)
    return candidates


def _invalid_result(explanation: str, indicator: str) -> dict:
    return {
        "domain": "invalid",
        "classification": "invalid",
        "risk_score": 100.0,
        "confidence": 95.0,
        "confidence_basis": "URL validation outcome",
        "explanation": explanation,
        "evidence": [explanation],
        "indicators": [indicator],
        "reputation": {"status": "unknown", "source": None},
        "url_features": {},
        "tls": {"https": False, "certificate_status": "not_checked"},
        "similar_domains": [],
        "redirect_analysis": {"observed_hops": 0, "cross_domain": False},
        "threat_status": "suspicious",
    }


def analyze_url(url: str, redirect_chain: list[str] | None = None) -> dict:
    try:
        parsed, host = _host(url)
        if not host or any(char.isspace() for char in host):
            return _invalid_result("The submitted value has no valid domain.", "missing_hostname")
        if parsed.scheme not in {"http", "https"}:
            return _invalid_result("Only HTTP and HTTPS website URLs can be analyzed.", "unsupported_scheme")
        port = parsed.port
    except (ValueError, UnicodeError):
        return _invalid_result("The submitted value is not a valid URL.", "invalid_url")

    evidence: list[str] = []
    indicators: list[str] = []
    score = 0

    def flag(name: str, points: int, detail: str) -> None:
        nonlocal score
        indicators.append(name)
        evidence.append(detail)
        score += points

    if parsed.scheme != "https":
        flag("non_https", 20, "The URL does not use HTTPS; transport security is not established.")
    if parsed.username or parsed.password:
        flag("embedded_credentials", 30, "Credentials are embedded in the URL.")
    try:
        ipaddress.ip_address(host)
        flag("ip_address_host", 25, "The hostname is a raw IP address.")
    except ValueError:
        pass

    tld = f".{host.rsplit('.', 1)[-1]}" if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        flag("suspicious_tld", 25, "The top-level domain is included in NEXUS's local heuristic watch list; this alone does not establish maliciousness.")

    labels = host.split(".")
    if len(labels) > 4:
        flag("deep_subdomains", 15, "The domain has an unusually deep subdomain structure.")

    try:
        unicode_host = host.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_host = host
    if "xn--" in host:
        flag("punycode_hostname", 25, "The hostname contains an IDN punycode label; inspect it for lookalike characters.")
    scripts = {
        "latin": bool(re.search(r"[a-z]", unicode_host, re.IGNORECASE)),
        "cyrillic": bool(re.search(r"[\u0400-\u04ff]", unicode_host)),
        "greek": bool(re.search(r"[\u0370-\u03ff]", unicode_host)),
    }
    if sum(scripts.values()) > 1:
        flag("mixed_script_hostname", 30, "The Unicode hostname mixes writing systems, which can be used in homograph attacks.")

    similar_domains = _similar_brands(host)
    if similar_domains:
        flag(
            "brand_similarity",
            30,
            "The registrable domain resembles or embeds a known brand name; verify the exact domain before entering information.",
        )

    if len(host) > 40:
        flag("long_hostname", 10, "The hostname is unusually long.")
    if "@" in urllib.parse.unquote(url):
        flag("at_separator", 20, "The URL contains an @ separator that can obscure the actual destination.")

    redirect_hops = []
    for hop in redirect_chain or []:
        try:
            _, hop_host = _host(hop)
        except (ValueError, UnicodeError):
            continue
        if hop_host:
            redirect_hops.append(hop_host)
    query_redirects = []
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
        if key.lower() not in REDIRECT_PARAMETERS:
            continue
        try:
            target = urllib.parse.urlparse(value)
            target_host = (target.hostname or "").lower().rstrip(".")
        except ValueError:
            target_host = ""
        if target_host and target_host != host:
            query_redirects.append(target_host)
    all_hosts = [host, *redirect_hops]
    cross_domain = len(set(all_hosts)) > 1
    if cross_domain and redirect_hops:
        flag("cross_domain_redirect", 15, "The supplied redirect chain crosses domain boundaries; this is a review signal, not proof of maliciousness.")
    if query_redirects:
        flag("external_redirect_parameter", 15, "A redirect-style URL parameter points to a different domain.")

    score = min(score, 100)
    if score >= 70:
        classification = "high_risk"
    elif score >= 35:
        classification = "suspicious"
    else:
        classification = "low_risk"

    if not evidence:
        evidence = ["No suspicious URL indicators were detected by the local deterministic checks; this is not a safety verdict."]
    confidence = min(95.0, 55.0 + 8.0 * len(indicators))
    if not indicators:
        confidence = 55.0
    explanation = (
        f"Local deterministic checks classified this URL as {classification.replace('_', ' ')}. "
        "No external reputation or certificate authority was queried."
    )

    return {
        "domain": host,
        "classification": classification,
        "risk_score": float(score),
        "confidence": float(confidence),
        "confidence_basis": "Uncalibrated heuristic estimate based on indicator count; not a probability.",
        "explanation": explanation,
        "evidence": evidence,
        "indicators": indicators,
        "reputation": {"status": "unknown", "source": None},
        "url_features": {
            "scheme": parsed.scheme,
            "url_length": len(url),
            "hostname_length": len(host),
            "subdomain_count": max(0, len(labels) - 2),
            "label_count": len(labels),
            "query_parameter_count": len(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)),
            "has_fragment": bool(parsed.fragment),
            "nonstandard_port": port is not None and port not in {80, 443},
        },
        "tls": {"https": parsed.scheme == "https", "certificate_status": "not_checked"},
        "similar_domains": similar_domains,
        "redirect_analysis": {
            "observed_hops": len(redirect_hops),
            "cross_domain": cross_domain,
            "redirect_parameter_targets": query_redirects,
        },
        "threat_status": "suspicious" if indicators else "unknown",
    }
