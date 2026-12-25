"""Local analysis never resolves a target. Network providers are explicit opt-ins."""

import asyncio
import ipaddress
import json
import re
import ssl
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.resolver
import httpx
import idna
import tldextract
from .reputation import feed
from .phishing import advisory

suffix = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
POLICY = "local-1"
BRANDS = ("google", "microsoft", "paypal", "apple", "amazon", "github")


def utc():
    return datetime.now(timezone.utc).isoformat()


def analyze(url):
    if not url or len(url) > 4096 or re.search(r"[\s\\\x00-\x1f\x7f]", url):
        raise ValueError("Invalid URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.port == 0:
        raise ValueError("Use an HTTP or HTTPS address")
    host = parts.hostname.removesuffix(".")
    factors = []

    def add(code, points, text):
        factors.append(dict(code=code, points=points, text=text))

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        host = idna.encode(host, uts46=True, std3_rules=True).decode()
        if re.fullmatch(r"[0-9.]+", host) or re.search(r"(^|\.)0x[0-9a-f]+$", host):
            raise ValueError("Ambiguous numeric host")
    if address:
        if "%" in host:
            raise ValueError("Zone IDs unsupported")
        host = f"[{address}]" if address.version == 6 else str(address)
        add("ip", 20, "Literal IP address")
    else:
        if re.search(
            r"(?:^|\.)(?:google|microsoft|paypal|apple|amazon|github)\.com\.[^.]+\.",
            host,
        ):
            add(
                "embedded_domain",
                50,
                "A familiar .com name appears before the actual domain",
            )
        name = suffix(host).domain
        for brand in BRANDS:
            if name != brand and SequenceMatcher(None, brand, name).ratio() >= 0.8:
                add("similar", 20, f"Domain resembles {brand}")
                break
        if "xn--" in host:
            add("idna", 10, "Internationalized domain")
        if host.count(".") >= 4:
            add("depth", 10, "Many subdomains")
    if parts.username is not None:
        add("userinfo", 15, "Embedded user information")
    if parts.scheme == "http":
        add("http", 10, "Unencrypted scheme")
    if len(url) > 200:
        add("length", 10, "Long URL")
    if re.search(r"(?:login|verify|secure|wallet|password|account)", host):
        add("keyword", 10, "Account-related word in hostname")
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}", factors


def severity(score):
    return ("Low", "Caution", "High", "Critical")[min(score // 25, 3)]


async def resolve(host):
    async def query(kind):
        answer = await dns.asyncresolver.resolve(
            host + ".", kind, search=False, lifetime=4, raise_on_no_answer=False
        )
        return ([r.address for r in answer], answer.rrset.ttl if answer.rrset else None)

    results = await asyncio.gather(query("A"), query("AAAA"), return_exceptions=True)
    # A failed address family must not erase a valid public answer from the other.
    # NXDOMAIN is a host-wide negative result; do not ignore it.
    for result in results:
        if isinstance(result, dns.resolver.NXDOMAIN):
            raise result
        if isinstance(result, BaseException) and not isinstance(result, (dns.exception.Timeout, dns.resolver.NoNameservers)):
            raise result
    valid = [result for result in results if not isinstance(result, BaseException)]
    ips = [ip for addresses, _ in valid for ip in addresses]
    if any(not ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_multicast for ip in ips):
        raise PermissionError()
    if not ips:
        for result in results:
            if isinstance(result, BaseException):
                raise result
        raise PermissionError()
    return ips, min(ttl for _, ttl in valid if ttl is not None)


def registration_detail(events, now):
    dates = {"registration": set(), "last changed": set()}
    for event in events:
        if not isinstance(event, dict):
            continue
        name = event.get("eventAction")
        if name not in ("registration", "last changed"):
            continue
        try:
            stamp = datetime.fromisoformat(event.get("eventDate"))
        except (ValueError, TypeError):
            continue
        if stamp.tzinfo and stamp <= now:
            dates[name].add(stamp.astimezone(timezone.utc))
    details = []
    for name, values in dates.items():
        if not values:
            continue
        if name == "registration" and len(values) > 1:
            details.append("Conflicting registration dates. Age unknown")
            continue
        stamp = max(values)
        details.append(f"{name} {stamp.date()}")
        if name == "registration":
            details.append(f"Domain age at check: {(now - stamp).days} days")
    return " · ".join(details) or "Registration dates unavailable"


def certificate_detail(cert, now):
    start = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc
    )
    end = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc
    )
    if not start <= now < end:
        raise ValueError("Certificate outside validity window")
    return (
        f"Chain and hostname verified · Valid from {start.date()} to {end.date()} UTC"
        f" · {(end - now).days} full days remaining at check. Encryption does not verify site intent."
    ), int((end - now).total_seconds())


async def registry(domain):
    # Only IANA bootstrap origins. Never follow redirects or store registrant fields.
    async with httpx.AsyncClient(timeout=2, trust_env=False) as client:

        async def read(url):
            async with client.stream(
                "GET", url, headers={"Accept-Encoding": "identity"}
            ) as response:
                response.raise_for_status()
                data = bytearray()
                async for chunk in response.aiter_raw():
                    if len(data) + len(chunk) > 512000:
                        raise ValueError()
                    data.extend(chunk)
                return json.loads(data)

        bootstrap = await read("https://data.iana.org/rdap/dns.json")
        for zones, urls in bootstrap["services"]:
            if domain.split(".")[-1] in zones:
                for url in urls:
                    if url.startswith("https://"):
                        data = await read(url.rstrip("/") + "/domain/" + domain)
                        return registration_detail(
                            data.get("events", []), datetime.now(timezone.utc)
                        )
    raise ValueError()


async def lookup(target, source):
    parts = urlsplit(target)
    host = parts.hostname
    domain = suffix(host).top_domain_under_public_suffix
    if not domain or host.endswith(
        (
            ".local",
            ".internal",
            ".localhost",
            ".onion",
            ".test",
            ".invalid",
            ".example",
            ".arpa",
        )
    ):
        return "blocked", "Public domain required", 0
    if source == "phishing":
        return await advisory.lookup(host)
    if source == "reputation":
        return await feed.lookup(host, domain)
    if source == "rdap":
        return "success", await registry(domain), 3600
    if source == "tls" and (parts.scheme != "https" or parts.port not in (443, None)):
        return "unsupported", "Requires HTTPS on port 443", 0
    ips, ttl = await resolve(host)
    if source == "dns":
        return "success", f"{', '.join(ips[:6])} · TTL {ttl}s", ttl
    # Try a bounded number of validated addresses; never re-resolve the target.
    context = ssl.create_default_context()
    last_error = None
    for ip in ips[:4]:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 443, ssl=context, server_hostname=host),
                timeout=2.5,
            )
            break
        except ssl.SSLCertVerificationError:
            raise
        except (OSError, TimeoutError) as error:
            last_error = error
    else:
        raise last_error or ConnectionError("No reachable address")
    try:
        cert = writer.get_extra_info("peercert")
        detail, remaining = certificate_detail(cert, datetime.now(timezone.utc))
        return "success", detail, min(3600, ttl, remaining)
    finally:
        writer.close()


async def check(target, source):
    try:
        status, detail, ttl = await asyncio.wait_for(
            lookup(target, source), 15 if source in ("phishing", "tls") else 7
        )
    except PermissionError:
        status, detail, ttl = "blocked", "Non-public or empty resolution", 0
    except ssl.SSLCertVerificationError as error:
        status, detail, ttl = (
            "mismatch" if error.verify_code == 62 else "invalid",
            "Certificate validation failed",
            300,
        )
    except dns.resolver.NXDOMAIN:
        status, detail, ttl = "nxdomain", "Domain does not exist", 60
    except (TimeoutError, dns.exception.Timeout, httpx.TimeoutException):
        status, detail, ttl = "unavailable", "Timeout", 0
    except Exception:
        status, detail, ttl = "unavailable", "Lookup failed", 0
    return dict(status=status, detail=detail, ttl=ttl, observed=utc())
