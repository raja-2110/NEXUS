"""Configuration for the optional single HTTPS origin."""

import hashlib
import ipaddress
import os
import re


def validate(host):
    if (
        len(host) > 253
        or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host
        )
        or host.endswith((".localhost", ".local"))
    ):
        raise ValueError("Expected a lower-case DNS hostname without scheme or port")
    return host


HOST = (
    validate(os.environ["NEXUS_PUBLIC_HOST"])
    if "NEXUS_PUBLIC_HOST" in os.environ
    else None
)


def client_bucket(peer):
    # Only Caddy connects to the unpublished API and overwrites this header.
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return "internal"
    if address.version == 6:
        address = ipaddress.ip_network((address, 64), strict=False).network_address
    return hashlib.sha256(address.packed).hexdigest()[:32]
