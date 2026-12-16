"""Fetch one fixed public resource. Never send the submitted site to the feed."""

import asyncio
import re
import time
from email.utils import parsedate_to_datetime

import httpx

URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt"
NAME = "HaGeZi TIF Mini"
MAX_BYTES = 8 * 1024 * 1024


def parse(body):
    text = body.decode("ascii")
    header = {}
    domains = set()
    for line in text.splitlines():
        if line.startswith("#"):
            key, _, value = line[1:].strip().partition(": ")
            header[key] = value
        elif line:
            if not re.fullmatch("[a-z0-9_.-]{1,253}", line):
                raise ValueError("Invalid domain")
            domains.add(line)
    if len(domains) < 1000 or len(domains) != int(header["Number of entries"]):
        raise ValueError("Incomplete feed")
    version = header["Version"]
    if not re.fullmatch(r"[0-9.]{1,40}", version):
        raise ValueError("Invalid version")
    date = parsedate_to_datetime(header["Last modified"]).timestamp()
    if date > time.time() + 300:
        raise ValueError("Invalid publication time")
    return domains, version, date + 8 * 3600


async def download():
    async with httpx.AsyncClient(timeout=4, follow_redirects=False) as client:
        async with client.stream(
            "GET", URL, headers={"Accept-Encoding": "identity"}
        ) as response:
            response.raise_for_status()
            body = bytearray()
            async for block in response.aiter_raw():
                if len(body) + len(block) > MAX_BYTES:
                    raise ValueError("Feed size limit")
                body.extend(block)
    return await asyncio.to_thread(parse, body)


class Feed:
    def __init__(self):
        self.entries = set()
        self.version = ""
        self.expires = 0
        self.retry = 0
        self.lock = asyncio.Lock()

    def status(self):
        if self.expires > time.time():
            return f"{NAME} {self.version} · Current"
        if self.version:
            return f"{NAME} · Stale"
        if self.retry > time.time():
            return f"{NAME} · Unavailable"
        return f"{NAME} · On request"

    async def lookup(self, host, domain):
        async with self.lock:
            if self.expires <= time.time() and self.retry <= time.time():
                self.retry = time.time() + 300
                self.entries, self.version, self.expires = await download()
        ttl = int(self.expires - time.time())
        if ttl <= 0:
            return ("stale" if self.version else "unavailable"), self.status(), 0
        candidate = host
        while True:
            if candidate in self.entries:
                return "match", f"{NAME} {self.version} lists {candidate}", ttl
            if candidate == domain or "." not in candidate:
                break
            candidate = candidate.split(".", 1)[1]
        return (
            "no_match",
            f"{NAME} {self.version} · No listing found. Reputation remains uncertain.",
            ttl,
        )


feed = Feed()
