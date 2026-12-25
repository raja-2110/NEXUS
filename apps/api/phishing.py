"""Opt-in, server-local exact hostname lookup. No requests to submitted sites."""

import asyncio
import json
import re
import time
from datetime import datetime

import httpx

REPO = "Phishing-Database/Phishing.Database"
FILE = "phishing-domains-ACTIVE.txt"
META = f"https://api.github.com/repos/{REPO}/commits?path={FILE}&per_page=1"
NAME = "Phishing.Database"
MAX_AGE = 48 * 3600


def parse(body):
    entries = {
        line.strip().lower()
        for line in body.decode("utf-8-sig").splitlines()
        if re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", line.strip()) and "." in line
    }
    if len(entries) < 1000:
        raise ValueError("Incomplete hostname feed")
    return entries


async def read(client, url, limit):
    async with client.stream(
        "GET", url, headers={"Accept-Encoding": "identity"}
    ) as response:
        response.raise_for_status()
        data = bytearray()
        async for chunk in response.aiter_raw():
            if len(data) + len(chunk) > limit:
                raise ValueError("Feed size limit")
            data.extend(chunk)
        return data


async def download():
    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        item = json.loads(await read(client, META, 131072))[0]
        commit = item["sha"]
        published = datetime.fromisoformat(
            item["commit"]["committer"]["date"]
        ).timestamp()
        if not re.fullmatch("[0-9a-f]{40}", commit) or published > time.time() + 300:
            raise ValueError("Invalid feed metadata")
        if published + MAX_AGE <= time.time():
            return set(), commit[:12], published + MAX_AGE
        data = await read(
            client,
            f"https://raw.githubusercontent.com/{REPO}/{commit}/{FILE}",
            24 * 1024 * 1024,
        )
        return (
            await asyncio.to_thread(parse, data),
            commit[:12],
            min(time.time() + 3600, published + MAX_AGE),
        )


class Advisory:
    def __init__(self):
        self.entries = set()
        self.version = ""
        self.expires = self.retry = 0
        self.lock = asyncio.Lock()

    async def lookup(self, host):
        async with self.lock:
            if self.expires <= time.time() and self.retry <= time.time():
                self.retry = time.time() + 300
                self.entries, self.version, self.expires = await download()
        ttl = int(self.expires - time.time())
        if ttl <= 0:
            return (
                ("stale" if self.version else "unavailable"),
                NAME + " unavailable for a current check",
                0,
            )
        if host in self.entries:
            return (
                "match",
                f"{NAME} {self.version} matched this exact host at check time. Treat as a phishing warning; listings can have false positives.",
                ttl,
            )
        return (
            "no_match",
            f"{NAME} {self.version} · No exact host listing. Safety unknown.",
            ttl,
        )


advisory = Advisory()
