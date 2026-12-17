"""Exercise an isolated loopback API and WebSocket at 100 events/minute."""

import argparse
import os
import json
import socket
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn
from websockets.sync.client import connect

from apps.api import main


def measure(client, port, count):
    def post(path, token=None, **data):
        headers = {"Authorization": "Bearer " + token} if token else {}
        response = client.post(path, json=data, headers=headers)
        response.raise_for_status()
        return response.json()

    client.get(f"http://127.0.0.1:{port}/").raise_for_status()
    user = post("auth/register", email="load@example.org", password=str(uuid4()))[
        "token"
    ]
    device = post("devices/pair", **post("devices/code", user))["token"]
    client.patch(
        "devices/self?enabled=true", headers={"Authorization": "Bearer " + device}
    ).raise_for_status()
    sent, latency, lag, records = [], [], [], []
    with connect(f"ws://127.0.0.1:{port}/api/v1/stream", proxy=None) as ws:
        ws.send(json.dumps({"token": user, "after": 0}))

        def consume():
            while len(records) < count:
                row = json.loads(ws.recv(timeout=10))
                if row["kind"] == "event_created":
                    lag.append(time.monotonic() - sent[len(records)])
                    records.append(row["record"])

        reader = threading.Thread(target=consume, daemon=True)
        reader.start()
        start = time.monotonic()
        peak = 0
        for i in range(count):
            time.sleep(max(0, start + i * 0.6 - time.monotonic()))
            event = {
                "id": str(uuid4()),
                "kind": "navigation",
                "observed": datetime.now(UTC).isoformat(),
                "url": f"https://load{i}.example.org/private?hidden=yes",
            }
            sent.append(time.monotonic())
            result = post("events/batch", device, events=[event])
            latency.append(time.monotonic() - sent[-1])
            if result["accepted"] != [event["id"]]:
                raise RuntimeError("Batch acceptance mismatch")
            peak = max(peak, len(sent) - len(records))
        reader.join(timeout=12)
        if reader.is_alive():
            raise RuntimeError("Stream failed to drain")
    with main.database(read=True) as db:
        rows = db.execute("SELECT id,target FROM records ORDER BY seq").fetchall()
    if len(rows) != count or records != [r[0] for r in rows]:
        raise RuntimeError("Persistence or stream delivery mismatch")
    if any("private" in t or "hidden" in t for _, t in rows):
        raise RuntimeError("Path or query retained")

    def p95(values):
        return round(sorted(values)[(95 * count - 1) // 100] * 1000, 2)

    print(
        json.dumps(
            {
                "events": count,
                "elapsed_seconds": round(time.monotonic() - start, 2),
                "api_p95_ms": p95(latency),
                "stream_p95_ms": p95(lag),
                "peak_outstanding": peak,
                "remaining": count - len(records),
            }
        )
    )


def run(count, workload=measure):
    if main.storage.POSTGRES or main.hosting.HOST or os.getenv("NEXUS_REDIS_URL"):
        raise RuntimeError(
            "Run this test in an isolated local environment without server settings"
        )
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        main.DB = Path(tmp) / "load.db"
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, log_level="warning"))
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.1)
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}/api/v1/", trust_env=False
            ) as client:
                workload(client, port, count)
        finally:
            server.should_exit = True
            thread.join(10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke", action="store_true")
    run(10 if parser.parse_args().smoke else 1000)
