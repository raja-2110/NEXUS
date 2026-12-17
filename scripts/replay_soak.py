"""Three isolated accounts, five-event batches, retries and offline replay."""

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import uuid4

from websockets.sync.client import connect

from .endurance import run


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def exercise(client, port, batches):
    def account(number):
        def post(path, token=None, **body):
            headers = {"Authorization": "Bearer " + token} if token else {}
            return (
                client.post(path, headers=headers, json=body).raise_for_status().json()
            )

        session = post(
            "auth/register", email=f"replay{number}@example.org", password=str(uuid4())
        )["token"]
        device = post("devices/pair", **post("devices/code", session))["token"]
        client.patch(
            "devices/self?enabled=true", headers={"Authorization": "Bearer " + device}
        ).raise_for_status()
        cursor = 0
        delivered, expected, elapsed, latencies = [], [], [], []
        start = time.monotonic()
        origin = f"https://account{number}.example.org"
        connections = 0
        for i in range(batches):
            time.sleep(max(0, start + i * 3 - time.monotonic()))
            # Send while disconnected, then resume from the last consumed sequence.
            events = [
                {
                    "kind": "navigation",
                    "id": str(uuid4()),
                    "url": origin + "/sensitive?secret=1",
                    "observed": datetime.now(UTC).isoformat(),
                }
                for _ in range(5)
            ]
            ids = [e["id"] for e in events]
            sent = time.monotonic()
            result = post("events/batch", device, events=events)
            latencies.append(time.monotonic() - sent)
            require(result["accepted"] == ids, "acceptance mismatch")
            expected.extend(ids)
            duplicate = post("events/batch", device, events=events)
            require(
                duplicate["duplicates"] == ids and not duplicate["accepted"],
                "retry mismatch",
            )
            with connect(
                f"ws://127.0.0.1:{port}/api/v1/stream", proxy=None, close_timeout=3
            ) as ws:
                connections += 1
                ws.send(json.dumps({"token": session, "after": cursor}))
                while True:
                    msg = json.loads(ws.recv(timeout=10))
                    if msg["kind"] == "heartbeat":
                        require(msg["seq"] == cursor, "cursor mismatch")
                        break
                    require(
                        msg["seq"] > cursor and msg["kind"] == "event_created",
                        "unexpected replay",
                    )
                    cursor = msg["seq"]
                    delivered.append(msg["record"])
                require(len(delivered) == len(expected), "delivery mismatch")
                elapsed.append(time.monotonic() - sent)
            if number == 0 and (i + 1) % 100 == 0:
                print(
                    json.dumps(
                        {
                            "account": number,
                            "batches": i + 1,
                            "delivered": len(delivered),
                        }
                    ),
                    flush=True,
                )
        history = post("exports", session)
        require([r["id"] for r in history] == delivered, "stream and export diverged")
        require([r["event"] for r in history] == expected, "account or order mismatch")
        require(all(r["target"] == origin for r in history), "redaction mismatch")

        def p95(values):
            return round(sorted(values)[(95 * len(values) - 1) // 100] * 1000, 2)

        return {
            "account": number,
            "records": len(history),
            "retries_deduplicated": len(expected),
            "connections": connections,
            "api_p95_ms": p95(latencies),
            "replay_p95_ms": p95(elapsed),
            "seconds": round(time.monotonic() - start, 2),
        }

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(account, range(3)))
    print(json.dumps(results), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=int, choices=range(1, 46), default=10)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    run(2 if args.smoke else args.minutes * 20, exercise)
