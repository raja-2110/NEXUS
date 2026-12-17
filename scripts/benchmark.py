"""Repeatable local scan and persistence benchmark using an isolated database."""

import os
import statistics
import tempfile
import time
from pathlib import Path
from uuid import uuid4
from fastapi.testclient import TestClient
from apps.api import main


def run():
    if main.storage.POSTGRES or main.hosting.HOST or os.getenv("NEXUS_REDIS_URL"):
        raise RuntimeError("Benchmark requires isolated local settings")
    with tempfile.TemporaryDirectory() as tmp:
        main.DB = Path(tmp) / "benchmark.db"
        with TestClient(main.app) as client:
            token = client.post(
                "/api/v1/auth/register",
                json={"email": "bench@example.org", "password": str(uuid4())},
            ).json()["token"]
            elapsed = []
            for i in range(100):
                start = time.perf_counter()
                response = client.post(
                    "/api/v1/assessments",
                    headers={"Authorization": "Bearer " + token},
                    json={"url": f"https://test{i}.example.org/path"},
                )
                response.raise_for_status()
                elapsed.append(1000 * (time.perf_counter() - start))
            print(
                f"Local scans n=100 p50={statistics.median(elapsed):.1f} ms p95={statistics.quantiles(elapsed, n=100)[94]:.1f} ms"
            )


if __name__ == "__main__":
    run()
