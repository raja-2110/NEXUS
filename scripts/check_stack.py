"""Run against a disposable Compose test project, with Caddy's public root."""

import json
import os
import ssl
import sys
import subprocess
from uuid import uuid4

import httpx
from websockets.sync.client import connect


def check(root):
    tls = ssl.create_default_context(cafile=root)
    host = os.getenv("NEXUS_PUBLIC_HOST", "localhost:9443")
    origin = f"https://{host}"
    if os.getenv("NEXUS_TEST_PORT"):
        host += ":" + str(int(os.environ["NEXUS_TEST_PORT"]))
    with httpx.Client(
        base_url=f"https://{host}/api/v1/", verify=tls, trust_env=False
    ) as client:
        health = client.get("health").raise_for_status()
        if "NEXUS_PUBLIC_HOST" in os.environ:
            assert "strict-transport-security" in health.headers
            assert client.get(f"https://{host}/openapi.json").status_code == 404
            assert client.get("auth/registration").json()["mode"] == "invite"
        login = dict(email=f"{uuid4()}@example.org", password=str(uuid4()))
        mode = client.get("auth/registration").raise_for_status().json()["mode"]
        if mode == "invite":
            assert client.post("auth/register", json=login).status_code == 403
            login["invitation"] = subprocess.check_output(
                [
                    "docker",
                    "compose",
                    "run",
                    "--rm",
                    "--no-deps",
                    "-T",
                    "migrate",
                    "python",
                    "-m",
                    "apps.api.admin",
                    "invite",
                ],
                text=True,
            ).strip()
        token = (
            client.post("auth/register", json=login).raise_for_status().json()["token"]
        )
        client.headers["Authorization"] = "Bearer " + token
        try:
            if mode == "invite":
                assert client.post("auth/register", json=login).status_code == 403
            with connect(
                f"wss://{host}/api/v1/stream",
                origin=origin,
                ssl=tls,
                proxy=None,
            ) as ws:
                ws.send(json.dumps({"token": token, "after": 0}))
                scan = (
                    client.post(
                        "assessments",
                        json={"url": "http://example.org/path?private=yes"},
                    )
                    .raise_for_status()
                    .json()
                )
                assert scan["target"] == "http://example.org"
                for _ in range(5):
                    row = json.loads(ws.recv(timeout=5))
                    if row["kind"] == "assessment_updated":
                        assert row["record"] == scan["id"]
                        break
                else:
                    raise RuntimeError("Missing update")
            assert client.get("dashboard").raise_for_status().json()["total"] == 1
        finally:
            client.delete("me/data").raise_for_status()
        assert client.get("dashboard").status_code == 401
    print("Verified HTTPS, authenticated WebSocket, origin redaction and deletion")


if __name__ == "__main__":
    check(sys.argv[1])
