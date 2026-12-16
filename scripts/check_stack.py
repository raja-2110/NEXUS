"""Run against a disposable Compose test project, with Caddy's public root."""

import json
import ssl
import sys
from uuid import uuid4

import httpx
from websockets.sync.client import connect


def check(root):
    tls = ssl.create_default_context(cafile=root)
    with httpx.Client(
        base_url="https://localhost:9443/api/v1/", verify=tls, trust_env=False
    ) as client:
        client.get("health").raise_for_status()
        login = dict(email=f"{uuid4()}@example.org", password=str(uuid4()))
        token = (
            client.post("auth/register", json=login).raise_for_status().json()["token"]
        )
        client.headers["Authorization"] = "Bearer " + token
        try:
            with connect(
                "wss://localhost:9443/api/v1/stream", ssl=tls, proxy=None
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
