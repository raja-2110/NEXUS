"""SQLite snapshot tests only touch files created under pytest's temporary path."""

import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest

from scripts.local_backup import readonly, snapshot, verify


def test_online_recovery(tmp_path):
    source = tmp_path / "live.db"
    destination = tmp_path / "copy with spaces.db"
    with closing(sqlite3.connect(source)) as db:
        db.executescript(Path(__file__).with_name("schema.sql").read_text())
        db.execute("PRAGMA wal_autocheckpoint=0")
        with db:
            db.execute(
                "INSERT INTO users(email,password,network) VALUES('demo@example.org',?,1)",
                (b"password_hash",),
            )
            db.execute(
                "INSERT INTO credentials(digest,owner,kind) VALUES('private_credential',1,'session')"
            )
            db.execute("INSERT INTO invitations VALUES('private_invitation',123)")
            db.execute("INSERT INTO stream(owner,record) VALUES(1,'private_replay')")
            db.execute(
                "INSERT INTO records(owner,target,received,facts) VALUES(1,'expired.example',0,'{}')"
            )
            db.execute(
                """INSERT INTO records(owner,target,received,facts) VALUES(1,'kept.example',?,'{"dns":{"status":"pending"}}')""",
                (time.time(),),
            )
        with pytest.raises(ValueError):
            verify(source)
        digest = snapshot(source, destination)
        assert len(digest) == 64 and verify(destination) == digest
        with pytest.raises(FileExistsError):
            snapshot(source, destination)
        assert db.execute("SELECT network FROM users").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM credentials").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM records").fetchone() == (2,)
        with closing(readonly(destination)) as copy:
            assert copy.execute("SELECT password,network FROM users").fetchall() == [
                (b"password_hash", 0)
            ]
            assert copy.execute("SELECT target,facts FROM records").fetchall() == [
                ("kept.example", '{"dns":{"status":"disabled"}}')
            ]
        for marker in (
            b"private_credential",
            b"private_invitation",
            b"private_replay",
            b"expired.example",
        ):
            assert marker not in destination.read_bytes()


def test_refuses_unknown_source(tmp_path):
    source = tmp_path / "unrelated.db"
    destination = tmp_path / "out.db"
    with pytest.raises(sqlite3.OperationalError):
        snapshot(source, destination)
    assert not source.exists()
    with closing(sqlite3.connect(source)) as db:
        db.execute("CREATE TABLE unrelated(x)")
    with pytest.raises(ValueError):
        snapshot(source, destination)
    assert not destination.exists()


def test_recovered_account_requires_fresh_credentials(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from . import main

    monkeypatch.setattr(main.storage, "POSTGRES", False)
    monkeypatch.delenv("NEXUS_REDIS_URL", raising=False)
    monkeypatch.setenv("NEXUS_REGISTRATION", "open")
    monkeypatch.setattr(main, "DB", tmp_path / "live.db")
    main.limits.clear()
    recovery = tmp_path / "restored.db"
    login = {"email": "restore@example.org", "password": "fixture password"}
    with TestClient(main.app, base_url="http://testserver/api/v1/") as live:
        token = (
            live.post("auth/register", json=login).raise_for_status().json()["token"]
        )
        old = {"Authorization": "Bearer " + token}
        live.patch(
            "preferences", headers=old, json={"network": True, "days": 7, "muted": True}
        ).raise_for_status()
        record = (
            live.post(
                "assessments",
                headers=old,
                json={"url": "https://example.org/private?secret=true"},
            )
            .raise_for_status()
            .json()
        )
        pair = live.post("devices/code", headers=old).raise_for_status().json()
        snapshot(main.DB, recovery)
        live.get("preferences", headers=old).raise_for_status()
    monkeypatch.setattr(main, "DB", recovery)
    with TestClient(main.app, base_url="http://testserver/api/v1/") as restored:
        assert restored.get("preferences", headers=old).status_code == 401
        assert restored.post("devices/pair", json=pair).status_code == 401
        session = (
            restored.post("auth/login", json=login).raise_for_status().json()["token"]
        )
        headers = {"Authorization": "Bearer " + session}
        settings = (
            restored.get("preferences", headers=headers).raise_for_status().json()
        )
        assert not settings["network"] and settings["muted"] and settings["days"] == 7
        saved = restored.post("exports", headers=headers).raise_for_status().json()
        assert [r["id"] for r in saved] == [record["id"]]
        assert saved[0]["target"] == "https://example.org"
