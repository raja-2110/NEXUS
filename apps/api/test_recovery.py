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
