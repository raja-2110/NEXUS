"""Produce and verify a private SQLite recovery copy without bearer credentials."""

import argparse
import hashlib
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

TABLES = {"users", "credentials", "records", "stream", "invitations"}


def readonly(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)


def validate(db, *, clean):
    db.execute("PRAGMA trusted_schema=OFF")
    tables = {
        r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if db.execute("PRAGMA user_version").fetchone()[0] != 1 or not TABLES.issubset(
        tables
    ):
        raise ValueError("Expected a current NEXUS SQLite database")
    if (
        db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
        or db.execute("PRAGMA foreign_key_check").fetchone()
    ):
        raise ValueError("Database integrity check failed")
    if clean:
        for table in ("credentials", "stream", "invitations"):
            if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise ValueError(
                    "Recovery copy contains session, invitation or replay data"
                )
        if (
            db.execute("SELECT 1 FROM users WHERE network<>0 LIMIT 1").fetchone()
            or db.execute(
                """SELECT 1 FROM records WHERE facts LIKE '%"pending"%' LIMIT 1"""
            ).fetchone()
        ):
            raise ValueError("Recovery copy still allows network activity")


def verify(path):
    with closing(readonly(path)) as db:
        validate(db, clean=True)
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def snapshot(source, destination):
    if os.path.lexists(destination):
        raise FileExistsError("Choose a new backup filename")
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        copy = Path(folder) / "recovery.db"
        copy.touch(mode=0o600, exist_ok=False)
        with (
            closing(readonly(source)) as original,
            closing(sqlite3.connect(copy)) as out,
        ):
            deadline = time.monotonic() + 300

            def progress(_status, _remaining, _pages):
                if time.monotonic() > deadline:
                    raise TimeoutError("Database too busy to copy within five minutes")

            original.backup(out, pages=256, progress=progress)
            validate(out, clean=False)
            out.execute("PRAGMA journal_mode=DELETE")
            out.execute("PRAGMA secure_delete=ON")
            with out:
                out.execute("DELETE FROM credentials")
                out.execute("DELETE FROM invitations")
                out.execute("DELETE FROM stream")
                out.execute("UPDATE users SET network=0")
                out.execute(
                    """UPDATE records SET facts=replace(facts,'"pending"','"disabled"')"""
                )
                out.execute(
                    "DELETE FROM records WHERE received < ? - 86400*(SELECT days FROM users WHERE id=records.owner)",
                    (time.time(),),
                )
            out.execute("VACUUM")
        digest = verify(copy)
        # A same-filesystem hard link publishes the checked copy without replacing a file.
        os.link(copy, destination)
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Recovery file")
    parser.add_argument(
        "--verify", action="store_true", help="Check an existing recovery copy"
    )
    parser.add_argument(
        "--source", type=Path, default=Path(os.getenv("NEXUS_DB", ".local/nexus.db"))
    )
    args = parser.parse_args()
    if not args.verify and os.getenv("NEXUS_STORAGE", "sqlite") != "sqlite":
        parser.error("For PostgreSQL use scripts/backup.sh")
    result = verify(args.path) if args.verify else snapshot(args.source, args.path)
    print(f"SHA-256  {result}  {args.path}")
