"""Operator-only commands. Never mount administrator credentials into the API."""

import argparse
import hashlib
import os
import secrets
import time

from . import storage


def migrate():
    from psycopg import sql

    password = os.environ["NEXUS_APP_PASSWORD"]
    if len(password) < 32 or password == os.environ["PGPASSWORD"]:
        raise RuntimeError(
            "Set a separate random runtime password of at least 32 characters"
        )
    storage.initialize()
    with storage.postgres() as db:
        if not db.execute(
            "SELECT 1 FROM pg_roles WHERE rolname='nexus_runtime'"
        ).fetchone():
            db.execute("CREATE ROLE nexus_runtime LOGIN")
        elif db.execute(
            "SELECT 1 FROM pg_roles WHERE rolname='nexus_runtime' AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)"
        ).fetchone():
            raise RuntimeError("Refusing privileged runtime role")
        verifier = db.connection.pgconn.encrypt_password(
            password.encode(), b"nexus_runtime", b"scram-sha-256"
        )
        db.connection.execute(
            sql.SQL("ALTER ROLE nexus_runtime PASSWORD {}").format(
                sql.Literal(verifier.decode())
            )
        )
        db.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        db.execute("GRANT USAGE ON SCHEMA public TO nexus_runtime")
        db.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON users, credentials, records, stream TO nexus_runtime"
        )
        db.execute("GRANT SELECT, DELETE ON invitations TO nexus_runtime")
        db.execute(
            "GRANT USAGE ON SEQUENCE users_id_seq, records_seq_seq, stream_seq_seq TO nexus_runtime"
        )


def invite(db):
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO invitations(digest,expires) VALUES(?,?)",
        (hashlib.sha256(token.encode()).hexdigest(), time.time() + 3600),
    )
    return token


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["migrate", "invite", "revoke"])
    action = parser.parse_args().action
    if action == "migrate":
        migrate()
    else:
        from .main import database, init

        if not storage.POSTGRES:
            init()
        with database() as db:
            if action == "invite":
                code = invite(db)
            else:
                db.execute("DELETE FROM invitations")
        if action == "invite":
            print(code)
