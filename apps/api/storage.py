"""Optional server storage. Keep single-writer ordering for replay cursors."""

import os
from contextlib import contextmanager
from pathlib import Path

POSTGRES = os.getenv("NEXUS_STORAGE", "sqlite") == "postgres"
if os.getenv("NEXUS_STORAGE", "sqlite") not in ("postgres", "sqlite"):
    raise RuntimeError("Unknown storage configuration")


class Row(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


def rows(cursor):
    names = [c.name for c in cursor.description or ()]
    return lambda values: Row(zip(names, values))


class Postgres:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql, args=()):
        if not args:
            return self.connection.execute(sql)
        return self.connection.execute(sql.replace("%", "%%").replace("?", "%s"), args)

    def commit(self):
        self.connection.commit()


@contextmanager
def postgres(read=False):
    import psycopg

    with psycopg.connect(
        connect_timeout=4,
        row_factory=rows,
        options="-c statement_timeout=10000 -c idle_in_transaction_session_timeout=30000",
    ) as conn:
        if schema := os.getenv("NEXUS_TEST_SCHEMA"):
            from psycopg import sql

            conn.execute(
                sql.SQL("SET search_path TO {}").format(sql.Identifier(schema))
            )
        if not read:
            conn.execute("SELECT pg_advisory_xact_lock(781654)")
        yield Postgres(conn)


def initialize():
    with postgres() as db:
        db.execute(Path(__file__).with_name("postgres.sql").read_text())
