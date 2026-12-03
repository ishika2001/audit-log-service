"""PostgreSQL access (psycopg 3). One short-lived connection per operation.

Design notes
- payload / commitments / salts are stored as TEXT holding JSON, not JSONB: JSONB normalises numbers and
  key order, which could change the bytes we hash. TEXT keeps the stored value exactly what was hashed.
- timestamp is stored as fixed-width UTC text (YYYY-MM-DDTHH:MM:SS.ffffffZ) so range filters are plain
  indexed comparisons and the hashed string is reproducible.
"""
import psycopg
from psycopg.rows import dict_row

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_records (
    seq             BIGINT PRIMARY KEY,
    event_id        TEXT NOT NULL UNIQUE,
    event_type      TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    payload         TEXT NOT NULL,
    commitments     TEXT NOT NULL DEFAULT '{}',
    salts           TEXT NOT NULL DEFAULT '{}',
    redacted_fields TEXT NOT NULL DEFAULT '[]',
    prev_hash       TEXT NOT NULL,
    content_hash    TEXT NOT NULL,
    hash            TEXT NOT NULL,
    archived_at     TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_actor    ON audit_records (actor_id);
CREATE INDEX IF NOT EXISTS ix_audit_resource ON audit_records (resource_type, resource_id);
CREATE INDEX IF NOT EXISTS ix_audit_event    ON audit_records (event_type);
CREATE INDEX IF NOT EXISTS ix_audit_time     ON audit_records (timestamp);
"""


def connect(database_url: str) -> psycopg.Connection:
    """Open a connection; rows come back as dicts. Use as `with connect(url) as conn:`."""
    return psycopg.connect(database_url, row_factory=dict_row)


def init_db(database_url: str) -> None:
    """Create the table and indexes if they do not exist (idempotent)."""
    with connect(database_url) as conn:
        conn.execute(SCHEMA)


def ping(database_url: str) -> bool:
    try:
        with connect(database_url) as conn:
            conn.execute("SELECT 1")
        return True
    except psycopg.Error:
        return False