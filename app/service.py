"""Core audit-log logic. All SQL lives here; the HTTP layer stays thin."""
import json
import secrets
import uuid
from datetime import datetime, timezone

from . import hashing
from .db import connect, init_db

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"  # fixed width => string order == time order
APPEND_LOCK_KEY = 724_001  # arbitrary constant for pg_advisory_xact_lock (serialises appends)


def format_ts(dt: datetime) -> str:
    """Naive datetimes are treated as UTC."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime(TS_FORMAT)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _to_record(row, with_status: bool = True) -> dict:
    rec = {
        "seq": row["seq"],
        "eventId": row["event_id"],
        "eventType": row["event_type"],
        "actorId": row["actor_id"],
        "resourceType": row["resource_type"],
        "resourceId": row["resource_id"],
        "timestamp": row["timestamp"],
        "payload": json.loads(row["payload"]),
        "commitments": json.loads(row["commitments"]),
        "redactedFields": json.loads(row["redacted_fields"]),
        "prevHash": row["prev_hash"],
        "contentHash": row["content_hash"],
        "hash": row["hash"],
    }
    if with_status:
        rec["archived"] = row["archived_at"] is not None
        rec["archivedAt"] = row["archived_at"]
    return rec


class AuditService:
    def __init__(self, database_url: str, retention_days: int = 365):
        self.database_url = database_url
        self.retention_days = retention_days
        init_db(database_url)

    # ---------- write ----------
    def append(self, event_type, actor_id, resource_type, resource_id, payload,
               sensitive_fields=(), timestamp: datetime | None = None) -> dict:
        """Append one record to the chain. `timestamp` exists for tests only; the API never passes it."""
        sensitive_fields = list(dict.fromkeys(sensitive_fields))
        missing = [f for f in sensitive_fields if f not in payload]
        if missing:
            raise ValueError(f"sensitiveFields not present in payload: {missing}")
        salts = {f: secrets.token_hex(16) for f in sensitive_fields}
        commitments = {f: hashing.commit_value(salts[f], payload[f]) for f in sensitive_fields}

        with connect(self.database_url) as conn:  # one transaction; commits on exit
            # Only one writer at a time may read the chain head and extend it.
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (APPEND_LOCK_KEY,))
            last = conn.execute("SELECT seq, hash FROM audit_records ORDER BY seq DESC LIMIT 1").fetchone()
            seq = last["seq"] + 1 if last else 1
            prev_hash = last["hash"] if last else hashing.GENESIS_HASH
            ts = format_ts(timestamp or utcnow())  # assigned inside the lock => monotonic with seq
            event_id = str(uuid.uuid4())
            content = hashing.content_fields(seq, event_id, event_type, actor_id, resource_type,
                                             resource_id, ts, payload, commitments)
            c_hash = hashing.content_hash(content)
            r_hash = hashing.record_hash(prev_hash, c_hash)
            row = conn.execute(
                """INSERT INTO audit_records (seq, event_id, event_type, actor_id, resource_type,
                   resource_id, timestamp, payload, commitments, salts, redacted_fields,
                   prev_hash, content_hash, hash)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                (seq, event_id, event_type, actor_id, resource_type, resource_id, ts,
                 json.dumps(payload), json.dumps(commitments), json.dumps(salts), "[]",
                 prev_hash, c_hash, r_hash)).fetchone()
        return _to_record(row)

    # ---------- read ----------
    @staticmethod
    def _filters(actor_id, resource_type, resource_id, event_type, time_from, time_to, include_archived):
        clauses, params = [], []
        for col, val in (("actor_id", actor_id), ("resource_type", resource_type),
                         ("resource_id", resource_id), ("event_type", event_type)):
            if val is not None:  # column names are constants above; values are bound parameters
                clauses.append(f"{col} = %s")
                params.append(val)
        if time_from is not None:
            clauses.append("timestamp >= %s")
            params.append(format_ts(time_from))
        if time_to is not None:
            clauses.append("timestamp <= %s")
            params.append(format_ts(time_to))
        if not include_archived:
            clauses.append("archived_at IS NULL")
        return clauses, params

    def query(self, actor_id=None, resource_type=None, resource_id=None, event_type=None,
              time_from=None, time_to=None, include_archived=False, limit=50, cursor=None) -> dict:
        clauses, params = self._filters(actor_id, resource_type, resource_id, event_type,
                                        time_from, time_to, include_archived)
        if cursor is not None:
            clauses.append("seq > %s")
            params.append(cursor)
        sql = "SELECT * FROM audit_records"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq LIMIT %s"
        with connect(self.database_url) as conn:
            rows = conn.execute(sql, params + [limit + 1]).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        return {"items": [_to_record(r) for r in rows],
                "nextCursor": rows[-1]["seq"] if has_more else None}
