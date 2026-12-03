"""Core audit-log logic. All SQL lives here; the HTTP layer stays thin."""
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from . import hashing
from .db import connect, init_db
from .signing import Signer

TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"  # fixed width => string order == time order
APPEND_LOCK_KEY = 724_001  # arbitrary constant for pg_advisory_xact_lock (serialises appends)


def format_ts(dt: datetime) -> str:
    """Naive datetimes are treated as UTC."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime(TS_FORMAT)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)

class NotFoundError(Exception):
    pass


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
    def __init__(self, database_url: str, retention_days: int = 365, signer: Signer | None = None):
        self.database_url = database_url
        self.retention_days = retention_days
        self.signer = signer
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

    # ---------- verification ----------
    @staticmethod
    def _check_row(row, expected_seq: int, expected_prev: str):
        """Return (violationType, detail) for the first problem found in this row, or None."""
        if row["seq"] != expected_seq:
            return ("SEQUENCE_GAP", f"expected seq {expected_seq}, found {row['seq']}: "
                                    "record(s) deleted or reordered")
        if row["prev_hash"] != expected_prev:
            return ("PREV_HASH_MISMATCH", "prev_hash does not equal the hash of the preceding record")
        payload = json.loads(row["payload"])
        commitments = json.loads(row["commitments"])
        content = hashing.content_fields(row["seq"], row["event_id"], row["event_type"], row["actor_id"],
                                         row["resource_type"], row["resource_id"], row["timestamp"],
                                         payload, commitments)
        if hashing.content_hash(content) != row["content_hash"]:
            return ("CONTENT_HASH_MISMATCH", "record content no longer matches its content_hash")
        if hashing.record_hash(row["prev_hash"], row["content_hash"]) != row["hash"]:
            return ("RECORD_HASH_MISMATCH", "stored hash does not equal H(prev_hash, content_hash)")
        salts = json.loads(row["salts"])
        redacted = set(json.loads(row["redacted_fields"]))
        for field, commitment in commitments.items():
            if field in redacted:
                continue  # legitimately redacted: value and salt are gone by design
            if field not in salts or field not in payload or \
                    hashing.commit_value(salts[field], payload[field]) != commitment:
                return ("SENSITIVE_FIELD_MISMATCH",
                        f"value of sensitive field '{field}' does not match its commitment")
        return None

    def verify(self) -> dict:
        """Walk the FULL chain in order (archived records included) and report the first violation."""
        expected_seq, expected_prev = 1, hashing.GENESIS_HASH
        checked = archived = 0
        with connect(self.database_url) as conn:
            with conn.cursor(name="verify_walk") as cur:  # server-side cursor: constant memory
                cur.execute("SELECT * FROM audit_records ORDER BY seq")
                for row in cur:
                    problem = self._check_row(row, expected_seq, expected_prev)
                    if problem:
                        return {"intact": False, "recordsChecked": checked,
                                "archivedRecordsChecked": archived, "chainHead": None,
                                "firstViolation": {"seq": row["seq"], "eventId": row["event_id"],
                                                   "violationType": problem[0], "detail": problem[1]}}
                    checked += 1
                    archived += row["archived_at"] is not None
                    expected_seq, expected_prev = row["seq"] + 1, row["hash"]
        head = {"seq": expected_seq - 1, "hash": expected_prev} if checked else None
        return {"intact": True, "recordsChecked": checked, "archivedRecordsChecked": archived,
                "chainHead": head, "firstViolation": None}

    # ---------- retention (Scenario B) ----------
    def run_retention(self, now: datetime | None = None) -> dict:
        """Soft-delete (archive) records older than the retention window. Rows are kept, so the chain
        stays whole and verify() needs no special case."""
        now = now or utcnow()
        cutoff = format_ts(now - timedelta(days=self.retention_days))
        with connect(self.database_url) as conn:
            cur = conn.execute("UPDATE audit_records SET archived_at = %s "
                               "WHERE archived_at IS NULL AND timestamp < %s", (format_ts(now), cutoff))
            return {"archived": cur.rowcount, "retentionDays": self.retention_days, "cutoff": cutoff}

    # ---------- redaction (Scenario B) ----------
    def redact(self, event_id: str, fields: list[str]) -> dict:
        """Crypto-shred: null the value and delete its salt. The commitment (inside the hash) stays."""
        with connect(self.database_url) as conn:
            row = conn.execute("SELECT * FROM audit_records WHERE event_id = %s FOR UPDATE",
                               (event_id,)).fetchone()
            if row is None:
                raise NotFoundError(event_id)
            commitments = json.loads(row["commitments"])
            unknown = [f for f in fields if f not in commitments]
            if unknown:
                raise ValueError(f"not declared as sensitive when written: {unknown}")
            payload = json.loads(row["payload"])
            salts = json.loads(row["salts"])
            redacted = json.loads(row["redacted_fields"])
            for f in fields:
                payload[f] = None
                salts.pop(f, None)
                if f not in redacted:
                    redacted.append(f)
            updated = conn.execute(
                "UPDATE audit_records SET payload=%s, salts=%s, redacted_fields=%s WHERE seq=%s RETURNING *",
                (json.dumps(payload), json.dumps(salts), json.dumps(sorted(redacted)), row["seq"])).fetchone()
        return _to_record(updated)

    # ---------- export (Scenario B) ----------
    def export_bundle(self, actor_id=None, resource_id=None) -> dict:
        if self.signer is None:
            raise RuntimeError("signer not configured")
        if actor_id is None and resource_id is None:
            raise ValueError("actorId or resourceId is required")
        clauses, params = self._filters(actor_id, None, resource_id, None, None, None, include_archived=True)
        with connect(self.database_url) as conn:
            rows = conn.execute("SELECT * FROM audit_records WHERE " + " AND ".join(clauses) +
                                " ORDER BY seq", params).fetchall()
            head = conn.execute("SELECT seq, hash FROM audit_records ORDER BY seq DESC LIMIT 1").fetchone()
        body = {
            "bundleVersion": 1,
            "hashAlgorithm": "SHA-256",
            "genesisHash": hashing.GENESIS_HASH,
            "exportedAt": format_ts(utcnow()),
            "filter": {"actorId": actor_id, "resourceId": resource_id},
            "chainHeadAtExport": {"seq": head["seq"], "hash": head["hash"]} if head else None,
            "records": [_to_record(r, with_status=False) for r in rows],
        }
        body["signature"] = {"algorithm": "Ed25519", "publicKey": self.signer.public_key_hex,
                             "value": self.signer.sign(hashing.canonical(body))}
        return body

    # ---------- compliance report (Scenario C) ----------
    def account_access_report(self, resource_id, time_from=None, time_to=None, event_type=None,
                              resource_type="CLIENT_ACCOUNT") -> dict:
        clauses, params = self._filters(None, resource_type, resource_id, event_type,
                                        time_from, time_to, include_archived=True)
        with connect(self.database_url) as conn:
            rows = conn.execute("SELECT * FROM audit_records WHERE " + " AND ".join(clauses) +
                                " ORDER BY seq", params).fetchall()
        actors: dict[str, dict] = {}
        for r in rows:
            a = actors.setdefault(r["actor_id"], {"actorId": r["actor_id"], "eventCount": 0,
                                                  "firstEventAt": r["timestamp"],
                                                  "lastEventAt": r["timestamp"], "eventTypes": {}})
            a["eventCount"] += 1
            a["lastEventAt"] = r["timestamp"]
            a["eventTypes"][r["event_type"]] = a["eventTypes"].get(r["event_type"], 0) + 1
        v = self.verify()
        return {
            "reportType": "CLIENT_ACCOUNT_ACCESS",
            "generatedAt": format_ts(utcnow()),
            "resource": {"resourceType": resource_type, "resourceId": resource_id},
            "period": {"from": format_ts(time_from) if time_from else None,
                       "to": format_ts(time_to) if time_to else None},
            "totalEvents": len(rows),
            "actors": sorted(actors.values(), key=lambda a: -a["eventCount"]),
            "events": [{"seq": r["seq"], "eventId": r["event_id"], "eventType": r["event_type"],
                        "actorId": r["actor_id"], "timestamp": r["timestamp"], "hash": r["hash"]}
                       for r in rows],
            "integrity": {"chainIntact": v["intact"], "chainHead": v["chainHead"],
                          "firstViolation": v["firstViolation"]},
        }
