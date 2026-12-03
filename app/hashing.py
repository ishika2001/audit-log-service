"""All hashing rules live here (single source of truth).

Chain design
  content_hash = SHA-256( canonical_json(record content) )
  hash         = SHA-256( prev_hash || content_hash )
The first record's prev_hash is GENESIS_HASH. Changing any past record changes its content_hash, hence its
hash, hence breaks the prev_hash link of the next record.
"""
import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64  # prev_hash of the very first record


def canonical(obj: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def commit_value(salt_hex: str, value: Any) -> str:
    """Salted commitment of a sensitive value: SHA-256(salt || canonical(value)).

    Used by structured redaction: the chain hashes the commitment instead of the raw value, so the value
    can be removed later without changing any hash. Deleting the salt makes the commitment irreversible.
    """
    return sha256_hex(bytes.fromhex(salt_hex) + canonical(value))


def hashable_payload(payload: dict, commitments: dict) -> dict:
    """Payload as it is fed to the hash: sensitive fields are replaced by their commitment."""
    return {k: ({"$commitment": commitments[k]} if k in commitments else v) for k, v in payload.items()}


def content_fields(seq, event_id, event_type, actor_id, resource_type, resource_id,
                   timestamp, payload, commitments) -> dict:
    """The exact set of fields covered by content_hash."""
    return {
        "seq": seq,
        "eventId": event_id,
        "eventType": event_type,
        "actorId": actor_id,
        "resourceType": resource_type,
        "resourceId": resource_id,
        "timestamp": timestamp,
        "payload": hashable_payload(payload, commitments),
    }


def content_hash(content: dict) -> str:
    return sha256_hex(canonical(content))


def record_hash(prev_hash: str, content_hash_hex: str) -> str:
    """Chain link: binds this record's content to the previous record's hash."""
    return sha256_hex((prev_hash + content_hash_hex).encode("ascii"))