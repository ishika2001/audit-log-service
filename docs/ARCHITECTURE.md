# Architecture

## Components
`app/main.py` (HTTP + validation) -> `app/service.py` (all logic and SQL) -> `app/db.py` (PostgreSQL).
`app/hashing.py` holds every hash rule. `app/signing.py` signs export bundles. `scripts/` has the standalone
bundle verifier and a tamper helper for demos.

## Data model: table `audit_records`
`seq` (PK, gapless 1..n), `event_id` (UUID), `event_type, actor_id, resource_type, resource_id, timestamp, payload`,
`commitments` {field: hash}, `salts` {field: salt}, `redacted_fields`, `prev_hash`, `content_hash`, `hash`, `archived_at`.
JSON columns and the timestamp are stored as TEXT so the stored bytes equal the hashed bytes (JSONB would
normalise numbers/key order and could cause false tamper alerts).

## Chain design
- `content_hash = SHA-256(canonical_json({seq, eventId, eventType, actorId, resourceType, resourceId, timestamp, payload*}))`
- `hash = SHA-256(prev_hash || content_hash)`; the first record's `prev_hash` is 64 zeros (genesis).
- `payload*` = payload with sensitive fields replaced by their commitment (see Redaction).
- Canonical JSON = sorted keys, no whitespace, UTF-8, so hashes are reproducible.
- `seq` is hashed, so deleting or reordering records is detectable.
- Appends take `pg_advisory_xact_lock` inside one transaction, so reading the chain head and inserting the next
  record is atomic: no forks and no duplicate `seq` under concurrent writers (covered by a concurrency test).

## API
| Endpoint | Purpose |
|---|---|
| `POST /audit/events` | Append event (timestamp server-assigned; caller timestamp rejected with 422) |
| `GET /audit/events` | Query by actorId, resourceType, resourceId, eventType, from, to; cursor pagination |
| `GET /audit/verify` | Walk the full chain, report first violation and its type |
| `POST /audit/retention/run` | Archive records older than the retention window |
| `POST /audit/events/{id}/redact` | Redact declared sensitive fields |
| `GET /audit/export` | Signed, verifiable bundle for an actorId and/or resourceId |
| `GET /audit/signing-key` | Public key used to verify bundles |
| `GET /audit/reports/account-access` | Scenario C compliance report |
No update or delete route exists for events.

## Key decisions and trade-offs
| Decision | Why | Trade-off |
|---|---|---|
| SHA-256 | Standard, collision-resistant, fast, in the standard library | Unkeyed: someone who can rewrite the whole database can recompute the whole chain. Mitigate by anchoring the head hash externally and by signed exports |
| Server-assigned timestamp | Cannot be back-dated; consistent with chain order | Cannot import historical events |
| Separate content hash and chain hash | Distinct violation types | One extra column |
| PostgreSQL | Real concurrency, transactions, production-like | Needs Docker/Postgres to run |
| Advisory lock for appends | Simple, correct serialisation of the chain head | Writes are serialised (throughput limit by design) |
| Cursor pagination on `seq` | Stable while new events arrive | No random page access |
| Soft-delete retention | Chain stays whole; verify needs no special case | Data is hidden, not physically removed |

## Verification violation types
`SEQUENCE_GAP` (record deleted/reordered), `PREV_HASH_MISMATCH` (link broken), `CONTENT_HASH_MISMATCH` (fields edited),
`RECORD_HASH_MISMATCH` (stored hash edited), `SENSITIVE_FIELD_MISMATCH` (unredacted sensitive value edited).
A forger who edits a record and recomputes its hashes is caught at the next record (`PREV_HASH_MISMATCH`).

## Retention (Scenario B)
`archived_at` is set for records older than `AUDIT_RETENTION_DAYS`. Rows stay in the table, so `/audit/verify` walks
archived records too and reports no false break. Archived records are hidden from queries unless `includeArchived=true`.
Physical purge is not implemented (it would need a signed checkpoint of the last purged hash). `archived_at` is
mutable metadata outside the hash.

## Redaction (Scenario B): salted commitments with crypto-shredding
Problem: the hash covers the original value, so deleting it would break the chain.
Solution: the caller lists `sensitiveFields` when writing. For each, a random 16-byte salt is generated and
`commitment = SHA-256(salt || canonical(value))`. The record hash covers the commitment, never the raw value.
- Redact = set the value to null, delete its salt, list the field in `redacted_fields`. No hash changes, so the chain still verifies.
- Before redaction, verify recomputes the commitment, so editing a sensitive value is detected (`SENSITIVE_FIELD_MISMATCH`).
- After redaction the salt is gone, so low-entropy values (account numbers) cannot be brute-forced from the commitment.

Alternatives considered: hash only non-sensitive fields (sensitive data unprotected); unsalted hash of the value
(brute-forceable); separate vault (extra system); re-hash the chain after redaction (destroys tamper evidence).

Limitations: sensitivity must be declared at write time; only top-level payload keys; nulling a value and deleting its
salt by hand looks the same as a legitimate redaction (only the commitment is protected, not availability of the value);
`redacted_fields`/`archived_at` are outside the hash; redaction is not itself logged as an event; database backups taken
before redaction may still hold the value and salt.

## Export bundle (Scenario B)
JSON with records (commitments, redacted state, prevHash, contentHash, hash), `genesisHash`, `hashAlgorithm`,
`chainHeadAtExport`, `exportedAt`, the filter, and an Ed25519 signature over the canonical JSON of everything else.
`scripts/verify_bundle.py` checks the signature, each content and record hash, and the link between adjacent records.
Limitation: a filtered subset proves each record is authentic and unmodified, not that no other records exist
(completeness); compare `chainHeadAtExport` with an independently held head hash. The signing key is a local PEM file;
production should use a KMS/HSM.

## Known limit
This is tamper evidence, not prevention. Deleting the tail of the chain cannot be detected from the database alone;
compare `chainHead` with an externally stored value.
