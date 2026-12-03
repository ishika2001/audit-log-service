# Requirements Analysis

## Normalized problem
Build a service that stores events in an append-only log where each record is cryptographically linked to the
previous one, so any change or removal of past records can be detected through an API.
Scenarios A (core), B (retention, redaction, export) and C (compliance reporting, ambiguous) build on each other.

## Ambiguities and decisions (Scenarios A and B)
| # | Ambiguity | Decision | Reason |
|---|---|---|---|
| 1 | Timestamp: caller-supplied or server-assigned? | Server-assigned; a caller-supplied timestamp is rejected | Prevents back-dating; ordering matches chain order |
| 2 | Hash algorithm | SHA-256 | Standard, collision-resistant, fast |
| 3 | What does "hash of its own content" cover? | seq, eventId, eventType, actorId, resourceType, resourceId, timestamp, payload | All event fields; seq makes deletion/reorder detectable |
| 4 | Genesis value | 64 zeros | Simple, documented constant |
| 5 | Storage | PostgreSQL | Not mandated; production-like and supports concurrent writers |
| 6 | Archived vs deleted records | Soft-delete (flag); rows stay in the chain | Verify never reports a false break |
| 7 | Which payload fields are sensitive? | Caller declares them at write time | Server cannot guess |
| 8 | Redaction method | Salted commitment hashed into the chain; value and salt removed on redaction | Keeps chain valid and value unrecoverable |
| 9 | Export "self-contained verifiable" | Signed JSON bundle plus a standalone verifier script | Recipient needs no access to the service |
| 10 | Pagination style | Cursor on sequence number | Stable while new events arrive |

## Out of scope
Authentication/authorization, multi-tenant isolation, physical purge of archived data.

## Task breakdown
Tasks map to commits 2-12 (infrastructure, hashing, write, query, verify, retention, redaction, export,
compliance report, documentation, final summary). Order follows dependencies: hashing before write,
write before query and verify, verify before retention/redaction/export.

## Acceptance (end to end)
Write events -> query them -> verify (intact) -> modify a record directly in the database -> verify
(broken, first bad record and violation type reported).