# Final Engineering Summary

## Plan and rationale
Requirements analysis first (`REQUIREMENTS_ANALYSIS.md`), then built in dependency order: infrastructure, hashing,
write, query, verify (Scenario A); retention, redaction, export (Scenario B); clarified requirement and report
(Scenario C); documentation. Hash rules sit in one module, all SQL in one service class, HTTP layer is thin.
Each commit left the project working and tested.

## Artifacts
Service in `app/`, `scripts/verify_bundle.py` (standalone verifier), `scripts/tamper.py` (demo helper),
`docker-compose.yml` (PostgreSQL), 69 tests, docs in `docs/`.

## Risks, trade-offs and validation
| Risk / trade-off | Handling |
|---|---|
| Attacker with write access rewrites the whole database and recomputes every hash (SHA-256 is unkeyed) | Documented; mitigate by anchoring the chain head externally and by signed exports |
| Truncating the end of the chain is invisible in the database alone | Documented; compare `chainHead` with an external copy |
| Redaction relies on deleting the salt; old backups may still hold value and salt | Documented; backup retention must follow privacy policy |
| Writes are serialised by an advisory lock | Deliberate: correctness of the chain over throughput |
| Verify is O(n) | Deliberate; streamed with a server-side cursor (constant memory) |
| Dependency vulnerabilities | `pip-audit` run; Starlette/FastAPI upgraded after it flagged known issues |
Validation: automated tamper tests (every violation type, forged recomputed hashes), concurrency test, standalone
bundle verifier tests (altered, forged, wrong key), manual demo in README.

## Assumptions
Server-assigned timestamps; sensitive fields declared at write time; one global retention window (default 365 days);
`CLIENT_ACCOUNT` resource type for Scenario C; archived records included in compliance reports. See
`CLARIFIED_REQUIREMENT.md`.

## Limitations
No authentication/authorization; only top-level payload keys can be sensitive; `redacted_fields` and `archived_at`
are outside the hash; no physical purge; signing key is a local file; compliance report is not paginated;
no load testing.
