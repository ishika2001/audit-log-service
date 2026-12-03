# Scenarios: decomposition, execution, validation

## Scenario A - Core service
| Task | Depends on | Acceptance criteria | Tests |
|---|---|---|---|
| A1 Normalize requirements, choose timestamp/hash/storage | - | Decisions in REQUIREMENTS_ANALYSIS.md | - |
| A2 Hashing module | A1 | Deterministic, change-sensitive hashes | `test_hashing.py` |
| A3 Schema and atomic append | A2 | Chained records, gapless seq, safe under concurrency | `test_write.py` |
| A4 Write API, no update/delete | A3 | 422 on bad input; PUT/PATCH/DELETE rejected | `test_write.py` |
| A5 Query API and pagination | A3 | Filters combine; each record exactly once | `test_query.py` |
| A6 Verify endpoint | A2, A3 | First violation and type reported | `test_verify.py` |
Validation: write events, verify (intact), edit a row directly in PostgreSQL, verify (broken). See README demo.

## Scenario B - Retention, redaction, export
| Task | Depends on | Acceptance criteria | Tests |
|---|---|---|---|
| B1 Retention (soft delete) | A | Old records archived; verify not broken | `test_retention.py` |
| B2 Redaction scheme | A2 | Value removed, chain valid, edits to unredacted value detected | `test_redaction.py` |
| B3 Signed export and standalone verifier | A, B2 | Verifier passes untouched bundle, fails altered or forged bundle | `test_export.py` |

## Scenario C - Compliance reporting
See `CLARIFIED_REQUIREMENT.md`. Tasks: clarify, design read model, implement report, test (`test_report.py`).
